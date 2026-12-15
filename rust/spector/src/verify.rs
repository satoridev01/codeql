//! Runs the build, exploit and fix stages for the candidates of one repository and
//! assembles the report.
//!
//! The scanned checkout is never written: every candidate is proven on an instrumented copy.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result};

use crate::classes;
use crate::exploit::{self, Session};
use crate::fix::{self, FixOptions, FixTarget};
use crate::instrument::{self, SinkSite};
use crate::model::{Candidate, CandidateFile, Exploitation, Finding, Fix, Report, Tool};
use crate::progress::Progress;
use crate::project::{self, Launch, Workspace};
use crate::sandbox::docker::{self, DockerSandbox};
use crate::sandbox::local::{self, LocalSandbox};
use crate::sandbox::{Options as SandboxOptions, Sandbox, StageError, Target};
use crate::util;

/// A source tree larger than this is not copied into a sandbox.
const MAX_COPY_BYTES: u64 = 200 * 1024 * 1024;
const MAX_START_REMEDIES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runtime {
    Auto,
    Docker,
    Local,
}

pub struct VerifyOptions {
    pub runtime: Runtime,
    /// Fail instead of skipping when no sandbox runtime is available.
    pub strict: bool,
    /// Candidates driven per repository; the rest are reported as skipped for budget.
    pub max_candidates: usize,
    /// Verify only these fingerprints (in this order of priority).
    pub only: Vec<String>,
    pub until_first: bool,
    pub fix: Option<FixOptions>,
    pub sandbox: SandboxOptions,
}

/// The runtime could not be provided and `strict` was requested.
#[derive(Debug)]
pub struct RuntimeUnavailable(pub String);

impl std::fmt::Display for RuntimeUnavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for RuntimeUnavailable {}

struct Verdict {
    exploitation: Exploitation,
    fix: Option<Fix>,
}

pub fn verify(root: &Path, file: &CandidateFile, options: &VerifyOptions, progress: &Progress) -> Result<Report> {
    let mut verdicts: BTreeMap<usize, Verdict> = BTreeMap::new();
    let mut notes = file.notes.clone();

    // Candidates that cannot be driven are reported with the reason and cost nothing.
    let mut drivable: Vec<usize> = Vec::new();
    for (index, candidate) in file.candidates.iter().enumerate() {
        let reason = candidate.undrivable.clone().or_else(|| exploit::family_of(candidate).err());
        match reason {
            Some(reason) => {
                verdicts.insert(index, Verdict { exploitation: Exploitation::skipped(reason), fix: None });
            }
            None => drivable.push(index),
        }
    }
    if !options.only.is_empty() {
        let (wanted, others): (Vec<usize>, Vec<usize>) =
            drivable.iter().partition(|index| options.only.contains(&file.candidates[**index].fingerprint));
        for index in others {
            verdicts.insert(
                index,
                Verdict { exploitation: Exploitation::skipped("not selected: verification was limited to other findings"), fix: None },
            );
        }
        drivable = wanted;
        drivable.sort_by_key(|index| options.only.iter().position(|wanted| wanted == &file.candidates[*index].fingerprint));
    } else {
        // Higher severity first; the candidate file is already in that order.
        drivable.sort_by(|a, b| file.candidates[*b].severity.cmp(&file.candidates[*a].severity).then(a.cmp(b)));
    }
    for index in drivable.split_off(drivable.len().min(options.max_candidates)) {
        verdicts.insert(
            index,
            Verdict {
                exploitation: Exploitation::skipped(format!(
                    "not attempted: the per-repository budget of {} candidates was spent on higher-ranked findings",
                    options.max_candidates
                )),
                fix: None,
            },
        );
    }

    if !drivable.is_empty() {
        match choose_runtime(options) {
            Ok(runtime) => {
                let workspace = Workspace::load(root);
                // Candidates are grouped by the program that runs their code, so each
                // program is built once.
                let mut groups: Vec<(Launch, Vec<usize>)> = Vec::new();
                for index in drivable {
                    let candidate = &file.candidates[index];
                    match workspace.launch_for(root, &candidate.sink.file) {
                        Ok(launch) => match groups.iter_mut().find(|(known, _)| *known == launch) {
                            Some((_, members)) => members.push(index),
                            None => groups.push((launch, vec![index])),
                        },
                        Err(reason) => {
                            verdicts.insert(index, Verdict { exploitation: Exploitation::skipped(reason), fix: None });
                        }
                    }
                }
                let mut stop = false;
                for (launch, members) in groups {
                    if stop {
                        for index in members {
                            verdicts.insert(index, Verdict { exploitation: not_attempted_after_first(), fix: None });
                        }
                        continue;
                    }
                    let group = run_group(root, file, &launch, &members, runtime, options, progress, &mut notes);
                    stop = options.until_first && group.values().any(|verdict| verdict.exploitation.is_verified());
                    verdicts.extend(group);
                }
            }
            Err(reason) if options.strict => return Err(RuntimeUnavailable(reason).into()),
            Err(reason) => {
                notes.push(format!("verification was skipped: {reason}"));
                for index in drivable {
                    verdicts.insert(index, Verdict { exploitation: Exploitation::skipped(reason.clone()), fix: None });
                }
            }
        }
    }

    let mut findings = Vec::new();
    for (index, candidate) in file.candidates.iter().enumerate() {
        let verdict = verdicts.remove(&index).unwrap_or(Verdict {
            exploitation: Exploitation::skipped("not attempted"),
            fix: None,
        });
        findings.push(finding(root, candidate.clone(), verdict.exploitation, verdict.fix));
    }
    Ok(Report { tool: Tool::current(), git: file.git.clone(), complete: file.complete, notes, findings })
}

/// A finding without a verification verdict, for a scan that was not asked to verify.
pub fn unverified(root: &Path, file: &CandidateFile) -> Report {
    let findings = file
        .candidates
        .iter()
        .map(|candidate| {
            let reason = candidate
                .undrivable
                .clone()
                .or_else(|| exploit::family_of(candidate).err())
                .unwrap_or_else(|| "verification was not requested (`--verify`)".to_string());
            finding(root, candidate.clone(), Exploitation::skipped(reason), None)
        })
        .collect();
    Report { tool: Tool::current(), git: file.git.clone(), complete: file.complete, notes: file.notes.clone(), findings }
}

fn not_attempted_after_first() -> Exploitation {
    Exploitation::skipped("not attempted: verification stopped after the first verified finding (`--verify-until-first`)")
}

fn choose_runtime(options: &VerifyOptions) -> Result<Runtime, String> {
    match options.runtime {
        Runtime::Docker => {
            if docker::available() {
                Ok(Runtime::Docker)
            } else {
                Err("the Docker runtime was requested but no Docker daemon answers".to_string())
            }
        }
        Runtime::Local => {
            if local::disposable() {
                Ok(Runtime::Local)
            } else {
                Err("the local runtime runs the repository's code on this host and is refused outside a disposable environment (set SPECTOR_DISPOSABLE=1 in a throwaway container)".to_string())
            }
        }
        Runtime::Auto => {
            if docker::available() {
                Ok(Runtime::Docker)
            } else if local::disposable() {
                Ok(Runtime::Local)
            } else {
                Err("no sandbox runtime is available: no Docker daemon answers, and this host is not marked disposable for the local runtime".to_string())
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_group(
    root: &Path,
    file: &CandidateFile,
    launch: &Launch,
    members: &[usize],
    runtime: Runtime,
    options: &VerifyOptions,
    progress: &Progress,
    notes: &mut Vec<String>,
) -> BTreeMap<usize, Verdict> {
    let mut verdicts = BTreeMap::new();
    let skip_all = |reason: String, verdicts: &mut BTreeMap<usize, Verdict>| {
        for index in members {
            verdicts.entry(*index).or_insert(Verdict { exploitation: Exploitation::skipped(reason.clone()), fix: None });
        }
    };

    // An instrumented copy of the repository; the checkout itself is never written.
    let work = match util::temp_dir("rustspector-src") {
        Ok(work) => work,
        Err(error) => {
            skip_all(format!("no work directory could be created: {error}"), &mut verdicts);
            return verdicts;
        }
    };
    let _cleanup = RemoveOnDrop(work.clone());
    match util::copy_tree(root, &work) {
        Ok(bytes) if bytes > MAX_COPY_BYTES => {
            skip_all(
                format!("the source tree is {} MB, over the {} MB a sandbox copy may take", bytes >> 20, MAX_COPY_BYTES >> 20),
                &mut verdicts,
            );
            return verdicts;
        }
        Ok(_) => {}
        Err(error) => {
            skip_all(format!("the source tree could not be copied: {error}"), &mut verdicts);
            return verdicts;
        }
    }

    // Sink markers, one per candidate, grouped by file.
    let mut by_file: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for index in members {
        by_file.entry(file.candidates[*index].sink.file.clone()).or_default().push(*index);
    }
    // file -> (pristine text, instrumented text)
    let mut texts: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut active: Vec<usize> = Vec::new();
    for (path, indexes) in &by_file {
        let Ok(pristine) = std::fs::read_to_string(work.join(path)) else {
            for index in indexes {
                verdicts.insert(*index, Verdict { exploitation: Exploitation::skipped(format!("`{path}` could not be read")), fix: None });
            }
            continue;
        };
        let sites: Vec<SinkSite> = indexes
            .iter()
            .map(|index| {
                let candidate = &file.candidates[*index];
                SinkSite { line: candidate.sink.line, col: candidate.sink.col, id: candidate.fingerprint.clone() }
            })
            .collect();
        let instrumented = instrument::instrument(&pristine, &sites);
        for index in indexes {
            let fingerprint = &file.candidates[*index].fingerprint;
            match instrumented.failed.iter().find(|(id, _)| id == fingerprint) {
                Some((_, reason)) => {
                    verdicts.insert(
                        *index,
                        Verdict {
                            exploitation: Exploitation::skipped(format!("the planned sink could not be instrumented: {reason}")),
                            fix: None,
                        },
                    );
                }
                None => active.push(*index),
            }
        }
        if std::fs::write(work.join(path), &instrumented.text).is_err() {
            skip_all(format!("the instrumented `{path}` could not be written"), &mut verdicts);
            return verdicts;
        }
        texts.insert(path.clone(), (pristine, instrumented.text));
    }
    // Keep the order the candidates were ranked in.
    active.sort_by_key(|index| members.iter().position(|member| member == index));
    if active.is_empty() {
        return verdicts;
    }

    let target = Target { source: work.clone(), launch: launch.clone(), env: project::example_env(root, &launch.package_dir) };
    let created: Result<Box<dyn Sandbox>, StageError> = match runtime {
        Runtime::Local => LocalSandbox::new(target, options.sandbox.clone()).map(|sandbox| Box::new(sandbox) as Box<dyn Sandbox>),
        _ => DockerSandbox::new(target, options.sandbox.clone()).map(|sandbox| Box::new(sandbox) as Box<dyn Sandbox>),
    };
    let mut sandbox = match created {
        Ok(sandbox) => sandbox,
        Err(error) => {
            skip_all(format!("the sandbox could not be prepared: {}", error.message()), &mut verdicts);
            return verdicts;
        }
    };

    let build_started = Instant::now();
    progress.event("runtime_started", None, None, None);
    progress.debug(format!("building `{}` (binary `{}`) in the {} runtime", launch.package, launch.bin, sandbox.runtime()));
    if let Err(error) = sandbox.build("original") {
        progress.event("runtime_finished", None, Some("failed"), Some(build_started.elapsed()));
        notes.push(format!("`{}` could not be built: {}", launch.package, util::clip(&util::tail(error.message(), 12), 1500)));
        skip_all(format!("the application could not be built: {}", util::clip(error.message(), 700)), &mut verdicts);
        sandbox.teardown();
        return verdicts;
    }
    progress.event("runtime_finished", None, Some("ready"), Some(build_started.elapsed()));

    let mut start_failure: Option<String> = None;
    let mut remedies = 0;
    let mut stopped_after_first = false;
    for index in &active {
        let candidate = &file.candidates[*index];
        if stopped_after_first {
            verdicts.insert(*index, Verdict { exploitation: not_attempted_after_first(), fix: None });
            continue;
        }
        if let Some(reason) = &start_failure {
            // A program that did not start for one candidate will not start for the next.
            verdicts.insert(*index, Verdict { exploitation: Exploitation::skipped(reason.clone()), fix: None });
            continue;
        }
        let candidate_started = Instant::now();
        progress.event("candidate_started", Some(&candidate.fingerprint), None, None);
        // Each candidate gets a fresh program, so one exploit's side effects never reach
        // another's verdict.
        let mut started = sandbox.start("original");
        while let Err(StageError::Start(message)) = &started {
            let Some((key, value)) = start_remedy(message, remedies) else { break };
            remedies += 1;
            progress.debug(format!("start remedy: setting {key} and trying again"));
            sandbox.set_env(&key, &value);
            started = sandbox.start("original");
        }
        if let Err(error) = started {
            let reason = format!("the application could not be launched: {}", util::clip(error.message(), 700));
            progress.event("candidate_finished", Some(&candidate.fingerprint), Some("skipped"), Some(candidate_started.elapsed()));
            verdicts.insert(*index, Verdict { exploitation: Exploitation::skipped(reason.clone()), fix: None });
            start_failure = Some(reason);
            continue;
        }
        progress.event("app_ready", Some(&candidate.fingerprint), None, None);

        let mut session = Session::new(sandbox.as_mut(), candidate, progress, "original");
        let (exploitation, hit) = exploit::verify(&mut session);
        let mut fixed = None;
        if let (Some(hit), Some(fix_options), Some(poc)) = (&hit, &options.fix, &exploitation.poc) {
            if let Some((pristine, instrumented)) = texts.get(&candidate.sink.file) {
                let target = FixTarget { file: &candidate.sink.file, pristine, instrumented };
                fixed = Some(fix::fix(&mut session, hit, poc, &target, fix_options));
            }
        }
        progress.event("candidate_finished", Some(&candidate.fingerprint), Some(&exploitation.outcome), Some(candidate_started.elapsed()));
        stopped_after_first = options.until_first && exploitation.is_verified();
        verdicts.insert(*index, Verdict { exploitation, fix: fixed });
    }
    sandbox.teardown();
    verdicts
}

/// A value for a setting the program said it lacks, read from its startup output. Only a
/// missing environment variable is remedied; anything else is reported as it is.
fn start_remedy(message: &str, used: usize) -> Option<(String, String)> {
    if used >= MAX_START_REMEDIES {
        return None;
    }
    let lower = message.to_ascii_lowercase();
    let complains = ["environment variable", "env var", "must be set", "notpresent", "is not set", "missing"]
        .iter()
        .any(|phrase| lower.contains(phrase));
    if !complains {
        return None;
    }
    let name = message
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .find(|word| {
            word.len() >= 4
                && word.contains('_')
                && word.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
                && !["RUST_BACKTRACE", "SPECTOR_SINK_LOG"].contains(word)
        })?
        .to_string();
    let value = if name.contains("DATABASE_URL") || name.ends_with("_DSN") {
        "sqlite::memory:".to_string()
    } else if name.ends_with("_URL") || name.ends_with("_URI") {
        "http://127.0.0.1:9".to_string()
    } else if name.ends_with("_PORT") {
        "8080".to_string()
    } else {
        "rustspector-placeholder-0123456789abcdef".to_string()
    };
    Some((name, value))
}

struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn finding(root: &Path, candidate: Candidate, exploitation: Exploitation, fix: Option<Fix>) -> Finding {
    let resource = format!("{}:{}", candidate.sink.file, candidate.sink.line);
    let affected = excerpt(root, &candidate);
    let cvss_vector = exploitation.is_verified().then(|| classes::cvss_vector(&candidate.class)).flatten();
    Finding { candidate, resource, affected, cvss_vector, exploitation, fix }
}

/// The lines around the sink, with the sink line marked.
fn excerpt(root: &Path, candidate: &Candidate) -> Option<String> {
    let text = std::fs::read_to_string(root.join(&candidate.sink.file)).ok()?;
    let lines: Vec<&str> = text.lines().collect();
    let sink = candidate.sink.line;
    if sink == 0 || sink > lines.len() {
        return None;
    }
    let first = sink.saturating_sub(4).max(1);
    let last = (sink + 2).min(lines.len());
    let mut excerpt = format!("`{}`\n\n```rust\n", candidate.sink.file);
    for number in first..=last {
        let marker = if number == sink { '>' } else { ' ' };
        excerpt.push_str(&format!("{marker}{number:>5} | {}\n", util::clip(lines[number - 1], 200)));
    }
    excerpt.push_str("```");
    Some(excerpt)
}

/// Reads a candidate file written by `scan`.
pub fn read_candidates(path: &Path) -> Result<CandidateFile> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not a candidate file", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remedies_only_a_named_missing_variable() {
        let (key, value) = start_remedy("thread 'main' panicked: JWT_SECRET must be set: NotPresent", 0).unwrap();
        assert_eq!(key, "JWT_SECRET");
        assert!(value.starts_with("rustspector-placeholder"));
        let (key, value) = start_remedy("environment variable not found: DATABASE_URL", 0).unwrap();
        assert_eq!((key.as_str(), value.as_str()), ("DATABASE_URL", "sqlite::memory:"));
        assert!(start_remedy("Address already in use (os error 98)", 0).is_none());
        assert!(start_remedy("API_KEY must be set", MAX_START_REMEDIES).is_none());
        assert!(start_remedy("the configuration is missing", 0).is_none());
    }
}

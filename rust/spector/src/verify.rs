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
use crate::callback;
use crate::model::{Candidate, CandidateFile, Exploitation, Finding, Fix, Report, Tool};
use crate::progress::Progress;
use crate::project::{self, Launch, Workspace};
use crate::sandbox::docker::{self, DockerSandbox};
use crate::sandbox::local::{self, LocalSandbox};
use crate::sandbox::{services, Options as SandboxOptions, Sandbox, StageError, Target};
use crate::util;

/// The most a repository's source tree (without `.git` and installed dependencies) may weigh to
/// be copied into a sandbox: 1 GiB, or `SPECTOR_MAX_COPY_MB`. A monorepo with a frontend and its
/// fixtures (OpenELIS, 251 MB; Medplum, 246 MB) is copied in seconds.
fn max_copy_bytes() -> u64 {
    std::env::var("SPECTOR_MAX_COPY_MB").ok().and_then(|value| value.trim().parse::<u64>().ok()).filter(|mb| *mb > 0).unwrap_or(1024) << 20
}
const MAX_START_REMEDIES: usize = 6;
/// The candidates of a program not reproduced after whose attempts its output goes to the log,
/// and how many of its last lines.
const MAX_SHOWN_OUTPUTS: usize = 3;
const OUTPUT_LINES: usize = 40;
/// The most starts a model suggests for one program.
const MAX_START_HINTS: usize = 2;
/// Plans a build agent writes again for a planned program that did not start.
const MAX_REPLANS: usize = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runtime {
    Auto,
    Docker,
    Local,
}

pub struct VerifyOptions {
    /// The language the scan analyzed (`--language`); detected from the checkout when absent.
    pub language: Option<crate::language::Language>,
    pub runtime: Runtime,
    /// Fail instead of skipping when no sandbox runtime is available.
    pub strict: bool,
    /// Candidates driven per repository; the rest are reported as skipped for budget.
    pub max_candidates: usize,
    /// Programs of one repository planned, built and started, in their findings' rank.
    pub max_programs: usize,
    /// A model plans each program's build first, before an earlier run's plan or a stack's
    /// convention (`--plan-by-model`): a first pass over repositories no convention was made for.
    pub plan_by_model: bool,
    /// Verify only these fingerprints (in this order of priority).
    pub only: Vec<String>,
    pub until_first: bool,
    pub fix: Option<FixOptions>,
    pub sandbox: SandboxOptions,
    /// The instant after which no candidate of the reserve starts (`--reserve-until`): the
    /// candidates over the budget that a program which verified none of the budget's is attacked
    /// with, without a model. `None`: no reserve.
    pub reserve_until: Option<Instant>,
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

/// Makes the sandbox a group's program runs in, in the runtime chosen for the host.
type Sandboxes<'a> = &'a dyn Fn(Runtime, Target) -> Result<Box<dyn Sandbox>, StageError>;

pub fn verify(root: &Path, file: &CandidateFile, options: &VerifyOptions, progress: &Progress) -> Result<Report> {
    let sandboxes = |runtime: Runtime, target: Target| match runtime {
        Runtime::Local => LocalSandbox::new(target, options.sandbox.clone()).map(|sandbox| Box::new(sandbox) as Box<dyn Sandbox>),
        _ => DockerSandbox::new(target, options.sandbox.clone()).map(|sandbox| Box::new(sandbox) as Box<dyn Sandbox>),
    };
    verify_with(root, file, options, progress, &|| choose_runtime(options), &sandboxes)
}

/// `verify`, with the runtime `runtime` chooses (asked once a candidate can be driven) and the
/// sandboxes `sandboxes` makes in it.
fn verify_with(
    root: &Path,
    file: &CandidateFile,
    options: &VerifyOptions,
    progress: &Progress,
    runtime: &dyn Fn() -> Result<Runtime, String>,
    sandboxes: Sandboxes,
) -> Result<Report> {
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
    // One input of one route reaching sinks of one class is one vulnerability: its candidates
    // are tried in turn until one verifies, and that one stands for the others.
    let mut same_vulnerability: BTreeMap<usize, usize> = BTreeMap::new();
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
        // One vulnerability, one finding: the same input of the same route reaching several
        // sinks of one class (the calls of one request chain, a helper and its caller) is
        // verified, fixed and reported once; the sink an oracle observes best is tried first,
        // the others only if it does not verify (the first may not run for that request).
        drivable.sort_by(|a, b| {
            let (left, right) = (&file.candidates[*a], &file.candidates[*b]);
            right.severity.cmp(&left.severity).then(observable(right).cmp(&observable(left))).then(a.cmp(b))
        });
        same_vulnerability = groups_of(file, &drivable);
        // Higher severity first (the candidate file is already in that order), and every
        // entry point once before any of them twice: a handler often reaches several sinks
        // with the same input, and the budget is better spent across handlers.
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut turn: BTreeMap<usize, usize> = BTreeMap::new();
        for index in &drivable {
            let entry = file.candidates[*index].entry.label().unwrap_or_default();
            let count = seen.entry(entry).or_insert(0);
            turn.insert(*index, *count);
            *count += 1;
        }
        // Within a severity, the class that verifies most often in the pass's own history
        // comes first (`SPECTOR_CLASS_YIELD`, kept by the controller), then a sink whose effect an
        // oracle can observe before one it cannot: a path that is only probed (`metadata`,
        // `exists`) never returns a canary.
        let yields = crate::learned::class_yields(crate::learned::class_yield_text().as_deref());
        let expected = |candidate: &Candidate| (yields.get(&candidate.class).copied().unwrap_or(0.0) * 1000.0) as u64;
        drivable.sort_by(|a, b| {
            let (left, right) = (&file.candidates[*a], &file.candidates[*b]);
            right
                .severity
                .cmp(&left.severity)
                .then(expected(right).cmp(&expected(left)))
                .then(observable(right).cmp(&observable(left)))
                .then(turn[a].cmp(&turn[b]))
                .then(a.cmp(b))
        });
    }
    // The budget counts vulnerabilities: a group's first candidate takes a place, and the others
    // (at most `MAX_GROUP_ALTERNATES`) follow every first, tried only while their group has not
    // verified. Counted as candidates, they took the places of other routes.
    let (firsts, alternates): (Vec<usize>, Vec<usize>) =
        drivable.into_iter().partition(|index| same_vulnerability.get(index).is_none_or(|group| group == index));
    drivable = firsts;
    let mut over = drivable.split_off(drivable.len().min(options.max_candidates));
    let mut taken: BTreeMap<usize, usize> = BTreeMap::new();
    for index in alternates {
        let group = same_vulnerability[&index];
        let count = taken.entry(group).or_insert(0);
        if drivable.contains(&group) && *count < MAX_GROUP_ALTERNATES {
            *count += 1;
            drivable.push(index);
        } else {
            over.push(index);
        }
    }
    // The candidates over the budget wait in a reserve, in their rank (the groups' firsts before
    // their other candidates): a program that verified none of the budget's is attacked with them,
    // without a model, while the engine's time allows (`run_group_steps`). Those it does not reach
    // stay as they were, not attempted for the budget.
    let reserve: Vec<usize> = match options.reserve_until {
        Some(_) => over.iter().take(MAX_RESERVE).copied().collect(),
        None => Vec::new(),
    };
    for index in over {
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

    // The plan a planned program listened with, for the build book; what else this run worked
    // out (start remedies, request shapes, sign-in flows), for the build and request books.
    let mut started_build = None;
    let mut worked = crate::learned::Worked::default();
    if !drivable.is_empty() {
        match runtime() {
            Ok(runtime) => {
                let workspace = Workspace::load(root);
                // Candidates are grouped by the program that runs their code, so each
                // program is built once.
                let mut groups: Vec<(Launch, Vec<usize>, Vec<usize>)> = Vec::new();
                // The files a build agent's plan must serve, for a language without recipes.
                let mut sink_files: Vec<String> = drivable.iter().map(|index| file.candidates[*index].sink.file.clone()).collect();
                sink_files.sort();
                sink_files.dedup();
                let language = options.language.unwrap_or_else(|| crate::language::Language::detect(root));
                // A planned language's programs: the directory each candidate's code belongs to
                // (a repository of several apps, as a training one's labs, has one per app), the
                // first `MAX_PROGRAMS` of them in the candidates' rank, each planned for its files.
                let program_of = |candidate: &Candidate| crate::conventions::program_of(root, language, &candidate.sink.file).unwrap_or_default();
                let mut programs: Vec<String> = Vec::new();
                for index in &drivable {
                    let program = program_of(&file.candidates[*index]);
                    if !programs.contains(&program) {
                        programs.push(program);
                    }
                }
                let launch_of = |candidate: &Candidate| match language {
                    crate::language::Language::Go => crate::project::go_launch_for(root, &candidate.sink.file),
                    crate::language::Language::Rust => workspace.launch_for(root, &candidate.sink.file),
                    other => {
                        let program = program_of(candidate);
                        if programs.iter().position(|known| *known == program).is_some_and(|at| at >= options.max_programs) {
                            return Err(format!(
                                "not attempted: the repository's first {} programs (by their findings' rank) were built, and this finding is in another (`{}`)",
                                options.max_programs,
                                if program.is_empty() { "." } else { program.as_str() }
                            ));
                        }
                        let files: Vec<String> =
                            sink_files.iter().filter(|path| crate::conventions::program_of(root, other, path).unwrap_or_default() == program).cloned().collect();
                        planned_launch(root, other, &files, &program, repository_of(file), options)
                    }
                };
                for index in drivable {
                    match launch_of(&file.candidates[index]) {
                        Ok(launch) => match groups.iter_mut().find(|(known, _, _)| *known == launch) {
                            Some((_, members, _)) => members.push(index),
                            None => groups.push((launch, vec![index], Vec::new())),
                        },
                        Err(reason) => {
                            verdicts.insert(index, Verdict { exploitation: Exploitation::skipped(reason), fix: None });
                        }
                    }
                }
                // A reserve candidate waits with the program that runs its code when the budget's
                // candidates build that program: none is built or started for the reserve alone (a
                // planned program's launch is the one already planned, asked of no model again).
                for index in reserve {
                    if let Ok(launch) = launch_of(&file.candidates[index]) {
                        if let Some((_, _, waiting)) = groups.iter_mut().find(|(known, _, _)| *known == launch) {
                            waiting.push(index);
                        }
                    }
                }
                let mut stop = false;
                for (launch, members, waiting) in groups {
                    if stop {
                        for index in members {
                            verdicts.insert(index, Verdict { exploitation: not_attempted_after_first(), fix: None });
                        }
                        continue;
                    }
                    let group = run_group(
                        root,
                        file,
                        &launch,
                        &members,
                        &waiting,
                        &same_vulnerability,
                        runtime,
                        sandboxes,
                        options,
                        progress,
                        &mut notes,
                        &mut started_build,
                        &mut worked,
                    );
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
    Ok(Report {
        tool: Tool::current(),
        git: file.git.clone(),
        complete: file.complete,
        notes,
        findings,
        started_build,
        start_remedies: worked.starts,
        request_shapes: worked.requests,
        signin_flows: worked.signins,
    })
}

/// The repository's name (`owner/name`, from the checkout's origin), when the scan recorded one.
fn repository_of(file: &CandidateFile) -> Option<&str> {
    file.git.as_ref().and_then(|git| git.repository.as_deref())
}

/// The plans that started programs of the same stack in other repositories, which the build
/// agent is shown as examples.
fn build_examples(root: &Path, language: crate::language::Language, repository: Option<&str>) -> Vec<crate::learned::BuildExample> {
    crate::learned::build_examples(crate::learned::build_book().as_deref(), language.codeql(), repository, &crate::learned::manifests(root))
}

/// The program of a language no deterministic recipe builds: one the build agent planned, from
/// the repository's manifests, container recipes and README, once per repository.
fn planned_launch(
    root: &Path,
    language: crate::language::Language,
    files: &[String],
    program: &str,
    repository: Option<&str>,
    options: &VerifyOptions,
) -> Result<Launch, String> {
    // Planned once per program directory of the repository (a training repository holds an app
    // per lab), each for the findings' files in it.
    static PLANNED: std::sync::OnceLock<std::sync::Mutex<BTreeMap<String, Result<Launch, String>>>> = std::sync::OnceLock::new();
    let cache = PLANNED.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()));
    if let Some(known) = cache.lock().ok().and_then(|known| known.get(program).cloned()) {
        return known;
    }
    let planned = (|| {
            // The plan an earlier run built and started this repository's program with first
            // (when it is this program's); then the stack's convention; the model plans only
            // where none fits.
            let book = crate::learned::build_book();
            // A plan is this program's when the directory it starts in belongs to it (the nearest
            // manifest above it is the program's): Damn-Vulnerable-RESTaurant starts in `app/`,
            // its program is the root's `pyproject.toml`.
            let same_program = |plan: &crate::build_agent::BuildPlan| plan_is_programs(root, language, program, plan);
            let model_first = options.plan_by_model && options.fix.as_ref().is_some_and(|fix| fix.llm);
            // Planning by model, the plan a model wrote that findings were verified with is
            // reused; a model planning afresh may deploy the program elsewhere.
            let learned = if model_first {
                crate::learned::learned_model_build(book.as_deref(), language.codeql(), repository, &crate::learned::manifests(root), files, program)
                    .filter(|(plan, made_for_it)| *made_for_it || same_program(plan))
                    .map(|(plan, _)| plan)
            } else {
                crate::learned::learned_build(book.as_deref(), language.codeql(), repository, &crate::learned::manifests(root), files).filter(same_program)
            };
            let plan = match learned.or_else(|| (!model_first).then(|| crate::conventions::plan(root, language, files)).flatten()) {
                Some(plan) => {
                    let how = if plan.learned { "as an earlier run started this repository's program" } else { "by convention" };
                    eprintln!("[verify] planned {how}: {}", serde_json::to_string(&plan).unwrap_or_default());
                    plan
                }
                None => {
                    let Some(model) = options.fix.as_ref().filter(|fix| fix.llm) else {
                        return Err(format!("no convention of the {} stacks fits this program, and no model to plan one", language.codeql()));
                    };
                    let examples = build_examples(root, language, repository);
                    let plan = crate::build_agent::plan(root, None, files, &examples, model)
                        .ok_or_else(|| format!("the build agent wrote no plan the sandbox would run for this {} program", language.codeql()))?;
                    eprintln!("[verify] the build agent planned: {}", serde_json::to_string(&plan).unwrap_or_default());
                    plan
                }
            };
            let digest = util::sha256_hex(serde_json::to_string(&plan).unwrap_or_default().as_bytes());
            let workdir = plan.relative_workdir();
            Ok(Launch {
                package: format!("{}-program", language.codeql()),
                bin: "planned".to_string(),
                package_dir: workdir.clone(),
                workspace_dir: workdir,
                dependency_digest: digest,
                has_lockfile: false,
                plan: Some(plan),
            })
        })();
    if let Ok(mut known) = cache.lock() {
        known.insert(program.to_string(), planned.clone());
    }
    planned
}

/// The most programs of one repository planned, built and started in a verification, unless
/// told otherwise (`--max-programs`).
pub const MAX_PROGRAMS: usize = 3;

/// The plan to build and start the program with after `plan` did not, having printed `printed`:
/// a learned plan falls through to what the program would have had without the book (its
/// convention, else the model's own plan); a convention is the model's to plan afresh, as with
/// no convention; a model's plan is mended with what it printed. `None` when nothing new is
/// planned.
fn next_plan(
    root: &Path,
    language: crate::language::Language,
    plan: &crate::build_agent::BuildPlan,
    printed: &str,
    files: &[String],
    examples: &[crate::learned::BuildExample],
    model: Option<&FixOptions>,
) -> Option<crate::build_agent::BuildPlan> {
    if let Some(next) = with_missing_server(plan, printed) {
        return Some(next);
    }
    let next = if plan.learned {
        crate::conventions::plan(root, language, files)
            .filter(|convention| !convention.same_commands(plan))
            .or_else(|| model.and_then(|model| crate::build_agent::plan(root, None, files, examples, model)))
    } else {
        // A convention that failed is shown with what it printed too: the model plans with what
        // it tried and why it failed (a project's wrapper that did not run), not blind.
        crate::build_agent::plan(root, Some((plan, printed)), files, examples, model?)
    };
    next.filter(|next| !next.same_commands(plan))
}

/// Python servers a start runs by name (`python -m uvicorn`, `gunicorn app:app`).
const PYTHON_SERVERS: &[&str] = &["uvicorn", "gunicorn", "hypercorn", "daphne", "waitress", "granian", "flask"];

/// Database drivers a program's SQLAlchemy or ORM imports for the URL it is given, and the
/// package that installs each without a compiler.
const PYTHON_DRIVERS: &[(&str, &str)] = &[
    ("psycopg", "psycopg[binary]"),
    ("psycopg2", "psycopg2-binary"),
    ("asyncpg", "asyncpg"),
    ("pymysql", "pymysql"),
    ("aiomysql", "aiomysql"),
    ("aiosqlite", "aiosqlite"),
];

/// The plan again with the server its start runs installed, when the start failed because the
/// environment lacks it (`No module named uvicorn`: a requirements file or a `uv sync` without
/// it): installed with the start's own interpreter, where the start runs. `None` otherwise.
fn with_missing_server(plan: &crate::build_agent::BuildPlan, printed: &str) -> Option<crate::build_agent::BuildPlan> {
    let named: Vec<String> = printed
        .split("No module named ")
        .skip(1)
        .map(|rest| rest.trim_start_matches(['\'', '"']).chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect())
        .collect();
    let words: Vec<&str> = plan.start.split_whitespace().collect();
    // A server the start runs by name, or a database driver the program imports for its URL.
    let package = named.iter().find_map(|name| {
        if PYTHON_SERVERS.contains(&name.as_str()) {
            let runs_it = words.iter().enumerate().any(|(at, word)| {
                word == name || word.ends_with(&format!("/{name}")) || (at > 0 && words[at - 1] == "-m" && word == name)
            });
            runs_it.then(|| name.clone())
        } else {
            PYTHON_DRIVERS.iter().find(|(module, _)| module == name).map(|(_, package)| (*package).to_string())
        }
    })?;
    let interpreter = words.iter().find(|word| {
        let name = word.rsplit('/').next().unwrap_or_default();
        name == "python" || name == "python3" || (name.starts_with("python3.") && name[8..].chars().all(|c| c.is_ascii_digit()))
    })?;
    let into = if plan.workdir.is_empty() || plan.workdir == "." { String::new() } else { format!("cd {} && ", util::shell_quote(&plan.workdir)) };
    let install = format!("{into}{interpreter} -m pip install -q {}", util::shell_quote(&package));
    if plan.fetch.contains(&install) {
        return None;
    }
    let mut next = plan.clone();
    next.fetch.push(install);
    next.learned = false;
    next.by_convention = false;
    Some(next)
}

/// The group of each drivable candidate: the first candidate (in `drivable`'s order) of the same
/// class, route, input and source, whose vulnerability they share. A candidate without a route
/// is in no group.
fn groups_of(file: &CandidateFile, drivable: &[usize]) -> BTreeMap<usize, usize> {
    let mut first: BTreeMap<(String, String, String, String), usize> = BTreeMap::new();
    let mut groups = BTreeMap::new();
    for index in drivable {
        let candidate = &file.candidates[*index];
        let key = (
            candidate.class.clone(),
            candidate.entry.label().unwrap_or_default(),
            candidate.input.as_ref().and_then(|plan| plan.names.first().cloned()).unwrap_or_default(),
            format!("{}:{}", candidate.source.file, candidate.source.line),
        );
        if key.1.is_empty() {
            continue;
        }
        let group = *first.entry(key).or_insert(*index);
        groups.insert(*index, group);
    }
    groups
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
    Report {
        tool: Tool::current(),
        git: file.git.clone(),
        complete: file.complete,
        notes: file.notes.clone(),
        findings,
        started_build: None,
        start_remedies: Vec::new(),
        request_shapes: Vec::new(),
        signin_flows: Vec::new(),
    }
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

/// The model steps a group's candidates went through (`build-agent`, `model-marker`,
/// `model-request`), entered in each verdict's ledger: tried by every candidate that went
/// through them, enabling the ones that verified. The ledger is how the hourly analysis tells
/// which model step, in which language, fails and needs its prompt or a recipe. A planned
/// program's ledger also says which plan started it (`learned-build`, `convention-build`,
/// `model-build`), and that plan is what the build book learns (`started_build`); a program
/// started with the remedies an earlier run started it with says `learned-start`. What else the
/// group's run worked out goes to `worked`, for the books: the remedies its program listened
/// with, the request shapes that verified findings and the sign-in flows that opened sessions
/// (whose own ledger steps, `learned-request` and `learned-signin`, each attack enters).
/// `reserve` are candidates over the budget that wait for this program (`run_group_steps`): only
/// those it reaches have a verdict here, and each it attacks says `reserve` in its ledger.
#[allow(clippy::too_many_arguments)]
fn run_group(
    root: &Path,
    file: &CandidateFile,
    launch: &Launch,
    members: &[usize],
    reserve: &[usize],
    groups: &BTreeMap<usize, usize>,
    runtime: Runtime,
    sandboxes: Sandboxes,
    options: &VerifyOptions,
    progress: &Progress,
    notes: &mut Vec<String>,
    started_build: &mut Option<crate::learned::StartedBuild>,
    worked: &mut crate::learned::Worked,
) -> BTreeMap<usize, Verdict> {
    let mut steps: BTreeMap<usize, Vec<&'static str>> = BTreeMap::new();
    if launch.plan.is_some() {
        for index in members.iter().chain(reserve) {
            steps.entry(*index).or_default().push("build-agent");
        }
    }
    let mut listened: Option<crate::build_agent::BuildPlan> = None;
    let mut verdicts =
        run_group_steps(root, file, launch, members, reserve, groups, runtime, sandboxes, options, progress, notes, &mut steps, &mut listened, worked);
    // The reserve's markers are built with the budget's: when the program could not be built or
    // started and the error names a file only the reserve's markers changed beyond the budget's,
    // they may be what broke it, so the budget's candidates are run again without the reserve.
    if !reserve.is_empty() && listened.is_none() && reserve_broke_the_program(file, members, reserve, &verdicts) {
        progress.debug("the program did not build or start with the reserve's markers in a file its error names: again without the reserve");
        notes.push(format!("`{}` did not build or start with the reserve's markers; it was built again without them", launch.package));
        steps.clear();
        if launch.plan.is_some() {
            for index in members {
                steps.entry(*index).or_default().push("build-agent");
            }
        }
        verdicts = run_group_steps(root, file, launch, members, &[], groups, runtime, sandboxes, options, progress, notes, &mut steps, &mut listened, worked);
    }
    if started_build.is_none() && listened.is_some() {
        let language = options.language.unwrap_or_else(|| crate::language::Language::detect(root));
        // The program the plan was made for: the one of the group's findings' code.
        let program = members.first().and_then(|index| crate::conventions::program_of(root, language, &file.candidates[*index].sink.file)).unwrap_or_default();
        *started_build = crate::learned::started_build(launch.plan.as_ref(), listened.as_ref(), language.codeql(), crate::learned::manifests(root), &program);
    }
    for (index, verdict) in verdicts.iter_mut() {
        for step in steps.get(index).into_iter().flatten() {
            let exploitation = &mut verdict.exploitation;
            if !exploitation.tried_by.iter().any(|known| known == step) {
                exploitation.tried_by.push(step.to_string());
            }
            if exploitation.is_verified() && !exploitation.enabled_by.iter().any(|known| known == step) {
                exploitation.enabled_by.push(step.to_string());
            }
        }
    }
    verdicts
}

/// The reserve (`reserve`, in rank order) opens when the budget's candidates (`members`) are done
/// on a program that listened and none of them verified, before anything else of the group, and
/// it attacks one candidate after the other while the engine's time is before
/// `options.reserve_until`, until one verifies (whose fix runs as any verified finding's). A
/// reserve candidate asks no model: no request, request shape, start suggestion, plan or marker
/// of a model, and no new build; the conventions, the request book, the routes the source
/// declares and the built-in remedies are its own. Its marker is in the build with the others'.
#[allow(clippy::too_many_arguments)]
fn run_group_steps(
    root: &Path,
    file: &CandidateFile,
    launch: &Launch,
    members: &[usize],
    reserve: &[usize],
    groups: &BTreeMap<usize, usize>,
    runtime: Runtime,
    sandboxes: Sandboxes,
    options: &VerifyOptions,
    progress: &Progress,
    notes: &mut Vec<String>,
    steps: &mut BTreeMap<usize, Vec<&'static str>>,
    listened: &mut Option<crate::build_agent::BuildPlan>,
    worked: &mut crate::learned::Worked,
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
        Ok(bytes) if bytes > max_copy_bytes() => {
            skip_all(
                format!("the source tree is {} MB, over the {} MB a sandbox copy may take", bytes >> 20, max_copy_bytes() >> 20),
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

    // Sink markers, one per candidate, grouped by file; the reserve's too, placed by rules only.
    let mut by_file: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for index in members.iter().chain(reserve) {
        by_file.entry(file.candidates[*index].sink.file.clone()).or_default().push(*index);
    }
    let reserved = |id: &str| reserve.iter().any(|index| file.candidates[*index].fingerprint == id);
    // file -> (pristine text, instrumented text)
    let mut texts: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut active: Vec<usize> = Vec::new();
    // Why a reserve candidate's marker could not be placed: its verdict once the reserve reaches it.
    let mut unplaced: BTreeMap<usize, String> = BTreeMap::new();
    for (path, indexes) in &by_file {
        let Ok(pristine) = std::fs::read_to_string(work.join(path)) else {
            for index in indexes {
                let reason = format!("`{path}` could not be read");
                if reserve.contains(index) {
                    unplaced.insert(*index, reason);
                } else {
                    verdicts.insert(*index, Verdict { exploitation: Exploitation::skipped(reason), fix: None });
                }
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
        let instrumented = if path.ends_with(".go") {
            instrument::instrument_go(&pristine, &sites)
        } else if path.ends_with(".rs") {
            instrument::instrument(&pristine, &sites)
        } else if let Some(lang) = crate::instrument_lines::Lang::of_path(path) {
            // Rules place what they can find for sure; a model, the rest, on the marked text (not
            // a reserve candidate's).
            let mut marked = crate::instrument_lines::instrument(&pristine, &sites, lang);
            let refused: Vec<SinkSite> =
                sites.iter().filter(|site| marked.failed.iter().any(|(id, _)| id == &site.id) && !reserved(&site.id)).cloned().collect();
            if let (false, Some(model)) = (refused.is_empty(), options.fix.as_ref().filter(|fix| fix.llm)) {
                for index in indexes.iter().filter(|index| refused.iter().any(|site| site.id == file.candidates[**index].fingerprint)) {
                    steps.entry(*index).or_default().push("model-marker");
                }
                let by_model = instrument::instrument_with_model(&marked.text, &refused, path, model);
                if !by_model.placed.is_empty() {
                    marked.text = by_model.text;
                    marked.failed.retain(|(id, _)| !by_model.placed.contains(id));
                    marked.placed.extend(by_model.placed);
                }
            }
            marked
        } else {
            // A language without rules of its own: a model inserts the markers, of the budget's
            // candidates only.
            let (for_model, waiting): (Vec<SinkSite>, Vec<SinkSite>) = sites.iter().cloned().partition(|site| !reserved(&site.id));
            let without_model = |sites: &[SinkSite], reason: &str| sites.iter().map(|site| (site.id.clone(), reason.to_string())).collect::<Vec<_>>();
            let mut marked = match options.fix.as_ref().filter(|fix| fix.llm).filter(|_| !for_model.is_empty()) {
                Some(model) => {
                    for index in indexes.iter().filter(|index| !reserve.contains(index)) {
                        steps.entry(*index).or_default().push("model-marker");
                    }
                    instrument::instrument_with_model(&pristine, &for_model, path, model)
                }
                None => instrument::Instrumented {
                    text: pristine.clone(),
                    failed: without_model(&for_model, "no instrumenter for this language and no model to place a marker"),
                    ..Default::default()
                },
            };
            marked.failed.extend(without_model(&waiting, "no instrumenter for this language, and a reserve candidate asks no model to place a marker"));
            marked
        };
        for index in indexes {
            let fingerprint = &file.candidates[*index].fingerprint;
            // A hard-coded key's attack is bound by the key itself (only the flagged literal makes
            // the difference), not by a marker: a key written at top level cannot have one.
            // Families whose proof does not rest on a marker: a key, a policy configured at start,
            // and a slowdown, whose pattern CodeQL reports where it is declared (a static field)
            // while the match runs elsewhere.
            let keyed = matches!(
                exploit::family_of(&file.candidates[*index]),
                Ok(crate::classes::Family::Credential
                    | crate::classes::Family::Cors
                    | crate::classes::Family::Redos
                    | crate::classes::Family::Exhaustion
                    | crate::classes::Family::CookieFlags
                    | crate::classes::Family::Exposure
                    // The sanitizer's report names the sink in its stack: that binds it.
                    | crate::classes::Family::MemoryCorruption)
            ) || (
                // So does a native program's allocation it could not make.
                matches!(exploit::family_of(&file.candidates[*index]), Ok(crate::classes::Family::Allocation))
                    && matches!(crate::language::Language::of_file(&file.candidates[*index].sink.file), "C" | "C++")
            );
            match instrumented.failed.iter().find(|(id, _)| id == fingerprint).filter(|_| !keyed) {
                Some((_, reason)) => {
                    let reason = format!("the planned sink could not be instrumented: {reason}");
                    if reserve.contains(index) {
                        unplaced.insert(*index, reason);
                    } else {
                        verdicts.insert(*index, Verdict { exploitation: Exploitation::skipped(reason), fix: None });
                    }
                }
                None if reserve.contains(index) => {}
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

    let mut example_env = project::example_env(root, &launch.package_dir);
    let mut wanted = services::needed(root, &launch.package_dir, &launch.workspace_dir, &example_env);
    // And those the plan points the program at (a monorepo's stores, declared in a package the
    // manifests read do not reach).
    if let Some(plan) = &launch.plan {
        for service in services::named_by_plan(plan) {
            if !wanted.contains(&service) {
                wanted.push(service);
            }
        }
        wanted.sort();
    }
    // A Python program's database URL in the scheme its SQLAlchemy needs (`postgresql+asyncpg`),
    // when its example environment names none: the sandbox's own is `postgres://`.
    let python = options.language.unwrap_or_else(|| crate::language::Language::detect(root)) == crate::language::Language::Python;
    if python && !example_env.iter().any(|(name, _)| name == "DATABASE_URL") {
        if let Some(service) = wanted.iter().copied().find(|service| matches!(service, services::Service::Postgres | services::Service::Mysql)) {
            let files = crate::conventions::python_files(&root.join(&launch.package_dir));
            if let Some(scheme) = services::python_database_scheme(&files, service) {
                example_env.push(("DATABASE_URL".to_string(), service.url_as(&scheme)));
            }
        }
    }
    if runtime == Runtime::Local && !wanted.is_empty() {
        let names: Vec<&str> = wanted.iter().map(|service| service.name()).collect();
        notes.push(format!("`{}` uses {}, which the local runtime does not provide", launch.package, names.join(" and ")));
    }
    // The program's own first account, from settings it reads, with a sandbox password.
    let mut example_env = example_env;
    let mut read: Vec<String> = crate::switches::variables(root, &launch.workspace_dir);
    read.extend(example_env.iter().map(|(name, _)| name.clone()));
    read.sort();
    read.dedup();
    let accounts = crate::signin::seed_settings(&read, &[launch.package.as_str(), launch.bin.as_str()]);
    let mut tokens = crate::signin::token_settings(&read, &[launch.package.as_str(), launch.bin.as_str()]);
    let seeds: Vec<(String, String)> = accounts.iter().chain(tokens.iter()).cloned().collect();
    for (name, value) in &seeds {
        example_env.retain(|(known, _)| known != name);
        example_env.push((name.clone(), value.clone()));
    }
    if !seeds.is_empty() {
        notes.push(format!(
            "the program's own account and access-token settings were seeded with sandbox values: {}",
            seeds.iter().map(|(name, _)| format!("`{name}`")).collect::<Vec<_>>().join(", ")
        ));
    }
    // A build agent's plan names settings the program needs.
    if let Some(plan) = &launch.plan {
        for (name, value) in &plan.env {
            example_env.retain(|(known, _)| known != name);
            example_env.push((name.clone(), value.clone()));
        }
    }
    let language = options.language.unwrap_or_else(|| crate::language::Language::detect(root));
    // The sign-in a web framework gives the program (Spring Security's user, a Django
    // superuser, ASP.NET Core Identity), decided from its source; a password setting its
    // configuration names without a default is given the run's own password.
    let program_dir = launch.plan.as_ref().map(|plan| plan.relative_workdir()).unwrap_or_else(|| launch.package_dir.clone());
    let framework_signin = crate::framework_signin::plan(root, language, &program_dir, &example_env);
    if let Some((_, settings)) = framework_signin.as_ref().filter(|(_, settings)| !settings.is_empty()) {
        for (name, value) in settings {
            example_env.retain(|(known, _)| known != name);
            example_env.push((name.clone(), value.clone()));
        }
        notes.push(format!(
            "the account settings the program's security configuration names were given this run's values: {}",
            settings.iter().map(|(name, _)| format!("`{name}`")).collect::<Vec<_>>().join(", ")
        ));
    }
    // A cross-site scripting oracle renders the response in a browser container.
    let xss = |index: &usize| matches!(exploit::family_of(&file.candidates[*index]), Ok(crate::classes::Family::Xss));
    let renders_html = active.iter().any(xss);
    let target = Target {
        language,
        source: work.clone(),
        launch: launch.clone(),
        env: example_env,
        args: Vec::new(),
        services: wanted,
        workdir: None,
        renders_html,
    };
    // The candidates of the budget, in their rank, then the reserve's, in theirs: a cross-site
    // scripting one only when the budget's hold the browser's place among the host's containers.
    let turns: Vec<(usize, bool)> = active
        .iter()
        .map(|index| (*index, false))
        .chain(reserve.iter().filter(|index| renders_html || !xss(index)).map(|index| (*index, true)))
        .collect();
    let mut sandbox = match sandboxes(runtime, target) {
        Ok(sandbox) => sandbox,
        Err(error) => {
            skip_all(format!("the sandbox could not be prepared: {}", error.message()), &mut verdicts);
            return verdicts;
        }
    };

    let build_started = Instant::now();
    progress.event("runtime_started", None, None, None);
    progress.debug(format!("building `{}` (binary `{}`) in the {} runtime", launch.package, launch.bin, sandbox.runtime()));
    // A planned program that does not build or start is planned once more, with what it
    // printed; that plan is the one in use from then on, for every candidate of the group.
    let model = options.fix.as_ref().filter(|fix| fix.llm);
    let mut plan_files: Vec<String> = members.iter().map(|index| file.candidates[*index].sink.file.clone()).collect();
    plan_files.sort();
    plan_files.dedup();
    let examples = match (&launch.plan, model) {
        (Some(_), Some(_)) => build_examples(root, language, repository_of(file)),
        _ => Vec::new(),
    };
    let mut replans = 0;
    // How many candidates' attempts the program's output was shown after (`MAX_SHOWN_OUTPUTS`).
    let mut shown_outputs = 0;
    // A convention that fails leaves the model as many plans as it had without one.
    let mut max_replans = MAX_REPLANS + usize::from(launch.plan.as_ref().is_some_and(|plan| plan.by_convention));
    let mut current_plan = launch.plan.clone();
    let mut built = sandbox.build("original");
    // A build tool's known failures (a reactor's test jars, a plugin that fails at build time)
    // are fixed by its own options before any plan is asked for again.
    for _ in 0..2 {
        let (Err(StageError::Build(output)), Some(plan)) = (&built, current_plan.clone()) else { break };
        let Some(fixed) = crate::build_agent::remedy(&plan, output) else { break };
        eprintln!("[verify] the plan did not build; remedied with the build tool's options: {}", serde_json::to_string(&fixed).unwrap_or_default());
        built = sandbox.replan(&fixed).and_then(|_| sandbox.build("original"));
        if built.is_ok() {
            notes.push("the plan's build was remedied with the build tool's own options (test jars, a plugin that failed at build time)".to_string());
        }
        current_plan = Some(fixed);
    }
    // A learned plan that does not build falls through to the plan the program would have had
    // without the book, and that plan gets the replan any plan gets here.
    for _ in 0..2 {
        let (Err(StageError::Build(output)), Some(plan)) = (&built, current_plan.clone()) else { break };
        let learned = plan.learned;
        if !learned && model.is_none() {
            break;
        }
        replans += 1;
        eprintln!("[verify] the plan did not build: {}", util::clip_head_tail(output, 400, 1200).replace('\n', " | "));
        let Some(next) = next_plan(root, language, &plan, output, &plan_files, &examples, model) else { break };
        if learned {
            // From here on, as many plans as the program would have had without the book.
            max_replans = replans + MAX_REPLANS + usize::from(next.by_convention);
            eprintln!("[verify] the learned plan did not build; planned without it: {}", serde_json::to_string(&next).unwrap_or_default());
        } else {
            eprintln!("[verify] the build agent planned again: {}", serde_json::to_string(&next).unwrap_or_default());
        }
        for (name, value) in &next.env {
            sandbox.set_env(name, value);
        }
        built = sandbox.replan(&next).and_then(|_| sandbox.build("original"));
        if built.is_ok() {
            notes.push(if learned {
                "the plan an earlier run started this repository's program with did not build, and it was planned without it".to_string()
            } else {
                "the build agent planned the program again with what its first build printed".to_string()
            });
        }
        current_plan = Some(next);
        if !learned {
            break;
        }
    }
    if let Err(error) = built {
        progress.event("runtime_finished", None, Some("failed"), Some(build_started.elapsed()));
        notes.push(format!("`{}` could not be built: {}", launch.package, util::clip(&util::tail(error.message(), 12), 1500)));
        // A failure of the sandbox says nothing about the project.
        let reason = match &error {
            StageError::Infrastructure(message) => format!("the sandbox could not be prepared: {}", util::clip(message, 700)),
            _ => format!("the application could not be built: {}", util::clip(error.message(), 1200)),
        };
        skip_all(reason, &mut verdicts);
        sandbox.teardown();
        return verdicts;
    }
    progress.event("runtime_finished", None, Some("ready"), Some(build_started.elapsed()));
    notes.extend(sandbox.take_notes());
    let provided = sandbox.services();

    let mut start_failure: Option<String> = None;
    let mut remedies = 0;
    let mut serving = false;
    let mut moved = false;
    let mut granted: Vec<String> = Vec::new();
    // The repository's database initialization scripts were loaded into the sandbox's database
    // (which outlives the program's restarts and the candidates).
    let mut initialized = false;
    let mut configured = false;
    let mut flagged = false;
    // Starts a model suggested, after the built-in remedies, and the last one.
    let mut start_hints = 0;
    let mut start_hint: Option<crate::hint::StartHint> = None;
    let mut program_args: Vec<String> = Vec::new();
    let mut hints = 0;
    // Satori's callback service names the marker when the account's token is at hand.
    let mut callbacks = std::env::var("SATORI_TOKEN").is_ok_and(|token| !token.trim().is_empty());
    let mut lease: Option<callback::Lease> = None;
    let switches = crate::switches::find(root, &launch.workspace_dir);
    // The exploit recipes learned from earlier verifications, read once per program.
    let learned_book = crate::learned::book();
    // What earlier runs of this repository worked out: the remedies this program listened
    // with (the build book), the request shapes that verified findings of its handlers and the
    // sign-in flows that opened its sessions (the request book).
    let repository = repository_of(file);
    let program = crate::learned::program_key(launch);
    let request_book = crate::learned::request_book();
    // What the start remedies set, as it is in effect: what the build book learns when the
    // program listens. The book's remedies while they are in effect, and those that did not
    // start the program; the settings they replaced and the token settings they added.
    let mut in_effect = crate::learned::StartRemedies::default();
    let mut learned_start: Option<crate::learned::StartRemedies> = None;
    let mut dropped_start: Option<crate::learned::StartRemedies> = None;
    let mut replaced_settings: Vec<(String, Option<String>)> = Vec::new();
    let mut learned_tokens: Vec<String> = Vec::new();
    let mut start_reported = false;
    if let Some(remedies) = crate::learned::learned_start(crate::learned::build_book().as_deref(), language.codeql(), repository, &program) {
        let applied = apply_start_remedies(sandbox.as_mut(), &remedies, root, &provided, &[launch.package.as_str(), launch.bin.as_str()], &mut granted);
        if !applied.remedies.is_empty() {
            progress.debug(format!("start remedies an earlier run started the program with: {}", serde_json::to_string(&crate::learned::scrubbed(&applied.remedies)).unwrap_or_default()));
            notes.push(format!("`{}` was started with the remedies an earlier run of this repository started it with", launch.bin));
            program_args = applied.remedies.args.clone();
            for (name, value) in &applied.tokens {
                if !tokens.iter().any(|(known, _)| known == name) {
                    tokens.push((name.clone(), value.clone()));
                    learned_tokens.push(name.clone());
                }
            }
            replaced_settings = applied.replaced;
            in_effect = applied.remedies.clone();
            learned_start = Some(applied.remedies);
        }
    }
    let mut signin_plan = framework_signin
        .map(|(plan, _)| plan)
        .or_else(|| crate::signin::plan(&crate::routes::Project::load(root)))
        .or_else(|| crate::signin::devise_plan(root))
        // Any other language: the registration and login its framework's routes declare.
        .or_else(|| crate::convention_signin::plan(root, language))
        .map(|mut plan| {
            plan.seeded = !accounts.is_empty();
            plan.defaults.extend(crate::signin::source_credentials(&crate::util::rust_sources(root, 3000)));
            if plan.framework.is_empty() {
                plan.framework = format!("{}-routes", language.codeql());
            }
            plan
        });
    // How an earlier run opened a session: this repository's own flow first, else the one that
    // opened sessions most often for programs of the same framework. It orders the sign-in (and,
    // for this repository's token, the answer to a refusal); it adds nothing to it.
    let signin_framework = signin_plan.as_ref().map_or_else(|| language.codeql().to_string(), |plan| plan.framework.clone());
    let book_flow = crate::learned::learned_signin(request_book.as_deref(), repository, &signin_framework);
    let flow_applies = match (signin_plan.as_mut(), book_flow.as_ref()) {
        (Some(plan), Some((flow, own))) => plan.prefer(flow, *own),
        _ => false,
    };
    if let Some((flow, own)) = &book_flow {
        progress.debug(format!(
            "an earlier run of {} opened a session with {} ({} account{}){}",
            if *own { "this repository" } else { "a program of the same framework" },
            flow.operator,
            flow.account,
            flow.login.as_ref().map(|login| format!(", {} {}", login.method, login.path)).unwrap_or_default(),
            if flow_applies || flow.account == "token" { ": tried first" } else { "" }
        ));
    }
    // A token this repository's program accepted on an earlier run, presented first on a refusal.
    let token_first: Option<String> = book_flow.as_ref().filter(|(flow, own)| *own && flow.account == "token").map(|(flow, _)| flow.operator.clone());
    // Whether a session was opened as the book's flow opened one.
    let as_learned = |flow: Option<&crate::signin::Flow>| {
        book_flow.as_ref().is_some_and(|(learned, _)| flow.is_some_and(|flow| flow.operator == learned.operator && flow.account == learned.account))
    };
    if let Some(plan) = &signin_plan {
        progress.debug(format!("sign-in for routes behind authentication: {}", plan.describe()));
    }
    let mut stopped_after_first = false;
    // A token is also presented in the headers of its own the program reads one from.
    crate::signin::learn_token_headers(root);
    // Signed tokens for a program that checks them with a secret the verifier knows.
    let forged_tokens: std::cell::OnceCell<Vec<String>> = std::cell::OnceCell::new();
    // The group whose vulnerability a candidate already verified, and that candidate.
    let mut verified_groups: BTreeMap<usize, usize> = BTreeMap::new();
    // The program's routes asked a candidate for credentials (a 401, a redirect to its login), and
    // a sign-in then opened a session: later candidates sign in first when their route asks too.
    let mut signin_asked = false;
    // The reserve's candidates attacked, and whether one verified (the reserve then stops).
    let mut reserve_attacked = 0;
    // Whether a candidate promoted the accounts in a service's database (it outlives restarts):
    // every later session of theirs carries an administrator's privileges, and says so.
    let mut service_promoted = false;
    let mut reserve_verified = false;
    // What the program's own pages link to, read once per program (and once more with a session).
    let mut crawls: Crawls = BTreeMap::new();
    for (index, from_reserve) in turns.iter().map(|(index, from_reserve)| (index, *from_reserve)) {
        let candidate = &file.candidates[*index];
        if from_reserve {
            // The reserve opens once the budget's candidates are done on a program that listened
            // and none of them verified, and a candidate of it starts only before the engine's
            // limit (it then runs to the end of its own probe budget), until one verifies. The
            // candidates it does not reach stay not attempted for the budget.
            let verified = members.iter().any(|member| verdicts.get(member).is_some_and(|verdict: &Verdict| verdict.exploitation.is_verified()));
            let in_time = options.reserve_until.is_some_and(|until| Instant::now() < until);
            if verified || reserve_verified || !start_reported || start_failure.is_some() || stopped_after_first || !in_time {
                break;
            }
            if let Some(reason) = unplaced.remove(index) {
                verdicts.insert(*index, Verdict { exploitation: Exploitation::skipped(reason), fix: None });
                continue;
            }
        }
        // A model, for a candidate of the budget: the reserve's ask none.
        let turn_model = options.fix.as_ref().filter(|fix| fix.llm && !from_reserve);
        if let Some(first) = groups.get(index).and_then(|group| verified_groups.get(group)) {
            let reason = format!(
                "the same input of the same route reaches the same kind of sink as {}, which stands for both",
                file.candidates[*first].fingerprint
            );
            verdicts.insert(*index, Verdict { exploitation: Exploitation::skipped(reason), fix: None });
            continue;
        }
        if stopped_after_first {
            verdicts.insert(*index, Verdict { exploitation: not_attempted_after_first(), fix: None });
            continue;
        }
        if let Some(reason) = &start_failure {
            // A program that did not start for one candidate will not start for the next.
            verdicts.insert(*index, Verdict { exploitation: Exploitation::skipped(reason.clone()), fix: None });
            continue;
        }
        // A language whose entry points the adapter does not recover from the source: the request
        // an earlier run of this repository verified a finding of the same handler with (the
        // request book), else the route the framework declares next to the handler, else a model
        // reads the handler and suggests the request that reaches it (method, route, where the
        // input goes); each only suggests, and the attack and the oracles decide as for any other.
        let recovered: Option<Candidate>;
        let unrouted = candidate.entry.kind == "request" && candidate.entry.route.is_none();
        let book_shape = crate::learned::learned_request(request_book.as_deref(), repository, candidate, Some(root));
        let from_book = book_shape
            .as_ref()
            .filter(|_| unrouted)
            .and_then(|hint| crate::hint::apply(candidate, hint))
            .filter(|shaped| shaped.entry.route.is_some())
            .map(|mut shaped| {
                shaped.entry.kind = "http".to_string();
                shaped.entry.file = Some(candidate.source.file.clone());
                shaped
            });
        let by_convention = unrouted
            .then(|| {
                crate::conventions::route(root, &candidate.source.file, candidate.source.line)
                    .or_else(|| crate::conventions::route(root, &candidate.sink.file, candidate.sink.line))
            })
            .flatten()
            .map(|(method, route)| by_declared_route(candidate, &method, &route));
        // A finding whose route the source does not say and no convention gives: the program's
        // own pages are read before a model is asked for a request (after the book's shape, when
        // it has one); any other, after the model's request shapes.
        let crawl_before_model = unrouted && by_convention.is_none();
        // Whether the program's pages are read before anything is sent: nothing else gives a
        // route. Not when they were read already and lead nowhere near the finding.
        let pages_fit = crawls.get(&false).is_none_or(|endpoints| !crate::crawl::shapes(candidate, endpoints, 1).is_empty());
        let mut crawl_first = false;
        // How the request shape in use was found, and the setup requests it needs, for the
        // request book once a finding verifies with it; whether a model gave its route.
        let mut shape_by: Option<&'static str> = None;
        let mut shape_setup: Vec<crate::hint::Setup> = Vec::new();
        let mut route_by_model = false;
        // The convention's shape when the book's went first.
        let mut convention_left: Option<Candidate> = None;
        let candidate: &Candidate = if let Some(shaped) = from_book {
            progress.debug(format!(
                "the request an earlier run verified a finding of this handler with: {} {}",
                shaped.entry.method.as_deref().unwrap_or("ANY"),
                shaped.entry.route.as_deref().unwrap_or("?")
            ));
            shape_by = Some("learned-request");
            shape_setup = book_shape.as_ref().map(|hint| hint.setup.clone()).unwrap_or_default();
            convention_left = by_convention.filter(|convention| convention.entry.route != shaped.entry.route || convention.entry.method != shaped.entry.method);
            recovered = Some(shaped);
            recovered.as_ref().unwrap_or(candidate)
        } else if let Some(shaped) = by_convention {
            // The route the framework declares next to the handler: no model needed.
            progress.debug(format!(
                "the route by its framework's declaration: {} {}",
                shaped.entry.method.as_deref().unwrap_or("ANY"),
                shaped.entry.route.as_deref().unwrap_or("?")
            ));
            steps.entry(*index).or_default().push("convention-route");
            shape_by = Some("convention-route");
            recovered = Some(shaped);
            recovered.as_ref().unwrap_or(candidate)
        } else if unrouted && pages_fit && candidate.input.is_some() {
            // Its route is looked for in the program's own pages once it runs, and asked of a
            // model only when they do not reproduce it (`crawled_routes`).
            crawl_first = true;
            candidate
        } else if unrouted && from_reserve {
            verdicts.insert(*index, Verdict { exploitation: Exploitation::skipped(RESERVE_WITHOUT_ROUTE), fix: None });
            continue;
        } else if unrouted {
            steps.entry(*index).or_default().push("model-request");
            match model_request(root, candidate, turn_model) {
                Some(shaped) => {
                    progress.debug(format!(
                        "a model suggested the request that reaches the handler: {} {}",
                        shaped.entry.method.as_deref().unwrap_or("GET"),
                        shaped.entry.route.as_deref().unwrap_or("?")
                    ));
                    shape_by = Some("model-request");
                    route_by_model = true;
                    recovered = Some(shaped);
                    recovered.as_ref().unwrap_or(candidate)
                }
                _ => {
                    verdicts.insert(
                        *index,
                        Verdict { exploitation: Exploitation::skipped("no request that reaches the handler could be recovered"), fix: None },
                    );
                    continue;
                }
            }
        } else {
            candidate
        };
        // The other request shape tried before a model is asked: the convention's when the book's
        // went first, else the book's for this handler, when it changes the request.
        let alternate: Option<(Candidate, Vec<crate::hint::Setup>, &'static str)> = match convention_left {
            Some(convention) => Some((convention, Vec::new(), "convention-route")),
            None if shape_by != Some("learned-request") => book_shape
                .as_ref()
                .and_then(|hint| crate::hint::apply(candidate, hint).map(|shaped| (shaped, hint.setup.clone(), "learned-request"))),
            None => None,
        };
        if from_reserve {
            progress.debug(format!("from the reserve over the budget, without a model: {}", candidate.fingerprint));
            steps.entry(*index).or_default().push("reserve");
            reserve_attacked += 1;
        }
        let candidate_started = Instant::now();
        progress.event("candidate_started", Some(&candidate.fingerprint), None, None);
        // Each candidate gets a fresh program, so one exploit's side effects never reach
        // another's verdict; one driven over its own protocol is ready once it listens.
        sandbox.set_raw_entry(candidate.entry.kind == "socket");
        let mut started = sandbox.start("original");
        // The remedies tried for this candidate's start that did not start it, for its ledger.
        let mut start_tried: Vec<String> = Vec::new();
        // A program still waiting for its installation was started again as it is; a web archive
        // with no main class was deployed in Tomcat.
        let (mut installer_as_is, mut war_deployed) = (false, false);
        loop {
            while let Err(StageError::Start(raw)) = &started {
                // What a colored logger wrote, without its escape sequences: they cut paths.
                let message = &util::strip_ansi(raw);
                if !serving {
                    // A program that serves through a subcommand prints its usage and exits.
                    if let Some(subcommand) = serving_subcommand(message) {
                        serving = true;
                        let options = usage_options(message);
                        progress.debug(format!("start remedy: running the `{subcommand}` subcommand {options:?}"));
                        notes.push(format!("`{}` was started with its `{subcommand}` subcommand", launch.bin));
                        program_args = vec![subcommand];
                        program_args.extend(options);
                        sandbox.set_args(program_args.clone());
                        in_effect.args = program_args.clone();
                        started = sandbox.start("original");
                        continue;
                    }
                }
                if !flagged {
                    // A command line that requires options (clap names them): each with a value of
                    // the shape its name asks for.
                    let required = required_options(message, &provided);
                    if !required.is_empty() {
                        flagged = true;
                        let shown: Vec<String> = required.chunks(2).map(|pair| pair.join(" ")).collect();
                        progress.debug(format!("start remedy: required options {}", shown.join(", ")));
                        notes.push(format!("`{}` was started with the options it requires: {}", launch.bin, shown.join(", ")));
                        program_args.extend(required);
                        sandbox.set_args(program_args.clone());
                        in_effect.args = program_args.clone();
                        started = sandbox.start("original");
                        continue;
                    }
                }
                if !moved {
                    // `cargo run -p member` starts a workspace member in the workspace root, and
                    // its relative paths (a configuration file, a data directory) are written for it.
                    if let Some(directory) = directory_of_missing_file(message, root, launch) {
                        moved = true;
                        progress.debug(format!("start remedy: starting in `{directory}`"));
                        notes.push(format!(
                            "`{}` was started in `{}`, where the file it asked for is",
                            launch.bin,
                            if directory.is_empty() { "the repository root" } else { directory.as_str() }
                        ));
                        in_effect.workdir = Some(directory.clone());
                        sandbox.set_workdir(directory);
                        started = sandbox.start("original");
                        continue;
                    }
                }
                if !configured {
                    // A configuration file the repository ships as an example.
                    if let Some((path, example, content)) = config_from_example(message, root, launch, &provided) {
                        if sandbox.update_source(&path, &content).is_ok() {
                            configured = true;
                            in_effect.files.retain(|file| file.path != path);
                            in_effect.files.push(crate::learned::ConfigFile { path: path.clone(), example });
                            progress.debug(format!("start remedy: `{path}` from the repository's example"));
                            notes.push(format!("`{}` was started with `{path}` copied from the repository's example of it", launch.bin));
                            started = sandbox.start("original");
                            continue;
                        }
                    }
                }
                // A database object the program expects to find (`schema "clinlims" does not
                // exist`): the repository's own initialization scripts, the ones its database
                // image runs from `/docker-entrypoint-initdb.d`, are loaded first, as there.
                if !initialized && database_object_missing(message) {
                    initialized = true;
                    if let Some(service) = provided.iter().copied().find(|service| matches!(service, services::Service::Postgres | services::Service::Mysql)) {
                        let scripts = initdb_scripts(root);
                        let loaded = load_scripts(sandbox.as_mut(), service, root, &scripts);
                        if !loaded.is_empty() {
                            progress.debug(format!("start remedy: the database initialized with the repository's scripts {}", loaded.join(", ")));
                            notes.push(format!(
                                "the {} database was initialized with the repository's scripts for `/docker-entrypoint-initdb.d`: {}",
                                service.name(),
                                loaded.iter().map(|script| format!("`{script}`")).collect::<Vec<_>>().join(", ")
                            ));
                            started = sandbox.start("original");
                            continue;
                        }
                    }
                }
                if granted.len() < MAX_WRITABLE {
                    // The sandbox's root is read-only and the program runs unprivileged: a data,
                    // state or lock directory it creates outside its working tree is refused.
                    let mut found = writable_directories(message);
                    if found.is_empty() {
                        found = writable_from_source(message, root, launch);
                    }
                    let wanted: Vec<String> = found
                        .into_iter()
                        .filter(|directory| !granted.contains(directory))
                        .take(MAX_WRITABLE - granted.len())
                        .collect();
                    if !wanted.is_empty() && wanted.iter().all(|directory| sandbox.add_writable(directory.clone())) {
                        progress.debug(format!("start remedy: writable {}", wanted.join(", ")));
                        notes.push(format!(
                            "`{}` was given empty writable directories it wanted outside its working tree: {}",
                            launch.bin,
                            wanted.iter().map(|directory| format!("`{directory}`")).collect::<Vec<_>>().join(", ")
                        ));
                        in_effect.writable.extend(wanted.iter().cloned());
                        granted.extend(wanted);
                        started = sandbox.start("original");
                        continue;
                    }
                }
                if !war_deployed {
                    if let Some(next) = current_plan.as_ref().and_then(|plan| crate::build_agent::war_in_tomcat(plan, message)) {
                        war_deployed = true;
                        start_tried.push("war-in-tomcat".to_string());
                        eprintln!("[verify] start remedy: the web archive has no main class; deployed in Tomcat: {}", serde_json::to_string(&next).unwrap_or_default());
                        if let Err(error) = sandbox.replan(&next).and_then(|_| sandbox.build("original")) {
                            progress.debug(format!("start remedy: the plan with Tomcat did not build: {}", util::clip(error.message(), 400)));
                            break;
                        }
                        notes.push("a web archive with no main class was deployed in Tomcat".to_string());
                        current_plan = Some(next);
                        started = sandbox.start("original");
                        continue;
                    }
                }
                let already: Vec<&str> = in_effect.env.keys().map(String::as_str).collect();
                let Some((key, value)) = start_remedy_except(message, remedies, &provided, &already) else {
                    // What the built-in remedies do not recognize (a command line of its own, a
                    // setting named in prose): a model reads the program's entry point, settings
                    // code and README and suggests arguments and settings. It only suggests; the
                    // program serving, and every oracle after it, decide as for any start.
                    // A learned plan that does not start falls through to the plan the program would
                    // have had without the book. Never for the reserve: it builds nothing.
                    let replannable = |plan: &crate::build_agent::BuildPlan| {
                        !from_reserve && (plan.learned || model.is_some() || with_missing_server(plan, message).is_some())
                    };
                    if let (Some(plan), true) = (current_plan.clone().filter(replannable), replans < max_replans) {
                        replans += 1;
                        // A program that waits for its installation: what its installer reads, for the
                        // model to install it unattended with.
                        let installer = message
                            .contains("first-run installation")
                            .then(|| crate::build_agent::installer_settings(root, message))
                            .flatten();
                        let printed = installer.map(|settings| format!("{message}\n\n{settings}")).unwrap_or_else(|| message.to_string());
                        match next_plan(root, language, &plan, &printed, &plan_files, &examples, model) {
                            Some(next) => {
                                if plan.learned {
                                    max_replans = replans + MAX_REPLANS + usize::from(next.by_convention);
                                    eprintln!("[verify] the learned plan did not start the program; planned without it: {}", serde_json::to_string(&next).unwrap_or_default());
                                } else {
                                    eprintln!("[verify] the build agent planned again: {}", serde_json::to_string(&next).unwrap_or_default());
                                }
                                for (name, value) in &next.env {
                                    sandbox.set_env(name, value);
                                }
                                if let Err(error) = sandbox.replan(&next).and_then(|_| sandbox.build("original")) {
                                    progress.debug(format!("start remedy: the new plan did not build: {}", util::clip(error.message(), 400)));
                                    break;
                                }
                                notes.push(if plan.learned {
                                    "the plan an earlier run started this repository's program with did not start it, and it was planned without it".to_string()
                                } else {
                                    "the build agent planned the program again with what its first start printed".to_string()
                                });
                                current_plan = Some(next);
                                started = sandbox.start("original");
                                continue;
                            }
                            None => progress.debug("start remedy: the build agent planned nothing new"),
                        }
                    }
                    if current_plan.is_some() {
                        // A program that still waits for its installation, planned again or not:
                        // its installer is attacked as it is (the sandbox says why once).
                        if message.contains("first-run installation") && !installer_as_is {
                            installer_as_is = true;
                            start_tried.push("installer-as-is".to_string());
                            progress.debug("start remedy: the program still waits for its installation; attacking it as it is");
                            started = sandbox.start("original");
                            continue;
                        }
                        // The start model reads a Rust program's entry point and settings code.
                        break;
                    }
                    let Some(model) = turn_model.filter(|_| start_hints < MAX_START_HINTS) else { break };
                    start_hints += 1;
                    let Some(hint) = crate::hint::start(root, &launch.package_dir, &launch.bin, &program_args, message, start_hint.as_ref(), model)
                    else {
                        progress.debug("start remedy: the model suggested no way to start the program");
                        break;
                    };
                    if let Some(earlier) = &start_hint {
                        for name in earlier.env.keys().filter(|name| !hint.env.contains_key(*name)) {
                            sandbox.remove_env(name);
                            in_effect.env.remove(name);
                        }
                    }
                    // A token the suggestion hands the program (a setting or an option) is the seed
                    // token: the one the verifier presents when the program answers 401.
                    let names: Vec<String> = hint.env.keys().cloned().collect();
                    let own_tokens = crate::signin::token_settings(&names, &[launch.package.as_str(), launch.bin.as_str()]);
                    for (name, value) in &hint.env {
                        let value = own_tokens.iter().find(|(token, _)| token == name).map_or(value, |(_, seed)| seed);
                        sandbox.set_env(name, value);
                        in_effect.env.insert(name.clone(), value.clone());
                    }
                    tokens.extend(own_tokens.into_iter().filter(|(name, _)| !tokens.iter().any(|(known, _)| known == name)).collect::<Vec<_>>());
                    let wanted: Vec<String> = hint
                        .directories
                        .iter()
                        .filter_map(|directory| acceptable_writable(directory))
                        .filter(|directory| !granted.contains(directory))
                        .take(MAX_WRITABLE.saturating_sub(granted.len()))
                        .collect();
                    for directory in wanted {
                        if sandbox.add_writable(directory.clone()) {
                            in_effect.writable.push(directory.clone());
                            granted.push(directory);
                        }
                    }
                    program_args = hint.args.clone();
                    for flag in crate::signin::seed_token_arguments(&mut program_args) {
                        if !tokens.iter().any(|(known, _)| known == &flag) {
                            tokens.push((flag, crate::signin::SEED_TOKEN.to_string()));
                        }
                    }
                    sandbox.set_args(program_args.clone());
                    in_effect.args = program_args.clone();
                    let settings: Vec<&str> = hint.env.keys().map(String::as_str).collect();
                    progress.debug(format!("start remedy: as a model suggested, arguments {:?}, settings {:?}", program_args, settings));
                    notes.push(format!(
                        "`{}` was started as a model suggested: arguments {:?}{}",
                        launch.bin,
                        hint.args,
                        if settings.is_empty() { String::new() } else { format!(", settings {}", settings.join(", ")) }
                    ));
                    start_hint = Some(hint);
                    started = sandbox.start("original");
                    continue;
                };
                remedies += 1;
                progress.debug(format!("start remedy: setting {key} and trying again"));
                sandbox.set_env(&key, &value);
                in_effect.env.insert(key.clone(), value.clone());
                started = sandbox.start("original");
            }
            // The remedies an earlier run started the program with did not start it, nor did the
            // remedies after them: it is started as it would have been without the book, every
            // built-in remedy available again (a model's start suggestions are not asked for
            // again beyond their number).
            let Some(learned) = learned_start.take_if(|_| matches!(started, Err(StageError::Start(_)))) else { break };
            progress.debug("the start remedies an earlier run started the program with did not start it: starting it without them");
            notes.push(format!("the remedies an earlier run started `{}` with did not start it, and it was started without them", launch.bin));
            for (name, before) in replaced_settings.drain(..) {
                match before {
                    Some(value) => sandbox.set_env(&name, &value),
                    None => sandbox.remove_env(&name),
                }
                in_effect.env.remove(&name);
            }
            tokens.retain(|(name, _)| !learned_tokens.contains(name));
            program_args.clear();
            sandbox.set_args(Vec::new());
            sandbox.set_workdir(launch.package_dir.clone());
            in_effect.args.clear();
            in_effect.workdir = None;
            (serving, flagged, moved, configured, remedies) = (false, false, false, false, 0);
            start_tried.push("learned-start".to_string());
            dropped_start = Some(learned);
            started = sandbox.start("original");
        }
        if let Err(error) = started {
            let reason = format!("the application could not be launched: {}", util::clip_head_tail(error.message(), 250, 600));
            progress.event("candidate_finished", Some(&candidate.fingerprint), Some("skipped"), Some(candidate_started.elapsed()));
            let mut exploitation = Exploitation::skipped(reason.clone());
            exploitation.tried_by = start_tried;
            verdicts.insert(*index, Verdict { exploitation, fix: None });
            start_failure = Some(reason);
            continue;
        }
        progress.event("app_ready", Some(&candidate.fingerprint), None, None);
        if !start_reported {
            // What the program listened with, the first time it did: the build book keeps it for
            // the next run (and drops the book's remedies that did not start it).
            start_reported = true;
            worked.starts.extend(crate::learned::started_with(language.codeql(), &program, &in_effect, learned_start.is_some(), dropped_start.as_ref()));
        }
        if learned_start.is_some() {
            steps.entry(*index).or_default().push("learned-start");
        }
        if let Some(plan) = &current_plan {
            // The plan that started the program, and where it came from: the only plans the
            // build book learns are those the program listened with.
            steps.entry(*index).or_default().push(crate::learned::build_step(plan));
            if listened.is_none() {
                *listened = Some(plan.clone());
            }
        }
        if exploit::family_of(candidate) == Ok(crate::classes::Family::Ssrf) && callbacks && !lease.as_ref().is_some_and(callback::Lease::fresh) {
            // The marker answers under a registered Satori callback host for this attack, so
            // the request the program makes can be mirrored to Satori once it is proven.
            match callback::register() {
                Ok(new) => {
                    if sandbox.set_callback_host(&new.host) {
                        progress.debug(format!("the marker answers as {}", new.host));
                        lease = Some(new);
                    }
                }
                Err(error) => {
                    progress.debug(format!("no Satori callback: {error}"));
                    callbacks = false;
                }
            }
        }

        // Request shapes a model suggested, when the built-in ones do not reach the sink: a
        // first, and a different one when the first is answered without reaching it.
        let rescued: std::cell::OnceCell<Candidate> = std::cell::OnceCell::new();
        let rescued_again: std::cell::OnceCell<Candidate> = std::cell::OnceCell::new();
        // The same request with the other body encoding, after a 415.
        let reencoded: Option<Candidate>;
        // The route under the base the application redirected requests to.
        let rebased: Option<Candidate>;
        // The request with its other fields repaired from the framework's own message.
        let repaired: Option<Candidate>;
        // The input with a value of the shape the program's validator asks for before the attack.
        let prefixed: Option<Candidate>;
        // The request with the other fields its handler reads set (request switches).
        let request_switched: Option<Candidate>;
        // The value moved to the input whose placeholder the program's answer named.
        let relocated: Option<Candidate>;
        // The request shapes the program's own pages give, and the request a model suggests for a
        // finding whose route only the pages or a model would give, after the pages.
        let crawl_slots: [std::cell::OnceCell<Candidate>; MAX_CRAWLED_SHAPES] = Default::default();
        let requested: std::cell::OnceCell<Candidate> = std::cell::OnceCell::new();
        let mut session = Session::new(sandbox.as_mut(), candidate, progress, "original");
        session.root = Some(root.to_path_buf());
        session.plan = signin_plan.clone();
        session.promoted_before = service_promoted;
        // A hard-coded signing key is attacked without credentials: no remedy signs in for it.
        let keyless = exploit::family_of(candidate) == Ok(crate::classes::Family::Credential);
        // An MCP tool is called within a session the server hands out.
        if let Err(reason) = session.open_mcp() {
            progress.debug(format!("no MCP session: {reason}"));
        }
        // What changed the outcome, for the exploit recipes the engine learns.
        let mut enabled_by: Vec<String> = Vec::new();
        // Every remedy and model suggestion tried, whatever came of it: the operator ledger.
        let mut tried_by: Vec<String> = start_tried;
        if shape_by == Some("learned-request") {
            tried_by.push("learned-request".to_string());
            if !shape_setup.is_empty() {
                // What the route acts on, created as the book's shape did: after every start.
                session.setup = shape_setup.iter().map(crate::hint::Setup::request).collect();
                session.run_setup();
            }
        }
        // What verified findings of the same structure in other repositories teaches.
        let lessons = crate::learned::lessons(learned_book.as_deref(), candidate);
        if !lessons.is_empty() {
            progress.debug(format!(
                "learned from findings of the same structure: spellings {:?} first; remedies {:?}",
                lessons.spellings, lessons.operators
            ));
            session.preferred = lessons.spellings.clone();
        }
        // A handler that authenticates its caller refuses the attack without a session: the
        // program's own registration and login open one first; so does one of a structure that
        // needed a session elsewhere.
        let learned_signin = signin_plan.as_ref().is_some_and(|plan| plan.operators().iter().any(|operator| lessons.wants(operator)));
        if !keyless && (candidate.auth.starts_with("extractor:") || learned_signin) {
            if let Some(plan) = &signin_plan {
                match session.sign_in(plan) {
                    Ok(()) => {
                        let operator = session.signed_by.clone().unwrap_or_else(|| "sign-in".to_string());
                        progress.debug(format!("signed in through {} ({operator})", plan.describe()));
                        enabled_by.push(operator.clone());
                        tried_by.push(operator);
                        worked.signed_in(session.flow.as_ref());
                        if flow_applies {
                            tried_by.push("learned-signin".to_string());
                            if as_learned(session.flow.as_ref()) {
                                enabled_by.push("learned-signin".to_string());
                            }
                        }
                    }
                    Err(error) => {
                        if flow_applies {
                            tried_by.push("learned-signin".to_string());
                        }
                        progress.debug(error)
                    }
                }
            }
        }
        // The program's routes asked an earlier candidate to sign in, and a sign-in then opened a
        // session: this route is asked once without one, and signed in first when it asks too,
        // instead of every payload being sent anonymously to be redirected to the login.
        if !keyless && signin_asked && session.auth.is_empty() {
            if let Some(plan) = &signin_plan {
                if let Some(operator) = sign_in_first(&mut session, plan) {
                    progress.debug(format!(
                        "the route asked to sign in, as the program's routes did before: signed in first through {} ({operator})",
                        plan.describe()
                    ));
                    tried_by.push(operator);
                    worked.signed_in(session.flow.as_ref());
                    if flow_applies {
                        tried_by.push("learned-signin".to_string());
                        if as_learned(session.flow.as_ref()) {
                            enabled_by.push("learned-signin".to_string());
                        }
                    }
                }
            }
        }
        // A finding whose route nothing else gave: the program's own pages first; when they do not
        // reproduce it, the request a model suggests (never for the reserve), else the nearest shape
        // the pages gave that the program answered, which the remedies below retry.
        let mut crawled = false;
        let mut first: Option<(Exploitation, Option<exploit::Attempt>)> = None;
        if crawl_first {
            crawled = true;
            let round = crawled_routes(&mut session, &mut crawls, &crawl_slots);
            if round.tried {
                tried_by.push(CRAWLED_ROUTE.to_string());
            }
            if let Some(done) = round.verified {
                enabled_by.push(CRAWLED_ROUTE.to_string());
                shape_by = Some(CRAWLED_ROUTE);
                first = Some(done);
            } else {
                if !from_reserve {
                    steps.entry(*index).or_default().push("model-request");
                }
                match model_request(root, candidate, turn_model) {
                    Some(shaped) => {
                        progress.debug(format!(
                            "a model suggested the request that reaches the handler: {} {}",
                            shaped.entry.method.as_deref().unwrap_or("GET"),
                            shaped.entry.route.as_deref().unwrap_or("?")
                        ));
                        shape_by = Some("model-request");
                        route_by_model = true;
                        session.candidate = requested.get_or_init(|| shaped);
                    }
                    None => match round.best {
                        Some((shape, attempted)) => {
                            shape_by = Some(CRAWLED_ROUTE);
                            session.candidate = shape;
                            first = Some((attempted, None));
                        }
                        None => {
                            if from_reserve && !round.tried {
                                // Not attacked after all: it is not counted among the reserve's.
                                reserve_attacked -= 1;
                                if let Some(own) = steps.get_mut(index) {
                                    own.retain(|step| *step != "reserve");
                                }
                            }
                            let reason = if from_reserve { RESERVE_WITHOUT_ROUTE } else { "no request that reaches the handler could be recovered" };
                            let mut exploitation = Exploitation::skipped(reason);
                            exploitation.tried_by = tried_by;
                            progress.event("candidate_finished", Some(&candidate.fingerprint), Some("skipped"), Some(candidate_started.elapsed()));
                            verdicts.insert(*index, Verdict { exploitation, fix: None });
                            continue;
                        }
                    },
                }
            }
        }
        let (mut exploitation, mut hit) = match first {
            Some(done) => done,
            None => exploit::verify(&mut session),
        };
        // From here on the finding is the request shape in use: the pages' or the model's when
        // nothing else gave its route.
        let candidate: &Candidate = session.candidate;
        // A token this repository's program accepted on an earlier run (the seeded one, the one it
        // wrote, one signed with a secret the verifier knows), presented first on a refusal: before
        // a sign-in whose failed logins count against a lockout. Refused, the refusal is answered
        // as it would have been without the book.
        let mut token_tried: Option<&str> = None;
        if let Some(way) = token_first.as_deref() {
            if exploitation.outcome == "not-reproduced" && !keyless && session.auth.is_empty() && session.answered_with(&[401, 403]) {
                let presented = match way {
                    "seeded-token" if !tokens.is_empty() => {
                        session.present(crate::signin::token_headers(), crate::signin::Privilege::High, way);
                        true
                    }
                    "written-token" => match session.sandbox.created_credentials().into_iter().next() {
                        Some((_, token)) => {
                            session.present(crate::signin::headers_for_token(&token), crate::signin::Privilege::High, way);
                            session.written_token = true;
                            true
                        }
                        None => false,
                    },
                    "forged-token" => forged_session(&mut session, root, &forged_tokens),
                    _ => false,
                };
                if presented {
                    token_tried = Some(way);
                    progress.debug(format!("answered 401/403: presenting first what an earlier run's session was opened with ({way})"));
                    let (retried, retried_hit) = exploit::verify(&mut session);
                    tried_by.push(way.to_string());
                    tried_by.push("learned-signin".to_string());
                    if retried.is_verified() {
                        enabled_by.push(way.to_string());
                        enabled_by.push("learned-signin".to_string());
                        worked.signed_in(Some(&token_flow(way, &signin_framework, &session.auth)));
                    } else if session.refusals() > 0 {
                        // The token was refused: the refusal is answered as without the book.
                        session.anonymous();
                    }
                    exploitation = retried;
                    hit = retried_hit;
                }
            }
        }
        // What the answers said, before anything costlier: a refusal for want of a session
        // (the route is guarded by middleware rather than an extractor), or a body encoding
        // the route does not accept.
        if exploitation.outcome == "not-reproduced" && !keyless && session.auth.is_empty() && session.answered_with(&[401, 403]) {
            let mut signed = false;
            let mut via = "sign-in".to_string();
            let mut signed_as_learned = false;
            // The route asked for credentials (a 401, a redirect to the login), not only refused.
            let asked = session.answered_with(&[401]);
            if let Some(plan) = &signin_plan {
                match session.sign_in(plan) {
                    Ok(()) => {
                        via = session.signed_by.clone().unwrap_or(via);
                        progress.debug(format!("answered 401/403: signed in through {} ({via}) and trying again", plan.describe()));
                        signed = true;
                        signin_asked |= asked;
                        worked.signed_in(session.flow.as_ref());
                        signed_as_learned = as_learned(session.flow.as_ref());
                    }
                    Err(error) => progress.debug(error),
                }
                if flow_applies {
                    tried_by.push("learned-signin".to_string());
                }
            }
            if !signed {
                // The route asked for HTTP Basic (OpenMRS's and DHIS2's APIs): the accounts the
                // program is known to have, presented that way.
                if let Some(path) = session.basic_challenge.clone() {
                    let defaults = signin_plan.as_ref().map(|plan| plan.defaults.clone()).unwrap_or_default();
                    for (username, password) in crate::signin::basic_accounts(&defaults, root) {
                        if let Some(headers) = crate::signin::basic_at(session.sandbox, &path, &username, &password) {
                            progress.debug(format!("answered 401 with an HTTP Basic challenge: signed in as `{username}` and trying again"));
                            session.present(headers, crate::signin::Privilege::High, "http-basic");
                            signed = true;
                            via = "http-basic".to_string();
                            break;
                        }
                    }
                    if !signed {
                        progress.debug("answered 401 with an HTTP Basic challenge: no known account was accepted");
                    }
                }
            }
            if !signed && !tokens.is_empty() && token_tried != Some("seeded-token") {
                // The program guards its API with an access token from its settings: the
                // seeded one, presented the common ways.
                progress.debug("answered 401/403: presenting the seeded access token and trying again");
                session.present(crate::signin::token_headers(), crate::signin::Privilege::High, "seeded-token");
                signed = true;
                via = "seeded-token".to_string();
            }
            if !signed && token_tried != Some("written-token") {
                // A token the program generated at its first start and wrote for its own
                // clients (`daemon.token`, `admin.token`): what an operator of the host reads.
                if let Some((path, token)) = session.sandbox.created_credentials().into_iter().next() {
                    progress.debug(format!("answered 401/403: presenting the token the program wrote to {path} and trying again"));
                    session.present(crate::signin::headers_for_token(&token), crate::signin::Privilege::High, "written-token");
                    session.written_token = true;
                    signed = true;
                    via = "written-token".to_string();
                }
            }
            if signed {
                let (retried, retried_hit) = exploit::verify(&mut session);
                tried_by.push(via.clone());
                if retried.is_verified() {
                    enabled_by.push(via.clone());
                    if signed_as_learned {
                        enabled_by.push("learned-signin".to_string());
                    }
                    if session.flow.is_none() || via.ends_with("-token") {
                        worked.signed_in(Some(&token_flow(&via, &signin_framework, &session.auth)));
                    }
                }
                exploitation = retried;
                hit = retried_hit;
            }
            // A seeded token the program does not read (its client reads that setting, and the
            // server keeps a token of its own): the one the program wrote, when it wrote one.
            if via == "seeded-token" && exploitation.outcome == "not-reproduced" && session.answered_with(&[401, 403]) {
                if let Some((path, token)) = session.sandbox.created_credentials().into_iter().next() {
                    progress.debug(format!("the seeded token was refused: presenting the token the program wrote to {path} and trying again"));
                    session.present(crate::signin::headers_for_token(&token), crate::signin::Privilege::High, "written-token");
                    session.written_token = true;
                    let (retried, retried_hit) = exploit::verify(&mut session);
                    tried_by.push("written-token".to_string());
                    if retried.is_verified() {
                        enabled_by.push("written-token".to_string());
                        worked.signed_in(Some(&token_flow("written-token", &signin_framework, &session.auth)));
                    }
                    exploitation = retried;
                    hit = retried_hit;
                }
            }
        }
        if exploitation.outcome == "not-reproduced"
            && !keyless
            && token_tried != Some("forged-token")
            && session.answered_with(&[401, 403])
            && forged_session(&mut session, root, &forged_tokens)
        {
            progress.debug("answered 401/403: a token signed with a secret the verifier knows was accepted; trying again with it");
            let (retried, retried_hit) = exploit::verify(&mut session);
            tried_by.push("forged-token".to_string());
            if retried.is_verified() {
                enabled_by.push("forged-token".to_string());
                worked.signed_in(Some(&token_flow("forged-token", &signin_framework, &session.auth)));
            }
            exploitation = retried;
            hit = retried_hit;
        }
        // Signed in and still refused: roles are rows an administrator writes. The account is
        // given an administrator's role in the program's own database, as an operator would;
        // what is verified then needs high privileges, and its CVSS says so. Only the session's
        // own requests count (an anonymous request's 403 says nothing of the account's role), and
        // an account that is an administrator by construction (a Django superuser) has no role to
        // be given.
        if exploitation.outcome == "not-reproduced" && !keyless && !session.auth.is_empty() && session.answered_with(&[403]) && session.admin {
            progress.debug(format!(
                "answered 403 to a signed-in account that is the program's administrator by construction ({}): no promotion",
                session.signed_by.as_deref().unwrap_or("sign-in")
            ));
        }
        if exploitation.outcome == "not-reproduced" && !keyless && !session.auth.is_empty() && session.answered_with(&[403]) && !session.admin {
            match promoted_retry(&mut session) {
                Ok((retried, retried_hit)) => {
                    tried_by.push("db-promotion".to_string());
                    if retried.is_verified() {
                        enabled_by.push("db-promotion".to_string());
                    }
                    exploitation = retried;
                    hit = retried_hit;
                }
                Err(reason) => progress.debug(format!("answered 403 to a signed-in account; no promotion: {reason}")),
            }
            service_promoted |= session.promoted.as_ref().is_some_and(crate::promote::Promotion::in_service);
        }
        // The program's own password and token settings were seeded so its first account could
        // sign in; for a program that runs without them by default, they also switch on an
        // authentication its default deployment does not have (and its refusals count against
        // the login's limit). Still refused: the program as it runs by default, without them.
        let mut unseeded = false;
        if exploitation.outcome == "not-reproduced" && !keyless && !seeds.is_empty() && session.answered_with(&[401, 403, 429]) {
            for (name, _) in &seeds {
                session.sandbox.remove_env(name);
            }
            let saved_auth = std::mem::take(&mut session.auth);
            let saved_signin = session.signin.take();
            let saved_privileges = session.privileges.take();
            let variant = session.variant.clone();
            if session.start(&variant).is_ok() {
                progress.debug("answered 401/403 with the program's own settings seeded: trying again as it runs by default, without them");
                let (retried, retried_hit) = exploit::verify(&mut session);
                tried_by.push("unseeded".to_string());
                if retried.is_verified() {
                    enabled_by.push("unseeded".to_string());
                    exploitation = retried;
                    exploitation.how = exploitation.how.take().map(|how| {
                        format!("{how}; the program ran as it does by default, without the password or token settings that switch its authentication on")
                    });
                    hit = retried_hit;
                    unseeded = true;
                }
            }
            if !unseeded {
                for (name, value) in &seeds {
                    session.sandbox.set_env(name, value);
                }
                session.auth = saved_auth;
                session.signin = saved_signin;
                session.privileges = saved_privileges;
            }
        }
        if exploitation.outcome == "not-reproduced" && session.answered_with(&[415]) {
            let other = match candidate.input.as_ref().map(|plan| plan.location) {
                Some(crate::model::InputLocation::Json) => Some("form"),
                Some(crate::model::InputLocation::Form) => Some("json"),
                _ => None,
            };
            if let Some(other) = other {
                let hint = crate::hint::Hint {
                    method: None,
                    route: None,
                    location: Some(other.to_string()),
                    name: None,
                    siblings: Default::default(),
                    setup: Vec::new(),
                    encoding: None,
                    prefix: None,
                };
                if let Some(shaped) = crate::hint::apply(candidate, &hint) {
                    progress.debug(format!("answered 415: trying the body as {other}"));
                    reencoded = Some(shaped);
                    session.candidate = reencoded.as_ref().unwrap_or(candidate);
                    let (retried, retried_hit) = exploit::verify(&mut session);
                    tried_by.push("re-encode".to_string());
                    if retried.is_verified() {
                        exploitation = retried;
                        hit = retried_hit;
                        enabled_by.push("re-encode".to_string());
                    } else {
                        session.candidate = candidate;
                    }
                }
            }
        }
        // Requests redirected to one base the application lives under (OpenELIS's
        // `/api/OpenELIS-Global/`): the route under it.
        if exploitation.outcome == "not-reproduced" && !progress.exhausted() {
            let base = session.redirect_base();
            let route = candidate.entry.route.clone();
            if let (Some(base), Some(route)) = (base, route) {
                let base = base.trim_end_matches('/').to_string();
                if route.starts_with('/') && !route.starts_with(&format!("{base}/")) && route != base {
                    let mut moved = candidate.clone();
                    moved.entry.route = Some(format!("{base}{route}"));
                    progress.debug(format!("requests were redirected to `{base}/`: trying the route under it"));
                    rebased = Some(moved);
                    session.candidate = rebased.as_ref().unwrap_or(candidate);
                    let (retried, retried_hit) = exploit::verify(&mut session);
                    tried_by.push("redirect-base".to_string());
                    if retried.is_verified() {
                        exploitation = retried;
                        hit = retried_hit;
                        enabled_by.push("redirect-base".to_string());
                    } else {
                        session.candidate = candidate;
                    }
                }
            }
        }
        // An answer that named the placeholder minted for another input of the request (`no
        // adapter spector1a2b3c4d`): the program read that input, and the value goes there.
        // Placeholders are minted per run and per input, so the answer names exactly one.
        if exploitation.outcome == "not-reproduced" && !progress.exhausted() {
            if let Some(moved) = session.echoed.clone().and_then(|echoed| exploit::relocate(session.candidate, &echoed)) {
                let to = moved.input.as_ref().map(|plan| format!("{} input `{}`", format!("{:?}", plan.location).to_lowercase(), plan.names[0])).unwrap_or_default();
                progress.debug(format!("an answer named the placeholder sent in the {to}: trying the value there"));
                relocated = Some(moved);
                let before = session.candidate;
                session.candidate = relocated.as_ref().unwrap_or(candidate);
                let (retried, retried_hit) = exploit::verify(&mut session);
                tried_by.push("placeholder-relocation".to_string());
                if retried.is_verified() {
                    exploitation = retried;
                    exploitation.how = exploitation.how.take().map(|how| {
                        format!("{how}; the value was sent in the {to}, whose placeholder the program's answer to the built-in request named")
                    });
                    hit = retried_hit;
                    enabled_by.push("placeholder-relocation".to_string());
                } else {
                    session.candidate = before;
                }
            }
        }
        // A JSON-RPC tool call is repaired by neither the framework's messages nor a request
        // shape: its arguments are the tool's, by name.
        let mcp = candidate.entry.kind == "mcp";
        if exploitation.outcome == "not-reproduced" && !mcp && session.answered_with(&[400, 422]) {
            // The body or the query did not deserialize: what the framework said is wrong with
            // the other fields is repaired, a round at a time.
            let mut shaped = session.candidate.clone();
            let mut rounds = 0;
            // The answer to a harmless value that no field repair addresses: a validator's.
            let mut prefix_from: Option<crate::driver::Response> = None;
            // A refusal of the attacked input's type (`order_id: int`): no payload is one.
            let mut typed: Option<String> = None;
            for _ in 0..4 {
                let Some(spec) = exploit::harmless_request(&shaped, &session.auth) else { break };
                let answer = session.sandbox.send(&spec);
                if !matches!(answer.status, 400 | 422) {
                    break;
                }
                match crate::repair::repair(&shaped, spec.body.as_deref(), &answer.body) {
                    Some(next) => {
                        shaped = next;
                        rounds += 1;
                    }
                    None => {
                        if rounds == 0 {
                            // What the program said instead: the next repair to learn.
                            let said: String = answer.body.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200).collect();
                            progress.debug(format!("answered {} with nothing to repair: {said}", answer.status));
                            let input = session.candidate.input.as_ref().and_then(|plan| plan.names.first().cloned()).unwrap_or_default();
                            if let Some(kind) = crate::repair::type_refusal(&answer.body).filter(|_| !input.is_empty() && answer.body.contains(&input)) {
                                typed = Some(format!(
                                    "the program accepts only {kind} for `{input}` (answered {}: {said}); no request can carry a payload through the reported source",
                                    answer.status
                                ));
                            }
                            prefix_from = Some(answer);
                        }
                        break;
                    }
                }
            }
            // A harmless value the validator lets through while it refused every attack
            // (vulnerable-java-application's `127.0.0.1` is a domain to its `Matcher.find()`, the
            // payloads are not): the attacks' refusal says what it asks for.
            let from_attack = prefix_from.is_none() && rounds == 0 && session.refused.is_some();
            if from_attack {
                prefix_from = session.refused.clone();
            }
            // A validator of the attacked input itself (`module source must be a git URL`): a value
            // of the shape it asks for goes first, when a harmless request with it is no longer
            // refused the same way.
            if let Some(refused) = &prefix_from {
                if let Some(prefix) = crate::repair::validator_prefix(&refused.body) {
                    let mut shaped = session.candidate.clone();
                    if let Some(plan) = shaped.input.as_mut() {
                        plan.prefix = Some(prefix.clone());
                    }
                    let passes = exploit::harmless_request(&shaped, &session.auth).is_some_and(|spec| {
                        let answer = session.sandbox.send(&spec);
                        !(matches!(answer.status, 400 | 422) && (from_attack || answer.body == refused.body))
                    });
                    if passes {
                        progress.debug(format!("answered {}: the input's validator accepts a value that starts with `{prefix}`; trying again", refused.status));
                        prefixed = Some(shaped);
                        let previous = session.candidate;
                        session.candidate = prefixed.as_ref().unwrap_or(candidate);
                        let (retried, retried_hit) = exploit::verify(&mut session);
                        tried_by.push("validator-prefix".to_string());
                        if retried.is_verified() {
                            exploitation = retried;
                            hit = retried_hit;
                            enabled_by.push("validator-prefix".to_string());
                        } else {
                            session.candidate = previous;
                        }
                    }
                }
            }
            if let Some(reason) = typed.filter(|_| exploitation.outcome == "not-reproduced") {
                progress.debug(reason.clone());
                exploitation.reason = Some(reason);
            }
            if rounds > 0 {
                progress.debug(format!("answered 400/422: other fields repaired in {rounds} round(s) from the framework's message"));
                repaired = Some(shaped);
                let previous = session.candidate;
                session.candidate = repaired.as_ref().unwrap_or(candidate);
                let (retried, retried_hit) = exploit::verify(&mut session);
                tried_by.push("repair-fields".to_string());
                if retried.is_verified() {
                    exploitation = retried;
                    hit = retried_hit;
                    enabled_by.push("repair-fields".to_string());
                } else {
                    session.candidate = previous;
                }
            }
        }
        // A route a configuration switch turns on refuses the attack until it is set: once
        // more with the switches the source compares to literals, and only then. An attack
        // that ran the sink was not refused before it: a switch does not change what the sink
        // did (2083 such retries in the online passes enabled nothing outside a lab).
        let mut switched = false;
        if exploitation.outcome == "not-reproduced" && !switches.is_empty() && !session.reached && !progress.exhausted() {
            progress.debug(format!(
                "trying again with the configuration switches {}",
                switches.iter().map(|switch| format!("{}={}", switch.name, switch.value())).collect::<Vec<_>>().join(", ")
            ));
            for switch in &switches {
                session.sandbox.set_env(&switch.name, switch.value());
            }
            let restarted = session.start("original");
            if let Err(error) = &restarted {
                progress.debug(format!("the program did not start with the switches: {}", util::clip(error.message(), 300)));
                notes.push(format!("{}: the program did not start with the configuration switches set", candidate.fingerprint));
            }
            if restarted.is_ok() {
                let (retried, retried_hit) = exploit::verify(&mut session);
                tried_by.push("configuration-switch".to_string());
                if retried.is_verified() {
                    exploitation = retried;
                    hit = retried_hit;
                    switched = true;
                    enabled_by.push("configuration-switch".to_string());
                    let precondition = crate::switches::precondition(&switches);
                    exploitation.how = Some(match exploitation.how.take() {
                        Some(how) => format!("{how}; {precondition}"),
                        None => precondition.clone(),
                    });
                    notes.push(format!("{}: {precondition}", candidate.fingerprint));
                }
            }
            if !switched {
                for switch in &switches {
                    session.sandbox.remove_env(&switch.name);
                }
            }
        }
        // A field the handler reads beside the input, compared to a literal on the way to the
        // sink (railsgoat's `benefits[backup] == "true"` before it runs `cp` with the uploaded
        // file's name): once more with those fields set to `true`, when the attack did not
        // reach the sink.
        if exploitation.outcome == "not-reproduced" && !mcp && !session.reached && !progress.exhausted() {
            let plan = session.candidate.input.as_ref();
            let input = plan.and_then(|plan| plan.names.first().cloned()).unwrap_or_default();
            let location = plan
                .map(|plan| plan.location)
                .filter(|location| matches!(location, crate::model::InputLocation::Form | crate::model::InputLocation::Multipart | crate::model::InputLocation::Query | crate::model::InputLocation::Json));
            let fields: Vec<String> = match (location, std::fs::read_to_string(root.join(&session.candidate.source.file))) {
                (Some(_), Ok(text)) => crate::switches::request_fields(&text, session.candidate.source.line, &input)
                    .into_iter()
                    .filter(|field| plan.is_none_or(|plan| !plan.siblings.iter().any(|sibling| &sibling.name == field && sibling.value.is_some())))
                    .collect(),
                _ => Vec::new(),
            };
            if let (Some(location), false) = (location, fields.is_empty()) {
                let mut shaped = session.candidate.clone();
                if let Some(plan) = shaped.input.as_mut() {
                    plan.siblings.retain(|sibling| !fields.contains(&sibling.name));
                    plan.siblings.extend(fields.iter().map(|field| crate::model::Sibling { location, name: field.clone(), ty: "String".to_string(), value: Some("true".to_string()) }));
                }
                progress.debug(format!("trying again with the other fields its handler reads set: {}", fields.iter().map(|field| format!("{field}=true")).collect::<Vec<_>>().join(", ")));
                request_switched = Some(shaped);
                let previous = session.candidate;
                session.candidate = request_switched.as_ref().unwrap_or(candidate);
                let (retried, retried_hit) = exploit::verify(&mut session);
                tried_by.push("request-switch".to_string());
                if retried.is_verified() {
                    exploitation = retried;
                    hit = retried_hit;
                    enabled_by.push("request-switch".to_string());
                } else {
                    session.candidate = previous;
                }
            }
        }
        // The other request shape before a model is asked for one: the route the framework
        // declares when the book's shape went first, else the book's shape for this handler.
        if exploitation.outcome == "not-reproduced" && !mcp && !progress.exhausted() {
            if let Some((shaped, setup, step)) = &alternate {
                progress.debug(format!(
                    "trying the request shape {}: {} {}",
                    if *step == "learned-request" { "an earlier run verified a finding of this handler with" } else { "its framework declares" },
                    shaped.entry.method.as_deref().unwrap_or("ANY"),
                    shaped.entry.route.as_deref().unwrap_or("?")
                ));
                let previous = session.candidate;
                let previous_setup = std::mem::replace(&mut session.setup, setup.iter().map(crate::hint::Setup::request).collect());
                session.candidate = shaped;
                session.run_setup();
                let (retried, retried_hit) = exploit::verify(&mut session);
                tried_by.push(step.to_string());
                if retried.is_verified() {
                    exploitation = retried;
                    hit = retried_hit;
                    enabled_by.push(step.to_string());
                    shape_by = Some(step);
                    shape_setup = setup.clone();
                } else {
                    session.candidate = previous;
                    session.setup = previous_setup;
                }
            }
        }
        // The program's own pages, for a finding whose route the source does not say and no
        // convention gives: after the book's shape, before a model's. An attack that ran the sink
        // had the right route; another route would not change what the sink did.
        let crawlable = |exploitation: &Exploitation, session: &Session| {
            exploitation.outcome == "not-reproduced" && !mcp && !keyless && !session.reached && !progress.exhausted()
        };
        if crawl_before_model && !crawled && crawlable(&exploitation, &session) {
            crawled = true;
            if let Some((retried, retried_hit)) = crawled_retry(&mut session, &mut crawls, &crawl_slots, &mut tried_by, &mut enabled_by, &mut shape_by, &mut shape_setup) {
                exploitation = retried;
                hit = retried_hit;
            }
        }
        // A model's request shapes, for every language: a Rust finding's route and input are read
        // from the source, but not always where the program serves it (mysaturnus/goya-ledger's
        // snapshot path traversal verified only with the model's route, method and setup).
        if exploitation.outcome == "not-reproduced"
            && !mcp
            && hints < MAX_HINTS
            && !progress.exhausted()
        {
            if let Some(model) = turn_model {
                let answered = exploit::answer_to_harmless(&mut session).unwrap_or_default();
                // The first suggestion, then, when it was answered without reaching the sink,
                // a different one with that answer in hand.
                let mut earlier: Option<(crate::hint::Hint, crate::driver::Response)> = None;
                for round in 0..HINT_ROUNDS {
                    if hints >= MAX_HINTS || progress.exhausted() || exploitation.is_verified() {
                        break;
                    }
                    let hint = crate::hint::ask(root, candidate, &answered, earlier.as_ref().map(|(hint, answer)| (hint, answer)), model);
                    hints += 1;
                    let Some(hint) = hint else {
                        progress.debug("a model's request shape was none the verifier accepts");
                        break;
                    };
                    let Some(shaped) = crate::hint::apply(candidate, &hint) else {
                        progress.debug("a model's request shape changed nothing of the request");
                        break;
                    };
                    let kinds = hint.kinds();
                    session.setup = hint.setup.iter().map(crate::hint::Setup::request).collect();
                    session.run_setup();
                    progress.debug(format!(
                        "trying the request shape a model suggested ({}): {} {}{}",
                        round + 1,
                        shaped.entry.method.as_deref().unwrap_or("ANY"),
                        shaped.entry.route.as_deref().unwrap_or("?"),
                        hint.encoding.as_deref().map(|encoding| format!(", the value encoded as {encoding}")).unwrap_or_default()
                            + &hint.prefix.as_deref().map(|prefix| format!(", after the protocol's bytes {prefix}")).unwrap_or_default()
                    ));
                    let slot = if round == 0 { &rescued } else { &rescued_again };
                    let _ = slot.set(shaped);
                    session.candidate = slot.get().unwrap_or(candidate);
                    let (retried, retried_hit) = exploit::verify(&mut session);
                    tried_by.push("model-hint".to_string());
                    if retried.is_verified() {
                        exploitation = retried;
                        hit = retried_hit;
                        exploitation.how = exploitation.how.take().map(|how| {
                            format!("{how}; the request's shape (route, input, other fields) was suggested by a model after the built-in shapes did not reach the sink")
                        });
                        enabled_by.push("model-hint".to_string());
                        enabled_by.extend(kinds.iter().map(|kind| format!("hint:{kind}")));
                        shape_by = Some("model-hint");
                        shape_setup = hint.setup.clone();
                        route_by_model = route_by_model || kinds.contains(&"route");
                    } else {
                        let answer = exploit::answer_to_harmless(&mut session).unwrap_or_default();
                        session.candidate = candidate;
                        session.setup.clear();
                        earlier = Some((hint, answer));
                    }
                }
            }
        }
        // Any other finding: the program's own pages after the model's request shapes, so they
        // displace none of the shapes that work.
        if !crawled && crawlable(&exploitation, &session) {
            if let Some((retried, retried_hit)) = crawled_retry(&mut session, &mut crawls, &crawl_slots, &mut tried_by, &mut enabled_by, &mut shape_by, &mut shape_setup) {
                exploitation = retried;
                hit = retried_hit;
            }
        }
        if exploitation.is_verified() && !session.auth.is_empty() {
            // Whichever retry verified it, its requests carried the session in effect: what
            // opened it enabled the verification, and the report says so.
            let operator = session.signed_by.clone().unwrap_or_else(|| "sign-in".to_string());
            let account = session.flow.as_ref().filter(|flow| flow.operator == operator).map(|flow| flow.account.clone());
            credit_session(&mut exploitation, &mut enabled_by, &mut tried_by, &operator, account.as_deref(), signin_plan.as_ref());
        }
        if exploitation.is_verified() {
            // The book's shape, or the pages' that a remedy then verified, enabled it too.
            for step in ["learned-request", CRAWLED_ROUTE] {
                if shape_by == Some(step) && !enabled_by.iter().any(|known| known == step) {
                    enabled_by.push(step.to_string());
                }
            }
            // The request that verified it, when a convention, a model or the book gave its shape:
            // the request book keeps it for the handler (and, when a model found the route, the
            // line that declared it).
            if let Some(via) = shape_by {
                if let Some(learned) = learned_request(root, session.candidate, &shape_setup, via, route_by_model, language) {
                    worked.requests.push(learned);
                }
            }
        }
        let mut fixed = None;
        if let (Some(hit), Some(fix_options), Some(poc)) = (&hit, &options.fix, &exploitation.poc) {
            if let Some((pristine, instrumented)) = texts.get(&candidate.sink.file) {
                let target = FixTarget { file: &candidate.sink.file, pristine, instrumented };
                fixed = Some(fix::fix(&mut session, hit, poc, &target, fix_options));
            }
        }
        if unseeded {
            // The fix was proven without them too; the next candidate starts seeded again.
            for (name, value) in &seeds {
                session.sandbox.set_env(name, value);
            }
        }
        if switched {
            // The next candidate starts as the program is configured by default.
            for switch in &switches {
                session.sandbox.remove_env(&switch.name);
            }
        }
        if exploitation.is_verified() {
            exploitation.enabled_by = enabled_by;
        }
        exploitation.tried_by = tried_by;
        // What the program printed while it was attacked, after the first candidates it did not
        // reproduce: a server that answered every request alike (404 while it deploys, 401 for a
        // credential it wants) says why in its own output, which no verdict carries.
        if exploitation.outcome == "not-reproduced" && shown_outputs < MAX_SHOWN_OUTPUTS {
            shown_outputs += 1;
            let output = session.sandbox.logs();
            eprintln!(
                "[verify] the program's output after the attempts on {} (its last {OUTPUT_LINES} lines):\n{}",
                candidate.fingerprint,
                util::tail(&output, OUTPUT_LINES)
            );
        }
        progress.event("candidate_finished", Some(&candidate.fingerprint), Some(&exploitation.outcome), Some(candidate_started.elapsed()));
        stopped_after_first = options.until_first && exploitation.is_verified();
        if exploitation.is_verified() {
            if let Some(group) = groups.get(index) {
                verified_groups.insert(*group, *index);
            }
            reserve_verified |= from_reserve;
        }
        verdicts.insert(*index, Verdict { exploitation, fix: fixed });
    }
    sandbox.teardown();
    if reserve_attacked > 0 {
        notes.push(format!(
            "`{}` verified none of the candidates the budget allowed: {reserve_attacked} more over it were attacked from the reserve, without a model{}",
            launch.bin,
            if reserve_verified { ", until one verified" } else { "" }
        ));
    }
    verdicts
}

/// The candidate sent to the route its framework declares for its handler (`method`, `route`):
/// an input named by a placeholder of the route's template (a whole segment, as the attack fills
/// it: `:article` is not `:article_slug`) goes in the path.
fn by_declared_route(candidate: &Candidate, method: &str, route: &str) -> Candidate {
    let mut shaped = candidate.clone();
    shaped.entry.kind = "http".to_string();
    shaped.entry.method = Some(method.to_string());
    shaped.entry.route = Some(route.to_string());
    shaped.entry.file = Some(candidate.source.file.clone());
    if let Some(plan) = shaped.input.as_mut() {
        // An input named by a placeholder of the route's template (its whole name, as the attack
        // fills it: `:article` is not `:article_slug`, `{name}.css` is `name`) goes in the path.
        if let Some(name) = plan.names.first() {
            if route.split('/').any(|segment| crate::exploit::placeholder_name(segment) == Some(name.as_str())) {
                plan.location = crate::model::InputLocation::Path;
            }
        }
    }
    shaped
}

/// The request a model suggests for a handler whose route nothing else gave, when it names a
/// route: it only suggests, the attack and the oracles decide.
fn model_request(root: &Path, candidate: &Candidate, model: Option<&FixOptions>) -> Option<Candidate> {
    let hint = crate::hint::ask(root, candidate, &crate::driver::Response::default(), None, model?)?;
    let mut shaped = crate::hint::apply(candidate, &hint)?;
    shaped.entry.route.as_ref()?;
    shaped.entry.kind = "http".to_string();
    Some(shaped)
}

/// The ledger's name for a request shape read from the program's own pages.
const CRAWLED_ROUTE: &str = "crawled-route";
/// The most request shapes the program's pages give one finding, and the most requests those
/// shapes send for it (a harmless request each, then attacks).
const MAX_CRAWLED_SHAPES: usize = 12;
const MAX_CRAWL_REQUESTS: usize = 60;
/// How long reading a program's pages may take.
const MAX_CRAWL_TIME: std::time::Duration = std::time::Duration::from_secs(90);

/// What a program's pages lead to, by whether a session was in effect when they were read: a
/// started program serves the same pages on every start, and a session may open more of them.
type Crawls = BTreeMap<bool, Vec<crate::crawl::Endpoint>>;

/// What the request shapes the program's pages gave came to for one finding.
struct CrawledRound<'a> {
    /// Whether any was sent.
    tried: bool,
    /// The attack that verified, with the session's candidate left at its shape.
    verified: Option<(Exploitation, Option<exploit::Attempt>)>,
    /// The first shape attacked, and what came of it, when none verified.
    best: Option<(&'a Candidate, Exploitation)>,
}

/// Tries the request shapes the program's own pages give the session's finding: the pages are
/// read once per program and session state (`crawls`), the endpoints nearest the finding become
/// shapes (kept in `slots`), each is sent once with a harmless value to see whether the planned
/// sink runs, and the attack (`exploit::verify`) runs on those whose request ran it, then on the
/// others the program answered, in their rank, within `MAX_CRAWL_REQUESTS`. No model: the reserve
/// may use it. The session's candidate is left at the shape that verified, else as it was.
fn crawled_routes<'a>(session: &mut Session<'a>, crawls: &mut Crawls, slots: &'a [std::cell::OnceCell<Candidate>]) -> CrawledRound<'a> {
    let mut round = CrawledRound { tried: false, verified: None, best: None };
    let from: &'a Candidate = session.candidate;
    let progress: &'a Progress = session.progress;
    if from.input.is_none() || exploit::shapes(from).is_empty() {
        return round;
    }
    let signed = !session.auth.is_empty();
    if let std::collections::btree_map::Entry::Vacant(unread) = crawls.entry(signed) {
        let started = Instant::now();
        let auth = session.auth.clone();
        let sandbox = &mut *session.sandbox;
        let site = crate::crawl::crawl(&mut |spec: &crate::driver::RequestSpec| sandbox.send(spec), &auth, &|| {
            progress.exhausted() || started.elapsed() > MAX_CRAWL_TIME
        });
        progress.debug(format!(
            "read the program's own pages{}: {} page(s) in {} request(s), {} endpoint(s) they lead to",
            if signed { " with the session" } else { "" },
            site.pages,
            site.requests,
            site.endpoints.len()
        ));
        unread.insert(site.endpoints);
    }
    let shaped = crate::crawl::shapes(from, &crawls[&signed], slots.len());
    // A harmless request to each: the sink marker says which endpoint reaches the planned sink.
    let mut used = 0;
    let mut probed: Vec<(&'a Candidate, String, String, bool, u16)> = Vec::new();
    for (slot, shape) in slots.iter().zip(shaped) {
        if used >= MAX_CRAWL_REQUESTS || progress.exhausted() {
            break;
        }
        let crate::crawl::Shaped { candidate, endpoint, input } = shape;
        let candidate: &'a Candidate = slot.get_or_init(|| candidate);
        let Some(spec) = exploit::harmless_request(candidate, &session.auth) else { continue };
        let _ = session.sandbox.take_sink_hits();
        let answer = session.sandbox.send(&spec);
        used += 1;
        round.tried = true;
        let reached = session.sandbox.take_sink_hits().contains(&from.fingerprint);
        if reached {
            progress.event("positive_evidence", Some(&from.fingerprint), Some("sink_hit"), None);
        }
        progress.debug(format!(
            "a harmless value to {endpoint} in `{input}`, from the program's own pages: HTTP {}{}",
            answer.status,
            if reached { ", and the planned sink ran" } else { "" }
        ));
        probed.push((candidate, endpoint, input, reached, answer.status));
    }
    let reached = probed.iter().filter(|(_, _, _, reached, _)| *reached);
    let answered = probed.iter().filter(|(_, _, _, reached, status)| !*reached && !matches!(status, 0 | 404 | 405));
    let order: Vec<(&'a Candidate, String, String)> =
        reached.chain(answered).map(|(candidate, endpoint, input, _, _)| (*candidate, endpoint.clone(), input.clone())).collect();
    let setup = std::mem::take(&mut session.setup);
    let echoed = session.echoed.clone();
    for (shape, endpoint, input) in order {
        // The first attack always runs; the others while the requests they would send fit.
        if progress.exhausted() || (round.best.is_some() && used + exploit::shapes(shape).len() > MAX_CRAWL_REQUESTS) {
            break;
        }
        progress.debug(format!("the route from the program's own pages: {endpoint}, the value in `{input}`"));
        session.candidate = shape;
        let before = session.tried;
        let (mut exploitation, hit) = exploit::verify(session);
        used += session.tried.saturating_sub(before);
        if exploitation.is_verified() {
            exploitation.how = exploitation.how.take().map(|how| {
                format!("{how}; the route and the input that carries the value were read from the program's own pages ({endpoint}, the value in `{input}`)")
            });
            round.verified = Some((exploitation, hit));
            return round;
        }
        session.echoed = echoed.clone();
        round.best.get_or_insert((shape, exploitation));
    }
    session.candidate = from;
    session.setup = setup;
    round
}

/// `crawled_routes` as a retry of the remedies: its ledger entered, and when a shape verified,
/// what it came to (the request book learns its shape, which needs no setup).
fn crawled_retry<'a>(
    session: &mut Session<'a>,
    crawls: &mut Crawls,
    slots: &'a [std::cell::OnceCell<Candidate>],
    tried_by: &mut Vec<String>,
    enabled_by: &mut Vec<String>,
    shape_by: &mut Option<&'static str>,
    shape_setup: &mut Vec<crate::hint::Setup>,
) -> Option<(Exploitation, Option<exploit::Attempt>)> {
    let round = crawled_routes(session, crawls, slots);
    if round.tried {
        tried_by.push(CRAWLED_ROUTE.to_string());
    }
    let verified = round.verified?;
    enabled_by.push(CRAWLED_ROUTE.to_string());
    *shape_by = Some(CRAWLED_ROUTE);
    shape_setup.clear();
    Some(verified)
}

/// What the request book keeps of a finding that verified with the request of `verified`, whose
/// shape `via` gave (with the setup requests `setup`): its handler, the shape, and when a model
/// found the route (`route_by_model`), the line of the repository that declares it.
fn learned_request(
    root: &Path,
    verified: &Candidate,
    setup: &[crate::hint::Setup],
    via: &str,
    route_by_model: bool,
    language: crate::language::Language,
) -> Option<crate::learned::LearnedRequest> {
    if !crate::learned::REQUEST_SOURCES.contains(&via) {
        return None;
    }
    let shape = crate::learned::shape_of(verified, setup)?;
    let declared = route_by_model
        .then(|| shape.route.as_deref().and_then(|route| crate::learned::route_declaration(root, &verified.source.file, verified.source.line, route)))
        .flatten();
    let sink_line = if verified.sink.file == verified.source.file { verified.sink.line } else { verified.source.line };
    Some(crate::learned::LearnedRequest {
        fingerprint: verified.fingerprint.clone(),
        class: verified.class.clone(),
        language: language.codeql().to_string(),
        file: verified.source.file.clone(),
        function: verified.function.clone(),
        lines: vec![verified.source.line, sink_line],
        input: shape.name.clone().unwrap_or_default(),
        shape,
        via: via.to_string(),
        declared,
    })
}

/// The flow of a session a token opened without a login (`seeded-token`, `written-token`,
/// `forged-token`): what carried it, by name.
fn token_flow(operator: &str, framework: &str, headers: &[(String, String)]) -> crate::signin::Flow {
    crate::signin::Flow {
        framework: framework.to_string(),
        operator: operator.to_string(),
        account: "token".to_string(),
        session: crate::signin::session_names(headers),
        ..crate::signin::Flow::default()
    }
}

/// Signed in and still refused (403): roles are rows an administrator writes. The account is
/// given each role the program's database offers in turn (its SQLite files, the PostgreSQL or
/// MySQL service beside it), the likeliest first and at most `promote::MAX_VALUES`, and the
/// attack is made again after each until one verifies; its `how` then names the role it needed.
/// A retry the program no longer refuses says the role was not what the attack lacked: no other
/// is tried. The last retry's verdict and request, or why the account could not be promoted.
fn promoted_retry(session: &mut Session) -> Result<(Exploitation, Option<exploit::Attempt>), String> {
    let progress = session.progress;
    let promotions = crate::promote::plan(&mut *session.sandbox)?;
    let mut last = None;
    let mut reasons = Vec::new();
    for promotion in promotions.iter().take(crate::promote::MAX_VALUES) {
        let changes = match session.promote(promotion) {
            Ok(changes) => changes,
            Err(reason) => {
                progress.debug(format!("the account could not be {}: {reason}", promotion.describe()));
                reasons.push(reason);
                continue;
            }
        };
        progress.debug(format!("answered 403 to a signed-in account: {}; trying again", changes.join("; ")));
        // What the promoted account's requests are answered is counted afresh.
        session.counts.signed.clear();
        let (mut retried, retried_hit) = exploit::verify(session);
        if retried.is_verified() {
            retried.how = retried
                .how
                .take()
                .map(|how| format!("{how}; the account was {} first, as an operator would ({})", promotion.describe(), changes.join("; ")));
            return Ok((retried, retried_hit));
        }
        let refused = session.answered_with(&[403]);
        last = Some((retried, retried_hit));
        if !refused {
            progress.debug(format!("no longer refused once {}: no other role is tried", promotion.describe()));
            break;
        }
    }
    last.ok_or_else(|| format!("no promotion could be applied ({})", reasons.join("; ")))
}

/// Signs in before the attack, for a program whose routes asked an earlier candidate for
/// credentials: when the route answers one request with a harmless value, sent without a session,
/// with a 401 or a redirect to the login. A route that answers it otherwise is attacked without a
/// session first, as any route is, so a finding it verifies there needs no privileges and is not
/// reported as needing them. The operator that opened the session, when one was opened.
fn sign_in_first<'a>(session: &mut Session<'a>, plan: &'a crate::signin::Plan) -> Option<String> {
    let answer = exploit::answer_to_harmless(session)?;
    if !exploit::asks_to_sign_in(&answer) {
        return None;
    }
    match session.sign_in(plan) {
        Ok(()) => Some(session.signed_by.clone().unwrap_or_else(|| "sign-in".to_string())),
        Err(reason) => {
            session.progress.debug(reason);
            None
        }
    }
}

/// Credits a verification made while a session was in effect to the operator that opened it
/// (`django-superuser`, `spring-default-user`, `sign-in`, `seeded-token` ...), whichever retry
/// verified it (the model's request shape, a repaired body, a switch): the operator is among what
/// enabled and was tried for it, and `how` says the requests carried its session, once.
fn credit_session(exploitation: &mut Exploitation, enabled_by: &mut Vec<String>, tried_by: &mut Vec<String>, operator: &str, account: Option<&str>, plan: Option<&crate::signin::Plan>) {
    for ledger in [&mut *tried_by, &mut *enabled_by] {
        if !ledger.iter().any(|known| known == operator) {
            ledger.push(operator.to_string());
        }
    }
    let carried = format!("the requests carried {}", crate::signin::session_how(operator, account, plan));
    exploitation.how = Some(match exploitation.how.take() {
        Some(how) if how.contains(&carried) => how,
        Some(how) => format!("{how}; {carried}"),
        None => carried,
    });
}

/// Presents a token signed with a secret the verifier knows, for a program that checks signed
/// tokens (JWT): one it gave a setting, or one the source hard-codes. A token of the program's
/// own claims shape, signed with it, is a session like one sign-in opens; it is kept only when
/// the program accepts it (a harmless request is no longer refused). Whether one was.
fn forged_session(session: &mut Session, root: &Path, forged: &std::cell::OnceCell<Vec<String>>) -> bool {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or(0);
    let settings = session.sandbox.settings();
    let tokens = forged.get_or_init(|| crate::jwt::tokens(root, &settings, now)).clone();
    // The acceptance check is no request of the attack: what it was answered is not counted.
    let counts = session.counts.clone();
    for token in tokens {
        let earlier = std::mem::replace(&mut session.auth, crate::jwt::headers(&token));
        let accepted = exploit::answer_to_harmless(session).is_some_and(|answer| answer.answered() && !matches!(answer.status, 401 | 403));
        session.counts = counts.clone();
        if accepted {
            let headers = std::mem::take(&mut session.auth);
            session.present(headers, crate::signin::Privilege::Low, "forged-token");
            return true;
        }
        session.auth = earlier;
    }
    false
}

/// What the book's start remedies set before a program's first start.
struct AppliedStart {
    /// What was applied, as `in_effect` records it.
    remedies: crate::learned::StartRemedies,
    /// The program's own token settings and options among them, given the seed token: the one
    /// the verifier presents when the program answers 401.
    tokens: Vec<(String, String)>,
    /// The settings they replaced, with the value each had (`None`: it was not set).
    replaced: Vec<(String, Option<String>)>,
}

/// Puts the remedies an earlier run started this program with in effect before its first start:
/// its arguments and settings (a setting a sidecar answers for gets the sidecar's address, the
/// program's own token setting or option the seed token), its working directory, its
/// configuration files made again from the repository's examples of them, and its writable
/// directories. What no longer applies (a directory or an example that is gone, a configuration
/// the repository now has) is left out.
fn apply_start_remedies(
    sandbox: &mut dyn Sandbox,
    remedies: &crate::learned::StartRemedies,
    root: &Path,
    provided: &[services::Service],
    program_names: &[&str],
    granted: &mut Vec<String>,
) -> AppliedStart {
    let mut applied = AppliedStart { remedies: crate::learned::StartRemedies::default(), tokens: Vec::new(), replaced: Vec::new() };
    let before = sandbox.settings();
    let names: Vec<String> = remedies.env.keys().cloned().collect();
    applied.tokens = crate::signin::token_settings(&names, program_names);
    for (name, value) in &remedies.env {
        let value = applied
            .tokens
            .iter()
            .find(|(token, _)| token == name)
            .map(|(_, seed)| seed.clone())
            .or_else(|| services::value_for(provided, name))
            .unwrap_or_else(|| value.clone());
        applied.replaced.push((name.clone(), before.iter().find(|(known, _)| known == name).map(|(_, value)| value.clone())));
        sandbox.set_env(name, &value);
        applied.remedies.env.insert(name.clone(), value);
    }
    if !remedies.args.is_empty() {
        let mut args = remedies.args.clone();
        for flag in crate::signin::seed_token_arguments(&mut args) {
            if !applied.tokens.iter().any(|(known, _)| known == &flag) {
                applied.tokens.push((flag, crate::signin::SEED_TOKEN.to_string()));
            }
        }
        sandbox.set_args(args.clone());
        applied.remedies.args = args;
    }
    if let Some(directory) = remedies.workdir.as_ref().filter(|directory| directory.is_empty() || root.join(directory).is_dir()) {
        sandbox.set_workdir(directory.clone());
        applied.remedies.workdir = Some(directory.clone());
    }
    for file in &remedies.files {
        let example = root.join(&file.example);
        if root.join(&file.path).exists() || !example.is_file() || example.metadata().map_or(true, |meta| meta.len() > 256 * 1024) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&example) else { continue };
        if sandbox.update_source(&file.path, &fill_placeholders(&content, provided)).is_ok() {
            applied.remedies.files.push(file.clone());
        }
    }
    for directory in &remedies.writable {
        let Some(directory) = acceptable_writable(directory) else { continue };
        if granted.len() < MAX_WRITABLE && !granted.contains(&directory) && sandbox.add_writable(directory.clone()) {
            granted.push(directory.clone());
            applied.remedies.writable.push(directory);
        }
    }
    applied
}

/// A value for a setting the program said it lacks, read from its startup output. Only a
/// missing environment variable is remedied; anything else is reported as it is.
pub(crate) fn start_remedy(message: &str, used: usize, provided: &[services::Service]) -> Option<(String, String)> {
    start_remedy_except(message, used, provided, &[])
}

/// `start_remedy`, for a variable other than those already set (`set`): a program that still
/// names one after it was set is not asking for it (a banner, a logger's own token), and setting
/// it again changes nothing.
pub(crate) fn start_remedy_except(message: &str, used: usize, provided: &[services::Service], set: &[&str]) -> Option<(String, String)> {
    if used >= MAX_START_REMEDIES {
        return None;
    }
    let lower = message.to_ascii_lowercase();
    let complains = [
        "environment variable", "env var", "must be set", "notpresent", "not set", "missing", "is required", "must be",
        "invalid", "expected", "not configured", "not provided", "please set", "set the", "provide ", "give ",
    ]
    .iter()
    .any(|phrase| lower.contains(phrase));
    if !complains {
        return None;
    }
    let (name, context) = named_variable(message, set)?;
    let value = if let Some(value) = services::value_for(provided, &name) {
        value
    } else if let Some(value) = shaped_value(&context) {
        value
    } else if name.contains("DATABASE_URL") || name.ends_with("_DSN") {
        "sqlite::memory:".to_string()
    } else if name.ends_with("_URL") || name.ends_with("_URI") {
        "http://127.0.0.1:9".to_string()
    } else if let Some(value) = listen_value(&name) {
        value
    } else {
        "codeql-placeholder-0123456789abcdef".to_string()
    };
    Some((name, value))
}

/// A value of the right shape for a setting that says where the program listens, by its name:
/// a port (`*_PORT`), a host (`SERVER_HOST`), or an address (`HTTP_BINDING_ADDRESS`,
/// `LISTEN_ADDR`): the sandbox's port, 8443 for a TLS listener beside it. `None` for any other
/// name (an e-mail address is not one).
pub(crate) fn listen_value(name: &str) -> Option<String> {
    let name = name.to_ascii_uppercase();
    if name.contains("MAIL") {
        return None;
    }
    let tls = ["HTTPS", "TLS", "SSL"].iter().any(|word| name.contains(word));
    let port = if tls { "8443" } else { "8080" };
    if name == "PORT" || name.ends_with("_PORT") {
        return Some(port.to_string());
    }
    let served = ["HTTP", "SERVER", "LISTEN", "BIND", "WEB", "API", "APP", "SERVE"].iter().any(|word| name.contains(word));
    let address = name.contains("BIND") || name.contains("LISTEN") || name.ends_with("ADDR") || name.ends_with("ADDRESS");
    if address && (served || name == "ADDR" || name == "ADDRESS") {
        return Some(format!("0.0.0.0:{port}"));
    }
    if name == "HOST" || (name.ends_with("_HOST") && served) {
        return Some("0.0.0.0".to_string());
    }
    None
}

/// The variable a startup failure names, with the text around it (its line and the three
/// after it: an error chain prints the cause under the operation). A name on a line that
/// reports an error comes before one on a warning: a program warns about optional settings
/// before it fails on a required one.
fn named_variable(message: &str, set: &[&str]) -> Option<(String, String)> {
    let lines: Vec<&str> = message.lines().collect();
    let is_name = |word: &&str| {
        word.len() >= 4
            && word.contains('_')
            // A row of underscores is a banner's, not a name.
            && word.bytes().any(|byte| byte.is_ascii_uppercase())
            && word.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            && !["RUST_BACKTRACE", "SPECTOR_SINK_LOG", "RUST_LOG"].contains(word)
            && !set.contains(word)
    };
    let failing = |line: &str| {
        let lower = line.to_ascii_lowercase();
        ["error", "panicked", "fatal", "failed"].iter().any(|word| lower.contains(word))
    };
    let order: Vec<usize> = (0..lines.len()).filter(|index| failing(lines[*index])).chain(0..lines.len()).collect();
    for index in order {
        let words = lines[index].split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'));
        if let Some(name) = words.into_iter().find(is_name) {
            let context = lines[index..(index + 4).min(lines.len())].join("\n");
            return Some((name.to_string(), context));
        }
    }
    None
}

/// A value of the shape a validator's message asks for: `64 hex characters`, `32 bytes`
/// of hex or base64, `at least 32 characters`, a URL, a number, a boolean.
fn shaped_value(context: &str) -> Option<String> {
    let lower = context.to_ascii_lowercase();
    let number_before = |unit: &str| -> Option<usize> {
        let at = lower.find(unit)?;
        let before = lower[..at].trim_end();
        let digits: String = before.chars().rev().take_while(|character| character.is_ascii_digit()).collect();
        digits.chars().rev().collect::<String>().parse().ok().filter(|count: &usize| (1..=512).contains(count))
    };
    let hex = |count: usize| (0..count).map(|index| b"0123456789abcdef"[(index * 7 + 3) % 16] as char).collect::<String>();
    if lower.contains("hex") {
        let count = number_before("hex")
            .or_else(|| number_before("bytes").map(|bytes| bytes * 2))
            .or_else(|| number_before("characters"))
            .unwrap_or(64);
        return Some(hex(count));
    }
    if lower.contains("base64") {
        let bytes = number_before("bytes").unwrap_or(32);
        return Some(util::base64_encode(&vec![0x5a; bytes]));
    }
    if let Some(count) = number_before("characters").or_else(|| number_before("chars")).or_else(|| number_before("bytes")) {
        return Some("s".repeat(count.max(32)));
    }
    if lower.contains("http://") || lower.contains("https://") || lower.contains(" url") {
        return Some("http://127.0.0.1:9".to_string());
    }
    if lower.contains("true") && lower.contains("false") || lower.contains("boolean") {
        return Some("true".to_string());
    }
    if lower.contains("integer") || lower.contains("a number") || lower.contains("u16") || lower.contains("u32") {
        return Some("1".to_string());
    }
    None
}

/// Whether a candidate's sink has an effect its oracle can observe. A path sink that only
/// asks about a file (its metadata, whether it exists, its canonical name) reads nothing the
/// response could carry and writes nothing: its flow is proven, if at all, through the sink
/// that uses the path next.
fn observable(candidate: &Candidate) -> bool {
    if candidate.class != "path-traversal" {
        return true;
    }
    let name = candidate.sink.api.trim_end_matches("()").rsplit("::").next().unwrap_or_default();
    let name = name.rsplit('.').next().unwrap_or(name);
    !matches!(name, "metadata" | "symlink_metadata" | "exists" | "try_exists" | "is_file" | "is_dir" | "is_symlink" | "canonicalize")
}

/// The options a command line said it requires (clap: `the following required arguments were
/// not provided: --database-url <DATABASE_URL>`), as `[--name, value, …]`: a database URL is
/// the sidecar's, another URL the program's own address, a port, host, path or directory
/// the sandbox's, anything else a neutral word. Positional arguments are not guessed.
fn required_options(message: &str, provided: &[services::Service]) -> Vec<String> {
    let Some(rest) = message.split("required arguments were not provided:").nth(1) else { return Vec::new() };
    let mut out = Vec::new();
    for line in rest.lines().map(str::trim).take_while(|line| !line.starts_with("Usage") && !line.starts_with("For more")) {
        let Some(flag) = line.split_whitespace().next().filter(|flag| flag.starts_with("--") && flag.len() > 2) else { continue };
        let flag = flag.trim_end_matches(['=', ',']);
        if out.iter().any(|known: &String| known == flag) {
            continue;
        }
        let name = flag.trim_start_matches('-').to_ascii_lowercase();
        let variable = name.replace('-', "_").to_ascii_uppercase();
        let value = if name.contains("database") || name.contains("db") || name.ends_with("dsn") {
            services::value_for(provided, &variable)
                .or_else(|| services::value_for(provided, "DATABASE_URL"))
                .unwrap_or_else(|| "sqlite::memory:".to_string())
        } else if name.contains("url") || name.contains("uri") || name.contains("endpoint") {
            services::value_for(provided, &variable).unwrap_or_else(|| "http://127.0.0.1:8080".to_string())
        } else if name.contains("port") {
            "8080".to_string()
        } else if name.contains("host") || name.contains("bind") || name.contains("addr") || name.contains("listen") {
            "0.0.0.0:8080".to_string()
        } else if ["path", "dir", "file", "root", "data", "storage"].iter().any(|word| name.contains(word)) {
            "/tmp/spector".to_string()
        } else if ["secret", "key", "token", "password"].iter().any(|word| name.contains(word)) {
            "5f3a9c1e7b2d4f6a8c0e2b4d6f8a1c3e5f7a9b1d3f5e7c9a2b4d6f8e0a1c3e5f".to_string()
        } else {
            "spector".to_string()
        };
        out.push(flag.to_string());
        out.push(value);
    }
    out
}

/// The most request shapes a model is asked for in one repository.
/// Model suggestions per repository, and per candidate.
const MAX_HINTS: usize = 10;
/// The most other candidates of one vulnerability tried after its first did not verify.
const MAX_GROUP_ALTERNATES: usize = 2;
/// Whether every candidate of the budget ended with the program not built or not started, with
/// an error that names a file holding a reserve candidate's sink (its marker was compiled in).
fn reserve_broke_the_program(file: &CandidateFile, members: &[usize], reserve: &[usize], verdicts: &BTreeMap<usize, Verdict>) -> bool {
    let reserve_files: Vec<&str> = reserve.iter().map(|index| file.candidates[*index].sink.file.as_str()).collect();
    !members.is_empty()
        && members.iter().all(|index| {
            verdicts.get(index).is_some_and(|verdict| {
                let reason = verdict.exploitation.reason.as_deref().unwrap_or_default();
                (reason.starts_with("the application could not be built") || reason.starts_with("the application could not be launched"))
                    && reserve_files.iter().any(|path| {
                        let name = Path::new(path).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
                        reason.contains(path) || (!name.is_empty() && reason.contains(&name))
                    })
            })
        })
}

/// The most candidates over the budget that wait in a repository's reserve (`--reserve-until`).
const MAX_RESERVE: usize = 32;
/// Why a reserve candidate the reserve reached was not attacked: its request is one only a model
/// would have suggested.
const RESERVE_WITHOUT_ROUTE: &str = "not attempted: reserve candidates use no model, and no route was found for it without one";
const HINT_ROUNDS: usize = 2;

/// The most directories a program is given to write into.
const MAX_WRITABLE: usize = 4;
/// Directories never replaced by an empty one: the system's own, and the sandbox's.
const SYSTEM_DIRECTORIES: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/proc", "/root", "/sbin", "/sys", "/usr",
    "/usr/bin", "/usr/lib", "/usr/local", "/usr/local/bin", "/usr/share", "/var", "/var/lib", "/var/log",
    "/var/cache", "/opt",
];
const SANDBOX_DIRECTORIES: &[&str] = &["/app", "/tmp", "/src", "/cargo-home", "/target", "/work"];

/// The absolute directories a program that exited wanted to write into: those its output
/// names on a line that reports a read-only file system or a denied permission, or on one
/// of the three lines before it (an error chain prints the cause under the operation). A
/// file's directory is given for a file (a name with an extension), the directory itself
/// otherwise. System directories, the sandbox's own and anything under them that the
/// program already has are left out: giving those would replace what is there.
/// Whether `plan` builds and starts `program`: the directory it starts in belongs to it (the
/// nearest manifest above it is the program's: Damn-Vulnerable-RESTaurant starts in `app/`, its
/// program is the root's `pyproject.toml`), or it starts at the repository's root and its
/// commands name the program's directory (a Maven reactor's module, `-pl dcm4che-tool/x -am`).
fn plan_is_programs(root: &Path, language: crate::language::Language, program: &str, plan: &crate::build_agent::BuildPlan) -> bool {
    let workdir = plan.workdir.trim_start_matches("./").trim_end_matches('/');
    let workdir = if workdir == "." { "" } else { workdir };
    let owner = crate::conventions::program_of(root, language, &format!("{}{}spector-start", workdir, if workdir.is_empty() { "" } else { "/" }));
    if owner.as_deref() == Some(program) || workdir == program {
        return true;
    }
    let program = program.trim_end_matches('/');
    workdir.is_empty()
        && program.contains('/')
        && plan.fetch.iter().chain(&plan.build).chain(std::iter::once(&plan.start)).any(|command| {
            command.match_indices(program).any(|(at, _)| {
                let after = command[at + program.len()..].chars().next();
                !after.is_some_and(|c| c.is_alphanumeric() || c == '-' || c == '_')
            })
        })
}

/// Whether a program's output says a database object it expects is not there: a PostgreSQL
/// schema, relation or role, a MySQL table.
fn database_object_missing(output: &str) -> bool {
    output.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        (["schema \"", "relation \"", "role \""].iter().any(|kind| lower.contains(kind)) && lower.contains("\" does not exist"))
            || (lower.contains("table '") && lower.contains("' doesn't exist"))
    })
}

/// The most initialization scripts loaded, and their most bytes together.
const MAX_INIT_SCRIPTS: usize = 20;
const MAX_INIT_BYTES: u64 = 64 << 20;

/// The SQL scripts the repository's database image runs at its first start: the files a
/// Dockerfile copies (`COPY ./db/dbInit /docker-entrypoint-initdb.d`) or a compose file mounts
/// (`- ./sql:/docker-entrypoint-initdb.d`) there, in the order the image's entrypoint runs them
/// (by name). Paths relative to the repository; a source is read from the repository's root, as
/// a build context, or else beside the file that names it. Shell scripts are left out.
fn initdb_scripts(root: &Path) -> Vec<String> {
    const TARGET: &str = "/docker-entrypoint-initdb.d";
    let mut sources: Vec<std::path::PathBuf> = Vec::new();
    let mut files = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0)];
    while let Some((directory, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if depth < 3 && !name.starts_with('.') && !["node_modules", "target", "build", "dist", "vendor"].contains(&name.as_str()) {
                    stack.push((path, depth + 1));
                }
            } else if name == "Dockerfile" || name.ends_with(".Dockerfile") || name.starts_with("Dockerfile.") || ((name.starts_with("docker-compose") || name.starts_with("compose")) && (name.ends_with(".yml") || name.ends_with(".yaml"))) {
                files.push(path);
            }
        }
    }
    files.sort();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else { continue };
        let beside = file.parent().unwrap_or(root).to_path_buf();
        for line in text.lines() {
            let line = line.trim();
            if !line.contains(TARGET) {
                continue;
            }
            let named: Vec<String> = if let Some(rest) = line.strip_prefix("COPY ").or_else(|| line.strip_prefix("ADD ")) {
                let words: Vec<&str> = rest.split_whitespace().filter(|word| !word.starts_with("--")).collect();
                words.split_last().filter(|(target, _)| target.starts_with(TARGET)).map(|(_, sources)| sources.iter().map(|source| source.to_string()).collect()).unwrap_or_default()
            } else {
                // A compose volume, short syntax: `- <source>:<target>[:ro]`.
                let volume = line.trim_start_matches('-').trim().trim_matches(['"', '\'']);
                volume.split_once(':').filter(|(_, target)| target.starts_with(TARGET)).map(|(source, _)| vec![source.to_string()]).unwrap_or_default()
            };
            for source in named {
                if source.contains("..") || source.starts_with('/') || source.contains('$') {
                    continue;
                }
                let relative = source.trim_start_matches("./").trim_end_matches('/');
                let found = [root.join(relative), beside.join(relative)].into_iter().find(|path| path.exists());
                if let Some(found) = found.filter(|path| path.starts_with(root)) {
                    if !sources.contains(&found) {
                        sources.push(found);
                    }
                }
            }
        }
    }
    let mut scripts: Vec<(String, String)> = Vec::new();
    for source in sources {
        let candidates: Vec<std::path::PathBuf> = if source.is_dir() {
            std::fs::read_dir(&source).map(|entries| entries.flatten().map(|entry| entry.path()).collect()).unwrap_or_default()
        } else {
            vec![source]
        };
        for path in candidates {
            let name = path.file_name().map(|name| name.to_string_lossy().to_string()).unwrap_or_default();
            if path.is_file() && name.ends_with(".sql") && !scripts.iter().any(|(known, _)| known == &name) {
                if let Ok(relative) = path.strip_prefix(root) {
                    scripts.push((name, relative.to_string_lossy().to_string()));
                }
            }
        }
    }
    scripts.sort();
    scripts.into_iter().map(|(_, path)| path).take(MAX_INIT_SCRIPTS).collect()
}

/// Loads `scripts` into the sandbox's database of `service`, each on its own, going on past
/// the statements that fail (a role the sandbox does not have, an object a script creates
/// twice), as an image's first start leaves them. The scripts loaded.
fn load_scripts(sandbox: &mut dyn Sandbox, service: services::Service, root: &Path, scripts: &[String]) -> Vec<String> {
    let Some(mut client) = service.client_for(services::DATABASE) else { return Vec::new() };
    match service {
        services::Service::Postgres => {
            if let Some(at) = client.iter().position(|part| part == "ON_ERROR_STOP=1") {
                client.drain(at - 1..=at);
            }
        }
        _ => client.push("--force".to_string()),
    }
    let command: Vec<&str> = client.iter().map(String::as_str).collect();
    let mut loaded = Vec::new();
    let mut bytes = 0;
    for script in scripts {
        let Ok(text) = std::fs::read_to_string(root.join(script)) else { continue };
        bytes += text.len() as u64;
        if bytes > MAX_INIT_BYTES {
            break;
        }
        if sandbox.run_in_service(service, &command, Some(&text)).is_ok() {
            loaded.push(script.clone());
        }
    }
    loaded
}

fn writable_directories(output: &str) -> Vec<String> {
    let lines: Vec<&str> = output.lines().collect();
    let mut considered: Vec<usize> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let refused = ["read-only file system", "os error 30", "permission denied", "os error 13"]
            .iter()
            .any(|phrase| lower.contains(phrase));
        if refused {
            considered.extend(index.saturating_sub(3)..=(index + 3).min(lines.len() - 1));
        }
    }
    considered.sort_unstable();
    considered.dedup();
    let mut found: Vec<String> = Vec::new();
    for line in considered.into_iter().map(|index| lines[index]) {
        let separators = |character: char| character.is_whitespace() || matches!(character, '"' | '\'' | '`' | ':' | ',' | '(' | ')' | '[' | ']' | '=');
        for token in line.split(separators) {
            let token = token.trim_end_matches(['.', ';']);
            if !token.starts_with('/')
                || token.len() > 200
                || token.contains("/.")
                || token.contains("//")
                || !token.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'))
            {
                continue;
            }
            let token = token.trim_end_matches('/');
            let last = token.rsplit('/').next().unwrap_or_default();
            let directory = if last.contains('.') { token.rsplit_once('/').map_or("", |(parent, _)| parent) } else { token };
            let Some(directory) = acceptable_writable(directory) else { continue };
            if !found.contains(&directory) {
                found.push(directory);
            }
        }
    }
    found.truncate(MAX_WRITABLE);
    found
}

/// The directory, when the sandbox may give the program an empty writable one there: an
/// absolute plain path that is neither the system's nor the sandbox's own.
fn acceptable_writable(directory: &str) -> Option<String> {
    let directory = directory.trim_end_matches('/');
    let inside = |base: &&str| directory == *base || directory.starts_with(&format!("{base}/"));
    let plain = directory.starts_with('/')
        && directory.len() <= 200
        && !directory.contains("/.")
        && !directory.contains("//")
        && directory.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'));
    let refused = SYSTEM_DIRECTORIES.contains(&directory)
        || SANDBOX_DIRECTORIES.iter().any(inside)
        || directory.starts_with("/spector")
        || directory.starts_with("/proc/")
        || directory.starts_with("/sys/")
        || directory.starts_with("/dev/");
    (plain && !directory.is_empty() && !refused).then(|| directory.to_string())
}

const CONFIG_EXTENSIONS: &[&str] = &["toml", "yaml", "yml", "json", "ini", "conf", "cfg", "ron", "json5"];

/// A configuration file the program could not read and the repository ships an example of:
/// the path to create and the example's (both relative to the repository root), and the
/// example's content. The program's message names the file (`could not read config.toml`, in
/// any language).
fn config_from_example(message: &str, root: &Path, launch: &Launch, provided: &[services::Service]) -> Option<(String, String, String)> {
    let separators = |character: char| character.is_whitespace() || matches!(character, '"' | '\'' | '`' | ':' | ',' | '(' | ')' | '[' | ']' | '=');
    // A panic on a missing file names no file: the source at the panic's location does.
    let mut text = message.to_string();
    let missing = message.contains("NotFound") || message.to_ascii_lowercase().contains("no such file");
    if missing {
        text.push('\n');
        text.push_str(&source_at_panic(message, root, launch).unwrap_or_default());
    }
    let wanted: Vec<&str> = text
        .split(separators)
        .map(|token| token.trim_start_matches("./").trim_end_matches(['.', ';']))
        .filter(|token| {
            !token.is_empty()
                && token.len() <= 120
                && !token.starts_with('/')
                && !token.contains("..")
                && token.rsplit_once('.').is_some_and(|(_, extension)| CONFIG_EXTENSIONS.contains(&extension))
                && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'))
        })
        .collect();
    let mut directories = vec![launch.package_dir.clone(), launch.workspace_dir.clone(), String::new()];
    directories.dedup();
    let join = |directory: &str, name: &str| if directory.is_empty() { name.to_string() } else { format!("{directory}/{name}") };
    for token in wanted {
        let (stem, extension) = token.rsplit_once('.')?;
        let examples = [
            format!("{stem}.example.{extension}"),
            format!("{token}.example"),
            format!("{stem}.sample.{extension}"),
            format!("{token}.sample"),
            format!("{token}.dist"),
            format!("{token}.template"),
            format!("{stem}.default.{extension}"),
            format!("{stem}.dist.{extension}"),
        ];
        for directory in &directories {
            let target = join(directory, token);
            if root.join(&target).exists() {
                continue;
            }
            for example in &examples {
                let source = root.join(join(directory, example));
                if source.is_file() && source.metadata().is_ok_and(|meta| meta.len() <= 256 * 1024) {
                    if let Ok(content) = std::fs::read_to_string(&source) {
                        return Some((target, join(directory, example), fill_placeholders(&content, provided)));
                    }
                }
            }
        }
    }
    // A file not found whose name the message and the source around the panic do not spell
    // (the path is a setting's default, set elsewhere): the configuration the repository ships
    // an example of, beside the program, that does not exist yet.
    if !missing {
        return None;
    }
    for directory in &directories {
        let Ok(entries) = std::fs::read_dir(root.join(directory)) else { continue };
        let mut names: Vec<String> = entries.filter_map(|entry| entry.ok()?.file_name().into_string().ok()).collect();
        names.sort();
        for name in names {
            let Some(target) = example_target(&name) else { continue };
            let source = root.join(join(directory, &name));
            let target = join(directory, &target);
            if root.join(&target).exists() || !source.is_file() || source.metadata().map_or(true, |meta| meta.len() > 256 * 1024) {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&source) {
                return Some((target, join(directory, &name), fill_placeholders(&content, provided)));
            }
        }
    }
    None
}

/// The configuration file an example's name stands for (`Config.example.toml` → `Config.toml`,
/// `app.yaml.sample` → `app.yaml`), when it is one.
fn example_target(name: &str) -> Option<String> {
    for marker in ["example", "sample", "dist", "template", "default"] {
        let target = if let Some(stem) = name.strip_suffix(&format!(".{marker}")) {
            stem.to_string()
        } else if let Some((stem, extension)) = name.split_once(&format!(".{marker}.")) {
            format!("{stem}.{extension}")
        } else {
            continue;
        };
        let (stem, extension) = target.rsplit_once('.')?;
        if !stem.is_empty() && CONFIG_EXTENSIONS.contains(&extension) {
            return Some(target);
        }
    }
    None
}

/// The source lines before a panic's location (`panicked at src/config.rs:96:285`), where the
/// path or the file name the program wanted is written.
fn source_at_panic(message: &str, root: &Path, launch: &Launch) -> Option<String> {
    let location = message.split("panicked at ").nth(1)?;
    let mut parts = location.split(':');
    let file = parts.next()?.trim();
    let line = parts.next()?.trim().parse::<usize>().ok()?;
    if file.contains("..") || file.starts_with('/') {
        return None;
    }
    let candidates = [root.join(&launch.workspace_dir).join(file), root.join(&launch.package_dir).join(file), root.join(file)];
    let text = candidates.iter().find_map(|path| std::fs::read_to_string(path).ok())?;
    let lines: Vec<&str> = text.lines().collect();
    lines.get(line.saturating_sub(16)..line.min(lines.len())).map(|lines| lines.join("\n"))
}

/// A configuration example with its placeholders made concrete, by the key they are the
/// value of: an unexpanded `${…}` template, or a value that says it is to be replaced
/// (`changeme`, `your-…`, `<…>`, `xxx`). A database or service URL gets the address of the
/// sidecar that runs beside the program; a secret, key, token, password or salt gets a long
/// hex value; anything else a neutral word. TOML, YAML, INI and flat JSON lines are read.
fn fill_placeholders(content: &str, provided: &[services::Service]) -> String {
    let placeholder = |value: &str| {
        let lower = value.to_ascii_lowercase();
        value.contains("${")
            || ["changeme", "change-me", "change_me", "replace", "your-", "your_", "<", "xxx", "todo", "placeholder", "example-secret"]
                .iter()
                .any(|word| lower.contains(word))
    };
    let mut out = Vec::new();
    // The TOML or INI section a key is in (`[database]` makes `url` a database URL).
    let mut section = String::new();
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('[') && trimmed.trim_end().ends_with(']') {
            section = trimmed.trim_matches(|character| character == '[' || character == ']' || character == ' ').to_ascii_lowercase();
        }
        let separator = [" = ", "= ", " =", "=", ": "]
            .iter()
            .filter_map(|separator| line.find(separator).map(|at| (at, separator.len())))
            .min_by_key(|(at, _)| *at);
        let (Some((at, width)), false) = (separator, trimmed.starts_with('#') || trimmed.starts_with(';') || trimmed.starts_with("//"))
        else {
            out.push(line.to_string());
            continue;
        };
        let (head, value) = (&line[..at + width], line[at + width..].trim());
        let bare = value.trim_end_matches(',').trim_matches(|character| character == '"' || character == '\'');
        if bare.is_empty() || !placeholder(bare) {
            out.push(line.to_string());
            continue;
        }
        let key = format!("{section}.{}", head.trim().trim_end_matches([':', '=']).trim().trim_matches('"').to_ascii_lowercase());
        let name = key.rsplit('.').next().unwrap_or_default();
        let secret = ["secret", "key", "token", "password", "passwd", "salt", "pepper"].iter().any(|word| name.contains(word));
        let concrete = if !secret && ["url", "dsn", "database", "db", "uri", "host"].iter().any(|word| key.contains(word)) {
            services::value_for(provided, &format!("{}_URL", key.replace('.', "_").to_ascii_uppercase()))
                .or_else(|| services::value_for(provided, "DATABASE_URL"))
                .unwrap_or_else(|| if key.contains("data") || key.contains("db") { "sqlite::memory:".to_string() } else { "http://127.0.0.1:9".to_string() })
        } else if secret {
            "5f3a9c1e7b2d4f6a8c0e2b4d6f8a1c3e5f7a9b1d3f5e7c9a2b4d6f8e0a1c3e5f".to_string()
        } else {
            "spector".to_string()
        };
        let quoted = value.starts_with('"') || value.starts_with('\'');
        let comma = if value.trim_end().ends_with(',') { "," } else { "" };
        out.push(if quoted { format!("{head}\"{concrete}\"{comma}") } else { format!("{head}{concrete}{comma}") });
    }
    let mut filled = out.join("\n");
    if content.ends_with('\n') {
        filled.push('\n');
    }
    filled
}

/// The directories a program that panicked on a read-only file system or a denied permission
/// wanted, when its message names none: the absolute paths written as string literals in the
/// lines before the panic's location (`panicked at src/config.rs:89:36`), where a program
/// keeps its default data or lock path.
fn writable_from_source(message: &str, root: &Path, launch: &Launch) -> Vec<String> {
    let lower = message.to_ascii_lowercase();
    if !["read-only file system", "readonlyfilesystem", "os error 30", "permission denied", "permissiondenied", "os error 13"]
        .iter()
        .any(|phrase| lower.contains(phrase))
    {
        return Vec::new();
    }
    let Some(location) = message.split("panicked at ").nth(1) else { return Vec::new() };
    let mut parts = location.split(':');
    let (Some(file), Some(line)) = (parts.next(), parts.next().and_then(|line| line.trim().parse::<usize>().ok())) else {
        return Vec::new();
    };
    let file = file.trim();
    if file.contains("..") || file.starts_with('/') {
        return Vec::new();
    }
    let candidates = [root.join(&launch.workspace_dir).join(file), root.join(&launch.package_dir).join(file), root.join(file)];
    let Some(text) = candidates.iter().find_map(|path| std::fs::read_to_string(path).ok()) else { return Vec::new() };
    let lines: Vec<&str> = text.lines().collect();
    let window = lines.get(line.saturating_sub(16)..line.min(lines.len())).map(|lines| lines.join("\n")).unwrap_or_default();
    // Every absolute path literal, as if the message had named it.
    let named: Vec<String> = window
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|literal| literal.starts_with('/') && literal.len() > 1)
        .map(|literal| format!("{literal}: Read-only file system"))
        .collect();
    writable_directories(&named.join("\n"))
}

/// The directory to start the program in, when its output says a file is missing and names a
/// relative path that exists somewhere above the package: the workspace root, the repository
/// root, or a directory in between. `None` when the output says nothing of the kind.
fn directory_of_missing_file(output: &str, root: &Path, launch: &Launch) -> Option<String> {
    let lower = output.to_ascii_lowercase();
    let missing = ["no such file", "os error 2", "not found", "could not read", "failed to read", "cannot open", "failed to open", "unable to open"];
    if !missing.iter().any(|phrase| lower.contains(phrase)) {
        return None;
    }
    let mut directories: Vec<String> = vec![launch.workspace_dir.clone()];
    let mut above = launch.package_dir.as_str();
    while let Some((parent, _)) = above.rsplit_once('/') {
        directories.push(parent.to_string());
        above = parent;
    }
    directories.push(String::new());
    directories.retain(|directory| *directory != launch.package_dir);
    directories.dedup();
    let relative = |token: &str| {
        let token = token.trim_start_matches("./");
        (!token.is_empty()
            && token.len() <= 200
            && !token.starts_with('/')
            && !token.contains("..")
            && !token.contains("://")
            && (token.contains('/') || token.contains('.'))
            && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/')))
        .then(|| token.to_string())
    };
    let separators = |character: char| character.is_whitespace() || matches!(character, '"' | '\'' | '`' | ':' | ',' | '(' | ')' | '[' | ']' | '=');
    for token in output.split(separators).filter_map(relative) {
        if root.join(&launch.package_dir).join(&token).exists() {
            continue;
        }
        if let Some(directory) = directories.iter().find(|directory| root.join(directory.as_str()).join(&token).is_file()) {
            return Some(directory.clone());
        }
    }
    None
}

/// Subcommands that start a server, most specific first.
const SERVING_SUBCOMMANDS: &[&str] =
    &["serve", "server", "run-server", "serve-http", "webserver", "web", "api", "http", "daemon", "start", "run", "up", "listen"];

/// The subcommand that serves, when the program's output is the usage text of a command line
/// that requires one: the names under `Commands:` (clap's help) or in `[subcommands: …]`
/// (clap's error). `None` when the output is anything else, or lists no serving subcommand.
fn serving_subcommand(output: &str) -> Option<String> {
    let mut listed: Vec<String> = Vec::new();
    let mut in_commands = false;
    for line in output.lines() {
        if let Some(rest) = line.split("[subcommands:").nth(1) {
            listed.extend(rest.trim_end_matches(']').split(',').map(|name| name.trim().trim_end_matches(']').to_string()));
            continue;
        }
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("commands:") || trimmed.eq_ignore_ascii_case("subcommands:") {
            in_commands = true;
            continue;
        }
        if in_commands {
            if trimmed.is_empty() || !line.starts_with(' ') {
                in_commands = false;
                continue;
            }
            if let Some(name) = trimmed.split_whitespace().next() {
                listed.push(name.trim_end_matches(',').to_string());
            }
        }
        // A usage line of the program's own (`usage:  mros up [--port N]`, `Usage: app <serve|migrate>`):
        // the words after the program's name, alternatives split.
        if let Some(rest) = usage_line(trimmed) {
            for word in rest.split_whitespace().skip(1) {
                if word.starts_with('-') || word.starts_with('[') {
                    continue;
                }
                let inner = word.trim_matches(|character| matches!(character, '<' | '>' | '(' | ')' | '{' | '}'));
                listed.extend(inner.split(['|', ',']).map(str::to_string));
            }
        }
    }
    let usable = |name: &&String| !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    let listed: Vec<&String> = listed.iter().filter(usable).collect();
    SERVING_SUBCOMMANDS.iter().find_map(|wanted| listed.iter().find(|name| name.as_str() == *wanted).map(|name| (*name).clone()))
}

/// What follows `usage:` on a line that starts with it, in any case.
fn usage_line(line: &str) -> Option<&str> {
    let lower = line.to_ascii_lowercase();
    lower.starts_with("usage:").then(|| line["usage:".len()..].trim())
}

/// The options a usage line offers for running headless on the sandbox's port: `--no-browser`
/// (and its kin) as they are, `--port 8080`, `--host 0.0.0.0`. Only what the line names.
fn usage_options(output: &str) -> Vec<String> {
    let mut options = Vec::new();
    for line in output.lines().filter_map(|line| usage_line(line.trim())) {
        for word in line.split_whitespace() {
            let option = word.trim_matches(|character| matches!(character, '[' | ']' | '(' | ')' | '|' | ','));
            let option = option.split('=').next().unwrap_or(option);
            let add: &[&str] = match option {
                "--no-browser" | "--headless" | "--no-open" | "--no-gui" => &[option],
                "--port" => &["--port", "8080"],
                "--host" => &["--host", "0.0.0.0"],
                _ => &[],
            };
            if !add.is_empty() && !options.iter().any(|known: &String| known == add[0]) {
                options.extend(add.iter().map(|word| word.to_string()));
            }
        }
    }
    options
}

struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a permissive cross-origin policy exposes when its proof showed no
/// `Access-Control-Allow-Credentials: true`: only what a request without the user's credentials
/// can read (a review held PadamSandhu/Smart-Contract's finding, whose description spoke of a
/// signed-in user's answers its evidence did not show).
const CORS_WITHOUT_CREDENTIALS: &str = "The cross-origin policy allows any origin: it echoes the request's `Origin` in `Access-Control-Allow-Origin`, without `Access-Control-Allow-Credentials`, so any web site a user visits can read what the application answers a request that carries none of the user's credentials (what a deployment on a private network serves, for one).";

/// A verified finding's description and severity as its proof bears them out: a cross-origin
/// policy that reflects any origin without credentials exposes no signed-in user's answers, so
/// it is said so, at low severity.
fn as_proven(mut candidate: Candidate, exploitation: &Exploitation) -> Candidate {
    let without_credentials = candidate.class == "cors-misconfiguration"
        && exploitation.is_verified()
        && exploitation.poc.as_ref().is_some_and(|poc| poc.evidence.contains("(without credentials)"));
    if without_credentials {
        if let Some(info) = classes::by_class(&candidate.class) {
            candidate.description = candidate.description.replacen(info.description, CORS_WITHOUT_CREDENTIALS, 1);
        }
        candidate.severity = crate::model::Severity::Low;
    }
    // A finding whose entry the source did not give names the request that proved it, as one
    // whose route it gave does (`Server-side request forgery in POST /openmrs/initialsetup:
    // …`); a path segment that carries the attack's value is the input's placeholder.
    let placed = candidate.title.split_once(": ").is_some_and(|(head, _)| head.contains(" in "));
    if let (false, true, Some(poc)) = (placed, exploitation.is_verified(), exploitation.poc.as_ref()) {
        if poc.method != "RAW" && poc.target.starts_with('/') {
            let name = candidate.input.as_ref().and_then(|plan| plan.names.first().cloned()).unwrap_or_else(|| "value".to_string());
            let path: Vec<String> = poc
                .target
                .split(['?', '#'])
                .next()
                .unwrap_or_default()
                .split('/')
                .map(|segment| {
                    let lower = segment.to_ascii_lowercase();
                    if ["spector", "%0a", "%0d", "..", "%2e%2e"].iter().any(|mark| lower.contains(mark)) { format!("{{{name}}}") } else { segment.to_string() }
                })
                .collect();
            if let Some((head, rest)) = candidate.title.split_once(": ") {
                candidate.title = format!("{head} in {} {}: {rest}", poc.method, util::clip(&path.join("/"), 60));
            }
        }
    }
    candidate
}

fn finding(root: &Path, candidate: Candidate, exploitation: Exploitation, fix: Option<Fix>) -> Finding {
    let candidate = as_proven(candidate, &exploitation);
    let resource = format!("{}:{}", candidate.sink.file, candidate.sink.line);
    let affected = excerpt(root, &candidate);
    let cvss_vector = exploitation.is_verified().then(|| classes::cvss_vector(&candidate.class, exploitation.privileges.as_deref())).flatten();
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
    let mut excerpt = format!("`{}`\n\n```{}\n", candidate.sink.file, fence_language(&candidate.sink.file));
    for number in first..=last {
        let marker = if number == sink { '>' } else { ' ' };
        excerpt.push_str(&format!("{marker}{number:>5} | {}\n", util::clip(lines[number - 1], 200)));
    }
    excerpt.push_str("```");
    Some(excerpt)
}

/// The code fence's language of a source file, by its extension (`java` for `TestInstallUtil.java`,
/// not the Rust every excerpt was once fenced as); none for a file of another kind.
fn fence_language(file: &str) -> &'static str {
    match crate::language::Language::of_file(file) {
        "Rust" => "rust",
        "Go" => "go",
        "Java" => "java",
        "Kotlin" => "kotlin",
        "JavaScript" => "javascript",
        "TypeScript" => "typescript",
        "Python" => "python",
        "Ruby" => "ruby",
        "C#" => "csharp",
        "PHP" => "php",
        "C" => "c",
        "C++" => "cpp",
        _ => "",
    }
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
    fn a_source_excerpt_is_fenced_in_its_own_language() {
        assert_eq!(fence_language("web/src/main/java/org/openmrs/web/filter/initialization/TestInstallUtil.java"), "java");
        assert_eq!(fence_language("lib/server/clocks.js"), "javascript");
        assert_eq!(fence_language("dcmnet/libsrc/dulfsm.cc"), "cpp");
        assert_eq!(fence_language("src/main.rs"), "rust");
        assert_eq!(fence_language("templates/page.vm"), "");
    }

    #[test]
    fn a_verified_finding_names_the_request_that_proved_it() {
        let mut candidate = crate::learned::tests_candidate();
        candidate.title = "Server-side request forgery: `remoteUrl` reaches `new URL(url).openConnection()`".into();
        let mut exploitation = Exploitation::not_reproduced(1);
        exploitation.outcome = "verified".into();
        exploitation.poc = Some(crate::model::Poc { method: "POST".into(), target: "/openmrs/initialsetup?page=remotedetails.vm".into(), ..Default::default() });
        assert_eq!(
            as_proven(candidate.clone(), &exploitation).title,
            "Server-side request forgery in POST /openmrs/initialsetup: `remoteUrl` reaches `new URL(url).openConnection()`"
        );
        // The value carried in the path is the input's placeholder, not the payload.
        candidate.title = "Log injection: `face` reaches `console.log`".into();
        candidate.input = Some(crate::model::InputPlan { location: crate::model::InputLocation::Path, names: vec!["face".into()], position: Some(0), siblings: Vec::new(), encoding: None, prefix: None });
        exploitation.poc = Some(crate::model::Poc { method: "GET".into(), target: "/clock/spector%0ASPECTOR-FORGED-ENTRY%20l1%20level%3DINFO".into(), ..Default::default() });
        assert_eq!(as_proven(candidate.clone(), &exploitation).title, "Log injection in GET /clock/{face}: `face` reaches `console.log`");
        // A title that names its entry already keeps it; an unverified one is as it was.
        candidate.title = "Log injection in `clock`: `face` reaches `console.log`".into();
        assert_eq!(as_proven(candidate.clone(), &exploitation).title, candidate.title);
        let unverified = Exploitation::not_reproduced(1);
        candidate.title = "Log injection: `face` reaches `console.log`".into();
        assert_eq!(as_proven(candidate.clone(), &unverified).title, candidate.title);
    }

    #[test]
    fn a_cors_policy_proven_without_credentials_says_so_at_low_severity() {
        let info = classes::by_class("cors-misconfiguration").unwrap();
        let mut candidate = crate::learned::tests_candidate();
        candidate.class = "cors-misconfiguration".into();
        candidate.severity = crate::model::Severity::Medium;
        candidate.description = format!("{}\n\nCodeQL: CORS Origin allows broad access.", info.description);
        let mut exploitation = Exploitation::not_reproduced(1);
        exploitation.outcome = "verified".into();
        exploitation.poc = Some(crate::model::Poc { evidence: "A request from the origin `https://x.example` was answered `Access-Control-Allow-Origin: https://x.example` (without credentials).".into(), ..Default::default() });
        let proven = as_proven(candidate.clone(), &exploitation);
        assert_eq!(proven.severity, crate::model::Severity::Low);
        assert!(proven.description.starts_with(CORS_WITHOUT_CREDENTIALS) && proven.description.ends_with("CodeQL: CORS Origin allows broad access."), "{}", proven.description);
        exploitation.poc.as_mut().unwrap().evidence = "answered with `Access-Control-Allow-Credentials: true`: any site can read the answers as the signed-in user".into();
        assert_eq!(as_proven(candidate, &exploitation).severity, crate::model::Severity::Medium, "with credentials, as reported");
    }

    #[test]
    fn a_verification_made_with_a_session_names_what_opened_it_whichever_retry_verified() {
        // pygoat: the superuser's session was opened after a 302 to the login, its retry did not
        // verify, and a model's request shape then did, with the session still in effect.
        let mut exploitation = Exploitation::not_reproduced(14);
        exploitation.outcome = "verified".to_string();
        exploitation.how = Some(
            "an injected command wrote a per-run computed value to a canary file, and the planned sink ran during that request; the request's shape (route, input, other fields) was suggested by a model after the built-in shapes did not reach the sink"
                .to_string(),
        );
        let mut enabled_by = vec!["model-hint".to_string(), "hint:method".to_string()];
        let mut tried_by = vec!["convention-route".to_string(), "django-superuser".to_string(), "model-hint".to_string()];
        let plan = crate::signin::Plan {
            login: crate::signin::Step { method: "POST".into(), path: "/admin/login/".into(), ..Default::default() },
            accounts: vec![crate::signin::Known {
                username: None,
                password: crate::signin::Secret::Run,
                by_email: false,
                operator: "django-superuser".into(),
                provision: Some(crate::signin::Provision { dir: String::new(), required: Vec::new() }),
                admin: true,
            }],
            ..Default::default()
        };
        credit_session(&mut exploitation, &mut enabled_by, &mut tried_by, "django-superuser", Some("known"), Some(&plan));
        assert_eq!(enabled_by, vec!["model-hint", "hint:method", "django-superuser"]);
        assert_eq!(tried_by.iter().filter(|step| *step == "django-superuser").count(), 1);
        let how = exploitation.how.clone().unwrap();
        assert!(how.ends_with("; the requests carried the session of a superuser the verifier created with the program's `manage.py createsuperuser` (manage.py createsuperuser, POST /admin/login/)"), "{how}");
        // Credited once, however many paths pass by.
        credit_session(&mut exploitation, &mut enabled_by, &mut tried_by, "django-superuser", Some("known"), Some(&plan));
        assert_eq!(exploitation.how.as_deref(), Some(how.as_str()));
        assert_eq!(enabled_by.len(), 3);
        // A token, with no sign-in plan: what carried it.
        let mut token = Exploitation::not_reproduced(3);
        token.how = Some("the marker service received the per-run token from the application".to_string());
        let (mut enabled, mut tried) = (Vec::new(), vec!["seeded-token".to_string()]);
        credit_session(&mut token, &mut enabled, &mut tried, "seeded-token", None, None);
        assert_eq!((enabled.as_slice(), tried.len()), (["seeded-token".to_string()].as_slice(), 1));
        assert!(token.how.unwrap().ends_with("the requests carried the access token the verifier gave the program in its own token settings"));
        // An account of the program's own routes is named by its kind.
        assert!(crate::signin::session_how("sign-in", Some("seeded"), None).contains("from the settings the verifier seeded"));
        assert!(crate::signin::session_how("sign-in", Some("registered"), None).contains("registered and signed in"));
    }

    #[test]
    fn a_route_that_asks_to_sign_in_is_attacked_with_the_session_and_one_that_serves_anonymous_requests_without_it() {
        use crate::sandbox::fake::Fake;
        // pygoat's labs: `login_required` redirects an anonymous request to the login.
        let program: crate::sandbox::fake::Handler = Box::new(|spec, _| {
            let signed = spec.headers.iter().any(|(key, value)| key.eq_ignore_ascii_case("cookie") && value.contains("sessionid="));
            match (spec.method.as_str(), spec.path.split('?').next().unwrap_or_default()) {
                ("GET", "/login/") => (Fake::answer(200, "<form method=\"post\"></form>"), false),
                ("POST", "/login/") => {
                    let mut response = Fake::answer(302, "");
                    response.headers = vec![("Set-Cookie".into(), "sessionid=s3ss10n; Path=/".into()), ("Location".into(), "/".into())];
                    (response, false)
                }
                ("POST", "/public/read") => (Fake::answer(200, "no such file"), false),
                _ if signed => (Fake::answer(200, "no such file"), false),
                (_, path) => {
                    let mut response = Fake::answer(302, "");
                    response.headers = vec![("Location".into(), format!("/login/?next={path}"))];
                    (response, false)
                }
            }
        });
        let field = |name: &str| crate::routes::Field { name: name.into(), ty: "String".into(), optional: false };
        let plan = crate::signin::Plan {
            login: crate::signin::Step { method: "POST".into(), path: "/login/".into(), fields: vec![field("username"), field("password")], ..Default::default() },
            accounts: vec![crate::signin::Known {
                username: Some("spectorab12".into()),
                password: crate::signin::Secret::Given("Tz0123!Qa#9w".into()),
                by_email: false,
                operator: "django-superuser".into(),
                provision: None,
                admin: true,
            }],
            ..Default::default()
        };
        let mut lab = crate::learned::tests_candidate();
        lab.entry.route = Some("/labs/read".into());
        let mut sandbox = Fake::new(&lab.fingerprint, program);
        let progress = Progress::new(false, false, None);
        let mut session = Session::new(&mut sandbox, &lab, &progress, "original");
        assert_eq!(sign_in_first(&mut session, &plan).as_deref(), Some("django-superuser"));
        assert!(session.auth.iter().any(|(_, value)| value.contains("sessionid=s3ss10n")));
        assert_eq!(session.tried, 1, "one anonymous request, not every payload");
        drop(session);
        let posts = |sandbox: &Fake, path: &str| sandbox.sent.iter().filter(|spec| spec.method == "POST" && spec.path.starts_with(path)).count();
        assert_eq!(posts(&sandbox, "/labs/read"), 1);
        // A route that serves anonymous requests is attacked without a session first.
        let mut public = crate::learned::tests_candidate();
        public.entry.route = Some("/public/read".into());
        let mut session = Session::new(&mut sandbox, &public, &progress, "original");
        assert_eq!(sign_in_first(&mut session, &plan), None);
        assert!(session.auth.is_empty() && session.signed_by.is_none());
        drop(session);
        assert_eq!(posts(&sandbox, "/login/"), 1, "no sign-in for it");
    }

    #[test]
    fn a_route_refused_to_a_signed_in_account_verifies_once_the_account_holds_the_role_it_wants() {
        use crate::sandbox::fake::Fake;
        use crate::sandbox::services::Service;
        use std::{cell::RefCell, rc::Rc};
        // RESTaurant: roles are the PostgreSQL enum `userrole` (Chef, Employee, Customer) and a
        // registered account is a `Customer`. This route serves `Employee`s alone: `Chef`, tried
        // first, is refused as well.
        let role = Rc::new(RefCell::new("Customer".to_string()));
        let given: Rc<RefCell<Vec<String>>> = Rc::default();
        let held = role.clone();
        let program: crate::sandbox::fake::Handler = Box::new(move |spec, app| {
            let signed = spec.headers.iter().any(|(key, value)| key.eq_ignore_ascii_case("cookie") && value.contains("sessionid="));
            match (spec.method.as_str(), spec.path.split('?').next().unwrap_or_default()) {
                ("GET", "/login/") => (Fake::answer(200, "<form method=\"post\"></form>"), false),
                ("POST", "/login/") => {
                    let mut response = Fake::answer(302, "");
                    response.headers = vec![("Set-Cookie".into(), "sessionid=s3ss10n; Path=/".into()), ("Location".into(), "/".into())];
                    (response, false)
                }
                ("POST", "/x") if signed && *held.borrow() == "Employee" => {
                    let body: serde_json::Value = serde_json::from_str(spec.body.as_deref().unwrap_or("{}")).unwrap_or_default();
                    match std::fs::read_to_string(app.join(body["path"].as_str().unwrap_or_default())) {
                        Ok(content) => (Fake::answer(200, content), true),
                        Err(_) => (Fake::answer(404, "no such file"), true),
                    }
                }
                _ if signed => (Fake::answer(403, "{\"detail\":\"Only Employee can access this\"}"), false),
                _ => (Fake::answer(401, ""), false),
            }
        });
        let schema = "C\tpublic\tusers\tid\tINTEGER\tint4\tNO\t1\tnextval('users_id_seq'::regclass)\t1\n\
            C\tpublic\tusers\tusername\tCHARACTER VARYING\tvarchar\tNO\t0\t\t0\n\
            C\tpublic\tusers\trole\tUSER-DEFINED\tuserrole\tNO\t0\t\t0\n\
            E\tpublic\tuserrole\tChef\nE\tpublic\tuserrole\tEmployee\nE\tpublic\tuserrole\tCustomer\n";
        let (state, record) = (role.clone(), given.clone());
        let psql: crate::sandbox::fake::ServiceHandler = Box::new(move |service, command, input| {
            assert_eq!((service, command.get(2).copied()), (Service::Postgres, Some("psql")));
            let sql = input.unwrap_or_default();
            if sql.contains("information_schema.columns") {
                return Ok(schema.to_string());
            }
            // The newest account's role (the one the verifier registered).
            if sql.starts_with("SELECT \"role\"::text FROM \"public\".\"users\" ORDER BY \"id\" DESC LIMIT 1") {
                return Ok(format!("{}\n", state.borrow()));
            }
            let (_, rest) = sql.split_once("SET \"role\" = CAST('").ok_or("not a promotion")?;
            let label = rest.split('\'').next().unwrap_or_default().to_string();
            record.borrow_mut().push(label.clone());
            *state.borrow_mut() = label;
            Ok(String::new())
        });
        let lab = crate::learned::tests_candidate();
        let mut sandbox = Fake::new(&lab.fingerprint, program);
        sandbox.provided = vec![Service::Postgres];
        sandbox.service = Some(psql);
        let field = |name: &str| crate::routes::Field { name: name.into(), ty: "String".into(), optional: false };
        let plan = crate::signin::Plan {
            login: crate::signin::Step { method: "POST".into(), path: "/login/".into(), fields: vec![field("username"), field("password")], ..Default::default() },
            accounts: vec![crate::signin::Known {
                username: Some("spectorab12".into()),
                password: crate::signin::Secret::Given("Tz0123!Qa#9w".into()),
                by_email: false,
                operator: "sign-in".into(),
                provision: None,
                admin: false,
            }],
            ..Default::default()
        };
        let progress = Progress::new(false, false, None);
        let mut session = Session::new(&mut sandbox, &lab, &progress, "original");
        session.sign_in(&plan).unwrap();
        let (refused, _) = exploit::verify(&mut session);
        assert!(!refused.is_verified() && session.answered_with(&[403]), "{refused:?}");
        let (verified, hit) = promoted_retry(&mut session).unwrap();
        assert!(verified.is_verified() && hit.is_some(), "{verified:?}");
        assert_eq!(*given.borrow(), ["Chef", "Employee"], "the other end of the declaration first, then the next label");
        let how = verified.how.clone().unwrap_or_default();
        assert!(how.contains("; the account was promoted in the program's PostgreSQL database to role `Employee` first, as an operator would ("), "{how}");
        assert_eq!(verified.privileges.as_deref(), Some("high"));
        assert_eq!(session.promoted.as_ref().and_then(|promotion| promotion.role.as_deref()), Some("Employee"), "done again after a start");
        drop(session);
        // Without a database service, nothing to promote: why, and no retry.
        let mut bare = Fake::new(&lab.fingerprint, Box::new(|_, _| (Fake::answer(403, ""), false)));
        let mut session = Session::new(&mut bare, &lab, &progress, "original");
        let reason = promoted_retry(&mut session).unwrap_err();
        assert!(reason.contains("no PostgreSQL or MySQL service"), "{reason}");
        assert_eq!(session.tried, 0);
    }

    #[test]
    fn one_input_of_one_route_reaching_several_sinks_is_one_group() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let root = base.join("apps/axum-vulnapp");
        let log = crate::sarif::parse(&std::fs::read_to_string(base.join("sarif/axum-vulnapp.sarif")).unwrap()).unwrap();
        let mut candidates = crate::candidates::build(&root, &log, &crate::routes::Project::load(&root)).candidates;
        let first = candidates.iter().position(|candidate| candidate.class == "ssrf" && candidate.undrivable.is_none()).unwrap();
        // The next call of the same request chain, a few lines further.
        let mut next = candidates[first].clone();
        next.sink.line += 4;
        next.fingerprint = format!("{}-next", next.fingerprint);
        candidates.push(next);
        let next = candidates.len() - 1;
        let file = CandidateFile { tool: Tool::current(), git: None, complete: true, notes: Vec::new(), candidates };
        let drivable: Vec<usize> = (0..file.candidates.len()).filter(|index| file.candidates[*index].undrivable.is_none()).collect();
        let groups = groups_of(&file, &drivable);
        // Both are kept to be tried, the second only if the first does not verify.
        assert_eq!(groups.get(&first), Some(&first));
        assert_eq!(groups.get(&next), Some(&first));
        let others: Vec<&usize> = groups.iter().filter(|(index, group)| **index != next && **group == first && **index != first).map(|(index, _)| index).collect();
        assert!(others.is_empty(), "{others:?}");
    }


    #[test]
    fn a_learned_plan_that_fails_falls_through_to_the_plan_the_program_had_without_it() {
        use crate::language::Language;
        let root = util::temp_dir("rustspector-learned-plan").unwrap();
        std::fs::write(root.join("package.json"), "{\"scripts\": {\"start\": \"node server.js\"}}").unwrap();
        let files = vec!["server.js".to_string()];
        let convention = crate::conventions::plan(&root, Language::JavaScript, &files).unwrap();
        let mut learned = crate::build_agent::parse("{\"stack\": \"node\", \"fetch\": [\"npm install\"], \"start\": \"node old/server.js\"}").unwrap();
        learned.learned = true;
        // Its convention, which needs no model.
        let next = next_plan(&root, Language::JavaScript, &learned, "Cannot find module", &files, &[], None).unwrap();
        assert!(next.by_convention && !next.learned);
        assert_eq!(next.start, "npm start");
        // A learned plan that was the convention leaves the model to plan; without one, nothing.
        let mut learned_convention = convention.clone();
        learned_convention.by_convention = false;
        learned_convention.learned = true;
        assert!(next_plan(&root, Language::JavaScript, &learned_convention, "", &files, &[], None).is_none());
        // Without a model, a convention or a model's plan is not planned again.
        assert!(next_plan(&root, Language::JavaScript, &convention, "", &files, &[], None).is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_member_that_reads_files_of_its_workspace_is_started_there() {
        let root = util::temp_dir("rustspector-workdir").unwrap();
        std::fs::create_dir_all(root.join("lab/config")).unwrap();
        std::fs::create_dir_all(root.join("lab/apps/api/src")).unwrap();
        std::fs::write(root.join("lab/config/app.toml"), "x = 1\n").unwrap();
        let launch = Launch {
            package: "api".to_string(),
            bin: "api".to_string(),
            package_dir: "lab/apps/api".to_string(),
            workspace_dir: "lab".to_string(),
            dependency_digest: String::new(),
            has_lockfile: false,
            plan: None,
        };
        let said = "Error: failed to read configuration config/app.toml: No such file or directory (os error 2)";
        assert_eq!(directory_of_missing_file(said, &root, &launch).as_deref(), Some("lab"));
        assert_eq!(directory_of_missing_file("Error: failed to read configuration other/x.toml: No such file or directory", &root, &launch), None);
        assert_eq!(directory_of_missing_file("listening on 0.0.0.0:3000 config/app.toml", &root, &launch), None, "only a complaint about a missing file moves the program");
        assert_eq!(directory_of_missing_file("No such file or directory: ../../etc/passwd /etc/hosts", &root, &launch), None);
        std::fs::create_dir_all(root.join("lab/apps/api/config")).unwrap();
        std::fs::write(root.join("lab/apps/api/config/app.toml"), "x = 1\n").unwrap();
        assert_eq!(directory_of_missing_file(said, &root, &launch), None, "a file the package has is not why it failed");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_program_that_serves_through_a_subcommand_is_started_with_it() {
        let help = "Cooklang recipe server\n\nUsage: original [OPTIONS] <COMMAND>\n\nCommands:\n  validate  Parse and check files\n  serve     Run the HTTP server\n  list      Print all\n  help      Print this message\n\nOptions:\n      --recipes-dir <RECIPES_DIR>  D\n";
        assert_eq!(serving_subcommand(help).as_deref(), Some("serve"));
        let error = "error: 'original' requires a subcommand but one was not provided\n  [subcommands: deploy, build, start, run, logs, help]\n\nUsage: original [OPTIONS] <COMMAND>\n";
        assert_eq!(serving_subcommand(error).as_deref(), Some("start"), "the most specific name wins, not the first listed");
        assert_eq!(serving_subcommand("Commands:\n  migrate  Apply migrations\n  export   Write a dump\n"), None);
        assert_eq!(serving_subcommand("thread 'main' panicked: could not connect to the database"), None);
        assert_eq!(serving_subcommand("Commands:\n  serve;rm  x\n"), None, "only a plain name is ever passed");
        let usage = "mros 0.4\nusage:  mros up [--port N] [--no-browser]\n        mros status\n";
        assert_eq!(serving_subcommand(usage).as_deref(), Some("up"));
        assert_eq!(usage_options(usage), vec!["--port", "8080", "--no-browser"]);
        assert_eq!(serving_subcommand("Usage: app <migrate|serve> [OPTIONS]").as_deref(), Some("serve"));
        assert_eq!(serving_subcommand("usage: kit-probe <kit executable> <workspace folder>"), None);
    }

    #[test]
    fn a_probed_path_is_not_an_observable_effect() {
        let mut candidate: Candidate = serde_json::from_value(serde_json::json!({
            "class": "path-traversal", "cwe": "CWE-22", "severity": "high", "confidence": "proven-flow",
            "analyzer": {"name": "codeql", "rule": "rust/path-injection"}, "file": "src/main.rs",
            "source": {"kind": "http", "expr": "p", "file": "src/main.rs", "line": 1, "col": 1},
            "sink": {"file": "src/main.rs", "api": "std::fs::read_to_string", "line": 2, "col": 1},
            "entry": {"kind": "http", "method": "GET", "route": "/f"}, "auth": "none-detected", "fingerprint": "rss1-x",
            "title": "t", "description": "d", "remediation": "r"
        }))
        .unwrap();
        assert!(observable(&candidate));
        candidate.sink.api = "<std::path::Path>::is_file".to_string();
        assert!(!observable(&candidate));
        candidate.sink.api = "std::fs::metadata".to_string();
        assert!(!observable(&candidate));
        candidate.class = "command-injection".to_string();
        assert!(observable(&candidate));
    }

    #[test]
    fn required_options_get_values_of_their_shape() {
        let message = "error: the following required arguments were not provided:\n  --database-url <DATABASE_URL>\n  --public-url <PUBLIC_URL>\n\nUsage: original --database-url <DATABASE_URL> --public-url <PUBLIC_URL>\n\nFor more information, try '--help'.";
        assert_eq!(
            required_options(message, &[]),
            vec!["--database-url", "sqlite::memory:", "--public-url", "http://127.0.0.1:8080"]
        );
        assert!(required_options("error: the following required arguments were not provided:\n  <INPUT>\n", &[]).is_empty());
        assert!(required_options("Address already in use", &[]).is_empty());
    }

    #[test]
    fn a_setting_gets_the_shape_its_validator_asks_for() {
        let message = "warning: APP_REVIEWER_URL must be an http:// URL on an internal network; review disabled\nError: APP_SECRET_KEY\n\nCaused by:\n    0: the key must be 64 hex characters\n    1: Odd number of digits";
        let (key, value) = start_remedy(message, 0, &[]).unwrap();
        assert_eq!(key, "APP_SECRET_KEY");
        assert_eq!(value.len(), 64);
        assert!(value.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(shaped_value("SESSION_KEY must be 32 bytes, hex encoded").unwrap().len(), 64);
        assert_eq!(shaped_value("JWT_SECRET must be at least 48 characters").unwrap().len(), 48);
        assert!(shaped_value("KEY must be base64").unwrap().ends_with('='));
        assert_eq!(util::base64_encode(b"Man"), "TWFu");
        assert_eq!(util::base64_encode(b"Ma"), "TWE=");
        assert_eq!(util::base64_encode(b"M"), "TQ==");
        assert_eq!(shaped_value("FEATURE must be true or false").as_deref(), Some("true"));
        assert!(shaped_value("something else").is_none());
    }

    #[test]
    fn a_missing_configuration_comes_from_the_repository_example() {
        let root = util::temp_dir("rustspector-config").unwrap();
        std::fs::create_dir_all(root.join("server")).unwrap();
        std::fs::write(root.join("server/config.example.toml"), "port = 8080\n").unwrap();
        let launch = Launch {
            package: "app".into(),
            bin: "app".into(),
            package_dir: "server".into(),
            workspace_dir: String::new(),
            dependency_digest: String::new(),
            has_lockfile: false,
            plan: None,
        };
        let message = "Error: tidak bisa membaca config.toml\n\nCaused by:\n    No such file or directory (os error 2)";
        assert_eq!(
            config_from_example(message, &root, &launch, &[]),
            Some(("server/config.toml".to_string(), "server/config.example.toml".to_string(), "port = 8080\n".to_string()))
        );
        assert_eq!(config_from_example("could not read settings.yaml", &root, &launch, &[]), None);
        // A panic on a missing file whose name is a setting's default: the example beside the program.
        let other = util::temp_dir("rustspector-config-default").unwrap();
        std::fs::create_dir_all(other.join("server")).unwrap();
        std::fs::write(other.join("server/Config.example.toml"), "listen = \"0.0.0.0:6665\"\n").unwrap();
        let panic = "thread 'main' panicked at src/state/config.rs:96:285:\ncalled `Result::unwrap()` on an `Err` value: Os { code: 2, kind: NotFound, message: \"No such file or directory\" }";
        assert_eq!(
            config_from_example(panic, &other, &launch, &[]),
            Some(("server/Config.toml".to_string(), "server/Config.example.toml".to_string(), "listen = \"0.0.0.0:6665\"\n".to_string()))
        );
        let _ = std::fs::remove_dir_all(&other);
        assert_eq!(example_target("app.yaml.sample").as_deref(), Some("app.yaml"));
        assert_eq!(example_target(".env.example"), None);
        assert_eq!(example_target("README.example.md"), None);
        let example = "[database]\nurl = \"${DATABASE_URL}\"\n# jwt_secret = \"x\"\n[auth]\njwt_secret = \"change-me-please\"\nname = \"site\"\napi_key: <your key>\n";
        let filled = fill_placeholders(example, &[]);
        assert!(filled.contains("url = \"sqlite::memory:\""), "{filled}");
        assert!(filled.contains("jwt_secret = \"5f3a9c1e"), "{filled}");
        assert!(filled.contains("# jwt_secret = \"x\""), "comments stay");
        assert!(filled.contains("name = \"site\""), "real values stay");
        assert!(filled.contains("api_key: 5f3a9c1e"), "{filled}");
        assert!(fill_placeholders("[database]\npassword = \"changeme\"\n", &[]).contains("password = \"5f3a9c1e"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_panic_without_a_path_is_read_at_its_location() {
        let root = util::temp_dir("rustspector-writable").unwrap();
        std::fs::create_dir_all(root.join("backend/src")).unwrap();
        std::fs::write(
            root.join("backend/src/config.rs"),
            "fn db() {\n    let (legacy, new) = (\"/urls.sqlite\", \"/data/urls.sqlite\");\n    if let Some(parent) = Path::new(new).parent() {\n        fs::create_dir_all(parent).expect(\"Unable to create database directory!\");\n    }\n}\n",
        )
        .unwrap();
        let launch = Launch {
            package: "app".into(),
            bin: "app".into(),
            package_dir: "backend".into(),
            workspace_dir: String::new(),
            dependency_digest: String::new(),
            has_lockfile: false,
            plan: None,
        };
        let message = "thread 'main' (9) panicked at backend/src/config.rs:4:36:\nUnable to create database directory!: Os { code: 30, kind: ReadOnlyFilesystem, message: \"Read-only file system\" }";
        assert_eq!(writable_from_source(message, &root, &launch), vec!["/data"]);
        assert!(writable_from_source("panicked at backend/src/config.rs:4:1: index out of bounds", &root, &launch).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn directories_a_program_could_not_write_are_given() {
        // The operation and its cause on different lines (an error chain).
        let chained = "Error: creating /var/lib/tugport and /etc/tugport\n\nCaused by:\n    Read-only file system (os error 30)";
        assert_eq!(writable_directories(chained), vec!["/var/lib/tugport", "/etc/tugport"]);
        // A file: its directory.
        let lock = "aifw-api: singleton lock unavailable: could not open lockfile /var/run/aifw-api.lock: Read-only file system (os error 30)";
        assert_eq!(writable_directories(lock), vec!["/var/run"]);
        // A colored logger's escape sequences are removed first: they cut the path.
        let colored = "Error: Read-only file system (os error 30)\n\u{1b}[3mpath\u{1b}[0m\u{1b}[2m=\u{1b}[0m/etc/hyperion/web.toml";
        assert_eq!(writable_directories(&util::strip_ansi(colored)), vec!["/etc/hyperion"]);
        // Any language: only the path and the cause matter.
        assert_eq!(writable_directories("Error: não consegui criar /data\n\nCaused by:\n    Read-only file system (os error 30)"), vec!["/data"]);
        // System and sandbox directories, and the program's own, are never replaced.
        assert!(writable_directories("open /etc/app.conf: Permission denied (os error 13)").is_empty());
        assert!(writable_directories("cannot create the data folder /spector-bin/data\nCaused by:\n    Read-only file system (os error 30)").is_empty());
        assert!(writable_directories("mkdir /app/data: Read-only file system").is_empty());
        assert!(writable_directories("open /var/../etc/x: Read-only file system").is_empty());
        // A path far from the refusal is not a directory the program wanted.
        assert!(writable_directories("serving /static from /srv/www\n\n\n\nfailed: Read-only file system").is_empty());
        assert!(writable_directories("Error: /data/db is not a directory").is_empty());
    }

    #[test]
    fn a_database_images_initialization_scripts_are_found_in_its_order() {
        let root = crate::util::temp_dir("initdb").unwrap();
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        // OpenELIS: its database image copies the directory, then two of its files again.
        write("db/Dockerfile", "FROM postgres:14\nCOPY ./db/dbInit /docker-entrypoint-initdb.d\nCOPY ./db/dbInit/siteInfo.sql /docker-entrypoint-initdb.d/siteInfo.sql\n");
        write("db/dbInit/OpenELIS-Global.sql", "CREATE SCHEMA clinlims;");
        write("db/dbInit/siteInfo.sql", "INSERT INTO clinlims.site_information VALUES (1);");
        write("db/dbInit/init.sh", "psql -f permissions.psql");
        // A compose file's mount, beside it.
        write("deploy/docker-compose.yml", "services:\n  db:\n    image: postgres\n    volumes:\n      - ./sql/00-roles.sql:/docker-entrypoint-initdb.d/00-roles.sql:ro\n      - ../etc:/docker-entrypoint-initdb.d\n");
        write("deploy/sql/00-roles.sql", "CREATE ROLE app;");
        assert_eq!(initdb_scripts(&root), vec!["deploy/sql/00-roles.sql", "db/dbInit/OpenELIS-Global.sql", "db/dbInit/siteInfo.sql"]);
        assert!(database_object_missing("Caused by: org.postgresql.util.PSQLException: ERROR: schema \"clinlims\" does not exist"));
        assert!(database_object_missing("ERROR 1146 (42S02): Table 'app.users' doesn't exist"));
        assert!(!database_object_missing("file \"config.yml\" does not exist"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_plan_that_builds_a_module_from_the_root_is_the_modules() {
        let root = crate::util::temp_dir("module-plan").unwrap();
        for manifest in ["pom.xml", "dcm4che-tool/pom.xml", "dcm4che-tool/dcm4che-tool-syslogd/pom.xml", "dcm4che-tool/dcm4che-tool-syslogd-extra/pom.xml"] {
            let path = root.join(manifest);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "<project/>").unwrap();
        }
        let plan = |start: &str| crate::build_agent::parse(&serde_json::json!({"stack": "java-maven", "fetch": ["mvn -B -q -pl dcm4che-tool/dcm4che-tool-syslogd -am install"], "start": start, "workdir": "."}).to_string()).unwrap();
        let java = crate::language::Language::Java;
        assert!(plan_is_programs(&root, java, "dcm4che-tool/dcm4che-tool-syslogd", &plan("java -cp dcm4che-tool/dcm4che-tool-syslogd/target/classes Main")));
        assert!(!plan_is_programs(&root, java, "dcm4che-tool/dcm4che-tool-syslogd-extra", &plan("java Main")), "another module whose name starts alike");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn remedies_only_a_named_missing_variable() {
        let (key, value) = start_remedy("thread 'main' panicked: JWT_SECRET must be set: NotPresent", 0, &[]).unwrap();
        assert_eq!(key, "JWT_SECRET");
        assert!(value.starts_with("codeql-placeholder"));
        let (key, value) = start_remedy("environment variable not found: DATABASE_URL", 0, &[]).unwrap();
        assert_eq!((key.as_str(), value.as_str()), ("DATABASE_URL", "sqlite::memory:"));
        assert!(start_remedy("Address already in use (os error 98)", 0, &[]).is_none());
        let (key, value) = start_remedy("Error: DASHBOARD_URL not set", 0, &[]).unwrap();
        assert_eq!((key.as_str(), value.as_str()), ("DASHBOARD_URL", "http://127.0.0.1:9"));
        assert_eq!(acceptable_writable("/data/workspace/").as_deref(), Some("/data/workspace"));
        assert_eq!(acceptable_writable("/etc"), None);
        assert_eq!(acceptable_writable("/tmp/x"), None, "the sandbox's own");
        assert_eq!(acceptable_writable("/data/../etc"), None);
        assert!(start_remedy("API_KEY must be set", MAX_START_REMEDIES, &[]).is_none());
        assert!(start_remedy("the configuration is missing", 0, &[]).is_none());
        let (key, _) = start_remedy("ogit: config error: OSTORE_TOKEN is required (a scoped rw token)", 0, &[]).unwrap();
        assert_eq!(key, "OSTORE_TOKEN");
        assert!(start_remedy("error: the following required arguments were not provided:\n  --config <CONFIG>", 0, &[]).is_none());
        let with_database = [services::Service::Postgres];
        let (_, value) = start_remedy("environment variable not found: DATABASE_URL", 0, &with_database).unwrap();
        assert!(value.starts_with("postgres://"), "a provided database answers the variable: {value}");
    }

    #[test]
    fn the_remedies_of_an_earlier_run_are_in_effect_before_the_first_start() {
        use crate::sandbox::fake::Fake;
        let root = util::temp_dir("rustspector-learned-start").unwrap();
        std::fs::create_dir_all(root.join("server")).unwrap();
        std::fs::write(root.join("server/config.example.toml"), "[database]\nurl = \"${DATABASE_URL}\"\n").unwrap();
        let remedies = crate::learned::StartRemedies {
            args: vec!["serve".into(), "--api-token".into(), "made-up".into()],
            env: [("DATABASE_URL", "sqlite::memory:"), ("APP_API_KEY", "made-up"), ("MODE", "dev")].into_iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(),
            workdir: Some("server".into()),
            files: vec![
                crate::learned::ConfigFile { path: "server/config.toml".into(), example: "server/config.example.toml".into() },
                crate::learned::ConfigFile { path: "gone.toml".into(), example: "gone.example.toml".into() },
            ],
            writable: vec!["/data".into(), "/etc".into()],
        };
        let mut sandbox = Fake::new("rss1-x", Box::new(|_, _| (Fake::answer(200, ""), false)));
        sandbox.set_env("MODE", "prod");
        let mut granted = Vec::new();
        let applied = apply_start_remedies(&mut sandbox, &remedies, &root, &[services::Service::Postgres], &["app"], &mut granted);
        let setting = |name: &str| sandbox.env.iter().find(|(known, _)| known == name).map(|(_, value)| value.clone());
        assert!(setting("DATABASE_URL").is_some_and(|value| value.starts_with("postgres://")), "the sidecar of this run answers for its database");
        assert_eq!(setting("MODE").as_deref(), Some("dev"));
        // The program's own token, by setting and by option, is the one the verifier presents.
        assert_eq!(setting("APP_API_KEY").as_deref(), Some(crate::signin::SEED_TOKEN));
        assert_eq!(sandbox.args, vec!["serve", "--api-token", crate::signin::SEED_TOKEN]);
        let tokens: Vec<&str> = applied.tokens.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(tokens, vec!["APP_API_KEY", "--api-token"]);
        assert_eq!(sandbox.workdir.as_deref(), Some("server"));
        assert_eq!(sandbox.sources.len(), 1, "an example that is gone is left out");
        assert_eq!(sandbox.sources[0].0, "server/config.toml");
        assert!(sandbox.sources[0].1.contains("postgres://"), "the example is filled again for this run: {}", sandbox.sources[0].1);
        assert_eq!((sandbox.writable.clone(), granted.clone()), (vec!["/data".to_string()], vec!["/data".to_string()]), "never a system directory");
        // What they replaced, to be put back if they do not start the program.
        assert!(applied.replaced.contains(&("MODE".to_string(), Some("prod".to_string()))));
        assert!(applied.replaced.contains(&("DATABASE_URL".to_string(), None)));
        assert_eq!(applied.remedies.files.len(), 1);
        assert_eq!(applied.remedies.workdir.as_deref(), Some("server"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_request_that_verified_is_kept_with_the_line_that_declared_its_route() {
        let root = util::temp_dir("rustspector-learned-request").unwrap();
        std::fs::write(root.join("app.py"), "@app.post('/api/fetch')\ndef fetch():\n    url = request.json['url']\n    return requests.get(url).text\n").unwrap();
        let mut verified = crate::learned::tests_candidate();
        verified.class = "ssrf".into();
        verified.source.file = "app.py".into();
        verified.source.line = 3;
        verified.sink.file = "app.py".into();
        verified.sink.line = 4;
        verified.entry.route = Some("/api/fetch".into());
        verified.input.as_mut().unwrap().names = vec!["url".into()];
        let language = crate::language::Language::Python;
        let by_model = learned_request(&root, &verified, &[], "model-hint", true, language).unwrap();
        assert_eq!((by_model.file.as_str(), by_model.lines.clone(), by_model.input.as_str(), by_model.via.as_str()), ("app.py", vec![3, 4], "url", "model-hint"));
        assert_eq!(by_model.shape.route.as_deref(), Some("/api/fetch"));
        assert_eq!(by_model.declared.as_ref().map(|line| (line.line, line.pattern.as_str())), Some((1, "@app.post('…')")));
        // The convention found the route: nothing to learn about the conventions.
        assert!(learned_request(&root, &verified, &[], "convention-route", false, language).unwrap().declared.is_none());
        assert!(learned_request(&root, &verified, &[], "repair-fields", false, language).is_none(), "only a shape a convention, a model or the book gave");
        let by_route = by_declared_route(&verified, "GET", "/api/files/<path:url>");
        assert_eq!(by_route.input.as_ref().map(|plan| plan.location), Some(crate::model::InputLocation::Path));
        let flow = token_flow("seeded-token", "rust-routes", &[("Authorization".into(), "Bearer spectorseedtoken".into()), ("X-API-Key".into(), "spectorseedtoken".into())]);
        assert_eq!((flow.account.as_str(), flow.session.clone()), ("token", vec!["header:Authorization".to_string(), "header:X-API-Key".to_string()]));
        assert!(!serde_json::to_string(&flow).unwrap().contains("spectorseedtoken"));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A Rust program of `handlers` routes, `/h0` … (`rss1-h0` …), each reading the file its JSON
    /// input `path` names: its candidates, in their rank, and where it is.
    #[test]
    fn a_start_without_its_server_installs_it_with_its_interpreter() {
        let plan = crate::build_agent::BuildPlan {
            stack: "python".into(),
            fetch: vec!["cd platform/api && uv sync".into()],
            build: Vec::new(),
            start: ".venv/bin/python -m uvicorn --factory app.main:create_app --host 0.0.0.0 --port 8080".into(),
            env: BTreeMap::new(),
            workdir: "platform/api".into(),
            by_convention: false,
            learned: false,
        };
        let next = with_missing_server(&plan, "/app/.venv/bin/python: No module named uvicorn").unwrap();
        assert_eq!(next.fetch.last().unwrap(), "cd platform/api && .venv/bin/python -m pip install -q uvicorn");
        assert!(with_missing_server(&next, "/app/.venv/bin/python: No module named uvicorn").is_none(), "tried once");
        assert!(with_missing_server(&plan, "ModuleNotFoundError: No module named 'sqlalchemy'").is_none(), "not a server: the model replans");
        let driver = with_missing_server(&plan, "  File \"/app/.venv/lib/python3.12/site-packages/sqlalchemy/dialects/postgresql/psycopg.py\"\n    import psycopg\nModuleNotFoundError: No module named 'psycopg'").unwrap();
        assert_eq!(driver.fetch.last().unwrap(), "cd platform/api && .venv/bin/python -m pip install -q 'psycopg[binary]'");
        let gunicorn = crate::build_agent::BuildPlan { start: "gunicorn app:app".into(), ..plan.clone() };
        assert!(with_missing_server(&gunicorn, "No module named gunicorn").is_none(), "no interpreter to install it with");
    }

    #[test]
    fn a_banner_or_a_variable_already_set_is_not_asked_for_again() {
        let banner = "No .env file found, falling back to system env vars\n  ________  ________  _________\n error: exiting";
        assert!(start_remedy(banner, 0, &[]).is_none(), "underscores are a banner");
        let dotenv = "[MISSING_ENV_FILE] missing .env file, error: API_TOKEN must be set";
        assert_eq!(start_remedy(dotenv, 0, &[]).map(|(name, _)| name).as_deref(), Some("MISSING_ENV_FILE"));
        assert_eq!(start_remedy_except(dotenv, 1, &[], &["MISSING_ENV_FILE"]).map(|(name, _)| name).as_deref(), Some("API_TOKEN"));
        assert!(start_remedy_except(dotenv, 2, &[], &["MISSING_ENV_FILE", "API_TOKEN"]).is_none(), "nothing new to set");
    }

    #[test]
    fn a_listen_setting_gets_a_value_of_its_shape() {
        assert_eq!(listen_value("SUPERSECRETMESSAGE_HTTP_BINDING_ADDRESS").as_deref(), Some("0.0.0.0:8080"));
        assert_eq!(listen_value("SUPERSECRETMESSAGE_HTTPS_BINDING_ADDRESS").as_deref(), Some("0.0.0.0:8443"));
        assert_eq!(listen_value("LISTEN_ADDR").as_deref(), Some("0.0.0.0:8080"));
        assert_eq!(listen_value("SERVER_HOST").as_deref(), Some("0.0.0.0"));
        assert_eq!(listen_value("APP_PORT").as_deref(), Some("8080"));
        assert_eq!(listen_value("ADMIN_EMAIL_ADDRESS"), None);
        assert_eq!(listen_value("REDIS_HOST"), None, "a service's host is not where the program listens");
        assert_eq!(listen_value("JWT_SECRET"), None);
        let (name, value) = start_remedy("HTTP Binding Address must be set: SERVER_BIND_ADDRESS is required", 0, &[]).unwrap();
        assert_eq!((name.as_str(), value.as_str()), ("SERVER_BIND_ADDRESS", "0.0.0.0:8080"));
    }

    #[test]
    fn the_reserve_is_blamed_only_when_the_error_names_its_file() {
        let (root, mut file) = reserve_repository(3);
        file.candidates[2].sink.file = "src/extra.rs".to_string();
        let verdict = |reason: &str| Verdict { exploitation: Exploitation::skipped(reason.to_string()), fix: None };
        let mut verdicts = BTreeMap::new();
        verdicts.insert(0, verdict("the application could not be built: error[E0425] at src/extra.rs:7"));
        assert!(reserve_broke_the_program(&file, &[0], &[2], &verdicts));
        verdicts.insert(0, verdict("the application could not be built: error: linker `cc` not found"));
        assert!(!reserve_broke_the_program(&file, &[0], &[2], &verdicts), "an error naming no reserve file is the program's own");
        verdicts.insert(0, verdict("not reproduced"));
        assert!(!reserve_broke_the_program(&file, &[0], &[2], &verdicts));
        assert!(!reserve_broke_the_program(&file, &[], &[2], &verdicts));
        let _ = std::fs::remove_dir_all(root);
    }

    fn reserve_repository(handlers: usize) -> (PathBuf, CandidateFile) {
        let root = util::temp_dir("rustspector-reserve").unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
        let mut source = String::from("fn main() {}\n");
        let mut candidates = Vec::new();
        for handler in 0..handlers {
            source.push_str(&format!("fn h{handler}(p: String) {{\n    let _ = std::fs::read_to_string(p);\n}}\n"));
            let mut candidate = crate::learned::tests_candidate();
            candidate.fingerprint = format!("rss1-h{handler}");
            candidate.entry.route = Some(format!("/h{handler}"));
            candidate.sink.api = "std::fs::read_to_string".into();
            (candidate.sink.line, candidate.sink.col) = (3 + 3 * handler, 13);
            candidates.push(candidate);
        }
        std::fs::write(root.join("src/main.rs"), source).unwrap();
        (root, CandidateFile { tool: Tool::current(), git: None, complete: true, notes: Vec::new(), candidates })
    }

    /// Verifies `file` on fake programs whose route `vulnerable` reads the file its input names
    /// (the canary's too) and whose other routes answer 404 without running a sink.
    fn verify_on_fake(root: &Path, file: &CandidateFile, options: &VerifyOptions, vulnerable: &'static str) -> Report {
        use crate::sandbox::fake::Fake;
        let fingerprint = format!("rss1-{}", vulnerable.trim_start_matches('/'));
        let sandboxes = |_: Runtime, _: Target| -> Result<Box<dyn Sandbox>, StageError> {
            let program: crate::sandbox::fake::Handler = Box::new(move |spec, app| {
                if spec.path.split('?').next() != Some(vulnerable) {
                    return (Fake::answer(404, ""), false);
                }
                let body: serde_json::Value = serde_json::from_str(spec.body.as_deref().unwrap_or("{}")).unwrap_or_default();
                match std::fs::read_to_string(app.join(body["path"].as_str().unwrap_or_default())) {
                    Ok(content) => (Fake::answer(200, content), true),
                    Err(_) => (Fake::answer(404, "no such file"), true),
                }
            });
            Ok(Box::new(Fake::new(&fingerprint, program)))
        };
        let progress = Progress::new(false, false, None);
        verify_with(root, file, options, &progress, &|| Ok(Runtime::Docker), &sandboxes).unwrap()
    }

    fn reserve_options(max_candidates: usize, reserve_until: Option<Instant>) -> VerifyOptions {
        VerifyOptions {
            language: Some(crate::language::Language::Rust),
            runtime: Runtime::Docker,
            strict: true,
            max_candidates,
            max_programs: MAX_PROGRAMS,
            plan_by_model: false,
            only: Vec::new(),
            until_first: false,
            fix: None,
            sandbox: SandboxOptions::default(),
            reserve_until,
        }
    }

    fn later() -> Option<Instant> {
        Some(Instant::now() + std::time::Duration::from_secs(3600))
    }

    fn reserved(finding: &Finding) -> bool {
        finding.exploitation.tried_by.iter().any(|step| step == "reserve")
    }

    const OVER_BUDGET: &str = "not attempted: the per-repository budget of 1 candidates was spent on higher-ranked findings";

    #[test]
    fn a_program_that_verified_none_of_the_budget_is_attacked_with_the_reserve_until_one_verifies() {
        let (root, file) = reserve_repository(4);
        let report = verify_on_fake(&root, &file, &reserve_options(1, later()), "/h2");
        let [budget, missed, verified, after] = &report.findings[..] else { panic!("{:?}", report.findings.len()) };
        assert_eq!(budget.exploitation.outcome, "not-reproduced");
        assert!(!reserved(budget), "the budget's candidate is no reserve's");
        assert_eq!(missed.exploitation.outcome, "not-reproduced");
        assert!(reserved(missed), "{:?}", missed.exploitation.tried_by);
        assert_eq!(verified.exploitation.outcome, "verified", "{:?}", verified.exploitation);
        assert!(reserved(verified) && verified.exploitation.enabled_by.iter().any(|step| step == "reserve"), "{:?}", verified.exploitation);
        // The reserve stops at the first that verifies.
        assert_eq!(after.exploitation.reason.as_deref(), Some(OVER_BUDGET));
        assert!(after.exploitation.tried_by.is_empty());
        assert!(report.notes.iter().any(|note| note.contains("2 more over it were attacked from the reserve, without a model, until one verified")), "{:?}", report.notes);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_program_that_verified_a_candidate_of_the_budget_leaves_the_reserve_alone() {
        let (root, file) = reserve_repository(3);
        let report = verify_on_fake(&root, &file, &reserve_options(1, later()), "/h0");
        assert_eq!(report.findings[0].exploitation.outcome, "verified");
        assert!(!reserved(&report.findings[0]));
        for over in &report.findings[1..] {
            assert_eq!(over.exploitation.reason.as_deref(), Some(OVER_BUDGET));
            assert!(over.exploitation.tried_by.is_empty());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn no_reserve_without_a_limit_or_after_it() {
        let (root, file) = reserve_repository(2);
        // No limit (`--reserve-until 0`), and one already passed: the candidate that would verify stays over the budget.
        for until in [None, Some(Instant::now())] {
            let report = verify_on_fake(&root, &file, &reserve_options(1, until), "/h1");
            assert_eq!(report.findings[0].exploitation.outcome, "not-reproduced");
            assert_eq!(report.findings[1].exploitation.reason.as_deref(), Some(OVER_BUDGET), "{until:?}");
            assert!(report.findings.iter().all(|finding| !reserved(finding)));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_reserve_candidate_whose_request_only_a_model_would_suggest_is_not_attempted() {
        let (root, mut file) = reserve_repository(3);
        // A handler whose route the source does not declare: a candidate of the budget asks a model.
        file.candidates[1].entry = crate::model::Entry { kind: "request".into(), ..Default::default() };
        let mut options = reserve_options(1, later());
        options.fix = Some(FixOptions {
            llm: true,
            attempts: 1,
            model: None,
            timeout: std::time::Duration::from_secs(1),
            call_timeout: std::time::Duration::from_secs(1),
            recipes: None,
            stage: None,
            feedback: None,
        });
        let report = verify_on_fake(&root, &file, &options, "/none");
        let unrouted = &report.findings[1].exploitation;
        assert_eq!(unrouted.reason.as_deref(), Some(RESERVE_WITHOUT_ROUTE));
        assert!(unrouted.tried_by.is_empty(), "no model was asked: {:?}", unrouted.tried_by);
        // The next one has a route of its own and is attacked.
        assert_eq!(report.findings[2].exploitation.outcome, "not-reproduced");
        assert!(reserved(&report.findings[2]));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// What a shell does with the verifier's injected command (`echo $((a*b))>file`): the
    /// product written to the file.
    fn emulated_shell(value: &str) {
        let Some(at) = value.find("echo $((") else { return };
        let Some((product, rest)) = value[at + 8..].split_once("))>") else { return };
        let Some((left, right)) = product.split_once('*') else { return };
        let path: String = rest.chars().take_while(|character| !";\n`)'\"&|#".contains(*character)).collect();
        if let (Ok(left), Ok(right)) = (left.parse::<u64>(), right.parse::<u64>()) {
            let _ = std::fs::write(path.trim(), (left * right).to_string());
        }
    }

    /// The requests a fake program was sent, as (method, path).
    type Sent = std::rc::Rc<std::cell::RefCell<Vec<(String, String)>>>;

    /// A Rust program that declares its routes from data (`verify_crawled` serves it): its index
    /// links to its handlers, the one at `/cmdi/query` runs the planned sink (a command) only with
    /// its input `cmd`, which no literal of the source names, and `/cmdi/exec/run` answers without
    /// running it. Its repository, the finding `candidate` made a command injection of it, and
    /// what the program will have been sent.
    fn crawled_program(candidate: Candidate) -> (PathBuf, CandidateFile, Sent) {
        let root = util::temp_dir("rustspector-crawled").unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}\nfn run(p: String) {\n    let _ = std::process::Command::new(p);\n}\n").unwrap();
        let mut candidate = candidate;
        candidate.class = "command-injection".into();
        candidate.function = Some("run".into());
        candidate.sink.api = "std::process::Command::new".into();
        (candidate.sink.line, candidate.sink.col) = (3, 13);
        candidate.input = Some(crate::model::InputPlan {
            location: crate::model::InputLocation::Query,
            names: vec!["q".into()],
            position: None,
            siblings: Vec::new(),
            encoding: None,
            prefix: None,
        });
        let file = CandidateFile { tool: Tool::current(), git: None, complete: true, notes: Vec::new(), candidates: vec![candidate] };
        (root, file, std::rc::Rc::new(std::cell::RefCell::new(Vec::new())))
    }

    fn verify_crawled(root: &Path, file: &CandidateFile, sent: &Sent) -> Report {
        use crate::sandbox::fake::Fake;
        let sandboxes = |_: Runtime, _: Target| -> Result<Box<dyn Sandbox>, StageError> {
            let sent = sent.clone();
            let program: crate::sandbox::fake::Handler = Box::new(move |spec, _| {
                let path = spec.path.split('?').next().unwrap_or_default().to_string();
                sent.borrow_mut().push((spec.method.clone(), spec.path.clone()));
                match path.as_str() {
                    "/" => (
                        Fake::answer(
                            200,
                            r#"<html><head><link rel="stylesheet" href="/static/app.css"></head><body>
                               <a href="/cmdi/exec/run?cmd=">Run</a> <a href="/cmdi/query?cmd=">Command</a>
                               <a href="/about">About</a> <a href="/logout">Log out</a></body></html>"#,
                        ),
                        false,
                    ),
                    "/about" => (Fake::answer(200, "<p>A program whose routes are a table.</p>"), false),
                    "/cmdi/exec/run" => (Fake::answer(200, "usage: give a command"), false),
                    "/cmdi/query" => match Fake::query(spec, "cmd") {
                        Some(value) => {
                            emulated_shell(&value);
                            (Fake::answer(200, "ran"), true)
                        }
                        None => (Fake::answer(400, "cmd is required"), false),
                    },
                    _ => (Fake::answer(404, ""), false),
                }
            });
            Ok(Box::new(Fake::new(&file.candidates[0].fingerprint, program)))
        };
        let progress = Progress::new(false, false, None);
        verify_with(root, file, &reserve_options(1, None), &progress, &|| Ok(Runtime::Docker), &sandboxes).unwrap()
    }

    #[test]
    fn a_route_the_program_only_declares_from_data_is_read_from_its_own_pages() {
        // go-test-bench: the paths are built from a table, and no convention reads them. The
        // finding's own guess of its input (`q`) is not the program's (`cmd`).
        let mut unrouted = crate::learned::tests_candidate();
        unrouted.entry = crate::model::Entry { kind: "request".into(), ..Default::default() };
        let (root, file, sent) = crawled_program(unrouted);
        let report = verify_crawled(&root, &file, &sent);
        let exploitation = &report.findings[0].exploitation;
        assert_eq!(exploitation.outcome, "verified", "{exploitation:?}");
        assert!(exploitation.enabled_by.iter().any(|step| step == CRAWLED_ROUTE), "{:?}", exploitation.enabled_by);
        assert!(exploitation.tried_by.iter().any(|step| step == CRAWLED_ROUTE), "{:?}", exploitation.tried_by);
        assert!(!exploitation.tried_by.iter().any(|step| step.starts_with("model")), "no model: {:?}", exploitation.tried_by);
        assert!(exploitation.how.as_deref().is_some_and(|how| how.contains("read from the program's own pages (GET /cmdi/query (inputs cmd)")), "{:?}", exploitation.how);
        let poc = exploitation.poc.as_ref().unwrap();
        assert!(poc.target.starts_with("/cmdi/query?cmd="), "{}", poc.target);
        // The request book learns the route as any shape that verified.
        let [learned] = &report.request_shapes[..] else { panic!("{:?}", report.request_shapes) };
        assert_eq!((learned.via.as_str(), learned.shape.route.as_deref(), learned.shape.name.as_deref()), (CRAWLED_ROUTE, Some("/cmdi/query"), Some("cmd")));
        let sent = sent.borrow();
        // Read with GET only, never a page that signs out or an asset; the endpoint whose harmless
        // request did not run the sink was read as a page and sent that request, and no attack,
        // though it ranked first.
        assert!(sent.iter().all(|(method, _)| method == "GET"));
        assert!(sent.iter().any(|(_, path)| path == "/about"));
        assert!(!sent.iter().any(|(_, path)| path.starts_with("/logout") || path.starts_with("/static")), "{sent:?}");
        let run: Vec<&str> = sent.iter().filter(|(_, path)| path.starts_with("/cmdi/exec/run")).map(|(_, path)| path.as_str()).collect();
        assert_eq!(run, vec!["/cmdi/exec/run?cmd=", "/cmdi/exec/run?cmd=127.0.0.1"], "{sent:?}");
        assert_eq!(sent.iter().filter(|(_, path)| path == "/").count(), 1, "the pages are read once: {sent:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_finding_whose_own_route_is_not_served_tries_the_programs_pages_last() {
        let mut routed = crate::learned::tests_candidate();
        routed.entry.method = Some("GET".into());
        routed.entry.route = Some("/run".into());
        let (root, file, sent) = crawled_program(routed);
        let report = verify_crawled(&root, &file, &sent);
        let exploitation = &report.findings[0].exploitation;
        assert_eq!(exploitation.outcome, "verified", "{exploitation:?}");
        assert!(exploitation.enabled_by.iter().any(|step| step == CRAWLED_ROUTE), "{:?}", exploitation.enabled_by);
        let sent = sent.borrow();
        // Its own route first, the pages only after it was not served.
        let own = sent.iter().position(|(_, path)| path.starts_with("/run")).unwrap();
        let index = sent.iter().position(|(_, path)| path == "/").unwrap();
        assert!(own < index, "{sent:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_reserve_holds_at_most_its_number_of_candidates() {
        let (root, file) = reserve_repository(MAX_RESERVE + 3);
        let report = verify_on_fake(&root, &file, &reserve_options(1, later()), "/none");
        let attacked: Vec<&str> = report.findings.iter().filter(|finding| reserved(finding)).map(|finding| finding.candidate.fingerprint.as_str()).collect();
        assert_eq!(attacked.len(), MAX_RESERVE);
        assert_eq!((attacked[0], attacked[MAX_RESERVE - 1]), ("rss1-h1", format!("rss1-h{MAX_RESERVE}").as_str()), "in their rank");
        for over in &report.findings[MAX_RESERVE + 1..] {
            assert_eq!(over.exploitation.reason.as_deref(), Some(OVER_BUDGET));
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

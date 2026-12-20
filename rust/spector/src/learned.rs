//! What the engine learned from earlier verifications (`SPECTOR_EXPLOIT_RECIPE_BOOK`, kept by
//! the online controller): for findings of the same structure (class, entry kind, how the input
//! arrives, the sink's API), the remedies that made them verify and the spellings of the attacks
//! that did. Only a recipe seen in independent repositories (`executable`) is acted on, and it
//! only changes the order in which the built-in steps are tried; the oracles decide as always.
//!
//! And the plans that built and started programs (`SPECTOR_BUILD_BOOK`): a repository's own plan
//! is tried before its stack's convention and the model, and the build agent is shown plans that
//! started other programs of the same stack; beside them, the start remedies a repository's
//! program listened with, applied before its first start.
//!
//! And what verified findings and opened sessions (`SPECTOR_REQUEST_BOOK`): the request shape
//! that reached a handler whose route the source did not say, tried for a finding of the same
//! handler before a model is asked; and the sign-in flow that opened a session, tried first for
//! the same repository, and for programs of the same framework.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::build_agent::BuildPlan;
use crate::model::Candidate;

/// What to do first for a candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lessons {
    /// Attack spellings that verified findings of this structure, most verified first.
    pub spellings: Vec<String>,
    /// Remedies that enabled them (`sign-in`, `repair-fields` ...), most frequent first.
    pub operators: Vec<String>,
}

impl Lessons {
    pub fn is_empty(&self) -> bool {
        self.spellings.is_empty() && self.operators.is_empty()
    }

    pub fn wants(&self, operator: &str) -> bool {
        self.operators.iter().any(|known| known == operator)
    }
}

fn location(candidate: &Candidate) -> String {
    candidate
        .input
        .as_ref()
        .and_then(|plan| serde_json::to_value(plan.location).ok())
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// What the executable recipes of `book` (its text) teach about `candidate`.
pub fn lessons(book: Option<&str>, candidate: &Candidate) -> Lessons {
    let Some(book) = book.and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok()) else { return Lessons::default() };
    let Some(exploits) = book.get("exploits").and_then(serde_json::Value::as_object) else { return Lessons::default() };
    let input = location(candidate);
    let mut spellings: BTreeMap<String, u64> = BTreeMap::new();
    let mut operators: BTreeMap<String, u64> = BTreeMap::new();
    for entry in exploits.values() {
        if entry.get("maturity").and_then(serde_json::Value::as_str) != Some("executable") {
            continue;
        }
        let Some(signature) = entry.get("signature") else { continue };
        let field = |name: &str| signature.get(name).and_then(serde_json::Value::as_str).unwrap_or_default();
        let same = field("class") == candidate.class
            && field("sink") == candidate.sink.api
            && (field("entry").is_empty() || field("entry") == candidate.entry.kind)
            && (field("input").is_empty() || input.is_empty() || field("input") == input);
        if !same {
            continue;
        }
        for (name, counts) in [("spellings", &mut spellings), ("operators", &mut operators)] {
            for (key, count) in entry.get(name).and_then(serde_json::Value::as_object).into_iter().flatten() {
                *counts.entry(key.clone()).or_default() += count.as_u64().unwrap_or(0);
            }
        }
    }
    let ranked = |counts: BTreeMap<String, u64>| {
        let mut ranked: Vec<(String, u64)> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        ranked.into_iter().map(|(name, _)| name).collect::<Vec<_>>()
    };
    Lessons { spellings: ranked(spellings), operators: ranked(operators) }
}

/// How often each class verified in the pass's own history (`{"xss": 0.4, ...}`), learned
/// by the controller: the verifier tries the classes that verify more often first.
pub fn class_yields(text: Option<&str>) -> BTreeMap<String, f64> {
    text.and_then(|text| serde_json::from_str::<BTreeMap<String, f64>>(text).ok())
        .map(|yields| yields.into_iter().filter(|(_, rate)| rate.is_finite() && (0.0..=1.0).contains(rate)).collect())
        .unwrap_or_default()
}

pub fn class_yield_text() -> Option<String> {
    std::env::var("SPECTOR_CLASS_YIELD").ok()
}

/// The book's text, when the controller keeps one.
pub fn book() -> Option<String> {
    std::env::var_os("SPECTOR_EXPLOIT_RECIPE_BOOK").and_then(|path| std::fs::read_to_string(path).ok())
}

// -- build plans ------------------------------------------------------------------------------
//
// The controller keeps, for each repository, language and working directory, the plan its
// program was built with and listened with, from what verify reports (`started_build`). Nothing
// enters the book that did not start: verify reports the plan in use when the program listened,
// and only then. A learned plan that no longer builds or starts falls through to the plan the
// program would have had without the book (its convention, else the model's).

/// Plans of other repositories the build agent is shown at most.
pub const MAX_BUILD_EXAMPLES: usize = 3;

/// Directories never searched for manifests: dependencies, build output, tests.
const NOT_MANIFESTS: &[&str] = &["node_modules", "target", "vendor", "dist", "build", "test", "tests", "__pycache__"];

/// The files that say how a repository is built (`build_agent::MANIFESTS`, a `.csproj`), relative
/// to its root and a few levels deep, and a digest of their names and contents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifests {
    pub files: Vec<String>,
    pub digest: String,
}

pub fn manifests(root: &Path) -> Manifests {
    let mut files: Vec<String> = Vec::new();
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    while let Some((directory, depth)) = pending.pop() {
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if depth < 2 && !name.starts_with('.') && !NOT_MANIFESTS.contains(&name.as_str()) {
                    pending.push((entry.path(), depth + 1));
                }
            } else if crate::build_agent::MANIFESTS.contains(&name.as_str()) || name.ends_with(".csproj") {
                if let Ok(relative) = entry.path().strip_prefix(root) {
                    files.push(relative.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    files.sort();
    files.truncate(200);
    let mut named = Vec::new();
    for file in &files {
        named.extend_from_slice(file.as_bytes());
        named.push(0);
        named.extend(std::fs::read(root.join(file)).unwrap_or_default());
        named.push(0);
    }
    let digest = if files.is_empty() { String::new() } else { crate::util::sha256_hex(&named) };
    Manifests { files, digest }
}

/// A plan that built and started another repository's program, shown to the build agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildExample {
    /// That repository's manifests: what the plan's commands were written for.
    pub manifests: Vec<String>,
    pub plan: BuildPlan,
}

/// What verify reports of a planned program that listened, for the controller to keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartedBuild {
    pub language: String,
    pub stack: String,
    /// Where the plan came from: `learned`, `convention` or `model`.
    pub source: String,
    pub manifests: Vec<String>,
    pub manifests_digest: String,
    pub plan: BuildPlan,
    /// Always true: a plan whose program did not listen is never reported.
    pub listened: bool,
    /// The learned plan that did not start the program, which this one replaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instead_of: Option<BuildPlan>,
    /// The program the plan was made for: the directory of the manifest of the findings' code
    /// (a library module, which the plan may start through another: dcm4che's `dcm4che-net-audit`
    /// in its syslog tool).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub program: String,
}

/// Where a plan came from, as the build book names it.
pub fn plan_source(plan: &BuildPlan) -> &'static str {
    if plan.learned {
        "learned"
    } else if plan.by_convention {
        "convention"
    } else {
        "model"
    }
}

/// The verdict ledger's step for the plan that started the program.
pub fn build_step(plan: &BuildPlan) -> &'static str {
    match plan_source(plan) {
        "learned" => "learned-build",
        "convention" => "convention-build",
        _ => "model-build",
    }
}

/// What verify reports of a planned program: the plan in use when it listened (`listened`), and
/// the learned plan it replaces when the program was first planned from the book (`first`) and
/// that plan did not start it. `None` when the program never listened.
pub fn started_build(first: Option<&BuildPlan>, listened: Option<&BuildPlan>, language: &str, manifests: Manifests, program: &str) -> Option<StartedBuild> {
    let plan = listened?;
    Some(StartedBuild {
        language: language.to_string(),
        stack: plan.stack.clone(),
        source: plan_source(plan).to_string(),
        manifests: manifests.files,
        manifests_digest: manifests.digest,
        plan: plan.clone(),
        listened: true,
        instead_of: first.filter(|first| first.learned && !first.same_commands(plan)).cloned(),
        program: program.to_string(),
    })
}

/// The book's text, when the controller keeps one.
pub fn build_book() -> Option<String> {
    std::env::var_os("SPECTOR_BUILD_BOOK").and_then(|path| std::fs::read_to_string(path).ok())
}

/// One plan of the book.
struct BookBuild {
    /// The repository's name, in lower case.
    repository: String,
    language: String,
    manifests: Vec<String>,
    digest: String,
    plan: BuildPlan,
    source: String,
    started: u64,
    /// How many findings were verified with it.
    verified: u64,
    /// The program it was made for, when the book knows it.
    program: String,
    last: f64,
}

fn book_builds(book: Option<&str>) -> Vec<BookBuild> {
    let Some(book) = book.and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok()) else { return Vec::new() };
    let Some(builds) = book.get("builds").and_then(serde_json::Value::as_object) else { return Vec::new() };
    builds
        .values()
        .filter_map(|entry| {
            let text = |name: &str| entry.get(name).and_then(serde_json::Value::as_str).unwrap_or_default().to_string();
            // The book is a file on a shared host: its plan is held to what a model's must be.
            let plan = crate::build_agent::parse(&serde_json::to_string(entry.get("plan")?).ok()?)?;
            let manifests = entry
                .get("manifests")
                .and_then(serde_json::Value::as_array)
                .map(|files| files.iter().filter_map(serde_json::Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            Some(BookBuild {
                repository: text("repository").to_lowercase(),
                language: text("language"),
                manifests,
                digest: text("manifests_digest"),
                plan,
                source: text("source"),
                started: entry.get("started").and_then(serde_json::Value::as_u64).unwrap_or(0),
                verified: entry.get("verified").and_then(serde_json::Value::as_u64).unwrap_or(0),
                program: text("program"),
                last: entry.get("last_started_at").and_then(serde_json::Value::as_f64).unwrap_or(0.0),
            })
        })
        .filter(|build| !build.language.is_empty())
        .collect()
}

/// The plan an earlier run built and started this repository's program with: of `language`; of
/// the same repository (`repository`, its name) when every manifest it was learned with is still
/// there, or, without a name, of manifests of the same names and contents; and in a working
/// directory that holds one of `files` (the root holds them all). The nearest such directory
/// wins, then the plan that started most often.
pub fn learned_build(book: Option<&str>, language: &str, repository: Option<&str>, manifests: &Manifests, files: &[String]) -> Option<BuildPlan> {
    let repository = repository.map(str::to_lowercase).filter(|name| !name.is_empty());
    let holds = |workdir: &str| workdir.is_empty() || files.is_empty() || files.iter().any(|file| file.starts_with(&format!("{workdir}/")));
    book_builds(book)
        .into_iter()
        .filter(|build| build.language == language)
        .filter(|build| match &repository {
            Some(name) => &build.repository == name && build.manifests.iter().all(|file| manifests.files.contains(file)),
            None => !manifests.digest.is_empty() && build.digest == manifests.digest,
        })
        .filter(|build| holds(&build.plan.relative_workdir()))
        .max_by(|a, b| {
            a.plan
                .relative_workdir()
                .len()
                .cmp(&b.plan.relative_workdir().len())
                .then(a.verified.cmp(&b.verified))
                .then(a.started.cmp(&b.started))
                .then(a.last.total_cmp(&b.last))
        })
        .map(|build| BuildPlan { learned: true, by_convention: false, ..build.plan })
}

/// The plan of `learned_build` when a model wrote it and findings were verified with it: what a
/// verifier that plans by model reuses (a model planning afresh may deploy the program
/// elsewhere, OpenMRS in Tomcat's root after WildFly's `/openmrs`).
///
/// With it, whether the book says it was made for `program`: such a plan is that program's
/// though it starts another (a library module's findings, verified through a tool that uses it).
pub fn learned_model_build(book: Option<&str>, language: &str, repository: Option<&str>, manifests: &Manifests, files: &[String], program: &str) -> Option<(BuildPlan, bool)> {
    let verified: Vec<(String, String)> = book_builds(book)
        .into_iter()
        .filter(|build| build.source == "model" && build.verified > 0)
        .map(|build| (serde_json::to_string(&build.plan).unwrap_or_default(), build.program))
        .collect();
    let plan = learned_build(book, language, repository, manifests, files)?;
    let bare = serde_json::to_string(&BuildPlan { learned: false, by_convention: false, ..plan.clone() }).unwrap_or_default();
    let (_, made_for) = verified.into_iter().find(|(known, _)| *known == bare)?;
    // A book that does not know the program says nothing of it.
    Some((plan, !made_for.is_empty() && made_for == program))
}

/// Up to `MAX_BUILD_EXAMPLES` plans that started programs of `language` in other repositories,
/// for the build agent: the ones of repositories whose manifests are most like this one's first
/// (a Maven project's before a Gradle one's), then those a model wrote (no convention fit them,
/// as none fits where the model is asked), then those that started most often. A plan once.
pub fn build_examples(book: Option<&str>, language: &str, repository: Option<&str>, manifests: &Manifests) -> Vec<BuildExample> {
    let repository = repository.map(str::to_lowercase).filter(|name| !name.is_empty());
    let names = |files: &[String]| -> BTreeSet<String> { files.iter().map(|file| file.rsplit('/').next().unwrap_or(file).to_string()).collect() };
    let own = names(&manifests.files);
    let likeness = |files: &[String]| {
        let theirs = names(files);
        (own.intersection(&theirs).count() * 1000).checked_div(own.union(&theirs).count()).unwrap_or(0)
    };
    let mut builds: Vec<BookBuild> = book_builds(book)
        .into_iter()
        .filter(|build| build.language == language)
        .filter(|build| repository.as_ref().is_none_or(|name| &build.repository != name))
        .filter(|build| manifests.digest.is_empty() || build.digest != manifests.digest)
        .collect();
    builds.sort_by(|a, b| {
        likeness(&b.manifests)
            .cmp(&likeness(&a.manifests))
            .then((b.source == "model").cmp(&(a.source == "model")))
            .then(b.started.cmp(&a.started))
            .then(b.last.total_cmp(&a.last))
    });
    let mut examples: Vec<BuildExample> = Vec::new();
    for build in builds {
        if examples.len() >= MAX_BUILD_EXAMPLES {
            break;
        }
        if examples.iter().any(|example| example.plan.same_commands(&build.plan)) {
            continue;
        }
        examples.push(BuildExample { manifests: build.manifests.into_iter().take(20).collect(), plan: build.plan });
    }
    examples
}

// -- start remedies ---------------------------------------------------------------------------
//
// What a program's start needed beyond its plan or recipe (a serving subcommand and the options
// its command line requires, settings it said it lacked, another working directory, a
// configuration copied from the repository's example of it, writable directories, a model's
// suggestion), as it was in effect when the program listened. The controller keeps it in the
// build book beside the plans, per repository, language and program, and the next run of the
// repository starts the program with it at once. Nothing is reported of a start that failed. A
// secret's value is never kept: its shape is, and a value of that shape is made for every run.

/// The remedies in effect when a program listened.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartRemedies {
    /// The arguments it was started with (a subcommand, required options, a model's).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Settings a remedy gave it (beyond its plan's and its example environment's).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// The directory it was started in, relative to the repository root (`""` for the root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Configuration files created from the repository's example of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ConfigFile>,
    /// Empty writable directories it was given outside its working tree.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writable: Vec<String>,
}

impl StartRemedies {
    pub fn is_empty(&self) -> bool {
        self.args.is_empty() && self.env.is_empty() && self.workdir.is_none() && self.files.is_empty() && self.writable.is_empty()
    }
}

/// A configuration file created from the repository's example of it, both relative to the root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFile {
    pub path: String,
    pub example: String,
}

/// What verify reports of the remedies a program listened with, for the controller to keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartedWith {
    pub language: String,
    /// The program, as the book tells it from the repository's others (`program_key`).
    pub program: String,
    /// What was in effect when it listened, secrets' values replaced by their shapes.
    pub remedies: StartRemedies,
    /// The book's remedies were among them.
    pub learned: bool,
    /// Always true: the remedies of a start that failed are never reported.
    pub listened: bool,
    /// The book's remedies that did not start it, which these replace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instead_of: Option<StartRemedies>,
}

/// The program of a launch, as the build book tells it from a repository's others: its
/// directory and binary (`api#server`, `.#planned`).
pub fn program_key(launch: &crate::project::Launch) -> String {
    let directory = launch.package_dir.trim_matches('/');
    format!("{}#{}", if directory.is_empty() { "." } else { directory }, launch.bin)
}

/// What stands in the book for a secret's value: its shape and length.
const REGENERATE: &str = "spector-regenerate:";

/// A setting or an option whose value is a secret (a key, a token, a password, a salt).
pub fn secret_name(name: &str) -> bool {
    let name = name.trim_start_matches('-').replace('-', "_").to_ascii_uppercase();
    ["SECRET", "TOKEN", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL", "PRIVATE", "SALT", "APIKEY", "API_KEY"]
        .iter()
        .any(|word| name.contains(word))
        || name == "KEY"
        || name.ends_with("_KEY")
        || name == "PASS"
        || name.ends_with("_PASS")
        || name.ends_with("_PWD")
}

/// The shape a secret's value is kept as: `hex`, `base64` or `text`, and its length.
fn shape_of_secret(value: &str) -> String {
    let shape = if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        "hex"
    } else if value.len() >= 8
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_'))
        && value.bytes().any(|byte| matches!(byte, b'+' | b'/' | b'='))
    {
        "base64"
    } else {
        "text"
    };
    format!("{REGENERATE}{shape}:{}", value.len().min(512))
}

/// A new value of the shape `kept` stands for; `kept` itself when it stands for none.
fn fresh_secret(kept: &str) -> String {
    let Some((shape, length)) = kept.strip_prefix(REGENERATE).and_then(|rest| rest.split_once(':')) else { return kept.to_string() };
    let length: usize = length.parse::<usize>().unwrap_or(32).clamp(1, 512);
    match shape {
        "hex" => crate::util::hex(&crate::util::random_bytes(length.div_ceil(2)))[..length].to_string(),
        "base64" => crate::util::base64_encode(&crate::util::random_bytes((length * 3 / 4).max(1))),
        _ => {
            // Every character class, as strength checks want, and the length the value had.
            let length = length.max(12);
            let middle = crate::util::hex(&crate::util::random_bytes(length));
            format!("Sq{}!9", &middle[..length - 4])
        }
    }
}

/// `remedies` as the book keeps them: the values of secret settings and options replaced by
/// their shapes.
pub fn scrubbed(remedies: &StartRemedies) -> StartRemedies {
    let mut kept = remedies.clone();
    for (name, value) in kept.env.iter_mut() {
        if secret_name(name) {
            *value = shape_of_secret(value);
        }
    }
    let mut index = 0;
    while index < kept.args.len() {
        if let Some((flag, value)) = kept.args[index].split_once('=') {
            if flag.starts_with('-') && secret_name(flag) {
                kept.args[index] = format!("{flag}={}", shape_of_secret(value));
            }
        } else if kept.args[index].starts_with('-') && secret_name(&kept.args[index]) && index + 1 < kept.args.len() && !kept.args[index + 1].starts_with('-') {
            kept.args[index + 1] = shape_of_secret(&kept.args[index + 1]);
            index += 1;
        }
        index += 1;
    }
    kept
}

/// `remedies` from the book with a new value for every secret it kept the shape of.
pub fn regenerated(mut remedies: StartRemedies) -> StartRemedies {
    for value in remedies.env.values_mut() {
        *value = fresh_secret(value);
    }
    for argument in remedies.args.iter_mut() {
        *argument = match argument.split_once('=') {
            Some((flag, value)) if value.starts_with(REGENERATE) => format!("{flag}={}", fresh_secret(value)),
            _ => fresh_secret(argument),
        };
    }
    remedies
}

/// A relative path inside the repository, of plain characters.
fn plain_relative(path: &str) -> bool {
    path.len() <= 200
        && !path.starts_with('/')
        && !path.split('/').any(|part| part == "..")
        && path.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'))
}

/// The remedies of the book held to what the start remedies and a model's start suggestion may
/// give a program: plain arguments, settings that are not the loader's, the shell's or the
/// verifier's, paths inside the repository. `None` when nothing is left.
fn checked_start(mut remedies: StartRemedies) -> Option<StartRemedies> {
    let plain = |text: &str, limit: usize| text.len() <= limit && !text.chars().any(char::is_control);
    if remedies.args.len() > 24 || !remedies.args.iter().all(|argument| !argument.is_empty() && plain(argument, 200)) {
        remedies.args.clear();
    }
    remedies.env.retain(|name, value| {
        !name.is_empty()
            && name.len() <= 64
            && name.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            && !crate::hint::reserved_variable(name)
            && plain(value, 300)
    });
    if remedies.workdir.as_deref().is_some_and(|directory| !plain_relative(directory)) {
        remedies.workdir = None;
    }
    remedies.files.retain(|file| plain_relative(&file.path) && plain_relative(&file.example) && !file.path.is_empty() && !file.example.is_empty());
    remedies.writable.retain(|directory| directory.starts_with('/') && plain(directory, 200));
    remedies.writable.truncate(4);
    (!remedies.is_empty()).then_some(remedies)
}

/// What verify reports of the start remedies of a program that listened: those in effect
/// (`in_effect`), whether they included the book's (`learned`), and the book's that did not start
/// it (`dropped`). `None` when there is nothing to learn: no remedy, and none of the book's dropped.
pub fn started_with(language: &str, program: &str, in_effect: &StartRemedies, learned: bool, dropped: Option<&StartRemedies>) -> Option<StartedWith> {
    if in_effect.is_empty() && dropped.is_none() {
        return None;
    }
    Some(StartedWith {
        language: language.to_string(),
        program: program.to_string(),
        remedies: scrubbed(in_effect),
        learned,
        listened: true,
        instead_of: dropped.map(scrubbed),
    })
}

/// The remedies an earlier run started this program with (`repository`'s, of `language`, the
/// program `program`), checked and with new values for its secrets; `None` without them.
pub fn learned_start(book: Option<&str>, language: &str, repository: Option<&str>, program: &str) -> Option<StartRemedies> {
    let repository = repository.map(str::to_lowercase).filter(|name| !name.is_empty())?;
    let book = book.and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())?;
    let starts = book.get("starts").and_then(serde_json::Value::as_object)?;
    let entry = starts
        .values()
        .filter(|entry| {
            let text = |name: &str| entry.get(name).and_then(serde_json::Value::as_str).unwrap_or_default();
            text("repository").to_lowercase() == repository && text("language") == language && text("program") == program
        })
        .max_by_key(|entry| entry.get("started").and_then(serde_json::Value::as_u64).unwrap_or(0))?;
    let remedies: StartRemedies = serde_json::from_value(entry.get("remedies")?.clone()).ok()?;
    checked_start(remedies).map(regenerated)
}

// -- request shapes ---------------------------------------------------------------------------
//
// The request a model suggested (or a framework's convention gave) for a handler whose route the
// source did not say, once a finding verified through it: the controller keeps it in the request
// book per repository and handler (its file, and its function or the lines of its input and
// sink), and the next run of the repository (another revision, a re-scan) tries it for a finding
// of the same handler before it asks the model. It is a suggestion like any other: the attacks
// and the oracles decide. When the convention missed the route, the line that declared it goes
// with it, as evidence for the conventions (data, never code).

/// The line that declared a route the convention did not find.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDeclaration {
    pub file: String,
    pub line: usize,
    /// The line, trimmed.
    pub text: String,
    /// The line with its string literals emptied (`@router.get("…")`): what a convention rule
    /// would match.
    pub pattern: String,
}

/// A request shape that verified a finding, for the request book.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnedRequest {
    pub fingerprint: String,
    pub class: String,
    pub language: String,
    /// The handler: the file the input arrives in, its function when known, and the lines of
    /// the input and of the sink (the input's when the sink is elsewhere).
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    pub lines: Vec<usize>,
    /// The input the shape carries the attack in.
    pub input: String,
    pub shape: crate::hint::Hint,
    /// What found the shape: `convention-route`, `model-request`, `model-hint`, `learned-request`,
    /// `crawled-route` (the program's own pages).
    pub via: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<RouteDeclaration>,
}

/// The ways a request shape is found that the request book learns from.
pub const REQUEST_SOURCES: &[&str] = &["convention-route", "model-request", "model-hint", "learned-request", "crawled-route"];

/// The request of `candidate` (a finding that verified with it) as a hint the next run applies:
/// its method, its route with the input's placeholder as `{INPUT}`, where the input goes and its
/// name, the values of the other fields, the setup requests and the input's encoding. `None`
/// when it is not of the shape a model's suggestion must have.
pub fn shape_of(candidate: &Candidate, setup: &[crate::hint::Setup]) -> Option<crate::hint::Hint> {
    let plan = candidate.input.as_ref()?;
    let name = plan.names.first()?.clone();
    let location = serde_json::to_value(plan.location).ok()?.as_str()?.to_string();
    let route = candidate.entry.route.as_ref().map(|route| {
        route
            .split('/')
            .map(|segment| if plan.location == crate::model::InputLocation::Path && crate::exploit::placeholder_name(segment) == Some(name.as_str()) { "{INPUT}" } else { segment })
            .collect::<Vec<_>>()
            .join("/")
    });
    let hint = crate::hint::Hint {
        method: candidate.entry.method.clone().filter(|method| ["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&method.as_str())),
        route,
        location: Some(location),
        name: Some(name),
        siblings: plan.siblings.iter().filter_map(|sibling| sibling.value.clone().map(|value| (sibling.name.clone(), value))).collect(),
        setup: setup.to_vec(),
        encoding: plan.encoding.clone(),
        // The protocol's bytes before the value, learned for a program that reads its socket.
        prefix: plan.prefix.clone().filter(|_| candidate.entry.kind == "socket"),
    };
    // Held to what a model's suggestion must be, as the book's will be when it is read.
    crate::hint::parse(&serde_json::to_string(&hint).ok()?)
}

/// The request book's text, when the controller keeps one.
pub fn request_book() -> Option<String> {
    std::env::var_os("SPECTOR_REQUEST_BOOK").and_then(|path| std::fs::read_to_string(path).ok())
}

/// How far (in lines) the input of a finding may be from the input of a learned shape of the
/// same file, for a handler without a function name, to be the same handler.
const SAME_HANDLER_LINES: usize = 40;

/// How well a learned shape fits a finding: the same input, the same class, the nearest, the
/// most verified.
type ShapeRank = (bool, bool, std::cmp::Reverse<usize>, u64);

/// The shape that verified a finding of the same handler in an earlier run of `repository`: of
/// the same file, and of the same function or near the same lines. One for the same input first,
/// then of the same class, the nearest, the one verified most often. For another input of the
/// handler, only the route, the method, the other fields and the setup apply: where that input
/// goes and how it is encoded are its own.
///
/// Without both functions' names, lines near each other are not enough: two handlers of a
/// controller are often a few lines apart (vulnerable-java-application's `testDomain` and
/// `testWebsite`, 15 lines). With the checkout at `root`, a shape whose line has a route its
/// framework declares, another than the one declared at the finding's line, is another
/// handler's.
pub fn learned_request(book: Option<&str>, repository: Option<&str>, candidate: &Candidate, root: Option<&std::path::Path>) -> Option<crate::hint::Hint> {
    let repository = repository.map(str::to_lowercase).filter(|name| !name.is_empty())?;
    let book = book.and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())?;
    let requests = book.get("requests").and_then(serde_json::Value::as_object)?;
    let input = candidate.input.as_ref().and_then(|plan| plan.names.first().cloned()).unwrap_or_default();
    let line = candidate.source.line;
    let mut best: Option<(ShapeRank, crate::hint::Hint, bool)> = None;
    for entry in requests.values() {
        let text = |name: &str| entry.get(name).and_then(serde_json::Value::as_str).unwrap_or_default().to_string();
        if text("repository").to_lowercase() != repository || text("file") != candidate.source.file {
            continue;
        }
        let first = entry.get("lines").and_then(serde_json::Value::as_array).and_then(|lines| lines.first()).and_then(serde_json::Value::as_u64).unwrap_or(0) as usize;
        let distance = first.abs_diff(line);
        let function = entry.get("function").and_then(serde_json::Value::as_str);
        let same_handler = match (function, candidate.function.as_deref()) {
            (Some(learned), Some(own)) => learned == own,
            _ => {
                distance <= SAME_HANDLER_LINES
                    && root.is_none_or(|root| {
                        let declared = |at: usize| crate::conventions::route(root, &candidate.source.file, at);
                        match (declared(first), declared(line)) {
                            (Some(learned), Some(own)) => learned == own,
                            _ => true,
                        }
                    })
            }
        };
        if !same_handler {
            continue;
        }
        // The book is a file on a shared host: its shape is held to what a model's must be.
        let Some(shape) = entry.get("shape").and_then(|shape| crate::hint::parse(&shape.to_string())) else { continue };
        let same_input = !input.is_empty() && text("input") == input;
        let rank = (same_input, text("class") == candidate.class, std::cmp::Reverse(distance), entry.get("verified").and_then(serde_json::Value::as_u64).unwrap_or(0));
        if best.as_ref().is_none_or(|(known, _, _)| rank > *known) {
            best = Some((rank, shape, same_input));
        }
    }
    let (_, mut shape, same_input) = best?;
    if !same_input {
        shape.name = None;
        shape.location = None;
        shape.encoding = None;
    }
    Some(shape)
}

/// The static segments of a route (`/api/v1/items/{id}/download` → `api v1 items download`).
fn static_segments(route: &str) -> Vec<String> {
    route
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != "{INPUT}" && crate::exploit::placeholder_name(segment).is_none())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// The string literals of a line (single, double or back quotes).
fn literals(line: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        if matches!(character, '"' | '\'' | '`') {
            let mut literal = String::new();
            for inner in characters.by_ref() {
                if inner == character {
                    break;
                }
                literal.push(inner);
            }
            found.push(literal);
        }
    }
    found
}

/// The line with its string literals emptied and its spaces collapsed.
fn declaration_pattern(line: &str) -> String {
    let mut pattern = String::new();
    let mut quote: Option<char> = None;
    for character in line.trim().chars() {
        match quote {
            Some(open) if character == open => {
                pattern.push('…');
                pattern.push(character);
                quote = None;
            }
            Some(_) => {}
            None => {
                if matches!(character, '"' | '\'' | '`') {
                    quote = Some(character);
                }
                pattern.push(character);
            }
        }
    }
    crate::util::clip(&pattern.split_whitespace().collect::<Vec<_>>().join(" "), 200)
}

/// Whether a literal spells the end of a route: its static segments (at least one, of three
/// characters in all) are the route's last ones.
fn declares(literal: &str, route: &[String]) -> bool {
    if !literal.contains('/') || literal.contains(char::is_whitespace) || literal.contains("://") {
        return false;
    }
    let own = static_segments(literal);
    own.iter().map(String::len).sum::<usize>() >= 3 && own.len() <= route.len() && route[route.len() - own.len()..] == own[..]
}

/// The line that declared `route` (a route a model found for the handler at `line` of `file`):
/// one with a string literal that spells the route's last static segments, in the handler's
/// file first (the nearest line above the input, then any), else in the repository's other
/// files of the same kind. `None` when no line does.
pub fn route_declaration(root: &Path, file: &str, line: usize, route: &str) -> Option<RouteDeclaration> {
    let wanted = static_segments(route);
    if wanted.is_empty() {
        return None;
    }
    let found = |text: &str, near: usize| -> Option<(usize, String)> {
        let lines: Vec<&str> = text.lines().collect();
        let mut order: Vec<usize> = (0..near.min(lines.len())).rev().collect();
        order.extend(near.min(lines.len())..lines.len());
        order.into_iter().find(|index| lines[*index].len() <= 400 && literals(lines[*index]).iter().any(|literal| declares(literal, &wanted))).map(|index| (index + 1, lines[index].to_string()))
    };
    let declaration = |path: &str, (number, text): (usize, String)| RouteDeclaration {
        file: path.to_string(),
        line: number,
        text: crate::util::clip(text.trim(), 200),
        pattern: declaration_pattern(&text),
    };
    if let Some(hit) = std::fs::read_to_string(root.join(file)).ok().and_then(|text| found(&text, line)) {
        return Some(declaration(file, hit));
    }
    let extension = file.rsplit_once('.').map(|(_, extension)| extension)?;
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    let mut seen = 0;
    while let Some((directory, depth)) = pending.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&directory).into_iter().flatten().flatten().collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if depth < 6 && !name.starts_with('.') && !crate::util::is_skipped_dir(&name) && !NOT_MANIFESTS.contains(&name.as_str()) {
                    pending.push((path, depth + 1));
                }
                continue;
            }
            let relative = path.strip_prefix(root).map(|path| path.to_string_lossy().replace('\\', "/")).unwrap_or_default();
            if !name.ends_with(&format!(".{extension}")) || relative == file || path.metadata().map_or(true, |meta| meta.len() > 256 * 1024) {
                continue;
            }
            seen += 1;
            if seen > 300 {
                return None;
            }
            if let Some(hit) = std::fs::read_to_string(&path).ok().and_then(|text| found(&text, 0)) {
                return Some(declaration(&relative, hit));
            }
        }
    }
    None
}

// -- sign-in flows ----------------------------------------------------------------------------
//
// How sessions were opened (`signin::Flow`: the login route, its fields, where the anti-CSRF
// token came from, what carried the session, whose account), kept by the controller in the
// request book per repository and per framework. A repository's own flow is tried first on its
// next run (and a token it presented, first on a refusal); a repository the book has none for
// tries first the login and the framework's account of the flow that opened sessions most often
// for programs of the same framework (which of the program's own accounts comes first, and so
// its privileges, only the repository's own flow decides). Only the order of the sign-in changes;
// the flow names no password and no token, which are the run's own.

/// The flow an earlier run opened a session of this program with: the repository's own (`true`)
/// first, else the one of the same framework that opened sessions most often in other
/// repositories (`false`, never one that presents a token without a login).
pub fn learned_signin(book: Option<&str>, repository: Option<&str>, framework: &str) -> Option<(crate::signin::Flow, bool)> {
    let book = book.and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())?;
    let flow_of = |entry: &serde_json::Value| -> Option<crate::signin::Flow> {
        let flow: crate::signin::Flow = serde_json::from_value(entry.get("flow")?.clone()).ok()?;
        let named = |text: &str| !text.is_empty() && text.len() <= 120 && !text.chars().any(char::is_control);
        let known_account = ["known", "setup", "seeded", "source-default", "registered", "default", "token"].contains(&flow.account.as_str());
        (named(&flow.operator) && known_account).then_some(flow)
    };
    let count = |entry: &serde_json::Value, name: &str| entry.get(name).and_then(serde_json::Value::as_u64).unwrap_or(0);
    let last = |entry: &serde_json::Value| entry.get("last_opened_at").and_then(serde_json::Value::as_f64).unwrap_or(0.0);
    let repository = repository.map(str::to_lowercase).filter(|name| !name.is_empty());
    if let (Some(name), Some(signins)) = (&repository, book.get("signins").and_then(serde_json::Value::as_object)) {
        let own = signins
            .values()
            .filter(|entry| entry.get("repository").and_then(serde_json::Value::as_str).is_some_and(|known| known.to_lowercase() == *name))
            .filter_map(|entry| flow_of(entry).map(|flow| (count(entry, "opened"), last(entry), flow)))
            .filter(|(_, _, flow)| flow.framework == framework || flow.account == "token")
            .max_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)));
        if let Some((_, _, flow)) = own {
            return Some((flow, true));
        }
    }
    let frameworks = book.get("frameworks").and_then(serde_json::Value::as_object)?;
    frameworks
        .values()
        .filter_map(|entry| flow_of(entry).map(|flow| (count(entry, "opened"), entry.get("repositories").and_then(serde_json::Value::as_array).map_or(0, Vec::len), flow)))
        .filter(|(_, _, flow)| flow.framework == framework && flow.account != "token")
        .max_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)))
        .map(|(_, _, flow)| (flow, false))
}

/// What a run worked out that the next run of the same repository need not work out again, for
/// the controller's books: the start remedies of the programs that listened, the request shapes
/// that verified findings, the sign-in flows that opened sessions.
#[derive(Debug, Clone, Default)]
pub struct Worked {
    pub starts: Vec<StartedWith>,
    pub requests: Vec<LearnedRequest>,
    pub signins: Vec<crate::signin::Flow>,
}

impl Worked {
    pub fn signed_in(&mut self, flow: Option<&crate::signin::Flow>) {
        if let Some(flow) = flow.filter(|flow| !flow.operator.is_empty()) {
            if !self.signins.contains(flow) {
                self.signins.push(flow.clone());
            }
        }
    }
}

/// A candidate for tests elsewhere.
#[cfg(test)]
pub fn tests_candidate() -> Candidate {
    tests::candidate("path-traversal", "std::fs::read")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Analyzer, Entry, InputLocation, InputPlan, Severity, Sink, Source};

    pub fn candidate(class: &str, api: &str) -> Candidate {
        Candidate {
            class: class.into(),
            cwe: String::new(),
            severity: Severity::High,
            confidence: "high".into(),
            analyzer: Analyzer { name: "codeql".into(), version: None, rule: "rust/path-injection".into() },
            file: "src/main.rs".into(),
            function: None,
            source: Source { kind: "http".into(), expr: String::new(), name: None, file: "src/main.rs".into(), line: 1, col: 1 },
            sink: Sink { file: "src/main.rs".into(), api: api.into(), arg: None, line: 2, col: 1 },
            entry: Entry { kind: "http".into(), method: Some("POST".into()), route: Some("/x".into()), file: None, line: None, tool: None },
            auth: String::new(),
            trace: Vec::new(),
            fingerprint: "rss1-1".into(),
            title: String::new(),
            description: String::new(),
            remediation: String::new(),
            entry_alternatives: Vec::new(),
            input: Some(InputPlan { location: InputLocation::Json, names: vec!["path".into()], position: None, siblings: Vec::new(), encoding: None, prefix: None }),
            undrivable: None,
            security_severity: None,
        }
    }

    #[test]
    fn class_yields_are_read_as_rates() {
        let yields = class_yields(Some(r#"{"xss": 0.4, "path-traversal": 0.01, "bad": 7}"#));
        assert_eq!(yields.get("xss"), Some(&0.4));
        assert!(!yields.contains_key("bad"));
        assert!(class_yields(Some("not json")).is_empty());
    }

    #[test]
    fn an_executable_recipe_of_the_same_structure_teaches_what_to_try_first() {
        let book = r#"{"exploits": {
            "a": {"maturity": "executable", "signature": {"class": "path-traversal", "entry": "http", "input": "json", "sink": "std::fs::read", "session": "yes"},
                  "operators": {"sign-in": 3, "repair-fields": 1}, "spellings": {"absolute": 1, "dot-dot-deep": 2}},
            "b": {"maturity": "guidance", "signature": {"class": "path-traversal", "entry": "http", "input": "json", "sink": "std::fs::read", "session": "no"},
                  "operators": {"model-hint": 5}, "spellings": {"nested-dot-dot": 5}},
            "c": {"maturity": "executable", "signature": {"class": "path-traversal", "entry": "http", "input": "query", "sink": "std::fs::read", "session": "no"},
                  "operators": {"configuration-switch": 1}, "spellings": {"dot-dot": 1}}
        }}"#;
        let lessons = lessons(Some(book), &candidate("path-traversal", "std::fs::read"));
        assert_eq!(lessons.spellings, vec!["dot-dot-deep".to_string(), "absolute".to_string()]);
        assert_eq!(lessons.operators, vec!["sign-in".to_string(), "repair-fields".to_string()]);
        assert!(lessons.wants("sign-in"));
        assert!(super::lessons(Some(book), &candidate("ssrf", "std::fs::read")).is_empty());
        assert!(super::lessons(None, &candidate("path-traversal", "std::fs::read")).is_empty());
    }

    fn plan(stack: &str, start: &str, workdir: &str) -> BuildPlan {
        crate::build_agent::parse(&serde_json::json!({"stack": stack, "fetch": ["install"], "start": start, "workdir": workdir}).to_string()).unwrap()
    }

    fn entry(repository: &str, language: &str, manifests: &[&str], digest: &str, plan: serde_json::Value, source: &str, started: u64) -> serde_json::Value {
        serde_json::json!({"repository": repository, "language": language, "manifests": manifests, "manifests_digest": digest,
                           "plan": plan, "source": source, "started": started, "last_started_at": 1.0})
    }

    #[test]
    fn planning_by_model_reuses_only_a_model_plan_that_verified_findings() {
        let verified = serde_json::to_value(plan("java-wildfly", "/opt/wildfly/bin/standalone.sh", ".")).unwrap();
        let mut good = entry("o/app", "java", &["pom.xml"], "d1", verified, "model", 3);
        good["verified"] = serde_json::json!(2);
        let book = serde_json::json!({"builds": {"o/app|java|.": good}}).to_string();
        let here = manifests_of(&["pom.xml"], "d1");
        assert!(learned_model_build(Some(&book), "java", Some("o/app"), &here, &[], "").is_some_and(|(plan, mine)| plan.learned && !mine));
        let mut library = serde_json::from_str::<serde_json::Value>(&book).unwrap();
        library["builds"]["o/app|java|."]["program"] = serde_json::json!("app-audit");
        let library = library.to_string();
        assert_eq!(learned_model_build(Some(&library), "java", Some("o/app"), &here, &[], "app-audit").map(|(_, mine)| mine), Some(true), "made for this program");
        let unverified = serde_json::json!({"builds": {"o/app|java|.": entry("o/app", "java", &["pom.xml"], "d1", serde_json::to_value(plan("java-tomcat", "catalina.sh run", ".")).unwrap(), "model", 5)}}).to_string();
        assert!(learned_model_build(Some(&unverified), "java", Some("o/app"), &here, &[], "").is_none(), "it verified nothing");
        let mut convention = entry("o/app", "java", &["pom.xml"], "d1", serde_json::to_value(plan("java-maven", "java -jar app.jar", ".")).unwrap(), "convention", 1);
        convention["verified"] = serde_json::json!(4);
        let by_convention = serde_json::json!({"builds": {"o/app|java|.": convention}}).to_string();
        assert!(learned_model_build(Some(&by_convention), "java", Some("o/app"), &here, &[], "").is_none(), "no model wrote it");
    }

    fn manifests_of(files: &[&str], digest: &str) -> Manifests {
        Manifests { files: files.iter().map(|file| file.to_string()).collect(), digest: digest.to_string() }
    }

    #[test]
    fn a_repository_is_built_again_with_the_plan_that_started_its_program() {
        let started = serde_json::to_value(plan("python", ".venv/bin/python app.py", ".")).unwrap();
        let api = serde_json::to_value(plan("node", "node server.js", "api")).unwrap();
        let book = serde_json::json!({"builds": {
            "o/app|python|.": entry("o/app", "python", &["requirements.txt"], "d1", started.clone(), "model", 2),
            "o/app|javascript|api": entry("o/app", "javascript", &["api/package.json"], "d1", api, "convention", 1),
            "o/tampered|python|.": entry("o/tampered", "python", &["requirements.txt"], "d9",
                                         serde_json::json!({"stack": "python", "start": "sudo python app.py"}), "model", 9),
        }})
        .to_string();
        let here = manifests_of(&["Dockerfile", "requirements.txt"], "d2");
        let reused = learned_build(Some(&book), "python", Some("O/App"), &here, &["app.py".to_string()]).expect("the repository's own plan");
        assert!(reused.learned && !reused.by_convention);
        assert_eq!(reused.start, ".venv/bin/python app.py");
        assert_eq!(build_step(&reused), "learned-build");
        // Another repository, language or set of manifests is not this program.
        assert!(learned_build(Some(&book), "python", Some("o/other"), &here, &[]).is_none());
        assert!(learned_build(Some(&book), "ruby", Some("o/app"), &here, &[]).is_none());
        assert!(learned_build(Some(&book), "python", Some("o/app"), &manifests_of(&["pyproject.toml"], "d3"), &[]).is_none(), "its manifest is gone");
        // A plan learned for one directory serves the findings in it, not elsewhere.
        let node = manifests_of(&["api/package.json", "web/package.json"], "d4");
        assert!(learned_build(Some(&book), "javascript", Some("o/app"), &node, &["web/src/x.js".to_string()]).is_none());
        assert_eq!(learned_build(Some(&book), "javascript", Some("o/app"), &node, &["api/routes/x.js".to_string()]).unwrap().relative_workdir(), "api");
        // Without a name, only manifests of the same names and contents.
        assert!(learned_build(Some(&book), "python", None, &here, &[]).is_none());
        assert!(learned_build(Some(&book), "python", None, &manifests_of(&["requirements.txt"], "d1"), &[]).is_some());
        // A plan of the shape no model's would be accepted in is not used.
        assert!(learned_build(Some(&book), "python", Some("o/tampered"), &here, &[]).is_none());
        assert!(learned_build(None, "python", Some("o/app"), &here, &[]).is_none());
        assert!(learned_build(Some("not json"), "python", Some("o/app"), &here, &[]).is_none());
    }

    #[test]
    fn the_build_agent_is_shown_plans_that_started_programs_of_the_same_stack_elsewhere() {
        let maven = |start: &str| serde_json::to_value(plan("java-maven", start, ".")).unwrap();
        let gradle = serde_json::to_value(plan("java-gradle", "java -jar build/libs/a.jar", ".")).unwrap();
        let book = serde_json::json!({"builds": {
            "own": entry("o/self", "java", &["pom.xml"], "d0", maven("java -jar own.jar"), "model", 9),
            "gradle": entry("o/g", "java", &["build.gradle"], "d1", gradle, "model", 9),
            "convention": entry("o/c", "java", &["pom.xml"], "d2", maven("java -jar c.jar"), "convention", 5),
            "model": entry("o/m", "java", &["pom.xml"], "d3", maven("java -jar m.jar"), "model", 1),
            "same-plan": entry("o/n", "java", &["pom.xml"], "d4", maven("java -jar m.jar"), "model", 1),
            "node": entry("o/js", "javascript", &["package.json"], "d5", serde_json::to_value(plan("node", "npm start", ".")).unwrap(), "model", 3),
        }})
        .to_string();
        let examples = build_examples(Some(&book), "java", Some("o/self"), &manifests_of(&["pom.xml"], "dx"));
        let starts: Vec<&str> = examples.iter().map(|example| example.plan.start.as_str()).collect();
        assert_eq!(starts, vec!["java -jar m.jar", "java -jar c.jar", "java -jar build/libs/a.jar"], "the same build tool first, a model's plan first, one plan once");
        assert!(examples.iter().all(|example| example.plan.stack.starts_with("java-")), "the stack's own");
        assert_eq!(examples[0].manifests, vec!["pom.xml".to_string()]);
        let book_with_more = serde_json::json!({"builds": (0..6).map(|n| (format!("k{n}"), entry(&format!("o/r{n}"), "java", &["pom.xml"], "d", maven(&format!("java -jar {n}.jar")), "model", 1))).collect::<serde_json::Map<_, _>>()}).to_string();
        assert_eq!(build_examples(Some(&book_with_more), "java", None, &manifests_of(&["pom.xml"], "")).len(), MAX_BUILD_EXAMPLES);
        assert!(build_examples(None, "java", None, &Manifests::default()).is_empty());
    }

    #[test]
    fn only_a_plan_whose_program_listened_is_reported() {
        let mut learned = plan("node", "node old.js", ".");
        learned.learned = true;
        let mut convention = plan("node", "npm start", ".");
        convention.by_convention = true;
        let manifests = manifests_of(&["package.json"], "d");
        assert!(started_build(Some(&learned), None, "javascript", manifests.clone(), "").is_none(), "nothing listened: nothing to learn");
        let replaced = started_build(Some(&learned), Some(&convention), "javascript", manifests.clone(), "").unwrap();
        assert_eq!((replaced.source.as_str(), replaced.listened, replaced.stack.as_str()), ("convention", true, "node"));
        assert_eq!(replaced.instead_of.as_ref().map(|plan| plan.start.as_str()), Some("node old.js"), "the learned plan it replaces");
        assert_eq!(build_step(&convention), "convention-build");
        let again = started_build(Some(&learned), Some(&learned), "javascript", manifests.clone(), "").unwrap();
        assert_eq!((again.source.as_str(), again.instead_of.is_none()), ("learned", true));
        let model = plan("node", "node server.js", ".");
        assert_eq!(build_step(&model), "model-build");
        let reported = serde_json::to_value(started_build(None, Some(&model), "javascript", manifests, "api").unwrap()).unwrap();
        assert_eq!(reported["plan"], serde_json::json!({"stack": "node", "fetch": ["install"], "build": [], "start": "node server.js", "env": {}, "workdir": "."}));
        assert!(reported.get("instead_of").is_none());
        assert_eq!(reported["program"], "api", "the program it was made for");
    }

    #[test]
    fn a_repository_is_told_by_its_manifests() {
        let root = crate::util::temp_dir("spector-manifests").unwrap();
        for (file, text) in [("package.json", "{}"), ("api/pom.xml", "<project/>"), ("web/App.csproj", "<Project/>"), ("README.md", "# x"),
                             ("node_modules/x/package.json", "{}"), ("tests/requirements.txt", "x"), ("a/b/c/Gemfile", "x")] {
            std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            std::fs::write(root.join(file), text).unwrap();
        }
        let found = manifests(&root);
        assert_eq!(found.files, vec!["api/pom.xml".to_string(), "package.json".to_string(), "web/App.csproj".to_string()]);
        assert_eq!(found.digest, manifests(&root).digest);
        std::fs::write(root.join("api/pom.xml"), "<project><x/></project>").unwrap();
        assert_ne!(found.digest, manifests(&root).digest, "the digest covers the contents");
        let _ = std::fs::remove_dir_all(&root);
    }

    fn remedies() -> StartRemedies {
        StartRemedies {
            args: vec!["serve".into(), "--port".into(), "8080".into(), "--jwt-secret".into(), "0123456789abcdef0123456789abcdef".into(), "--api-token=s3cr3t-value-1234".into()],
            env: [("DASHBOARD_URL", "http://127.0.0.1:9"), ("APP_SECRET_KEY", "5f3a9c1e7b2d4f6a"), ("SESSION_KEY", "WlpaWlpaWlpaWlo=")].into_iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(),
            workdir: Some(String::new()),
            files: vec![ConfigFile { path: "server/config.toml".into(), example: "server/config.example.toml".into() }],
            writable: vec!["/data".into()],
        }
    }

    #[test]
    fn the_remedies_a_program_listened_with_are_kept_without_their_secrets() {
        assert!(started_with("rust", ".#app", &StartRemedies::default(), false, None).is_none(), "nothing to learn of a start that needed nothing");
        let reported = started_with("rust", ".#app", &remedies(), false, None).unwrap();
        assert!(reported.listened && !reported.learned && reported.instead_of.is_none());
        let kept = &reported.remedies;
        assert_eq!(kept.env["DASHBOARD_URL"], "http://127.0.0.1:9", "a setting that is no secret is kept as it was");
        assert_eq!(kept.env["APP_SECRET_KEY"], "spector-regenerate:hex:16");
        assert_eq!(kept.env["SESSION_KEY"], "spector-regenerate:base64:16");
        assert_eq!(&kept.args[..4], &["serve", "--port", "8080", "--jwt-secret"]);
        assert_eq!(kept.args[4], "spector-regenerate:hex:32");
        assert_eq!(kept.args[5], "--api-token=spector-regenerate:text:17");
        let text = serde_json::to_string(&reported).unwrap();
        for secret in ["5f3a9c1e7b2d4f6a", "0123456789abcdef0123456789abcdef", "s3cr3t-value-1234", "WlpaWlpaWlpaWlo="] {
            assert!(!text.contains(secret), "{secret} is in {text}");
        }
        // Each run gets values of the same shapes, its own.
        let fresh = regenerated(kept.clone());
        assert_eq!(fresh.env["DASHBOARD_URL"], "http://127.0.0.1:9");
        assert_eq!(fresh.env["APP_SECRET_KEY"].len(), 16);
        assert!(fresh.env["APP_SECRET_KEY"].bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(fresh.env["SESSION_KEY"].len(), 16);
        assert_eq!(fresh.args[4].len(), 32);
        assert!(fresh.args[5].starts_with("--api-token=") && fresh.args[5].len() == "--api-token=".len() + 17, "{}", fresh.args[5]);
        assert_ne!(regenerated(kept.clone()).env["APP_SECRET_KEY"], fresh.env["APP_SECRET_KEY"]);
        // The book's remedies that did not start the program are named, so they are dropped.
        let replaced = started_with("rust", ".#app", &StartRemedies::default(), false, Some(&remedies())).unwrap();
        assert!(replaced.remedies.is_empty());
        assert_eq!(replaced.instead_of.unwrap().env["APP_SECRET_KEY"], "spector-regenerate:hex:16");
        assert!(secret_name("--auth-token") && secret_name("DB_PASS") && secret_name("ACCESS_KEY") && !secret_name("DASHBOARD_URL") && !secret_name("--port"));
    }

    #[test]
    fn a_program_starts_again_with_the_remedies_it_listened_with() {
        let kept = serde_json::to_value(scrubbed(&remedies())).unwrap();
        let entry = |repository: &str, language: &str, program: &str, remedies: serde_json::Value, started: u64| {
            serde_json::json!({"repository": repository, "language": language, "program": program, "remedies": remedies, "started": started})
        };
        let book = serde_json::json!({"builds": {}, "starts": {
            "o/app|rust|.#app": entry("o/app", "rust", ".#app", kept.clone(), 2),
            "o/tampered|rust|.#app": entry("o/tampered", "rust", ".#app", serde_json::json!({
                "args": ["serve\u{0}rm"], "env": {"LD_PRELOAD": "/tmp/x.so", "PATH": "/tmp", "SPECTOR_DEBUG": "0"},
                "workdir": "../../etc", "files": [{"path": "../x.toml", "example": "x.example.toml"}]}), 9),
            "o/partly|rust|.#app": entry("o/partly", "rust", ".#app", serde_json::json!({"env": {"LD_PRELOAD": "/x", "RUST_MODE": "dev"}}), 1),
        }})
        .to_string();
        let again = learned_start(Some(&book), "rust", Some("O/App"), ".#app").expect("the repository's own remedies");
        assert_eq!(&again.args[..3], &["serve", "--port", "8080"]);
        assert_eq!(again.env["DASHBOARD_URL"], "http://127.0.0.1:9");
        assert!(!again.env["APP_SECRET_KEY"].starts_with("spector-regenerate"), "a secret gets a value of its own");
        assert_eq!(again.workdir.as_deref(), Some(""));
        assert_eq!(again.files[0].example, "server/config.example.toml");
        assert_eq!(again.writable, vec!["/data".to_string()]);
        // Another repository, language or program is not this program.
        assert!(learned_start(Some(&book), "rust", Some("o/other"), ".#app").is_none());
        assert!(learned_start(Some(&book), "go", Some("o/app"), ".#app").is_none());
        assert!(learned_start(Some(&book), "rust", Some("o/app"), "api#server").is_none());
        assert!(learned_start(Some(&book), "rust", None, ".#app").is_none());
        // The book is a file on a shared host: what no remedy may give a program is left out.
        assert!(learned_start(Some(&book), "rust", Some("o/tampered"), ".#app").is_none());
        let partly = learned_start(Some(&book), "rust", Some("o/partly"), ".#app").unwrap();
        assert_eq!(partly.env.keys().collect::<Vec<_>>(), vec!["RUST_MODE"]);
        assert!(learned_start(None, "rust", Some("o/app"), ".#app").is_none());
        assert!(learned_start(Some("not json"), "rust", Some("o/app"), ".#app").is_none());
        let launch = crate::project::Launch {
            package: "app".into(),
            bin: "server".into(),
            package_dir: "api/".into(),
            workspace_dir: String::new(),
            dependency_digest: String::new(),
            has_lockfile: false,
            plan: None,
        };
        assert_eq!(program_key(&launch), "api#server");
        assert_eq!(program_key(&crate::project::Launch { package_dir: String::new(), ..launch }), ".#server");
    }

    fn routed(route: &str, location: InputLocation, name: &str) -> Candidate {
        let mut candidate = candidate("ssrf", "requests.get");
        candidate.source.file = "app/views.py".into();
        candidate.source.line = 40;
        candidate.sink.file = "app/views.py".into();
        candidate.sink.line = 44;
        candidate.entry = Entry { kind: "http".into(), method: Some("POST".into()), route: Some(route.into()), file: None, line: None, tool: None };
        candidate.input = Some(InputPlan {
            location,
            names: vec![name.into()],
            position: None,
            siblings: vec![crate::model::Sibling { location: InputLocation::Json, name: "kind".into(), ty: "String".into(), value: Some("image".into()) }],
            encoding: Some("base64".into()),
            prefix: None,
        });
        candidate
    }

    #[test]
    fn a_request_shape_that_verified_is_tried_for_a_finding_of_the_same_handler() {
        let verified = routed("/api/items/{item_id}/fetch", InputLocation::Path, "item_id");
        let setup = vec![crate::hint::Setup { method: "POST".into(), route: "/api/items".into(), json: None, form: None }];
        let shape = shape_of(&verified, &setup).expect("a shape");
        assert_eq!(shape.route.as_deref(), Some("/api/items/{INPUT}/fetch"), "the input's own placeholder is the hint's");
        assert_eq!((shape.method.as_deref(), shape.location.as_deref(), shape.name.as_deref()), (Some("POST"), Some("path"), Some("item_id")));
        assert_eq!(shape.siblings.get("kind").map(String::as_str), Some("image"));
        assert_eq!((shape.setup.len(), shape.encoding.as_deref()), (1, Some("base64")));
        assert!(shape_of(&routed("/x", InputLocation::Tool, "q"), &[]).is_none(), "what a model's suggestion cannot be is not kept");

        let entry = |repository: &str, function: Option<&str>, line: usize, input: &str, class: &str, shape: &crate::hint::Hint, verified: u64| {
            serde_json::json!({"repository": repository, "file": "app/views.py", "function": function, "lines": [line, line + 4],
                               "input": input, "class": class, "shape": shape, "verified": verified})
        };
        let other_input = crate::hint::parse(r#"{"method": "GET", "route": "/api/preview", "location": "query", "name": "src"}"#).unwrap();
        let book = serde_json::json!({"requests": {
            "a": entry("o/app", None, 38, "item_id", "ssrf", &shape, 1),
            "b": entry("o/app", None, 36, "src", "ssrf", &other_input, 5),
            "far": entry("o/app", None, 400, "item_id", "ssrf", &other_input, 9),
            "bad": entry("o/app", None, 40, "item_id", "ssrf", &crate::hint::Hint { route: Some("http://evil/x".into()), ..other_input.clone() }, 99),
        }})
        .to_string();
        let mut next = routed("/fetch", InputLocation::Json, "item_id");
        next.entry.route = None;
        next.entry.kind = "request".into();
        // Another revision: the handler moved a few lines; the shape of the same input first.
        next.source.line = 45;
        let found = learned_request(Some(&book), Some("O/App"), &next, None).expect("the handler's shape");
        assert_eq!(found, shape);
        let applied = crate::hint::apply(&next, &found).unwrap();
        assert_eq!(applied.entry.route.as_deref(), Some("/api/items/{item_id}/fetch"));
        // Another input of the same handler: the route and the method, not where that input goes.
        let mut sibling = next.clone();
        sibling.input.as_mut().unwrap().names = vec!["callback".into()];
        let borrowed = learned_request(Some(&book), Some("o/app"), &sibling, None).unwrap();
        assert_eq!((borrowed.route.as_deref(), borrowed.name.as_deref(), borrowed.location.as_deref()), (Some("/api/items/{INPUT}/fetch"), None, None), "the nearest");
        assert_eq!(borrowed.encoding, None, "how another input is encoded is its own");
        // A handler of another function, another file or another repository is not this one.
        next.function = Some("fetch_item".into());
        assert!(learned_request(Some(&book), Some("o/app"), &next, None).is_some(), "a shape kept without a function matches by its lines");
        let named = serde_json::json!({"requests": {"a": entry("o/app", Some("preview"), 40, "item_id", "ssrf", &shape, 1)}}).to_string();
        assert!(learned_request(Some(&named), Some("o/app"), &next, None).is_none());
        next.source.file = "app/other.py".into();
        assert!(learned_request(Some(&book), Some("o/app"), &next, None).is_none());
        assert!(learned_request(Some(&book), Some("o/else"), &sibling, None).is_none());
        assert!(learned_request(None, Some("o/app"), &sibling, None).is_none());
    }

    #[test]
    fn a_shape_of_another_declared_route_a_few_lines_away_is_another_handlers() {
        // vulnerable-java-application: the SSRF verified at `POST /test-website` (line 7) is not
        // the request of the command injection in `testDomain` (line 3), 4 lines above.
        let root = crate::util::temp_dir("spector-learned-handlers").unwrap();
        let file = "src/main/java/app/MainController.java";
        std::fs::create_dir_all(root.join("src/main/java/app")).unwrap();
        std::fs::write(
            root.join(file),
            "@RestController\npublic class MainController {\n  @RequestMapping(method=RequestMethod.POST, value=\"/test-domain\", consumes=\"application/json\")\n  public ResponseEntity<String> testDomain(@RequestBody DomainTestRequest request) {\n    return ok(service.testDomain(request.domainName));\n  }\n  @RequestMapping(method=RequestMethod.POST, value=\"/test-website\", consumes=\"application/json\")\n  public ResponseEntity<String> testWebsite(@RequestBody WebsiteTestRequest request) {\n    return ok(service.testWebsite(request));\n  }\n}\n",
        )
        .unwrap();
        let shape = crate::hint::parse(r#"{"method": "POST", "route": "/test-website", "location": "json", "name": "url"}"#).unwrap();
        let book = serde_json::json!({"requests": {"a": {"repository": "o/app", "file": file, "lines": [8, 8], "input": "url", "class": "ssrf", "shape": shape, "verified": 1}}}).to_string();
        let mut domain = routed("/x", InputLocation::Json, "domainName");
        (domain.entry.route, domain.entry.kind, domain.source.file, domain.source.line) = (None, "request".into(), file.into(), 4);
        assert_eq!(crate::conventions::route(&root, file, 4).map(|(_, route)| route).as_deref(), Some("/test-domain"));
        assert!(learned_request(Some(&book), Some("o/app"), &domain, Some(&root)).is_none(), "another declared route");
        assert!(learned_request(Some(&book), Some("o/app"), &domain, None).is_some(), "without the checkout, by its lines");
        let mut website = domain.clone();
        website.source.line = 9;
        assert!(learned_request(Some(&book), Some("o/app"), &website, Some(&root)).is_some(), "the same declared route");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_line_that_declared_a_route_a_model_found_is_kept_as_evidence() {
        let root = crate::util::temp_dir("spector-route-line").unwrap();
        std::fs::create_dir_all(root.join("app")).unwrap();
        std::fs::write(
            root.join("app/views.py"),
            "import requests\n\napi = Blueprint('api', __name__, url_prefix='/api/v1')\n\n@api.route('/items/<int:item_id>/fetch', methods=['POST'])\ndef fetch(item_id):\n    url = request.json['url']\n    return requests.get(url).text\n",
        )
        .unwrap();
        std::fs::write(root.join("app/web.py"), "def page():\n    return fetch('/api/v1/other/fetch')\n").unwrap();
        let found = route_declaration(&root, "app/views.py", 7, "/api/v1/items/{INPUT}/fetch").expect("the declaration");
        assert_eq!((found.file.as_str(), found.line), ("app/views.py", 5));
        assert_eq!(found.text, "@api.route('/items/<int:item_id>/fetch', methods=['POST'])");
        assert_eq!(found.pattern, "@api.route('…', methods=['…'])");
        // In another file of the program, when the handler's own does not spell it.
        std::fs::write(root.join("app/urls.py"), "urlpatterns = [\n    path('reports/<slug:name>/export', views.export),\n]\n").unwrap();
        let elsewhere = route_declaration(&root, "app/views.py", 7, "/reports/{INPUT}/export").unwrap();
        assert_eq!((elsewhere.file.as_str(), elsewhere.line), ("app/urls.py", 2));
        assert!(route_declaration(&root, "app/views.py", 7, "/nothing/like/it").is_none());
        assert!(route_declaration(&root, "app/views.py", 7, "/{INPUT}").is_none(), "a route of placeholders only names nothing");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_repository_signs_in_first_as_it_did_and_a_framework_as_its_programs_did_most() {
        let flow = |framework: &str, operator: &str, account: &str, login: &str| {
            serde_json::to_value(crate::signin::Flow {
                framework: framework.into(),
                operator: operator.into(),
                account: account.into(),
                login: (!login.is_empty()).then(|| crate::signin::FlowStep { method: "POST".into(), path: login.into(), ..Default::default() }),
                ..Default::default()
            })
            .unwrap()
        };
        let book = serde_json::json!({
            "signins": {
                "o/app|1": {"repository": "o/app", "flow": flow("django", "django-superuser", "known", "/admin/login/"), "opened": 3, "last_opened_at": 1.0},
                "o/app|2": {"repository": "o/app", "flow": flow("django", "sign-in", "registered", "/accounts/login/"), "opened": 1, "last_opened_at": 2.0},
                "o/tok|1": {"repository": "o/tok", "flow": flow("rust-routes", "seeded-token", "token", ""), "opened": 2},
                "o/odd|1": {"repository": "o/odd", "flow": flow("django", "sign-in", "stolen", "/x"), "opened": 9},
            },
            "frameworks": {
                "django|a": {"flow": flow("django", "sign-in", "registered", "/accounts/login/"), "opened": 7, "repositories": ["d1", "d2"]},
                "django|b": {"flow": flow("django", "django-superuser", "known", "/admin/login/"), "opened": 4, "repositories": ["d3"]},
                "rust-routes|t": {"flow": flow("rust-routes", "seeded-token", "token", ""), "opened": 30, "repositories": ["d4"]},
            },
        })
        .to_string();
        let (own, mine) = learned_signin(Some(&book), Some("O/App"), "django").unwrap();
        assert!(mine);
        assert_eq!((own.operator.as_str(), own.account.as_str()), ("django-superuser", "known"), "the repository's own, opened most often");
        let (shared, mine) = learned_signin(Some(&book), Some("o/new"), "django").unwrap();
        assert!(!mine);
        assert_eq!(shared.login.unwrap().path, "/accounts/login/", "the framework's flow that opened most sessions");
        let (token, mine) = learned_signin(Some(&book), Some("o/tok"), "rust-routes").unwrap();
        assert_eq!((token.operator.as_str(), mine), ("seeded-token", true));
        assert!(learned_signin(Some(&book), Some("o/new"), "rust-routes").is_none(), "another repository's token is no flow to try");
        assert!(learned_signin(Some(&book), Some("o/odd"), "flask").is_none(), "an account the engine does not know is no flow");
        assert!(learned_signin(None, Some("o/app"), "django").is_none());
    }
}

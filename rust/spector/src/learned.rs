//! What the engine learned from earlier verifications (`SPECTOR_EXPLOIT_RECIPE_BOOK`, kept by
//! the online controller): for findings of the same structure (class, entry kind, how the input
//! arrives, the sink's API), the remedies that made them verify and the spellings of the attacks
//! that did. Only a recipe seen in independent repositories (`executable`) is acted on, and it
//! only changes the order in which the built-in steps are tried; the oracles decide as always.
//!
//! And the plans that built and started programs (`SPECTOR_BUILD_BOOK`): a repository's own plan
//! is tried before its stack's convention and the model, and the build agent is shown plans that
//! started other programs of the same stack.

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
pub fn started_build(first: Option<&BuildPlan>, listened: Option<&BuildPlan>, language: &str, manifests: Manifests) -> Option<StartedBuild> {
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
                .then(a.started.cmp(&b.started))
                .then(a.last.total_cmp(&b.last))
        })
        .map(|build| BuildPlan { learned: true, by_convention: false, ..build.plan })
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
        assert!(started_build(Some(&learned), None, "javascript", manifests.clone()).is_none(), "nothing listened: nothing to learn");
        let replaced = started_build(Some(&learned), Some(&convention), "javascript", manifests.clone()).unwrap();
        assert_eq!((replaced.source.as_str(), replaced.listened, replaced.stack.as_str()), ("convention", true, "node"));
        assert_eq!(replaced.instead_of.as_ref().map(|plan| plan.start.as_str()), Some("node old.js"), "the learned plan it replaces");
        assert_eq!(build_step(&convention), "convention-build");
        let again = started_build(Some(&learned), Some(&learned), "javascript", manifests.clone()).unwrap();
        assert_eq!((again.source.as_str(), again.instead_of.is_none()), ("learned", true));
        let model = plan("node", "node server.js", ".");
        assert_eq!(build_step(&model), "model-build");
        let reported = serde_json::to_value(started_build(None, Some(&model), "javascript", manifests).unwrap()).unwrap();
        assert_eq!(reported["plan"], serde_json::json!({"stack": "node", "fetch": ["install"], "build": [], "start": "node server.js", "env": {}, "workdir": "."}));
        assert!(reported.get("instead_of").is_none());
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
}

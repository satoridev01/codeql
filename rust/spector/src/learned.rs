//! What the engine learned from earlier verifications (`SPECTOR_EXPLOIT_RECIPE_BOOK`, kept by
//! the online controller): for findings of the same structure (class, entry kind, how the input
//! arrives, the sink's API), the remedies that made them verify and the spellings of the attacks
//! that did. Only a recipe seen in independent repositories (`executable`) is acted on, and it
//! only changes the order in which the built-in steps are tried; the oracles decide as always.

use std::collections::BTreeMap;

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
}

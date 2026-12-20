//! The data that crosses the adapter's boundaries.
//!
//! `Candidate` is the spector candidate contract (one static source-to-sink flow with enough
//! structure to plan an exploit). `Finding` is a candidate plus what verification and fixing
//! established, and `Report` is what a run hands to Satori.

use serde::{Deserialize, Serialize};

pub const TOOL_NAME: &str = "codeql";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const ADAPTER_NAME: &str = "codeql-rust";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// CodeQL's `security-severity` is a CVSS-style score.
    pub fn from_score(score: f64) -> Severity {
        if score >= 9.0 {
            Severity::Critical
        } else if score >= 7.0 {
            Severity::High
        } else if score >= 4.0 {
            Severity::Medium
        } else {
            Severity::Low
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(text: &str) -> Option<Severity> {
        match text.to_ascii_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Analyzer {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub rule: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Source {
    /// http, cli, stdin, file, env, socket, library.
    pub kind: String,
    pub expr: String,
    /// The resolved input name when the expression is coarse (a whole query or body object).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub file: String,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sink {
    pub file: String,
    pub api: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg: Option<String>,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Entry {
    /// http, mcp, cli, stdin, file, socket, library, unknown.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// For an MCP entry, the tool a `tools/call` request names (the route is the endpoint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
}

impl Entry {
    pub fn unknown() -> Entry {
        Entry { kind: "unknown".to_string(), ..Entry::default() }
    }

    /// `GET /files`, the form a person reads.
    pub fn label(&self) -> Option<String> {
        if let (Some(tool), Some(route)) = (&self.tool, &self.route) {
            return Some(format!("MCP tool `{tool}` at {route}"));
        }
        // A program's own protocol on its port: no method or route to name.
        if self.kind == "socket" {
            return Some("a raw TCP connection".to_string());
        }
        match (&self.method, &self.route) {
            (Some(method), Some(route)) => Some(format!("{method} {route}")),
            (None, Some(route)) => Some(route.clone()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceStep {
    pub file: String,
    pub line: usize,
    #[serde(default)]
    pub col: usize,
    pub step: String,
}

/// Where a request carries the attacker's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InputLocation {
    Query,
    Path,
    Json,
    Form,
    Body,
    Header,
    /// A cookie of the `Cookie` header, by name.
    Cookie,
    /// An argument of an MCP `tools/call` request, by name.
    Tool,
    /// A field of a `multipart/form-data` body that also uploads a file (the verifier adds the
    /// file part; when the input is that part, the value is its file name).
    Multipart,
    /// The fragment of a page's URL (`#…`), which a page's own scripts read
    /// (`location.hash`, `location.href`): it never reaches the server.
    Fragment,
}

/// A value another input of the same request needs so the handler accepts it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sibling {
    pub location: InputLocation,
    pub name: String,
    /// The Rust type as written, used to pick a value the extractor will deserialize.
    pub ty: String,
    /// A value to send instead of one picked by type (a model's request hint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// How the tainted value is delivered. This is the adapter's own planning data; it travels
/// with the candidate so `verify` does not need to parse the project again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputPlan {
    pub location: InputLocation,
    /// Field, parameter or header names worth trying, most likely first.
    pub names: Vec<String>,
    /// For a path input taken by position (`Path<(String, u32)>`), the placeholder index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub siblings: Vec<Sibling>,
    /// How the handler decodes the input before using it (`base64`, `base64url`, `hex`, `url`):
    /// every value the verifier sends is encoded that way first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    /// A value of the shape the program's validator asks for (`https://example.com/` where it
    /// wants a URL), written before every value the verifier sends in the input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub class: String,
    pub cwe: String,
    pub severity: Severity,
    /// `proven-flow` when the analyzer resolved every step, `heuristic` otherwise.
    pub confidence: String,
    pub analyzer: Analyzer,
    /// The sink's file, relative to the repository root.
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    pub source: Source,
    pub sink: Sink,
    pub entry: Entry,
    pub auth: String,
    #[serde(default)]
    pub trace: Vec<TraceStep>,
    pub fingerprint: String,
    pub title: String,
    pub description: String,
    pub remediation: String,
    /// Other routes that reach the same handler.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entry_alternatives: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<InputPlan>,
    /// Why this candidate cannot be driven from outside, when it cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undrivable: Option<String>,
    /// The analyzer's own score, when it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_severity: Option<f64>,
}

/// The file `scan` writes and `verify` reads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateFile {
    pub tool: Tool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<Git>,
    /// False when the analyzer did not extract every file, so flows may be missing.
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    pub version: String,
    pub adapter: String,
}

impl Tool {
    pub fn current() -> Tool {
        Tool {
            name: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
            adapter: ADAPTER_NAME.to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Git {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default)]
    pub dirty: bool,
}

/// One request sent as a control, and what it showed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Control {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub observed: String,
    pub passed: bool,
}

/// The exact reproduction of a verified exploit.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Poc {
    /// A copyable command with the host parameterized as `TARGET_HOST`.
    pub command: String,
    pub method: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The response excerpt that carries the proof, or the transcript of the request whose
    /// effect was observed elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    pub evidence: String,
    /// `oracle-proof`: the response itself shows the oracle. `sink-bound-transcript`: the
    /// oracle was a state change or a callback, and this request executed the planned sink.
    pub output_safety: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<Control>,
    /// A harmless follow-up that shows what the verified sink can do in readable form (the
    /// output of `id` run through an injected command). It never decides the verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demonstration: Option<Demonstration>,
    /// The marker's hit mirrored to Satori's public callback service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback: Option<crate::callback::Relay>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Demonstration {
    pub what: String,
    /// The request, as a copyable command.
    pub command: String,
    pub output: String,
    /// The whole response to that request, when it carries the output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Exploitation {
    /// verified, not-reproduced, skipped.
    pub outcome: String,
    /// Why it was skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// How it was verified, in one sentence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tried: Option<usize>,
    /// The signal that proved it: canary-file-read, canary-file-written, canary-directory-listed,
    /// canary-directory-deleted, command-effect, computed-query-value, query-differential,
    /// marker-hit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle: Option<String>,
    /// unique_per_run, distinctive_system, state_differential. Never `generic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// The marker in front of the planned sink ran while the proving request was served.
    /// Always true for `verified`: without it an effect is reported as `skipped`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sink_observed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poc: Option<Poc>,
    /// The privileges the verified request needed: `low` (an account anyone can register),
    /// `high` (the program's administrator, or its own access token); none without a session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileges: Option<String>,
    /// What changed the outcome, beyond the built-in request: the remedies the verifier applied
    /// (`sign-in`, the web frameworks' own sign-ins `spring-default-user`,
    /// `spring-configured-user`, `django-superuser`, `identity-register`, `identity-api`,
    /// `seeded-token`, `written-token`, `re-encode`, `placeholder-relocation`, `repair-fields`,
    /// `configuration-switch`, `request-switch`: the other fields the handler reads set to
    /// `true`), a route and input read from the program's own pages
    /// (`crawled-route`), and the kind of change a model suggested (`model-hint`, with
    /// `hint:route`, `hint:method`, `hint:location`, `hint:name`, `hint:siblings`, `hint:setup`),
    /// and what the books of earlier runs of the repository gave (`learned-start`: the remedies
    /// its program listened with; `learned-request`: a request shape that verified a finding of
    /// the same handler; `learned-signin`: the sign-in flow that opened its sessions), and
    /// `reserve` for a candidate over the budget attacked because its program verified none of
    /// the budget's (`--reserve-until`).
    /// Structure only: what the engine learns its exploit recipes from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled_by: Vec<String>,
    /// Every remedy and model suggestion that was tried for it, whatever came of it (with
    /// `enabled_by`, the ledger of which operators pay off).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tried_by: Vec<String>,
    /// The spelling of the attack that verified it (`dot-dot`, `absolute`, `semicolon` ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spelling: Option<String>,
}

impl Exploitation {
    pub fn skipped(reason: impl Into<String>) -> Exploitation {
        Exploitation {
            outcome: "skipped".to_string(),
            reason: Some(reason.into()),
            how: None,
            tried: None,
            oracle: None,
            oracle_kind: None,
            strategy: None,
            runtime: None,
            sink_observed: false,
            poc: None,
            privileges: None,
            enabled_by: Vec::new(),
            tried_by: Vec::new(),
            spelling: None,
        }
    }

    pub fn not_reproduced(tried: usize) -> Exploitation {
        Exploitation { outcome: "not-reproduced".to_string(), tried: Some(tried), ..Exploitation::skipped("") }
            .without_reason()
    }

    fn without_reason(mut self) -> Exploitation {
        self.reason = None;
        self
    }

    pub fn is_verified(&self) -> bool {
        self.outcome == "verified"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rejected {
    pub strategy: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Fix {
    /// proven, unproven, unsupported.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// llm, replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// sha256 of the file the diff applies to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_fingerprint: Option<String>,
    /// Unified diff, relative to the repository root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub benign_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proof_controls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<Rejected>,
    /// The fix recipes the model was shown (`recipes/fix.json`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipes: Vec<String>,
}

impl Fix {
    pub fn unsupported(reason: impl Into<String>) -> Fix {
        Fix { outcome: "unsupported".to_string(), reason: Some(reason.into()), ..Fix::default() }
    }

    pub fn unproven(reason: impl Into<String>, attempts: usize, rejected: Vec<Rejected>) -> Fix {
        Fix {
            outcome: "unproven".to_string(),
            reason: Some(reason.into()),
            attempts: Some(attempts),
            rejected,
            ..Fix::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    #[serde(flatten)]
    pub candidate: Candidate,
    /// Sink `file:line`.
    pub resource: String,
    /// The annotated code excerpt, Markdown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected: Option<String>,
    /// CVSS 4.0, for verified findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_vector: Option<String>,
    pub exploitation: Exploitation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<Fix>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub tool: Tool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<Git>,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub findings: Vec<Finding>,
    /// The plan a planned program listened with, for the controller's build book.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_build: Option<crate::learned::StartedBuild>,
    /// The start remedies each program listened with, for the build book.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub start_remedies: Vec<crate::learned::StartedWith>,
    /// The request shapes that verified findings of handlers whose route the source did not say,
    /// for the request book.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_shapes: Vec<crate::learned::LearnedRequest>,
    /// How sessions were opened, for the request book: names, never a password or a token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signin_flows: Vec<crate::signin::Flow>,
}

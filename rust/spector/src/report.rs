//! Report output.
//!
//! Two JSON shapes are written from the same data:
//!
//! * `spector` is the adapter contract (`contracts/report.schema.json`): `entry` is the
//!   structured entry point.
//! * `json` is what Satori's findings parser reads today (a spector report, recognized by its content):
//!   `entry` is the readable `GET /route` string, and the structured form moves to
//!   `entry_point`.

use anyhow::{Context, Result};
use serde_json::Value;

use crate::model::{Finding, Report, Severity};

pub fn to_spector_json(report: &Report) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

pub fn to_satori_json(report: &Report) -> String {
    let mut value = serde_json::to_value(report).unwrap_or(Value::Null);
    if let Some(findings) = value.get_mut("findings").and_then(Value::as_array_mut) {
        for (finding, source) in findings.iter_mut().zip(&report.findings) {
            let Some(object) = finding.as_object_mut() else { continue };
            if let Some(entry) = object.remove("entry") {
                object.insert("entry_point".to_string(), entry);
            }
            if let Some(label) = source.candidate.entry.label() {
                object.insert("entry".to_string(), Value::String(label));
            }
            // The reviewer and the fixer read the planning data from the candidate file;
            // a tracker has no use for it.
            object.remove("input");
            object.remove("entry_alternatives");
        }
    }
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
}

/// Reads a report in either shape.
pub fn from_json(text: &str) -> Result<Report> {
    let mut value: Value = serde_json::from_str(text).context("the report is not valid JSON")?;
    if let Some(findings) = value.get_mut("findings").and_then(Value::as_array_mut) {
        for finding in findings {
            let Some(object) = finding.as_object_mut() else { continue };
            if let Some(entry_point) = object.remove("entry_point") {
                object.insert("entry".to_string(), entry_point);
            }
        }
    }
    serde_json::from_value(value).context("the report does not have the expected shape")
}

fn outcome_label(finding: &Finding) -> String {
    let exploitation = &finding.exploitation;
    match exploitation.outcome.as_str() {
        "verified" => "VERIFIED".to_string(),
        "not-reproduced" => format!("not reproduced ({} requests)", exploitation.tried.unwrap_or(0)),
        _ => "skipped".to_string(),
    }
}

pub fn to_text(report: &Report) -> String {
    let mut text = String::new();
    let verified = report.findings.iter().filter(|finding| finding.exploitation.is_verified()).count();
    let proven = report
        .findings
        .iter()
        .filter(|finding| finding.fix.as_ref().is_some_and(|fix| fix.outcome == "proven"))
        .count();
    text.push_str(&format!(
        "{} {} ({}): {} finding(s), {} verified, {} fix(es) proven{}\n",
        report.tool.name,
        report.tool.version,
        report.tool.adapter,
        report.findings.len(),
        verified,
        proven,
        if report.complete { "" } else { " [analysis incomplete]" }
    ));
    for note in &report.notes {
        text.push_str(&format!("note: {note}\n"));
    }
    for finding in &report.findings {
        let candidate = &finding.candidate;
        text.push_str(&format!(
            "\n[{}] {} ({})\n  {}  {}\n  exploitation: {}\n",
            candidate.severity.as_str().to_uppercase(),
            candidate.title,
            candidate.cwe,
            finding.resource,
            candidate.fingerprint,
            outcome_label(finding)
        ));
        if let Some(how) = &finding.exploitation.how {
            text.push_str(&format!("    {how}\n"));
        }
        if let Some(reason) = &finding.exploitation.reason {
            text.push_str(&format!("    {reason}\n"));
        }
        if let Some(poc) = &finding.exploitation.poc {
            text.push_str(&format!("    {}\n", poc.command));
            for control in &poc.controls {
                text.push_str(&format!("    control: {} [{}]\n", control.label, if control.passed { "held" } else { "FAILED" }));
            }
        }
        if let Some(fix) = &finding.fix {
            text.push_str(&format!("  fix: {}", fix.outcome));
            if let Some(strategy) = &fix.strategy {
                text.push_str(&format!(" ({strategy}, {} attempt(s))", fix.attempts.unwrap_or(1)));
            }
            text.push('\n');
            if let Some(reason) = &fix.reason {
                text.push_str(&format!("    {reason}\n"));
            }
            for rejected in &fix.rejected {
                text.push_str(&format!("    rejected: {}\n", rejected.reason.lines().next().unwrap_or("")));
            }
            if let Some(diff) = &fix.diff {
                for line in diff.lines() {
                    text.push_str(&format!("    {line}\n"));
                }
            }
        }
    }
    text
}

/// 1 when a finding at or above `fail_on` exists. A verified finding counts at its
/// severity; so does an unverified one, because `--fail-on` is a gate on what was found.
pub fn has_finding_at(report: &Report, fail_on: Severity) -> bool {
    report.findings.iter().any(|finding| finding.candidate.severity >= fail_on)
}

/// Drops findings below `minimum`.
pub fn retain_severity(report: &mut Report, minimum: Severity) {
    report.findings.retain(|finding| finding.candidate.severity >= minimum);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Analyzer, Candidate, Entry, Exploitation, Sink, Source, Tool};

    fn report() -> Report {
        let candidate = Candidate {
            class: "path-traversal".to_string(),
            cwe: "CWE-22".to_string(),
            severity: Severity::High,
            confidence: "proven-flow".to_string(),
            analyzer: Analyzer { name: "codeql".to_string(), version: Some("2.27.7".to_string()), rule: "rust/path-injection".to_string() },
            file: "src/main.rs".to_string(),
            function: Some("download".to_string()),
            source: Source { kind: "http".to_string(), expr: "Path(name): Path<String>".to_string(), name: None, file: "src/main.rs".to_string(), line: 66, col: 19 },
            sink: Sink { file: "src/main.rs".to_string(), api: "std::fs::read".to_string(), arg: Some("path".to_string()), line: 68, col: 19 },
            entry: Entry { kind: "http".to_string(), method: Some("GET".to_string()), route: Some("/download/{name}".to_string()), file: Some("src/main.rs".to_string()), line: Some(165), tool: None },
            auth: "none-detected".to_string(),
            trace: Vec::new(),
            fingerprint: "rss1-0123456789abcdef".to_string(),
            title: "Path traversal in GET /download/{name}".to_string(),
            description: "d".to_string(),
            remediation: "r".to_string(),
            entry_alternatives: Vec::new(),
            input: None,
            undrivable: None,
            security_severity: Some(7.5),
        };
        Report {
            tool: Tool::current(),
            git: None,
            complete: true,
            notes: Vec::new(),
            findings: vec![Finding {
                candidate,
                resource: "src/main.rs:68".to_string(),
                affected: None,
                cvss_vector: None,
                exploitation: Exploitation::not_reproduced(12),
                fix: None,
            }],
            started_build: None,
            start_remedies: Vec::new(),
            request_shapes: Vec::new(),
            signin_flows: Vec::new(),
        }
    }

    #[test]
    fn the_satori_shape_carries_what_the_parser_requires() {
        let value: Value = serde_json::from_str(&to_satori_json(&report())).unwrap();
        let finding = &value["findings"][0];
        // Required by Satori's parser: title, class, description, sink.file and sink.line.
        assert!(finding["title"].is_string() && finding["class"].is_string() && finding["description"].is_string());
        assert_eq!(finding["sink"]["file"], "src/main.rs");
        assert_eq!(finding["sink"]["line"], 68);
        assert_eq!(finding["entry"], "GET /download/{name}");
        assert_eq!(finding["entry_point"]["kind"], "http");
        assert_eq!(finding["exploitation"]["outcome"], "not-reproduced");
        assert_eq!(finding["exploitation"]["tried"], 12);
        assert_eq!(value["tool"]["name"], "codeql");
    }

    #[test]
    fn the_spector_shape_keeps_the_structured_entry_and_both_shapes_read_back() {
        let original = report();
        let spector: Value = serde_json::from_str(&to_spector_json(&original)).unwrap();
        assert_eq!(spector["findings"][0]["entry"]["route"], "/download/{name}");
        for text in [to_spector_json(&original), to_satori_json(&original)] {
            let read = from_json(&text).unwrap();
            assert_eq!(read.findings[0].candidate.entry.route.as_deref(), Some("/download/{name}"));
            assert_eq!(read.findings[0].candidate.fingerprint, "rss1-0123456789abcdef");
        }
    }

    #[test]
    fn severity_gates() {
        let mut report = report();
        assert!(has_finding_at(&report, Severity::High));
        assert!(!has_finding_at(&report, Severity::Critical));
        retain_severity(&mut report, Severity::Critical);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn the_text_form_names_the_outcome() {
        let text = to_text(&report());
        assert!(text.contains("1 finding(s), 0 verified"));
        assert!(text.contains("not reproduced (12 requests)"));
    }
}

//! Reads the parts of a CodeQL SARIF log the adapter needs: results with their data-flow
//! paths, the rule metadata, and the extraction statistics.

use std::collections::HashMap;

use anyhow::{anyhow, Context, Result};
use serde_json::Value;

/// A source location. Lines and columns are 1-based; `end_col` is exclusive, as in SARIF.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Location {
    /// Relative to the source root with forward slashes, when the file is inside it.
    pub file: String,
    /// False for a location in a dependency or the standard library.
    pub in_source_root: bool,
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub location: Location,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct RawResult {
    pub rule: String,
    pub message: String,
    pub location: Location,
    /// Every path the analyzer gave from a source to this sink.
    pub flows: Vec<Vec<Step>>,
    /// The result's related locations (the source of a flow given without a path).
    pub related: Vec<Location>,
}

#[derive(Debug, Clone, Default)]
pub struct Rule {
    pub name: String,
    pub security_severity: Option<f64>,
    pub precision: Option<String>,
    pub cwes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Log {
    pub analyzer_version: Option<String>,
    pub rules: HashMap<String, Rule>,
    pub results: Vec<RawResult>,
    /// Files the extractor could not read completely.
    pub files_with_errors: u64,
    pub extraction_errors: u64,
}

impl Log {
    /// True when the extractor reported no file it could not extract.
    pub fn complete(&self) -> bool {
        self.files_with_errors == 0 && self.extraction_errors == 0
    }
}

pub fn parse(text: &str) -> Result<Log> {
    let root: Value = serde_json::from_str(text).context("the SARIF log is not valid JSON")?;
    let runs = root
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("the SARIF log has no `runs` array"))?;
    let mut log = Log::default();
    for run in runs {
        let driver = &run["tool"]["driver"];
        if log.analyzer_version.is_none() {
            log.analyzer_version = driver["semanticVersion"].as_str().map(str::to_string);
        }
        collect_rules(driver, &mut log.rules);
        for extension in run["tool"]["extensions"].as_array().into_iter().flatten() {
            collect_rules(extension, &mut log.rules);
        }
        for metric in run["properties"]["metricResults"].as_array().into_iter().flatten() {
            let value = metric["value"].as_f64().unwrap_or(0.0).max(0.0) as u64;
            match metric["message"]["text"].as_str() {
                Some("Files extracted - with errors") => log.files_with_errors = log.files_with_errors.max(value),
                Some("Extraction errors") => log.extraction_errors = log.extraction_errors.max(value),
                _ => {}
            }
        }
        for result in run["results"].as_array().into_iter().flatten() {
            let Some(rule) = result["ruleId"].as_str() else { continue };
            let Some(location) = result["locations"].get(0).and_then(location_of) else { continue };
            let flows = result["codeFlows"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|flow| flow["threadFlows"].as_array().into_iter().flatten())
                .map(|thread| {
                    thread["locations"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|step| {
                            let location = location_of(&step["location"])?;
                            let message = step["location"]["message"]["text"].as_str().unwrap_or("").to_string();
                            Some(Step { location, message })
                        })
                        .collect::<Vec<_>>()
                })
                .filter(|steps| !steps.is_empty())
                .collect();
            let related = result["relatedLocations"].as_array().into_iter().flatten().filter_map(location_of).collect();
            log.results.push(RawResult {
                rule: rule.to_string(),
                message: result["message"]["text"].as_str().unwrap_or("").to_string(),
                location,
                flows,
                related,
            });
        }
    }
    Ok(log)
}

fn collect_rules(component: &Value, rules: &mut HashMap<String, Rule>) {
    for rule in component["rules"].as_array().into_iter().flatten() {
        let Some(id) = rule["id"].as_str() else { continue };
        let properties = &rule["properties"];
        let cwes = properties["tags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|tag| tag.strip_prefix("external/cwe/cwe-"))
            .filter_map(|number| number.parse::<u32>().ok())
            .map(|number| format!("CWE-{number}"))
            .collect();
        rules.insert(
            id.to_string(),
            Rule {
                name: properties["name"].as_str().or(rule["name"].as_str()).unwrap_or(id).to_string(),
                security_severity: properties["security-severity"]
                    .as_str()
                    .and_then(|score| score.parse().ok())
                    .or(properties["security-severity"].as_f64()),
                precision: properties["precision"].as_str().map(str::to_string),
                cwes,
            },
        );
    }
}

fn location_of(node: &Value) -> Option<Location> {
    let physical = &node["physicalLocation"];
    let uri = physical["artifactLocation"]["uri"].as_str()?;
    let region = &physical["region"];
    let line = region["startLine"].as_u64()? as usize;
    let col = region["startColumn"].as_u64().unwrap_or(1) as usize;
    let end_line = region["endLine"].as_u64().map(|value| value as usize).unwrap_or(line);
    let end_col = region["endColumn"].as_u64().map(|value| value as usize).unwrap_or(col);
    let relative = physical["artifactLocation"]["uriBaseId"].as_str() == Some("%SRCROOT%")
        || !(uri.starts_with('/') || uri.contains("://") || uri.starts_with("file:"));
    Some(Location {
        file: percent_decode(uri),
        in_source_root: relative && !uri.starts_with("../"),
        line,
        col,
        end_line,
        end_col,
    })
}

/// SARIF artifact URIs are percent-encoded; file names with spaces are common.
fn percent_decode(uri: &str) -> String {
    let bytes = uri.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let pair = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
            if let Some(byte) = pair.and_then(|pair| u8::from_str_radix(pair, 16).ok()) {
                decoded.push(byte);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// The text a location covers in `source`. Columns count UTF-16 code units, which is what
/// CodeQL writes (`columnKind: utf16CodeUnits`).
pub fn snippet(source: &str, location: &Location) -> Option<String> {
    let lines: Vec<&str> = source.split('\n').collect();
    let first = lines.get(location.line.checked_sub(1)?)?;
    if location.end_line <= location.line {
        let start = utf16_offset(first, location.col);
        let end = utf16_offset(first, location.end_col).max(start);
        return Some(first[start..end].to_string());
    }
    let mut text = first[utf16_offset(first, location.col)..].to_string();
    for line in lines.iter().take(location.end_line - 1).skip(location.line) {
        text.push('\n');
        text.push_str(line);
    }
    if let Some(last) = lines.get(location.end_line - 1) {
        text.push('\n');
        text.push_str(&last[..utf16_offset(last, location.end_col)]);
    }
    Some(text)
}

/// Byte offset of a 1-based UTF-16 column in `line`, clamped to the line.
pub fn utf16_offset(line: &str, col: usize) -> usize {
    let mut units = 1;
    for (offset, character) in line.char_indices() {
        if units >= col {
            return offset;
        }
        units += character.len_utf16();
    }
    line.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "runs": [{
        "tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.27.7", "rules": [
          {"id": "rust/path-injection", "properties": {"name": "Uncontrolled data used in path expression",
            "tags": ["security", "external/cwe/cwe-022", "external/cwe/cwe-073"],
            "precision": "high", "security-severity": "7.5"}}]}},
        "properties": {"metricResults": [
          {"value": 0, "message": {"text": "Files extracted - with errors"}},
          {"value": 2, "message": {"text": "Extraction errors"}}]},
        "results": [{
          "ruleId": "rust/path-injection",
          "message": {"text": "This path depends on a [user-provided value](1)."},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/main.rs", "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": 68, "startColumn": 19, "endColumn": 23}}}],
          "codeFlows": [{"threadFlows": [{"locations": [
            {"location": {"physicalLocation": {"artifactLocation": {"uri": "src/main.rs", "uriBaseId": "%SRCROOT%"},
              "region": {"startLine": 165, "startColumn": 40, "endColumn": 48}}, "message": {"text": "download"}}},
            {"location": {"physicalLocation": {"artifactLocation": {"uri": "file:///home/u/.cargo/registry/src/x/lib.rs"},
              "region": {"startLine": 3, "startColumn": 1, "endLine": 4, "endColumn": 2}}, "message": {"text": "lib"}}}
          ]}]}]
        }]
      }]
    }"#;

    #[test]
    fn reads_results_rules_and_statistics() {
        let log = parse(SAMPLE).unwrap();
        assert_eq!(log.analyzer_version.as_deref(), Some("2.27.7"));
        assert!(!log.complete());
        let rule = &log.rules["rust/path-injection"];
        assert_eq!(rule.security_severity, Some(7.5));
        assert_eq!(rule.cwes, vec!["CWE-22", "CWE-73"]);
        let result = &log.results[0];
        assert_eq!((result.location.line, result.location.col, result.location.end_col), (68, 19, 23));
        assert_eq!(result.flows.len(), 1);
        assert_eq!(result.flows[0][0].message, "download");
        assert!(result.flows[0][0].location.in_source_root);
        assert!(!result.flows[0][1].location.in_source_root);
        assert_eq!(result.flows[0][1].location.end_line, 4);
    }

    #[test]
    fn snippets_follow_utf16_columns() {
        let source = "let é = read(path);\nsecond line";
        let location = Location { file: String::new(), in_source_root: true, line: 1, col: 14, end_line: 1, end_col: 18 };
        assert_eq!(snippet(source, &location).unwrap(), "path");
        let spanning = Location { line: 1, col: 9, end_line: 2, end_col: 7, ..location };
        assert_eq!(snippet(source, &spanning).unwrap(), "read(path);\nsecond");
    }

    #[test]
    fn decodes_artifact_uris() {
        assert_eq!(percent_decode("src/my%20file.rs"), "src/my file.rs");
        assert_eq!(percent_decode("src/100%.rs"), "src/100%.rs");
    }
}

//! The Go facts (`go/spector/*` results of `ql/go-facts`) and the join that turns a Go alert into
//! an HTTP entry: the innermost route handler that contains a step of the flow, from the source
//! onward (or, failing that, the handlers that reach the source's function), its routes, and the
//! input the flow starts at (the sink fact's `inputs=` entry for this source, or a source fact at
//! a step: named first, then the latest step, then the most direct accessor).

use std::collections::HashMap;

use crate::model::InputLocation;
use crate::sarif::{Location, Log, RawResult};

pub const RULE_PREFIX: &str = "go/spector/";

/// A location as an exact region: file, start line, start column, end line, end column.
type Region = (String, usize, usize, usize, usize);

fn region(location: &Location) -> Region {
    (location.file.clone(), location.line, location.col, location.end_line, location.end_col)
}

/// `file:sl:sc-el:ec`, the end column exclusive as in SARIF.
fn span(text: &str) -> Option<Region> {
    let (file, rest) = text.rsplit_once(':').and_then(|(head, end_col)| {
        let (head, end_line) = head.rsplit_once('-').map(|(head, end_line)| (head, end_line))?;
        let (head, start_col) = head.rsplit_once(':')?;
        let (file, start_line) = head.rsplit_once(':')?;
        Some((file.to_string(), (start_line.parse().ok()?, start_col.parse().ok()?, end_line.parse().ok()?, end_col.parse().ok()?)))
    })?;
    Some((file, rest.0, rest.1, rest.2, rest.3))
}

fn contains(outer: &Region, inner: &Region) -> bool {
    outer.0 == inner.0 && (outer.1, outer.2) <= (inner.1, inner.2) && (inner.3, inner.4) <= (outer.3, outer.4)
}

fn size(span: &Region) -> (usize, usize) {
    (span.3 - span.1, if span.3 == span.1 { span.4.saturating_sub(span.2) } else { span.4 })
}

/// A fact's fields: `key=value;…`, braces doubled by SARIF undone, `%3B` and `%25` decoded.
fn fields(message: &str) -> HashMap<String, String> {
    let text = message.replace("{{", "{").replace("}}", "}");
    text.split(';')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (key.to_string(), value.replace("%3B", ";").replace("%25", "%")))
        .collect()
}

#[derive(Default)]
pub struct GoFacts {
    sources: HashMap<Region, Vec<HashMap<String, String>>>,
    sinks: HashMap<Region, Vec<HashMap<String, String>>>,
    handlers: HashMap<Region, Vec<HashMap<String, String>>>,
}

/// What the join found for one alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoEntry {
    /// (method, path), every route that reaches the handler; the first is the one driven.
    pub routes: Vec<(String, String)>,
    pub location: Option<InputLocation>,
    pub name: Option<String>,
}

impl GoFacts {
    pub fn read(log: &Log) -> GoFacts {
        let mut facts = GoFacts::default();
        for result in log.results.iter().filter(|result| result.rule.starts_with(RULE_PREFIX)) {
            // CodeQL merges results that share a location: one fact per line.
            for line in result.message.lines() {
                let fact = fields(line);
                match result.rule.trim_start_matches(RULE_PREFIX) {
                    "source-facts" => facts.sources.entry(region(&result.location)).or_default().push(fact),
                    "sink-facts" => facts.sinks.entry(region(&result.location)).or_default().push(fact),
                    "entry-facts" => {
                        let role = fact.get("role").map(String::as_str).unwrap_or_default();
                        if let Some(handler) = fact.get("handler").and_then(|text| span(text)) {
                            if role == "handler" || role == "middleware" {
                                facts.handlers.entry(handler).or_default().push(fact);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        facts
    }

    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty() && self.sources.is_empty()
    }

    /// The entry of a Go alert, when the facts recover one.
    pub fn entry(&self, alert: &RawResult) -> Option<GoEntry> {
        let sink = region(&alert.location);
        let mut threads: Vec<Vec<Region>> = alert.flows.iter().map(|flow| flow.iter().map(|step| region(&step.location)).collect()).collect();
        if threads.is_empty() {
            // A source that is itself the sink's argument comes with no path, only the related
            // location of the message's placeholder.
            threads.push(alert.related.iter().take(1).map(region).chain(std::iter::once(sink.clone())).collect());
        }
        let mut best: Option<GoEntry> = None;
        for steps in threads.iter().filter(|steps| !steps.is_empty()) {
            let first = &steps[0];
            let last = steps.last().unwrap_or(first);
            // 1. The sink fact's inputs that come from this flow's source (`go/request-forgery`
            //    reports the request call, with the sink as the flow's last step).
            let mut input: Option<(String, String)> = None;
            let mut sink_facts: Vec<&HashMap<String, String>> = self.sinks.get(&sink).into_iter().flatten().collect();
            if last != &sink {
                sink_facts.extend(self.sinks.get(last).into_iter().flatten());
            }
            for fact in sink_facts {
                for entry in fact.get("inputs").map(String::as_str).unwrap_or_default().split('|').filter(|entry| !entry.is_empty()) {
                    let Some((kind_name, source)) = entry.rsplit_once('@') else { continue };
                    let Some((kind, name)) = kind_name.split_once(':') else { continue };
                    if input.is_none() && span(source).as_ref() == Some(first) {
                        input = Some((kind.to_string(), name.to_string()));
                    }
                }
            }
            // 2. A source fact at a step: named first, then the latest step, then the lowest `pref`.
            if input.is_none() {
                let mut found: Vec<(u8, usize, usize, (String, String))> = Vec::new();
                for (index, step) in steps.iter().enumerate() {
                    for fact in self.sources.get(step).into_iter().flatten().filter(|fact| fact.get("model").map(String::as_str) == Some("remote")) {
                        let name = fact.get("name").cloned().unwrap_or_default();
                        let pref = fact.get("pref").and_then(|pref| pref.parse().ok()).unwrap_or(0);
                        found.push((u8::from(name.is_empty()), usize::MAX - index, pref, (fact.get("kind").cloned().unwrap_or_default(), name)));
                    }
                }
                found.sort();
                input = found.into_iter().next().map(|(_, _, _, input)| input);
            }
            // The entry: the innermost handler that contains a step, from the source onward;
            // failing that, the handlers that reach the source's function.
            let mut handler = steps.iter().find_map(|step| self.handlers.keys().filter(|span| contains(span, step)).min_by_key(|span| size(span)).cloned());
            if handler.is_none() {
                handler = self
                    .sources
                    .get(first)
                    .into_iter()
                    .flatten()
                    .flat_map(|fact| fact.get("handlers").map(String::as_str).unwrap_or_default().split(','))
                    .filter_map(span)
                    .find(|span| self.handlers.contains_key(span));
            }
            let routes: Vec<(String, String)> = handler
                .as_ref()
                .and_then(|handler| self.handlers.get(handler))
                .into_iter()
                .flatten()
                .filter(|fact| fact.get("prefix_resolved").map(String::as_str) != Some("false") && fact.get("path_const").map(String::as_str) != Some("false"))
                .filter_map(|fact| Some((fact.get("method")?.clone(), fact.get("path")?.clone())))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            let (location, name) = match &input {
                Some((kind, name)) => (input_location(kind), (!name.is_empty()).then(|| name.clone())),
                None => (None, None),
            };
            let candidate = GoEntry { routes, location, name };
            let complete = |entry: &GoEntry| !entry.routes.is_empty() && entry.name.is_some() && entry.location.is_some();
            if best.as_ref().is_none_or(|known| complete(&candidate) && !complete(known)) {
                best = Some(candidate);
            }
        }
        best.filter(|entry| !entry.routes.is_empty())
    }
}

/// Where a request carries an input of a fact's kind.
fn input_location(kind: &str) -> Option<InputLocation> {
    match kind {
        "query" | "url" => Some(InputLocation::Query),
        "path" | "route" => Some(InputLocation::Path),
        "form" => Some(InputLocation::Form),
        "multipart" => Some(InputLocation::Multipart),
        "json" => Some(InputLocation::Json),
        "header" => Some(InputLocation::Header),
        "body" => Some(InputLocation::Body),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sarif::Step;

    fn location(file: &str, line: usize, col: usize, end_line: usize, end_col: usize) -> Location {
        Location { file: file.to_string(), in_source_root: true, line, col, end_line, end_col }
    }

    fn result(rule: &str, message: &str, at: Location) -> RawResult {
        RawResult { rule: rule.to_string(), message: message.to_string(), location: at, flows: Vec::new(), related: Vec::new() }
    }

    #[test]
    fn a_go_alert_joins_its_handlers_route_and_input() {
        let log = Log {
            analyzer_version: None,
            rules: HashMap::new(),
            results: vec![
                result(
                    "go/spector/entry-facts",
                    "framework=gin;method=GET;path=/api/v1/users/:name;host=;handler=api.go:40:2-55:3;handler_name=users;role=handler;prefix_resolved=true;path_const=true;written=/users/:name\nframework=gin;method=GET;path=/api/v1/users/:name;host=;handler=api.go:10:1-12:2;handler_name=auth;role=middleware;prefix_resolved=true;path_const=true;written=/users/:name",
                    location("api.go", 30, 2, 30, 40),
                ),
                result("go/spector/source-facts", "model=remote;active=true;role=source;kind=path;name=name;pref=0;api=Param;src=api.go:45:9-45:24;fn=api.go:40:2-55:3;handlers=", location("api.go", 45, 9, 45, 24)),
                result("go/spector/sink-facts", "callee=database/sql.DB.Query;kinds=sql-injection;inputs=path:name@api.go:45:9-45:24;fn=api.go:40:2-55:3", location("api.go", 51, 18, 51, 40)),
                RawResult {
                    rule: "go/sql-injection".to_string(),
                    message: "query".to_string(),
                    location: location("api.go", 51, 18, 51, 40),
                    flows: vec![vec![
                        Step { location: location("api.go", 45, 9, 45, 24), message: "c.Param(\"name\")".into() },
                        Step { location: location("api.go", 51, 18, 51, 40), message: "q".into() },
                    ]],
                    related: Vec::new(),
                },
            ],
            files_with_errors: 0,
            extraction_errors: 0,
        };
        let facts = GoFacts::read(&log);
        let entry = facts.entry(&log.results[3]).unwrap();
        assert_eq!(entry.routes, vec![("GET".to_string(), "/api/v1/users/:name".to_string())]);
        assert_eq!(entry.location, Some(InputLocation::Path));
        assert_eq!(entry.name.as_deref(), Some("name"));
        assert_eq!(span("api.go:40:2-55:3"), Some(("api.go".to_string(), 40, 2, 55, 3)));
        assert_eq!(fields("path=/items/{{id}}%3Bx")["path"], "/items/{id};x");
    }
}

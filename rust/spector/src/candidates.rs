//! Turns the analyzer's results into spector candidates: the class, the sink API, the entry
//! point that reaches the source, and where in a request the attacker's value goes.
//!
//! Nothing the analyzer reports is dropped. A flow whose entry cannot be recovered becomes a
//! candidate with `entry.kind = unknown` and the reason, so the coverage gap is measurable.

use std::collections::HashMap;
use std::path::Path;

use crate::classes::{self, ClassInfo, Drive};
use crate::codeql;
use crate::model::{
    Analyzer, Candidate, Entry, InputLocation, InputPlan, Severity, Sibling, Sink, Source, TraceStep,
};
use crate::routes::{Extractor, Handler, Project, Route, SourceSite};
use crate::sarif::{self, Location, Log, RawResult, Step};
use crate::util;

const FACT_RULE_PREFIX: &str = "rust/spector/";
const MAX_TRACE_STEPS: usize = 40;
/// Flows of one alert that are examined for a source the driver can fill.
const MAX_FLOWS_PER_RESULT: usize = 8;

pub struct Built {
    pub candidates: Vec<Candidate>,
    pub notes: Vec<String>,
}

/// File contents by repository-relative path, read once.
struct Sources<'a> {
    root: &'a Path,
    cache: HashMap<String, Option<String>>,
}

impl Sources<'_> {
    fn text(&mut self, file: &str) -> Option<&str> {
        let root = self.root;
        self.cache
            .entry(file.to_string())
            .or_insert_with(|| std::fs::read_to_string(root.join(file)).ok())
            .as_deref()
    }

    fn snippet(&mut self, location: &Location) -> Option<String> {
        if !location.in_source_root {
            return None;
        }
        let text = self.text(&location.file)?;
        sarif::snippet(text, location).map(|snippet| snippet.split_whitespace().collect::<Vec<_>>().join(" "))
    }

    /// The whole line `location` starts on.
    fn line(&mut self, location: &Location) -> Option<String> {
        if !location.in_source_root {
            return None;
        }
        let text = self.text(&location.file)?;
        text.split('\n').nth(location.line.checked_sub(1)?).map(str::to_string)
    }

    /// The rest of the line after `location`: what reads a key of a collection the source is.
    fn after(&mut self, location: &Location) -> Option<String> {
        if !location.in_source_root {
            return None;
        }
        let text = self.text(&location.file)?;
        let line = text.split('\n').nth(location.end_line.max(location.line).checked_sub(1)?)?;
        Some(line[sarif::utf16_offset(line, location.end_col).min(line.len())..].to_string())
    }
}

/// What the fact queries said about one position.
#[derive(Default)]
struct Facts {
    /// (file, line) -> (column, callee).
    callees: HashMap<(String, usize), Vec<(usize, String)>>,
    /// (file, line) -> (column, threat model).
    models: HashMap<(String, usize), Vec<(usize, String)>>,
}

impl Facts {
    fn read(log: &Log) -> Facts {
        let mut facts = Facts::default();
        for result in &log.results {
            let key = (result.location.file.clone(), result.location.line);
            if result.rule == "rust/spector/sink-facts" {
                if let Some(callee) = codeql::fact(&result.message, "callee").filter(|callee| !callee.is_empty()) {
                    facts.callees.entry(key).or_default().push((result.location.col, callee.to_string()));
                }
            } else if result.rule == "rust/spector/source-facts" {
                if let Some(model) = codeql::fact(&result.message, "model") {
                    facts.models.entry(key).or_default().push((result.location.col, model.to_string()));
                }
            }
        }
        facts
    }

    /// The fact at `location`, or the nearest one on the same line.
    fn nearest<'a>(table: &'a HashMap<(String, usize), Vec<(usize, String)>>, location: &Location) -> Option<&'a str> {
        table
            .get(&(location.file.clone(), location.line))?
            .iter()
            .min_by_key(|(col, _)| col.abs_diff(location.col))
            .map(|(_, value)| value.as_str())
    }
}

pub fn build(root: &Path, log: &Log, project: &Project) -> Built {
    let facts = Facts::read(log);
    // The Go facts, when the scan ran them: the entry of a Go alert from CodeQL's own models.
    let go_facts = crate::go_facts::GoFacts::read(log);
    let mut sources = Sources { root, cache: HashMap::new() };
    let mut notes = Vec::new();
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut seen: Vec<(String, Location, Option<Location>)> = Vec::new();
    let mut unmapped: Vec<String> = Vec::new();

    for result in &log.results {
        if result.rule.starts_with(FACT_RULE_PREFIX) || result.rule.starts_with(crate::go_facts::RULE_PREFIX) {
            continue;
        }
        let rule_meta = log.rules.get(&result.rule);
        // JavaScript reports operator injection into a document query as SQL injection, its
        // message naming a "query object".
        let nosql = result.rule.ends_with("/sql-injection") && result.message.contains("query object");
        let info = match if nosql { classes::by_class("nosql-injection") } else { classes::by_rule(&result.rule) } {
            Some(info) => *info,
            // A security query that upstream added after this catalog was written is still
            // reported, under its own identifier.
            None if rule_meta.is_some_and(|rule| rule.security_severity.is_some()) => {
                if !unmapped.contains(&result.rule) {
                    unmapped.push(result.rule.clone());
                }
                generic_info()
            }
            None => continue,
        };
        // An alert can come with several flows, from different sources. The shortest one is
        // the analyzer's first choice, but a flow that starts at an input the driver can fill
        // is the one that can be proven: a sink reached from a numeric identifier and from
        // the request body is driven through the body.
        let mut flows: Vec<&Vec<Step>> = result.flows.iter().collect();
        flows.sort_by_key(|flow| flow.len());
        let mut built: Option<(Candidate, Option<Location>)> = None;
        for flow in flows.iter().take(MAX_FLOWS_PER_RESULT) {
            let source_step = flow.first().map(|step| step.location.clone());
            let attempt = candidate(result, Some(flow.as_slice()), &info, log, project, &facts, &mut sources);
            let drivable = attempt.undrivable.is_none();
            if built.is_none() || drivable {
                built = Some((attempt, source_step));
            }
            if drivable {
                break;
            }
        }
        let (built, source_step) = match built {
            Some(found) => found,
            None => (candidate(result, None, &info, log, project, &facts, &mut sources), None),
        };
        let mut built = built;
        if built.entry.kind == "request" && result.location.file.ends_with(".go") && !go_facts.is_empty() {
            // The route, the method and the input from the Go facts, in place of a model's guess.
            if let Some(found) = go_facts.entry(result) {
                if let (Some(location), Some(name)) = (found.location, found.name.clone()) {
                    let entry_of = |(method, path): &(String, String)| Entry {
                        kind: "http".to_string(),
                        method: Some(method.clone()),
                        route: Some(path.clone()),
                        file: Some(result.location.file.clone()),
                        line: None,
                        tool: None,
                    };
                    built.entry = entry_of(&found.routes[0]);
                    built.entry_alternatives = found.routes.iter().skip(1).map(entry_of).collect();
                    built.input = Some(InputPlan { location, names: vec![name.clone()], position: None, siblings: Vec::new(), encoding: None, prefix: None });
                    built.source.name = Some(name);
                }
            }
        }
        let key = (result.rule.clone(), result.location.clone(), source_step);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        candidates.push(built);
    }

    for rule in unmapped {
        notes.push(format!("`{rule}` is not in the adapter's class catalog; its results are reported without an oracle"));
    }
    if !project.unparsed().is_empty() {
        notes.push(format!(
            "{} source file(s) could not be parsed for entry points: {}",
            project.unparsed().len(),
            project.unparsed().iter().take(5).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    disambiguate(&mut candidates);
    candidates.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.undrivable.is_some().cmp(&b.undrivable.is_some()))
            .then(a.file.cmp(&b.file))
            .then(a.sink.line.cmp(&b.sink.line))
    });
    Built { candidates, notes }
}

fn generic_info() -> ClassInfo {
    ClassInfo {
        rule: "",
        class: "",
        cwe: "",
        severity: Severity::Medium,
        name: "",
        drive: Drive::NotYet("this query is not in the adapter's class catalog, so no oracle is mapped to it"),
        description: "",
        remediation: "See the analyzer's documentation for this query.",
        cvss_impact: "VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    }
}

#[allow(clippy::too_many_arguments)]
fn candidate(
    result: &RawResult,
    flow: Option<&[Step]>,
    info: &ClassInfo,
    log: &Log,
    project: &Project,
    facts: &Facts,
    sources: &mut Sources,
) -> Candidate {
    let rule_meta = log.rules.get(&result.rule);
    let class = if info.class.is_empty() {
        result.rule.trim_start_matches("rust/").to_string()
    } else {
        info.class.to_string()
    };
    let name = if info.name.is_empty() {
        rule_meta.map(|rule| rule.name.clone()).unwrap_or_else(|| class.clone())
    } else {
        info.name.to_string()
    };
    let cwe = if info.cwe.is_empty() {
        rule_meta.and_then(|rule| rule.cwes.first().cloned()).unwrap_or_else(|| "CWE-693".to_string())
    } else {
        info.cwe.to_string()
    };
    let score = rule_meta.and_then(|rule| rule.security_severity);
    let severity = score.map(Severity::from_score).unwrap_or(info.severity);
    let steps = flow.unwrap_or(&[]);

    // The sink.
    let sink_location = &result.location;
    let sink_arg = sources.snippet(sink_location);
    let api = Facts::nearest(&facts.callees, sink_location)
        .map(str::to_string)
        .or_else(|| sources.text(&sink_location.file).and_then(|text| written_callee(text, sink_location)))
        // What the sink's line calls, as written (`new URL(url).openConnection()`), when the
        // analyzer resolved no callee.
        .or_else(|| sources.line(sink_location).and_then(|line| written_call(&line)))
        .unwrap_or_else(|| "(unresolved call)".to_string());
    let sink_site = project.site_at(&sink_location.file, sink_location.line, sink_location.col);
    let function = sink_site.as_ref().and_then(|site| handler_name(&site.handler));

    // The source: the first step is where the analyzer's model introduced the taint (for a
    // web handler, the route registration); the handler parameter is the first step that
    // lies inside a parameter list.
    let registration = steps.first();
    let param_step = steps.iter().find_map(|step| {
        let site = project.site_at(&step.location.file, step.location.line, step.location.col)?;
        site.param.is_some().then_some((step, site))
    });
    let model = registration.and_then(|step| Facts::nearest(&facts.models, &step.location));

    let mut undrivable: Option<String> = None;
    let mut entry = Entry::unknown();
    let mut alternatives = Vec::new();
    let mut input = None;
    // A managed program's own socket (Java's, Python's, Go's): whether the flow reads one it
    // accepted (driven over its port) or one it opened itself (a client's, never driven).
    let managed_socket = registration
        .filter(|first| !native_file(&first.location.file))
        .and_then(|first| {
            let expr = sources.snippet(&first.location).unwrap_or_else(|| first.message.clone());
            let text = sources.text(&first.location.file)?.to_string();
            accepted_socket_read(&expr, &text)
        });
    let mut source = match &param_step {
        Some((step, site)) => {
            let routes = routes_for(project, site, registration);
            match routes.first() {
                Some(route) => {
                    entry = entry_of(route);
                    alternatives = routes.iter().skip(1).map(entry_of).collect();
                }
                None => {
                    undrivable = Some(format!(
                        "no route to the handler {} could be recovered from the source",
                        handler_name(&site.handler).map(|name| format!("`{name}`")).unwrap_or_else(|| "closure".to_string())
                    ));
                }
            }
            // A size is a number: for an allocation, a numeric input is the one to drive.
            match plan_input(site, steps, sources, class == "uncontrolled-allocation") {
                Ok(plan) => input = Some(plan),
                Err(reason) => undrivable = undrivable.or(Some(reason)),
            }
            Source {
                kind: "http".to_string(),
                expr: sources.snippet(&step.location).unwrap_or_else(|| step.message.clone()),
                name: input.as_ref().and_then(|plan: &InputPlan| plan.names.first().cloned()),
                file: step.location.file.clone(),
                line: step.location.line,
                col: step.location.col,
            }
        }
        None if model == Some("remote") && mcp_tool_of(project, registration).is_some() => {
            // An argument of an MCP tool call: the endpoint is the route, the tool and the
            // argument's name say where the value goes.
            let step = registration.expect("an MCP tool was found at the registration step");
            let tool = mcp_tool_of(project, registration).expect("checked above");
            let expr = sources.snippet(&step.location).unwrap_or_else(|| step.message.clone());
            match &tool.endpoint {
                Some(endpoint) => {
                    entry = Entry {
                        kind: "mcp".to_string(),
                        method: Some("POST".to_string()),
                        route: Some(endpoint.clone()),
                        file: Some(step.location.file.clone()),
                        line: Some(step.location.line),
                        tool: Some(tool.name.clone()),
                    };
                }
                None => {
                    undrivable = Some(format!(
                        "the MCP tool `{}` is served over standard input; the driver for MCP over standard input is not built yet",
                        tool.name
                    ));
                }
            }
            let line_text = sources.text(&step.location.file).and_then(|text| text.lines().nth(step.location.line.saturating_sub(1)).map(str::to_string));
            match mcp_input(&tool, &expr, line_text.as_deref(), step.location.col) {
                Ok(plan) => input = Some(plan),
                Err(reason) => undrivable = undrivable.or(Some(reason)),
            }
            Source {
                kind: "mcp".to_string(),
                expr,
                name: input.as_ref().and_then(|plan: &InputPlan| plan.names.first().cloned()),
                file: step.location.file.clone(),
                line: step.location.line,
                col: step.location.col,
            }
        }
        None if !sink_location.file.ends_with(".rs") && (registration.is_none() || model != Some("remote")) && unsourced_input(&info.class).is_some() => {
            // A query that reports a call with no flow from a request (a token decoded
            // without its signature checked, a cross-origin policy), or a flow from something
            // else (an exception's trace): the route around the call is left to the model, and
            // the input is the header the attack sets, or one the model names.
            let (location, header) = unsourced_input(&info.class).unwrap_or((InputLocation::Query, "q"));
            entry = Entry { kind: "request".to_string(), ..Entry::default() };
            input = Some(InputPlan { location, names: vec![header.to_string()], position: None, siblings: Vec::new(), encoding: None, prefix: None });
            Source {
                kind: "http".to_string(),
                expr: header.to_string(),
                name: Some(header.to_string()),
                file: sink_location.file.clone(),
                line: sink_location.line,
                col: sink_location.col,
            }
        }
        None if registration.is_some_and(|first| browser_source(&sources.snippet(&first.location).unwrap_or_else(|| first.message.clone())).is_some()) => {
            // A page's own script reads its URL (`location.hash`, `location.search`,
            // `document.URL`): the page is opened with the value in its URL, in a browser; it
            // never reaches the server. Its page is the application's root unless a model or the
            // book names another (a single-page application serves its routes from it).
            let first = registration.expect("checked above");
            let expr = sources.snippet(&first.location).unwrap_or_else(|| first.message.clone());
            let named = steps.iter().take(6).find_map(|step| sources.snippet(&step.location).and_then(|text| url_parameter_read(&text)));
            let (location, name) = match (browser_source(&expr), named) {
                (Some(InputLocation::Query), Some(name)) => (InputLocation::Query, name),
                (Some(InputLocation::Query), None) => (InputLocation::Query, "q".to_string()),
                (Some(location), _) => (location, "fragment".to_string()),
                (None, _) => (InputLocation::Fragment, "fragment".to_string()),
            };
            entry = Entry { kind: "browser".to_string(), method: Some("GET".to_string()), route: Some("/".to_string()), ..Entry::default() };
            input = Some(InputPlan { location, names: vec![name.clone()], position: None, siblings: Vec::new(), encoding: None, prefix: None });
            Source { kind: "browser".to_string(), expr, name: Some(name), file: first.location.file.clone(), line: first.location.line, col: first.location.col }
        }
        None if managed_socket == Some(true)
            || (registration.is_some_and(|first| {
                // CodeQL may mark only the buffer a read fills (`(char *)buf` of
                // `::read(getSocket(), (char *)buf, nbyte)`): its line says which read it is.
                let snippet = sources.snippet(&first.location).unwrap_or_else(|| first.message.clone());
                socket_read(&snippet) || (!embedded_http_read(&snippet) && sources.line(&first.location).is_some_and(|line| socket_read(&line)))
            }) && native_file(&sink_location.file)) =>
        {
            // A program reads a socket it accepted (a native one's `recv`, `recvfrom`,
            // `SSL_read`; Java's `getInputStream()` of an accepted `Socket`; Python's and Go's
            // reads of an accepted connection): not a web request, the bytes it is sent. The program is started as it listens, and the value
            // is written to its port as it is (a model may give the protocol's message to put
            // before it).
            let first = registration.expect("checked above");
            let expr = sources.snippet(&first.location).unwrap_or_else(|| first.message.clone());
            entry = Entry { kind: "socket".to_string(), method: Some("RAW".to_string()), route: Some(String::new()), ..Entry::default() };
            input = Some(InputPlan { location: InputLocation::Body, names: Vec::new(), position: None, siblings: Vec::new(), encoding: None, prefix: None });
            Source { kind: "socket".to_string(), expr, name: None, file: first.location.file.clone(), line: first.location.line, col: first.location.col }
        }
        None if managed_socket == Some(false) => {
            let first = registration.expect("a socket read is a step");
            undrivable = Some(
                "the source is the answer to a connection the program opens itself (an HTTP client's response, a socket it connected), which no request to the program carries"
                    .to_string(),
            );
            Source {
                kind: "client".to_string(),
                expr: sources.snippet(&first.location).unwrap_or_else(|| first.message.clone()),
                name: None,
                file: first.location.file.clone(),
                line: first.location.line,
                col: first.location.col,
            }
        }
        None if !sink_location.file.ends_with(".rs")
            && registration.is_some_and(|first| {
                // A native program's flow is a request only when an embedded HTTP server read it.
                !native_file(&sink_location.file) || embedded_http_read(&sources.snippet(&first.location).unwrap_or_else(|| first.message.clone()))
            }) =>
        {
            // Another language, whose entry points the adapter does not recover from the source:
            // the request is left to a model reading the handler before the attack (its route,
            // method, where the input goes); it suggests, the oracles decide.
            let first = registration.expect("checked above");
            let first_text = sources.snippet(&first.location).unwrap_or_else(|| first.message.clone());
            // Flask's and Django's flows start at the import (`from flask import request`): the
            // input is the first later step that reads a named field of the request.
            let accessor = if is_request_import(&first_text) {
                steps.iter().skip(1).find_map(|step| {
                    let text = sources.snippet(&step.location).unwrap_or_else(|| step.message.clone());
                    request_accessor(&text).map(|location| (step, text, location))
                })
            } else {
                None
            };
            let (step, expr, location) = match accessor {
                Some((step, text, location)) => (step, text, location),
                None => {
                    let location = request_accessor(&first_text)
                        .or_else(|| collection_location(&first_text, &first.location.file))
                        .unwrap_or(InputLocation::Query);
                    (first, first_text.clone(), location)
                }
            };
            let mut location = location;
            let mut guess = request_input_name(&expr);
            // A read through the request object whose first literal is not the key: a cookie or a
            // header by name (`request.COOKIES.get("token")`, `request.headers["X-Token"]`), or a
            // whole collection a method is called on (`request.body.decode('utf-8')`).
            match request_chain(&expr) {
                Some((Some(kind), key, true)) => {
                    location = kind;
                    guess = key;
                }
                Some((None, key, true)) if COLLECTIONS.contains(&key.as_str()) => guess = key,
                _ => {}
            }
            // A source that is a collection sent elsewhere than in the query (`req.cookies`).
            if let Some(kind) = collection_kind(&guess) {
                location = kind;
            }
            // `req.query[name]`: a collection indexed by a variable, which the source holds itself.
            let indexed = expr.rsplit_once('[').and_then(|(collection, rest)| {
                let collection = request_input_name(collection);
                if !COLLECTIONS.contains(&collection.as_str()) {
                    return None;
                }
                key_after(&format!("[{rest}")).map(|(key, literal)| (collection_kind(&collection), key, literal))
            });
            let read = if COLLECTIONS.contains(&guess.as_str()) {
                // The source is the collection (Ruby's `params`, `req.query`, `request.COOKIES`): the
                // key is read right after it on the line (`params[:name]`, `req.query.name`,
                // `.get("token")`), past the collections in between.
                sources.after(&step.location).as_deref().and_then(collection_read)
            } else {
                indexed
            };
            if let Some((kind, key, literal)) = read {
                if let Some(kind) = kind {
                    location = kind;
                }
                if literal {
                    guess = key;
                } else {
                    // A helper reading the key it was given (`req.query[name]` in
                    // `param(req, name)`): the literal is at the call, a later step.
                    let called = steps
                        .iter()
                        .skip_while(|later| !std::ptr::eq(*later, step))
                        .skip(1)
                        .find_map(|later| call_literal(&sources.snippet(&later.location)?));
                    guess = called.unwrap_or(key);
                }
            }
            // A NestJS handler's parameter: its decorator says where the input goes, and its name
            // when it gives one (`@Query('q') q`, `@Param('id') id`); `@Body() dto` is the whole body.
            let mut whole = COLLECTIONS.contains(&guess.as_str());
            let script = [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"].iter().any(|extension| step.location.file.ends_with(extension));
            let decorated = script
                .then(|| {
                    let line = sources.line(&step.location)?;
                    let before = &line[..sarif::utf16_offset(&line, step.location.col)];
                    nest_parameter(&before[before.trim_end().rfind('@')?..]).or_else(|| nest_parameter(&expr))
                })
                .flatten();
            // A Spring handler's parameter: its annotation says where the input goes
            // (`@RequestBody DomainTestRequest request` is the JSON body, its field read later).
            let java = [".java", ".kt"].iter().any(|extension| step.location.file.ends_with(extension));
            let decorated = decorated.or_else(|| {
                java.then(|| {
                    let line = sources.line(&step.location)?;
                    let parameter = parameter_at(&line, sarif::utf16_offset(&line, step.location.col));
                    parameter.match_indices('@').find_map(|(at, _)| spring_parameter(&parameter[at..]))
                })
                .flatten()
            });
            if let Some((decorated, named)) = decorated {
                location = decorated;
                whole = named.is_none();
                if let Some(named) = named {
                    guess = named;
                }
            }
            let python = step.location.file.ends_with(".py");
            // The collection a field is read from, for a Python body the handler parses itself.
            let mut collection = guess.clone();
            if whole {
                // Still the whole collection (`request.body`): the field a later step of the flow
                // takes from it (`{ hlsUrl } = request.body`, `data["url"]`, `body.url`,
                // `request.COOKIES.get("token")`); a whole request object is first narrowed to the
                // collection a later step reads of it (`request.body`, `request.COOKIES`).
                let line = sources.line(&step.location).unwrap_or_default();
                let later: Vec<(String, Option<String>)> = steps
                    .iter()
                    .skip_while(|later| !std::ptr::eq(*later, step))
                    .skip(1)
                    .take(8)
                    .filter_map(|later| Some((sources.snippet(&later.location)?, sources.after(&later.location))))
                    .collect();
                for (text, after) in &later {
                    if let Some((kind, field)) = field_read(text, &line) {
                        collection = guess.clone();
                        guess = field;
                        if let Some(kind) = kind {
                            location = kind;
                        }
                        break;
                    }
                    if guess == "request" || guess == "req" {
                        if let Some((kind, narrowed, _)) = request_chain(text).filter(|(_, key, literal)| *literal && COLLECTIONS.contains(&key.as_str())) {
                            location = kind.or_else(|| collection_location(text, &step.location.file)).unwrap_or(location);
                            guess = narrowed;
                            // The key read right after it on its line (`.get("token")`).
                            if let Some((kind, key, true)) = after.as_deref().and_then(collection_read).filter(|(_, key, _)| !COLLECTIONS.contains(&key.as_str())) {
                                collection = guess.clone();
                                guess = key;
                                if let Some(kind) = kind {
                                    location = kind;
                                }
                                break;
                            }
                        }
                    }
                }
                // Bytes read by key were parsed by the handler first: JSON when the flow says so.
                if python && collection == "body" && guess != "body" && location != InputLocation::Cookie && location != InputLocation::Header {
                    let parsed_json = later.iter().any(|(text, _)| text.to_ascii_lowercase().contains("json"));
                    location = if parsed_json { InputLocation::Json } else { InputLocation::Form };
                }
            }
            if location == InputLocation::Header {
                guess = header_name(&guess);
            }
            entry = Entry { kind: "request".to_string(), ..Entry::default() };
            // The whole request object, or the whole of its cookies or headers, with no read of a
            // named one: no input to send is known (it would go as `?request=`).
            let unnamed = COLLECTIONS.contains(&guess.as_str())
                && (guess == "request" || guess == "req" || matches!(location, InputLocation::Cookie | InputLocation::Header));
            if unnamed {
                undrivable = undrivable.or(Some(format!(
                    "the source is the {} as a whole, and no read of a named input from it was found in the flow, so the request that carries the value is not known",
                    if guess == "request" || guess == "req" { "request object".to_string() } else { format!("request's {guess}") }
                )));
            } else if python && guess == "body" {
                // A Django view that reads the raw body (`request.body`): the value is the body.
                input = Some(InputPlan { location: InputLocation::Body, names: Vec::new(), position: None, siblings: Vec::new(), encoding: None, prefix: None });
            } else {
                input = Some(InputPlan { location, names: vec![guess.clone()], position: None, siblings: Vec::new(), encoding: None, prefix: None });
            }
            // The request's own URL or path (`r.URL`, `c.Request.URL.Path`, `req.originalUrl`,
            // `request.full_path`): the value is a segment of the path the request asks for, not
            // an input of that name (it went as `?URL=`, and 583 log injections of a day with it).
            // A whole URL (`r.URL`, `req.url`) keeps its value in the query, where an exact route
            // still serves it, unless the flow reads its path (go-test-bench's
            // `log.Println(v.Name, r.URL.Path)`).
            let reads_path = |text: &str| [".Path", ".RawPath", ".EscapedPath", ".pathname", ".path_info"].iter().any(|read| text.contains(read));
            let path_read = crate::exploit::request_path_only(&expr)
                || sources.line(&step.location).is_some_and(|line| {
                    let from = sarif::utf16_offset(&line, step.location.col);
                    line.get(from..).is_some_and(|rest| rest.strip_prefix(expr.trim()).is_some_and(|after| reads_path(&after[..after.len().min(16)])))
                })
                || steps.iter().skip_while(|later| !std::ptr::eq(*later, step)).skip(1).take(3).any(|later| sources.snippet(&later.location).is_some_and(|text| reads_path(&text)));
            if crate::exploit::request_url_source(&expr) && path_read {
                input = Some(InputPlan {
                    location: InputLocation::Path,
                    names: vec![crate::exploit::REQUEST_PATH.to_string()],
                    position: None,
                    siblings: Vec::new(),
                    encoding: None,
                    prefix: None,
                });
            }
            // The name of a file uploaded in that field (`file.original_filename`, `f.filename`,
            // `req.file.originalname`, `IFormFile.FileName`, `getOriginalFilename()`): the value is
            // the file part's name in a multipart upload, not a field's value.
            if let Some(plan) = input.as_mut().filter(|plan| matches!(plan.location, InputLocation::Query | InputLocation::Form | InputLocation::Multipart)) {
                let names_file = steps.iter().take(16).any(|later| sources.snippet(&later.location).is_some_and(|text| FILE_NAME_READS.iter().any(|read| text.contains(read))));
                if let (true, Some(name)) = (names_file, plan.names.first().cloned()) {
                    plan.location = InputLocation::Multipart;
                    if !plan.siblings.iter().any(|sibling| sibling.location == InputLocation::Multipart && sibling.name == name) {
                        plan.siblings.push(Sibling { location: InputLocation::Multipart, name, ty: "UploadedFile".to_string(), value: None });
                    }
                }
            }
            Source {
                kind: "http".to_string(),
                expr,
                name: input.as_ref().and_then(|plan: &InputPlan| plan.names.first().cloned()),
                file: step.location.file.clone(),
                line: step.location.line,
                col: step.location.col,
            }
        }
        None => {
            // A native program's flow that is not a socket read: what it reads says which input it
            // is (an argument, the environment, a file, standard input), and a flow from a buffer's
            // allocation reads none (a write past it is CodeQL's claim, not an attacker's value).
            let native = (model.is_none() && native_file(&sink_location.file)).then(|| {
                let snippet = registration.and_then(|step| sources.snippet(&step.location)).unwrap_or_default();
                let line = registration.and_then(|step| sources.line(&step.location)).unwrap_or_default();
                native_source(&format!("{snippet} {line}"))
            });
            let (kind, reason) = match model {
                _ if native.is_some() => native.expect("checked"),
                Some("commandargs") => ("cli", "the source is a command-line argument; the driver for command-line programs is not built yet"),
                Some("environment") => ("env", "the source is an environment variable; the driver for command-line programs is not built yet"),
                Some("stdin") => ("stdin", "the source is standard input; the driver for command-line programs is not built yet"),
                Some("file") => ("file", "the source is a file the program reads; the driver for file inputs is not built yet"),
                Some("remote") => ("socket", "the source is data read from the network outside an HTTP handler parameter (a client response or a raw socket), which cannot be driven as a request"),
                _ => ("library", "the flow does not start at an input the adapter can reach from outside the program"),
            };
            undrivable = Some(reason.to_string());
            let location = registration.map(|step| step.location.clone()).unwrap_or_else(|| sink_location.clone());
            Source {
                kind: kind.to_string(),
                expr: sources
                    .snippet(&location)
                    .or_else(|| registration.map(|step| step.message.clone()))
                    .unwrap_or_else(|| "(source not given)".to_string()),
                name: None,
                file: location.file.clone(),
                line: location.line,
                col: location.col,
            }
        }
    };
    if !sink_location.in_source_root {
        undrivable = Some("the sink is in a dependency, outside the repository, so it cannot be instrumented".to_string());
    }

    let trace: Vec<TraceStep> = steps
        .iter()
        .filter(|step| step.location.in_source_root)
        .take(MAX_TRACE_STEPS)
        .map(|step| TraceStep {
            file: step.location.file.clone(),
            line: step.location.line,
            col: step.location.col,
            step: sources
                .snippet(&step.location)
                .filter(|snippet| !snippet.is_empty())
                .map(|snippet| util::clip(&snippet, 120))
                .unwrap_or_else(|| step.message.clone()),
        })
        .collect();

    // A body the handler parses itself into an untyped value and then reads by key
    // (`Body(d)`, then `d["text"]` or `d.get("text")` on the trace): a JSON object with that key.
    if let Some(plan) = input.as_mut().filter(|plan| plan.location == InputLocation::Body && plan.names.is_empty()) {
        let key = trace.iter().find_map(|step| {
            let text = step.step.as_str();
            let after = text.split_once("[\"").map(|(_, rest)| rest).or_else(|| text.split_once(".get(\"").map(|(_, rest)| rest))?;
            let name: String = after.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
            (!name.is_empty() && after[name.len()..].starts_with('"')).then_some(name)
        });
        if let Some(key) = key {
            plan.location = InputLocation::Json;
            plan.names = vec![key];
        }
    }
    // A program that serves its debugger, management endpoints or own files to anyone: the
    // program itself, asked for them, is the entry.
    if info.class == "debug-exposure" && sink_location.in_source_root {
        entry = Entry { kind: "exposure".to_string(), method: Some("GET".to_string()), route: Some("/".to_string()), ..Entry::default() };
        input = None;
        undrivable = None;
    }
    // Rust's formats: the expansion attack applies only to untyped YAML. Other languages' loaders
    // (pickle, PyYAML, node-serialize) run code, which their own payloads show.
    if class == "deserialization" && undrivable.is_none() && sink_location.file.ends_with(".rs") {
        // Driven only where a document expands beyond its size: YAML (serde_yaml and its forks,
        // whose aliases are followed) parsed into an untyped value. serde_json bounds depth at
        // 128 and the body is capped; a value already parsed cannot expand again; a strict typed
        // target does not follow aliases under fields it does not have.
        let line_at = |sources: &mut Sources, line: usize| -> String {
            sources.text(&sink_location.file).and_then(|text| text.lines().nth(line.saturating_sub(1)).map(str::to_string)).unwrap_or_default()
        };
        let around = [line_at(sources, sink_location.line.saturating_sub(1)), line_at(sources, sink_location.line), line_at(sources, sink_location.line + 1)].join(" ");
        let yaml = ["serde_yaml", "serde_yml", "serde_norway"].iter().any(|name| api.contains(name) || around.contains(name));
        let untyped = ["Value", "Mapping", "Sequence"].iter().any(|word| around.contains(word));
        let test_code = sources.text(&sink_location.file).is_some_and(|text| util::in_test_item(text, sink_location.line));
        undrivable = if test_code {
            Some("the parse is in test code".to_string())
        } else if api.contains("from_value") {
            Some("the value was already parsed and bounded by the extractor; converting it cannot expand it".to_string())
        } else if !yaml {
            Some("this format bounds what a document can do (serde_json: 128 levels deep, inside a capped body); no generic per-run effect exists for it".to_string())
        } else if !untyped {
            Some("the YAML is parsed into a typed structure, which does not follow aliases under fields it does not have".to_string())
        } else {
            None
        };
    }
    if class == "invalid-pointer-access" || class == "use-after-lifetime" {
        // The source of these flows is a pointer becoming invalid (`null_mut()`, a dropped
        // value), never a request value: a parameter on the way does not make it one. Why one
        // cannot be driven is said precisely, so the counts show what they are.
        source.kind = "pointer".to_string();
        let file = sink_location.file.to_ascii_lowercase();
        let first = trace.first().map(|step| step.step.trim().to_string()).unwrap_or_default();
        let text = sources.text(&sink_location.file).unwrap_or_default().to_string();
        let platform = ["windows", "win32", "macos", "darwin", "/ios/", "android"].iter().any(|word| file.contains(word))
            || text.contains("cfg(windows)") || text.contains("target_os = \"macos\"") || text.contains("target_os = \"windows\"");
        undrivable = Some(
            if ["napi", "wasm_bindgen", "pyfunction", "pymethods", "derive"].iter().any(|name| first == *name || first.starts_with(&format!("#[{name}"))) {
                "the flow runs through code a macro expands (an attribute's glue), not the repository's own statements"
            } else if ["vendor/", "third_party/", "third-party/", "upstream/"].iter().any(|word| file.contains(word)) {
                "the sink is in vendored code, not the repository's own"
            } else if platform {
                "the code runs only on another platform than the sandbox's (Windows, Apple, Android)"
            } else {
                "the source is a pointer becoming invalid, never a request value; a finding needs a request that takes that path and a located check abort or sanitizer report at the sink"
            }
            .to_string(),
        );
    }
    if class == "hardcoded-cryptographic-value" {
        // The analyzer's alert is on the literal: here the "sink" is where the literal is
        // written, and the call it reaches (the key constructor) is the trace's last step.
        // Driven only when that call is a token signer or verifier, the literal is a real key
        // (not a zero-filled buffer, not empty, at least 8 bytes) and none of it is test code.
        let line_of = |sources: &mut Sources, file: &str, line: usize| -> String {
            sources.text(file).and_then(|text| text.lines().nth(line.saturating_sub(1)).map(str::to_string)).unwrap_or_default()
        };
        let key_call = trace.last().map(|step| line_of(sources, &step.file, step.line)).unwrap_or_default();
        let literal_line = line_of(sources, &sink_location.file, sink_location.line);
        let signs_tokens = ["from_secret", "from_base64_secret", "EncodingKey", "DecodingKey", "HS256Key", "HS384Key", "HS512Key"]
            .iter()
            .any(|word| key_call.contains(word));
        // A literal handed to a password hash or to the creation of an account: a default password.
        let lower_call = key_call.to_ascii_lowercase();
        let sets_password = !signs_tokens
            && ["hash_password", "create_user", "create_admin", "ensure_admin", "bootstrap", "seed_admin", "set_password", "admin_password", "default_password", "hash("]
                .iter()
                .any(|word| lower_call.contains(word));
        let in_tests = |sources: &mut Sources, file: &str, line: usize| -> bool {
            let lower = file.to_ascii_lowercase();
            ["test", "bench", "example", "fixture", "mock", "seed"].iter().any(|word| lower.contains(word))
                || sources.text(file).is_some_and(|text| util::in_test_item(text, line))
        };
        let test_code = in_tests(sources, &sink_location.file, sink_location.line)
            || trace.last().is_some_and(|step| in_tests(sources, &step.file, step.line))
            || function.as_deref().is_some_and(|name| name.starts_with("test") || name.contains("_test") || name.contains("for_tests"));
        let key = crate::jwt::literal_key(sink_arg.as_deref().unwrap_or_default())
            .or_else(|| literal_line.split_once('=').and_then(|(_, value)| crate::jwt::literal_key(value.trim().trim_end_matches(';'))));
        let minimum = if sets_password { 4 } else { 8 };
        let usable = key.as_ref().is_some_and(|key| key.len() >= minimum && key.iter().any(|byte| *byte != key[0]));
        entry = Entry { kind: if sets_password { "default-password" } else { "credential" }.to_string(), ..Entry::default() };
        undrivable = if !sink_location.in_source_root {
            undrivable
        } else if test_code {
            Some("a hard-coded value in test, example or seed code is not a key the program runs with".to_string())
        } else if !signs_tokens && !sets_password {
            Some("a hard-coded value that signs none of the program's tokens and is no account's password is a property of the code; no request to the application demonstrates it".to_string())
        } else if !usable {
            Some("the hard-coded value is not a key literal the verifier can read (a buffer filled later, an empty or short value)".to_string())
        } else {
            None
        };
    }

    let entry_label = entry.label();
    let place = entry_label.clone().or_else(|| function.clone().map(|name| format!("`{name}`")));
    let source_label = source.name.clone().unwrap_or_else(|| util::clip(&source.expr, 60));
    let title = match &place {
        Some(place) => format!("{name} in {place}: `{source_label}` reaches `{api}`"),
        None => format!("{name}: `{source_label}` reaches `{api}`"),
    };
    if info.class == "regex-injection" && sink_location.file.ends_with(".rs") {
        undrivable = undrivable.or_else(|| Some("Rust's `regex` crate matches in linear time, so a response-time oracle does not apply".to_string()));
    }
    // What flows where, in a sentence, then what the class lets an attacker do; the analyzer's
    // own words last, without SARIF's links to its locations (`[user-provided value](1)`): some
    // attacks read them (the repetition a backtracking alert names). Where the lines are is the
    // excerpt's to show.
    let short = |file: &str| file.rsplit('/').next().unwrap_or(file).to_string();
    let mut description = format!(
        "Data from `{}` ({}:{}) reaches `{}` ({}:{}){}.",
        util::clip(&source.expr, 120),
        short(&source.file),
        source.line,
        api,
        short(&sink_location.file),
        sink_location.line,
        entry_label.as_ref().map(|label| format!(", reachable from `{label}`")).unwrap_or_default()
    );
    if !info.description.is_empty() {
        description.push_str(&format!("\n\n{}", info.description));
    }
    description.push_str(&format!("\n\nCodeQL: {}", util::clip(&without_sarif_links(&result.message), 600)));

    let fingerprint_parts = [
        result.rule.as_str(),
        class.as_str(),
        sink_location.file.as_str(),
        function.as_deref().unwrap_or(""),
        api.as_str(),
        sink_arg.as_deref().unwrap_or(""),
        source.kind.as_str(),
        source.expr.as_str(),
        entry_label.as_deref().unwrap_or(""),
    ];
    let fingerprint = fingerprint(&fingerprint_parts, 0);

    Candidate {
        class,
        cwe,
        severity,
        // A high-precision query resolved every step of its path; a medium one relies on
        // heuristics somewhere along it.
        confidence: match rule_meta.and_then(|rule| rule.precision.as_deref()) {
            Some("high") | Some("very-high") | None => "proven-flow",
            Some(_) => "heuristic",
        }
        .to_string(),
        analyzer: Analyzer {
            name: "codeql".to_string(),
            version: log.analyzer_version.clone(),
            rule: result.rule.clone(),
        },
        file: sink_location.file.clone(),
        function,
        source,
        sink: Sink {
            file: sink_location.file.clone(),
            api,
            arg: sink_arg,
            line: sink_location.line,
            col: sink_location.col,
        },
        entry,
        auth: param_step
            .as_ref()
            .and_then(|(_, site)| auth_extractor(&site.params))
            .map(|name| format!("extractor:{name}"))
            .unwrap_or_else(|| "none-detected".to_string()),
        trace,
        fingerprint,
        title,
        description,
        remediation: info.remediation.to_string(),
        entry_alternatives: alternatives,
        input,
        undrivable,
        security_severity: score,
    }
}

/// `rss1-` and the first 16 hex digits of a sha256 over the flow's identity. No line or
/// column enters the hash, so the fingerprint survives edits that do not touch the flow.
fn fingerprint(parts: &[&str], ordinal: usize) -> String {
    let mut material = String::from("rustspector.finding/1");
    for part in parts {
        material.push('\0');
        material.push_str(&part.len().to_string());
        material.push(':');
        material.push_str(part);
    }
    material.push('\0');
    material.push_str(&ordinal.to_string());
    format!("rss1-{}", &util::sha256_hex(material.as_bytes())[..16])
}

/// Findings with an equal identity (the same flow shape twice in one function) get an
/// ordinal in source order, so each has its own fingerprint.
fn disambiguate(candidates: &mut [Candidate]) {
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    order.sort_by_key(|&index| (candidates[index].file.clone(), candidates[index].sink.line, candidates[index].sink.col));
    let mut seen: HashMap<String, usize> = HashMap::new();
    for index in order {
        let count = seen.entry(candidates[index].fingerprint.clone()).or_insert(0);
        if *count > 0 {
            let base = candidates[index].fingerprint.clone();
            candidates[index].fingerprint = fingerprint(&[base.as_str()], *count);
        }
        *count += 1;
    }
}

fn handler_name(handler: &Handler) -> Option<String> {
    match handler {
        Handler::Function { name, .. } => Some(name.clone()),
        _ => None,
    }
}

/// A first guess at the name of a request input from the expression that reads it: its string
/// literal (`request.args.get("file")`, `r.URL.Query().Get("name")`), or the last identifier
/// (`req.query.file`, `name`).
/// The input a class's attack sets, for a query whose flow does not start at a request: a
/// header the attack itself fills, or for a stack trace any input of the handler (the model
/// names it), which a malformed value makes raise.
/// A SARIF message with its links to locations as their text (`[user-provided value](1)` as
/// `user-provided value`).
fn without_sarif_links(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let linked = after.find("](").and_then(|close| {
            let target = &after[close + 2..];
            let end = target.find(')')?;
            target[..end].chars().all(|c| c.is_ascii_digit()).then_some((close, close + 2 + end + 1))
        });
        match linked {
            Some((close, consumed)) if !after[..close].contains(['[', ']']) => {
                out.push_str(&rest[..open]);
                out.push_str(&after[..close]);
                rest = &after[consumed..];
            }
            _ => {
                out.push_str(&rest[..=open]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// What a sink's line calls, as it is written: the statement without its assignment, `return`,
/// casts and semicolon (`final HttpURLConnection result = (HttpURLConnection) new
/// URL(url).openConnection();` is `new URL(url).openConnection()`), clipped; `None` when it
/// calls nothing.
fn written_call(line: &str) -> Option<String> {
    let mut text = line.trim().trim_end_matches(';').trim();
    text = text.strip_prefix("return ").unwrap_or(text);
    if let Some((left, right)) = text.split_once(" = ") {
        if !left.ends_with(['=', '!', '<', '>']) {
            text = right.trim();
        }
    }
    // A cast in front: `(HttpURLConnection) new URL(url)…`.
    while let Some(rest) = text.strip_prefix('(').and_then(|rest| rest.split_once(')')).filter(|(ty, _)| ty.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '<' | '>' | ' ' | '*'))).map(|(_, rest)| rest.trim_start()) {
        text = rest;
    }
    (text.contains('(') && !text.is_empty()).then(|| util::clip(text, 60))
}

fn unsourced_input(class: &str) -> Option<(InputLocation, &'static str)> {
    match class {
        "jwt-unverified" => Some((InputLocation::Header, "Authorization")),
        "cors-misconfiguration" => Some((InputLocation::Header, "Origin")),
        "stack-trace-exposure" => Some((InputLocation::Query, "q")),
        // A route that sets the cookie: any request to it, the model naming one.
        "insecure-cookie" => Some((InputLocation::Query, "q")),
        _ => None,
    }
}

/// What a NestJS parameter decorator (`@Query('q')`, `@Param('id')`, `@Body()`,
/// `@Headers('x-token')`, the text of the decorator alone) says of the parameter: where the input
/// goes, and the name the decorator gives it.
fn nest_parameter(decorator: &str) -> Option<(InputLocation, Option<String>)> {
    let decorator = decorator.trim().strip_prefix('@')?;
    let (name, args) = decorator.split_once('(')?;
    let args = args.strip_suffix(')')?;
    let location = match name.trim() {
        "Query" => InputLocation::Query,
        "Param" => InputLocation::Path,
        "Body" => InputLocation::Json,
        "Headers" => InputLocation::Header,
        _ => return None,
    };
    let first = args.split(',').next().unwrap_or_default().trim();
    let named = first
        .strip_prefix(['\'', '"', '`'])
        .and_then(|rest| rest.strip_suffix(['\'', '"', '`']))
        .filter(|name| !name.is_empty() && name.len() <= 60 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .map(str::to_string);
    Some((location, named))
}

/// Whether a managed program's source reads a socket it accepted (`Some(true)`: the bytes a
/// client writes to its port) or one it opened itself (`Some(false)`: an `HttpURLConnection`'s
/// response, a `Socket` it connected, a dialed connection), from the read (Java's and Kotlin's
/// `x.getInputStream()`, Python's `x.recv(…)`, Go's `x.Read(…)`) and what its file says of `x`;
/// `None` when the source is no socket read, or the file does not say which.
fn accepted_socket_read(expr: &str, file: &str) -> Option<bool> {
    let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    let at = [".getInputStream()", ".recv(", ".recvfrom(", ".recv_into(", ".Read("].iter().find_map(|read| compact.find(read))?;
    let receiver = compact[..at].rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().filter(|name| !name.is_empty())?;
    // A web framework's request (a servlet's `request.getInputStream()`) is no socket; Python's
    // `self.request.recv(…)` is socketserver's accepted one.
    if compact[at..].starts_with(".getInputStream()") && ["request", "req", "httpRequest", "servletRequest", "exchange", "ctx", "context"].contains(&receiver) {
        return None;
    }
    let assigned = |calls: &[&str]| {
        file.lines().any(|line| {
            let line: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            line.find(&format!("{receiver}=")).or_else(|| line.find(&format!("{receiver}:=")))
                .or_else(|| line.find(&format!("{receiver},err:=")))
                .or_else(|| line.find(&format!("{receiver},_:=")))
                .is_some_and(|at| calls.iter().any(|call| line[at..].contains(call)))
        })
    };
    let declared_as = |types: &[&str]| {
        file.lines().any(|line| types.iter().any(|ty| {
            line.match_indices(ty).any(|(at, _)| {
                let before_ok = at == 0 || !line[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
                let rest = line[at + ty.len()..].trim_start();
                before_ok && rest.strip_prefix(receiver).is_some_and(|after| !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
            })
        }))
    };
    let opened = declared_as(&["URLConnection ", "HttpURLConnection ", "HttpsURLConnection "])
        || assigned(&["openConnection(", "newSocket(", "net.Dial", "tls.Dial", "create_connection("])
        || file.contains(&format!("{receiver}.connect("));
    if opened {
        return Some(false);
    }
    let accepted = assigned(&["accept(", "Accept("])
        || (declared_as(&["Socket ", "SSLSocket "]) || !compact.contains(".getInputStream()"))
            && ["onAccept", "ServerSocket", ".accept(", ".Accept(", "socketserver", "net.Listen("].iter().any(|marker| file.contains(marker));
    accepted.then_some(true)
}

/// Whether a native source reads a request an embedded HTTP server parsed (civetweb's and
/// mongoose's `mg_…`, libmicrohttpd's `MHD_…`, libevent's `evhttp_…`, cpp-httplib's).
fn embedded_http_read(expr: &str) -> bool {
    let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    // civetweb's parsed request is read by its fields (`request->query_string`).
    let fields = ["->local_uri", "->request_uri", "->query_string", "http_headers["];
    ["mg_", "MHD_", "evhttp_", "httplib", "get_param_value", "get_header_value"].iter().chain(fields.iter()).any(|marker| compact.contains(marker))
}

/// Whether a file is C or C++ (not C#): a native program, whose inputs are its sockets, arguments,
/// environment, files and standard input rather than a framework's request.
fn native_file(file: &str) -> bool {
    matches!(crate::language::Language::of_file(file), "C" | "C++")
}

/// What a native program's flow starts at, other than its socket: the kind of input and why it
/// is not driven; a flow that starts at none (a buffer's allocation, its size) is not one an
/// attacker's value is known to reach.
fn native_source(expr: &str) -> (&'static str, &'static str) {
    let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    let has = |words: &[&str]| words.iter().any(|word| compact.contains(word));
    if has(&["argv"]) {
        ("cli", "the source is a command-line argument; the driver for command-line programs is not built yet")
    } else if has(&["getenv(", "secure_getenv(", "environ"]) {
        ("env", "the source is an environment variable; the driver for command-line programs is not built yet")
    } else if has(&["stdin", "std::cin"]) || ["getchar(", "gets(", "scanf("].iter().any(|read| compact.starts_with(read) || compact.contains(&format!("={read}"))) {
        ("stdin", "the source is standard input; the driver for command-line programs is not built yet")
    } else if has(&["fread(", "fgets(", "fscanf(", "fgetc(", "getc(", "ifstream", "getline(", "read(", "mmap("]) {
        ("file", "the source is a file the program reads; the driver for file inputs is not built yet")
    } else {
        ("library", "the flow starts at a buffer's allocation or another value of the program, not at an input it reads, so no value an attacker sends is known to reach it")
    }
}

/// Whether a source expression reads a socket directly (`recv`, `recvfrom`, `recvmsg`,
/// `SSL_read`, `BIO_read`, `read` on a connection): a native server's own protocol, not a web
/// request an embedded HTTP server parsed (those are `mg_read`, `MHD_…`, `evhttp_…`).
pub fn socket_read(expr: &str) -> bool {
    let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    if embedded_http_read(expr) {
        return false;
    }
    ["recv(", "recvfrom(", "recvmsg(", "SSL_read(", "BIO_read(", "::recv(", "read_some(", "async_read("].iter().any(|read| compact.contains(read))
        || (compact.contains("read(") && ["sock", "conn", "fd", "client", "peer"].iter().any(|word| compact.to_ascii_lowercase().contains(word)))
}

/// Where a page's script reads a value of its own URL from: `location.search` (and
/// `URLSearchParams` over it) is the query; `location.hash`, `location.href`, `document.URL` and
/// the rest of the URL carry it in the fragment, which never reaches the server. `None` for
/// what is no read of the page's URL (a server's `req.url`, `window.name`, a message's data).
pub fn browser_source(expr: &str) -> Option<InputLocation> {
    let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    let reads = |what: &str| compact.contains(what);
    if reads("location.search") || reads("location).search") {
        return Some(InputLocation::Query);
    }
    let fragment = ["location.hash", "location.href", "document.URL", "document.documentURI", "document.baseURI", "location.toString", "window.location", "document.location", "location.pathname"];
    fragment.iter().any(|read| reads(read)).then_some(InputLocation::Fragment)
}

/// The name of a URL parameter a page reads (`params.get('id')`, `searchParams.get("q")`,
/// `getParameterByName('x')`).
fn url_parameter_read(text: &str) -> Option<String> {
    for marker in [".get(", "getParameterByName(", "getQueryParam(", "getParam("] {
        if let Some(rest) = text.split(marker).nth(1) {
            let quote = rest.trim_start().chars().next().filter(|c| matches!(c, '\'' | '"' | '`'))?;
            let name: String = rest.trim_start()[1..].chars().take_while(|c| *c != quote).collect();
            if !name.is_empty() && name.len() <= 60 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
                return Some(name);
            }
        }
    }
    None
}

/// The parameter of a method's declaration that `line`'s byte `at` falls in, with every
/// annotation it carries (`@Valid @RequestBody X request`): back to the `(` or `,` that opens
/// it and forward to the `,` or `)` that closes it, outside an annotation's own parentheses.
/// CodeQL's source of a `@RequestBody DomainTestRequest request` starts at the annotation.
fn parameter_at(line: &str, at: usize) -> &str {
    let at = at.min(line.len());
    let mut depth = 0i32;
    let mut start = 0;
    for (index, character) in line[..at].char_indices().rev() {
        match character {
            ')' => depth += 1,
            '(' if depth > 0 => depth -= 1,
            '(' | ',' if depth == 0 => {
                start = index + 1;
                break;
            }
            _ => {}
        }
    }
    let mut depth = 0i32;
    let mut end = line.len();
    for (index, character) in line[at..].char_indices() {
        match character {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            ')' | ',' if depth == 0 => {
                end = at + index;
                break;
            }
            _ => {}
        }
    }
    &line[start..end]
}

/// Where a Spring handler parameter's annotation puts its input, and the name it gives:
/// `@RequestBody` the JSON body (its fields read later), `@RequestParam("q")` the query,
/// `@PathVariable` the path, `@RequestHeader` a header, `@CookieValue` a cookie.
fn spring_parameter(annotation: &str) -> Option<(InputLocation, Option<String>)> {
    let annotation = annotation.trim().strip_prefix('@')?;
    let name: String = annotation.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
    let location = match name.as_str() {
        "RequestBody" => return Some((InputLocation::Json, None)),
        "RequestParam" => InputLocation::Query,
        "PathVariable" => InputLocation::Path,
        "RequestHeader" => InputLocation::Header,
        "CookieValue" => InputLocation::Cookie,
        // JAX-RS (Jakarta EE, Java EE): the same places under their own names.
        "QueryParam" => InputLocation::Query,
        "PathParam" => InputLocation::Path,
        "FormParam" => InputLocation::Form,
        "HeaderParam" => InputLocation::Header,
        "CookieParam" => InputLocation::Cookie,
        _ => return None,
    };
    let named = annotation[name.len()..]
        .trim_start()
        .strip_prefix('(')
        .and_then(|args| {
            let literal = args.split('"').nth(1)?;
            (!literal.is_empty() && literal.len() <= 60 && literal.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))).then(|| literal.to_string())
        });
    Some((location, named))
}

/// Whether a source's text is the import of a framework's request object, not a read of it.
fn is_request_import(text: &str) -> bool {
    let text = text.trim();
    text.starts_with("from ") || text.starts_with("import ") || text == "request" || text == "req"
}

/// Where a read of a named request field puts the input (`request.args.get("q")` → query,
/// `request.form["x"]` → form, `request.json` / `get_json()` → JSON, headers, cookies), when
/// the text is one; `None` when it names no field.
fn request_accessor(text: &str) -> Option<InputLocation> {
    if !text.contains(['"', '\'']) {
        return None;
    }
    let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
    if has(&[".files", "FILES", "IFormFile", "UploadFile", "multipart"]) {
        Some(InputLocation::Multipart)
    } else if has(COOKIE_READS) {
        Some(InputLocation::Cookie)
    } else if has(&[".form", ".POST", "request.body", "req.body"]) {
        Some(InputLocation::Form)
    } else if has(&[".json", "get_json", ".data["]) {
        Some(InputLocation::Json)
    } else if has(&[".headers", ".META"]) {
        Some(InputLocation::Header)
    } else if has(&[".args", ".GET", ".query", ".values", "query_params", ".params"]) {
        Some(InputLocation::Query)
    } else {
        None
    }
}

/// Reads of a request's cookies (Flask's and Express's `.cookies`, Django's `.COOKIES`,
/// `.signedCookies`, ASP.NET's `.Cookies`).
const COOKIE_READS: &[&str] = &[".cookies", ".COOKIES", ".signedCookies", ".Cookies"];

/// Where a whole collection of a request's inputs is sent, by its name alone (`request.body`,
/// `req.query`, Flask's `request.form`): a JavaScript body is JSON.
fn collection_location(text: &str, file: &str) -> Option<InputLocation> {
    let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
    let javascript = [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"].iter().any(|extension| file.ends_with(extension));
    if has(COOKIE_READS) {
        Some(InputLocation::Cookie)
    } else if has(&["req.body", "request.body", "ctx.request.body"]) {
        Some(if javascript { InputLocation::Json } else { InputLocation::Form })
    } else if has(&[".form", ".POST"]) {
        Some(InputLocation::Form)
    } else if has(&[".json", "get_json", ".data"]) {
        Some(InputLocation::Json)
    } else if has(&[".headers", ".META"]) {
        Some(InputLocation::Header)
    } else if javascript && has(&["req.params", "request.params", "ctx.params"]) && !has(&[".query"]) {
        // Express's and Koa's `params` are the route's path parameters (`/clock/:face`), not the
        // query string (Ruby's `params` takes both, and stays a query below).
        Some(InputLocation::Path)
    } else if has(&[".args", ".GET", ".query", ".values", "query_params", ".params"]) {
        Some(InputLocation::Query)
    } else {
        None
    }
}

/// The field a later step of the flow reads from a collection: a name destructured from it on
/// `line` (`const { hlsUrl } = request.body` and then the step `hlsUrl`), or a key written out
/// after a value (`data["url"]`, `data.get("url")`, `body.url`, past the collections it goes
/// through: `request.COOKIES.get("token")`); with where the last of those collections is sent
/// when that is not where the source said (a cookie, a header).
fn field_read(text: &str, line: &str) -> Option<(Option<InputLocation>, String)> {
    let text = text.trim();
    let identifier = |value: &str| !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
    if identifier(text) {
        let (left, _) = line.split_once('=')?;
        let (_, names) = left.split_once('{')?;
        let names = names.split('}').next()?;
        return names
            .split(',')
            .map(|name| name.split(':').next().unwrap_or_default().split('=').next().unwrap_or_default().trim())
            .any(|name| name == text)
            .then(|| (None, text.to_string()));
    }
    let start = text.find(|c: char| c == '[' || c == '.' || c == '?')?;
    let (kind, key, literal) = collection_read(&text[start..])?;
    (literal && !COLLECTIONS.contains(&key.as_str())).then_some((kind, key))
}

/// Reads of an uploaded file's own name, across frameworks.
const FILE_NAME_READS: &[&str] = &[".original_filename", ".filename", ".originalname", ".originalFilename", ".FileName", "getOriginalFilename()", "getSubmittedFileName()"];

/// Names of a request's whole collections of inputs: a source that is one of them names no input.
const COLLECTIONS: &[&str] = &[
    "params", "args", "form", "query", "body", "json", "values", "data", "GET", "POST", "Query", "Form", "request", "req", "q", "query_params",
    "cookies", "COOKIES", "signedCookies", "Cookies", "headers", "Headers", "META",
];

/// Where the inputs of a collection go when not where its source's text says: a request's
/// cookies are sent in the `Cookie` header, its headers as headers.
fn collection_kind(collection: &str) -> Option<InputLocation> {
    match collection {
        "cookies" | "COOKIES" | "signedCookies" | "Cookies" => Some(InputLocation::Cookie),
        "headers" | "Headers" | "META" => Some(InputLocation::Header),
        _ => None,
    }
}

/// The key a chain of reads takes from a request's collections (`.COOKIES.get("token")`,
/// `.headers["x-token"]`, `.GET.get("q")`, `.cookies.token`): the key after the collections it
/// goes through, with where the last of them is sent (`collection_kind`) and whether the key is
/// written out; the last collection itself when no key follows it (`.body.decode('utf-8')`).
fn collection_read(rest: &str) -> Option<(Option<InputLocation>, String, bool)> {
    let mut rest = rest;
    let mut kind = None;
    let mut passed = None;
    for _ in 0..4 {
        let Some((key, literal)) = key_after(rest) else { break };
        // A collection read as a property: the key is read from it next.
        let trimmed = rest.trim_start();
        let property = trimmed.strip_prefix("?.").or_else(|| trimmed.strip_prefix('.'));
        match property.and_then(|after| after.strip_prefix(key.as_str())) {
            Some(after) if literal && COLLECTIONS.contains(&key.as_str()) && !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') => {
                kind = collection_kind(&key).or(kind);
                passed = Some(key);
                rest = after;
            }
            _ => return Some((kind, key, literal)),
        }
    }
    passed.map(|collection| (kind, collection, true))
}

/// The chain of reads that follows the request object in `expr` (`request.COOKIES.get("token")`,
/// `self.request.headers["X"]`, `req.cookies.token`), read by `collection_read`.
fn request_chain(expr: &str) -> Option<(Option<InputLocation>, String, bool)> {
    let bytes = expr.as_bytes();
    let word = |at: usize, name: &str| {
        expr[at..].starts_with(name)
            && (at == 0 || !(bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_'))
            && expr[at + name.len()..].starts_with(['.', '[', '?'])
    };
    let at = (0..expr.len()).find(|at| expr.is_char_boundary(*at) && (word(*at, "request") || word(*at, "req")))?;
    let name = if word(at, "request") { "request" } else { "req" };
    collection_read(&expr[at + name.len()..])
}

/// The header a server's name for it stands for: Django's `META` key `HTTP_X_API_KEY` is the
/// header `X-Api-Key`; any other name is the header's own.
fn header_name(name: &str) -> String {
    match name.strip_prefix("HTTP_") {
        Some(rest) => rest
            .split('_')
            .map(|part| {
                let lower = part.to_ascii_lowercase();
                let mut chars = lower.chars();
                chars.next().map(|first| first.to_ascii_uppercase().to_string() + chars.as_str()).unwrap_or_default()
            })
            .collect::<Vec<_>>()
            .join("-"),
        None => name.to_string(),
    }
}

/// The key read from a collection by the text that follows it: `[:name]`, `["name"]`,
/// `.fetch(:name)`, `.get("name")`, `("name")`, or a property (`.name`); with whether it is
/// written out (a string, a symbol, a property) rather than held by a variable.
fn key_after(rest: &str) -> Option<(String, bool)> {
    let rest = rest.trim_start();
    let clean = |text: &str| -> Option<(String, bool)> {
        let text = text.trim();
        let literal = text.starts_with([':', '"', '\'', '`']);
        let key = text.trim_start_matches(':').trim_matches(['"', '\'', '`']);
        (!key.is_empty() && key.len() <= 60 && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .then(|| (key.to_string(), literal))
    };
    let first_argument = |text: &str, close: char| -> Option<(String, bool)> { clean(text.split([close, ',']).next()?) };
    if let Some(inner) = rest.strip_prefix('[') {
        let first = first_argument(inner, ']')?;
        // Rails's nested parameters: `params[:user][:id]` is the form field `user[id]`.
        if inner.trim_start().starts_with(':') {
            if let Some(next) = inner.split_once(']').and_then(|(_, after)| after.trim_start().strip_prefix("[:")) {
                let key: String = next.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                if !key.is_empty() && next[key.len()..].trim_start().starts_with(']') {
                    return Some((format!("{}[{key}]", first.0), true));
                }
            }
        }
        return Some(first);
    }
    if let Some(inner) = rest.strip_prefix('(') {
        return first_argument(inner, ')');
    }
    let property = rest.strip_prefix('.').or_else(|| rest.strip_prefix("?."))?;
    let word: String = property.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    let after = property[word.len()..].trim_start();
    match word.as_str() {
        "get" | "fetch" | "getlist" | "dig" | "require" | "permit" | "getParameter" | "get_argument" | "param" => {
            first_argument(after.strip_prefix('(').or_else(|| after.strip_prefix(' '))?, ')')
        }
        "" | "to_s" | "to_i" | "to_h" | "to_unsafe_h" | "keys" | "items" | "each" | "length" | "size" | "toString" => None,
        // A method the value is given to or called on (`schema.parse(body)`, `z.object({...})`,
        // `body.trim()`), not a field read from it.
        _ if after.starts_with('(') => None,
        _ => Some((word, true)),
    }
}

/// The first non-empty string written as an argument of `text` when `text` is a call
/// (`param(req, "host")`): the key a helper is given.
fn call_literal(text: &str) -> Option<String> {
    let text = text.trim();
    let (callee, arguments) = text.split_once('(')?;
    if callee.is_empty() || !callee.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$')) {
        return None;
    }
    let mut rest = arguments;
    while let Some(start) = rest.find(['"', '\'', '`']) {
        let mark = rest[start..].chars().next()?;
        let body = &rest[start + 1..];
        let end = body.find(mark)?;
        let literal = &body[..end];
        if !literal.is_empty() && literal.len() <= 60 && literal.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
            return Some(literal.to_string());
        }
        rest = &body[end + 1..];
    }
    None
}

fn request_input_name(expr: &str) -> String {
    if let Some(start) = expr.find(['"', '\'']) {
        let mark = expr[start..].chars().next().unwrap_or('"');
        if let Some(literal) = expr[start + 1..].split(mark).next() {
            if !literal.is_empty() && literal.len() <= 60 && literal.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']')) {
                return literal.to_string();
            }
        }
    }
    let identifier: String = expr
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .find(|part| !part.is_empty() && !part.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or("q")
        .to_string();
    identifier
}

/// The MCP tool whose function holds the step where the analyzer introduced the taint.
fn mcp_tool_of(project: &Project, registration: Option<&Step>) -> Option<crate::routes::McpTool> {
    let step = registration?;
    project.mcp_tool_at(&step.location.file, step.location.line, step.location.col)
}

/// The tool argument a source expression stands for: the field it names when the arguments
/// were destructured (`Parameters(Read { path })`), or the field read from the bound arguments
/// right after it (`request.path`), and the other fields as siblings.
fn mcp_input(tool: &crate::routes::McpTool, expr: &str, line: Option<&str>, col: usize) -> Result<InputPlan, String> {
    let expr = expr.trim();
    let param = tool
        .params
        .iter()
        .find(|param| param.bindings.iter().any(|binding| binding == expr) || param.fields.iter().any(|field| field.name == expr))
        .or_else(|| tool.params.iter().find(|param| !param.fields.is_empty()))
        .ok_or_else(|| format!("the arguments of the MCP tool `{}` could not be recovered", tool.name))?;
    let named = param.fields.iter().find(|field| field.name == expr).map(|field| field.name.clone());
    let read = || {
        // `request.path`: the identifier after the binding and a dot, on the source's line.
        let line = line?;
        let start = line.char_indices().nth(col.saturating_sub(1)).map(|(index, _)| index)?;
        let rest = line.get(start..)?.strip_prefix(expr)?.strip_prefix('.')?;
        let field: String = rest.chars().take_while(|character| character.is_ascii_alphanumeric() || *character == '_').collect();
        param.fields.iter().find(|known| known.name == field).map(|known| known.name.clone())
    };
    let only_text = || {
        let texts: Vec<&crate::routes::Field> = param.fields.iter().filter(|field| field.ty.contains("String") || field.ty.contains("str")).collect();
        (texts.len() == 1).then(|| texts[0].name.clone())
    };
    let name = named
        .or_else(read)
        .or_else(only_text)
        .ok_or_else(|| format!("the argument of the MCP tool `{}` that reaches the code could not be recovered", tool.name))?;
    let siblings = param
        .fields
        .iter()
        .filter(|field| field.name != name && !field.optional)
        .map(|field| Sibling { location: InputLocation::Tool, name: field.name.clone(), ty: field.ty.clone(), value: None })
        .collect();
    Ok(InputPlan { location: InputLocation::Tool, names: vec![name], position: None, siblings, encoding: None, prefix: None })
}

fn entry_of(route: &Route) -> Entry {
    Entry {
        kind: "http".to_string(),
        method: Some(route.method.clone()),
        route: Some(route.path.clone()),
        file: Some(route.file.clone()),
        line: Some(route.line),
        tool: None,
    }
}

/// Routes that reach the handler, the one declared where the analyzer placed the source
/// first.
fn routes_for(project: &Project, site: &SourceSite, registration: Option<&Step>) -> Vec<Route> {
    let mut routes = project.routes_to(&site.handler);
    if let Some(step) = registration {
        routes.sort_by_key(|route| !(route.file == step.location.file && route.line == step.location.line));
    }
    routes
}

fn location_of(extractor: &Extractor) -> Result<InputLocation, String> {
    match extractor {
        Extractor::Query => Ok(InputLocation::Query),
        Extractor::Path => Ok(InputLocation::Path),
        Extractor::Json => Ok(InputLocation::Json),
        Extractor::Form => Ok(InputLocation::Form),
        Extractor::Body => Ok(InputLocation::Body),
        Extractor::Header => Ok(InputLocation::Header),
        Extractor::Cookie => Err("the tainted value comes from a cookie extractor, which the driver cannot fill yet".to_string()),
        Extractor::Multipart => Err("the tainted value comes from a multipart upload, which the driver cannot fill yet".to_string()),
        Extractor::Request => Err("the tainted value is read from the raw request object; which part of the request it comes from was not recovered".to_string()),
        Extractor::State => Err("the tainted parameter is application state, not a request input".to_string()),
        Extractor::Other(name) => Err(format!(
            "the tainted parameter has type `{name}`, which is not an extractor the driver knows how to fill"
        )),
    }
}

fn looks_textual(ty: &str) -> bool {
    ["String", "str", "PathBuf", "Path", "Url", "Uri", "OsString", "Cow"].iter().any(|name| ty.contains(name))
}

/// Whether a value of this type, as the extractor deserializes it, can be nothing but a
/// number, a truth value or an identifier of fixed shape. Such an input cannot carry a path,
/// a command, a query or a URL, whatever the analysis says flows from it: CodeQL follows the
/// value, not what it can hold. A type that is not recognized is assumed to hold text.
fn cannot_hold_text(ty: &str) -> bool {
    let mut name = ty.trim();
    // `Option<T>` and references deserialize from the same text as `T`.
    loop {
        let stripped = name.trim_start_matches('&').trim();
        let inner = ["Option<", "std::option::Option<", "core::option::Option<"]
            .iter()
            .find_map(|wrapper| stripped.strip_prefix(wrapper).and_then(|rest| rest.strip_suffix('>')));
        match inner {
            Some(inner) => name = inner.trim(),
            None => {
                name = stripped;
                break;
            }
        }
    }
    let last = name.rsplit("::").next().unwrap_or(name);
    matches!(
        last,
        "i8" | "i16" | "i32" | "i64" | "i128" | "isize" | "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "f32" | "f64"
            | "bool" | "Uuid" | "Ulid" | "ObjectId" | "IpAddr" | "Ipv4Addr" | "Ipv6Addr" | "SocketAddr"
    ) || last.starts_with("NonZero")
}

/// The element types of a tuple type as written (`(String, u32)`), split at its top level.
fn tuple_elements(ty: &str) -> Vec<String> {
    let Some(inner) = ty.trim().strip_prefix('(').and_then(|rest| rest.strip_suffix(')')) else {
        return Vec::new();
    };
    let mut elements = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    for character in inner.chars() {
        match character {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                elements.push(current.trim().to_string());
                current.clear();
                continue;
            }
            _ => {}
        }
        current.push(character);
    }
    if !current.trim().is_empty() {
        elements.push(current.trim().to_string());
    }
    elements
}

fn not_text(ty: &str) -> String {
    format!("the tainted request input is typed `{ty}`, which cannot carry a path, a command, a query or a URL")
}

/// Works out where the attacker's value goes: the extractor gives the part of the request,
/// and the trace gives the field.
fn plan_input(site: &SourceSite, steps: &[Step], sources: &mut Sources, numbers: bool) -> Result<InputPlan, String> {
    let param = site.param.as_ref().ok_or_else(|| "the source is not a handler parameter".to_string())?;
    let location = location_of(&param.extractor)?;
    let snippets: Vec<String> = steps.iter().filter_map(|step| sources.snippet(&step.location)).collect();
    let body = handler_text(site, sources).unwrap_or_default();

    let mut names: Vec<String> = Vec::new();
    let push = |name: &str, names: &mut Vec<String>| {
        if !name.is_empty() && !names.iter().any(|known| known == name) {
            names.push(name.to_string());
        }
    };
    let field_names: Vec<&str> = param.fields.iter().map(|field| field.name.as_str()).collect();
    let mut position = None;

    if !param.fields.is_empty() {
        // Fields the flow itself touches, then fields the handler reads, then the rest.
        for text in snippets.iter().chain(std::iter::once(&body)) {
            for binding in &param.bindings {
                for field in member_accesses(text, binding) {
                    if field_names.contains(&field.as_str()) {
                        push(&field, &mut names);
                    }
                }
            }
        }
        for binding in &param.bindings {
            if field_names.contains(&binding.as_str()) {
                push(binding, &mut names);
            }
        }
        for field in &param.fields {
            if looks_textual(&field.ty) {
                push(&field.name, &mut names);
            }
        }
        // Fields that can only hold a number are not where the attacker's text goes.
        let typed = |name: &str| param.fields.iter().find(|field| field.name == name).map(|field| field.ty.as_str());
        if let Some(first) = names.first().cloned().filter(|_| !numbers) {
            names.retain(|name| !typed(name).is_some_and(cannot_hold_text));
            if names.is_empty() {
                return Err(not_text(typed(&first).unwrap_or_default()));
            }
        }
    } else if param.inner_type.contains("Map") {
        // `Query<HashMap<String, String>>`: the keys are whatever the handler looks up.
        for key in string_arguments(&body, ".get(") {
            push(&key, &mut names);
        }
    } else if location == InputLocation::Header {
        for key in string_arguments(&body, ".get(") {
            push(&key, &mut names);
        }
    } else if location == InputLocation::Path {
        // A scalar or a tuple: the placeholder is chosen by position.
        let used = param
            .bindings
            .iter()
            .position(|binding| snippets.iter().any(|text| contains_identifier(text, binding)))
            .unwrap_or(0);
        position = Some(if param.tuple_arity.is_some() { used } else { 0 });
        let element = match param.tuple_arity {
            Some(_) => tuple_elements(&param.inner_type).get(used).cloned().unwrap_or_default(),
            None => param.inner_type.clone(),
        };
        if cannot_hold_text(&element) && !numbers {
            return Err(not_text(&element));
        }
    } else if location == InputLocation::Query || location == InputLocation::Form {
        return Err(format!(
            "the handler takes `{}` and its field names could not be recovered",
            if param.inner_type.is_empty() { "an untyped value" } else { param.inner_type.as_str() }
        ));
    }
    if names.is_empty() && position.is_none() && !matches!(location, InputLocation::Body) {
        return Err("the name of the tainted request input could not be recovered from the handler".to_string());
    }

    let siblings = sibling_inputs(&site.params);
    Ok(InputPlan { location, names, position, siblings, encoding: None, prefix: None })
}

/// The other inputs a handler's parameters take, each required field of a body, query or form
/// it extracts; and for one that reads a multipart body, a file part (`file`): without a
/// multipart body the framework refuses the request before the handler runs (axum answers
/// "Invalid `boundary` for `multipart/form-data` request" to one with no such content type).
fn sibling_inputs(params: &[crate::routes::ParamInfo]) -> Vec<Sibling> {
    let mut siblings: Vec<Sibling> = Vec::new();
    for other in params {
        if other.extractor == Extractor::Multipart && !siblings.iter().any(|known| known.location == InputLocation::Multipart) {
            siblings.push(Sibling { location: InputLocation::Multipart, name: "file".to_string(), ty: "Multipart".to_string(), value: None });
        }
        let Ok(other_location) = location_of(&other.extractor) else { continue };
        for field in &other.fields {
            if !field.optional && !siblings.iter().any(|known| known.name == field.name && known.location == other_location) {
                siblings.push(Sibling { location: other_location, name: field.name.clone(), ty: field.ty.clone(), value: None });
            }
        }
    }
    siblings
}

/// The handler parameter that authenticates the caller, by its type: an extractor that
/// yields a user, claims, a session or an identity (`AuthUser`, `Claims`, `CurrentUser`,
/// `Session`, `Identity`, `BearerAuth`), directly or inside `Extension<..>`, or the
/// `Authorization` header itself. A request without credentials is refused before the body
/// runs, so an attack on that route needs a signed-in caller.
fn auth_extractor(params: &[crate::routes::ParamInfo]) -> Option<String> {
    let authish = |name: &str| {
        let lower = name.to_ascii_lowercase();
        ["auth", "claims", "user", "session", "identity", "jwt", "bearer", "principal", "token", "admin", "login", "account"]
            .iter()
            .any(|word| lower.contains(word))
    };
    params.iter().find_map(|param| match &param.extractor {
        Extractor::Other(name) if authish(name) => Some(name.clone()),
        Extractor::State if param.inner_type.split(['<', ':']).any(|part| authish(part.trim())) => {
            Some(format!("Extension<{}>", param.inner_type))
        }
        Extractor::Header if param.inner_type.contains("Authorization") => Some(format!("TypedHeader<{}>", param.inner_type)),
        _ => None,
    })
}

/// The handler's source text, for reading which fields it uses.
fn handler_text(site: &SourceSite, sources: &mut Sources) -> Option<String> {
    let (file, start, end) = match &site.handler {
        Handler::Function { file, line, .. } => (file.clone(), *line, line + 400),
        Handler::Closure { file, start, end } => (file.clone(), start.0, end.0),
        Handler::Unresolved { .. } => return None,
    };
    let text = sources.text(&file)?;
    let lines: Vec<&str> = text.lines().collect();
    let first = start.checked_sub(1)?;
    if first >= lines.len() {
        return None;
    }
    // A function is read up to the line that closes it at the indentation it opened with.
    let indent = lines[first].len() - lines[first].trim_start().len();
    let mut last = first;
    for (offset, line) in lines.iter().enumerate().skip(first + 1).take(end.saturating_sub(start)) {
        last = offset;
        if matches!(site.handler, Handler::Function { .. })
            && line.trim_start().starts_with('}')
            && line.len() - line.trim_start().len() <= indent
        {
            break;
        }
    }
    Some(lines[first..=last.min(lines.len() - 1)].join("\n"))
}

/// Identifiers read as `binding.field` in `text`.
fn member_accesses(text: &str, binding: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(found) = text[start..].find(binding) {
        let at = start + found;
        let end = at + binding.len();
        start = end;
        let boundary = at == 0 || !(bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_' || bytes[at - 1] == b'.');
        if !boundary || bytes.get(end) != Some(&b'.') {
            continue;
        }
        let field: String = text[end + 1..]
            .chars()
            .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
            .collect();
        let after = text[end + 1 + field.len()..].trim_start();
        // `params.get(..)` is a method call, not a field.
        if !field.is_empty() && !after.starts_with('(') && !fields.contains(&field) {
            fields.push(field);
        }
    }
    fields
}

fn contains_identifier(text: &str, identifier: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(found) = text[start..].find(identifier) {
        let at = start + found;
        let end = at + identifier.len();
        let before = at == 0 || !(bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
        let after = end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before && after {
            return true;
        }
        start = end;
    }
    false
}

/// String literals passed as the first argument of `call` (`.get("name")` -> `name`).
fn string_arguments(text: &str, call: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut start = 0;
    while let Some(offset) = text[start..].find(call) {
        let rest = &text[start + offset + call.len()..];
        start += offset + call.len();
        let rest = rest.trim_start();
        if let Some(literal) = rest.strip_prefix('"') {
            if let Some(end) = literal.find('"') {
                let value = &literal[..end];
                if !value.is_empty() && !found.iter().any(|known| known == value) {
                    found.push(value.to_string());
                }
            }
        }
    }
    found
}

/// The callee as written, when the fact query did not resolve it: the path in front of the
/// parenthesis that encloses the sink argument.
fn written_callee(text: &str, location: &Location) -> Option<String> {
    let line = text.lines().nth(location.line.checked_sub(1)?)?;
    let offset = sarif::utf16_offset(line, location.col);
    let mut depth = 0usize;
    let mut open = None;
    for (index, character) in line[..offset].char_indices().rev() {
        match character {
            ')' => depth += 1,
            '(' if depth == 0 => {
                open = Some(index);
                break;
            }
            '(' => depth -= 1,
            _ => {}
        }
    }
    let before = &line[..open?];
    let name: String = before
        .chars()
        .rev()
        .take_while(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | ':' | '.' | '!'))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let name = name.trim_start_matches(['.', ':']).to_string();
    (!name.is_empty()).then_some(name)
}

/// The value a sibling input gets so the extractor accepts the request.
/// A harmless value for a field the handler reads beside the attacked input, chosen by its name
/// when the name says what is valid (a handler that checks it refuses the request before the
/// sink: an existing directory for `cwd`, an e-mail address, a URL), else by its type.
pub fn benign_field_value(name: &str, ty: &str) -> serde_json::Value {
    let plain = ty.trim().trim_start_matches("Option<").trim_end_matches('>');
    if !matches!(plain, "String" | "&str" | "str" | "PathBuf" | "Cow<str>" | "Box<str>" | "Url") {
        return benign_value(ty);
    }
    let lower = name.to_ascii_lowercase();
    let words: Vec<&str> = lower.split(|c: char| !c.is_ascii_alphanumeric()).filter(|word| !word.is_empty()).collect();
    let has = |candidates: &[&str]| words.iter().any(|word| candidates.contains(word)) || candidates.iter().any(|word| lower.ends_with(word));
    let value = if has(&["sha256", "sha", "hash", "digest", "checksum"]) {
        // The digest of nothing, in the 64 lowercase hex characters a digest field checks.
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    } else if has(&["md5"]) {
        "d41d8cd98f00b204e9800998ecf8427e"
    } else if has(&["cwd", "dir", "directory", "workdir", "folder", "workspace", "root"]) {
        // An existing absolute directory in every sandbox.
        "/tmp"
    } else if has(&["email", "mail"]) {
        "spector@example.com"
    } else if has(&["url", "uri", "href", "link", "endpoint", "homepage", "website"]) {
        "https://example.com/"
    } else if has(&["uuid", "guid"]) {
        "00000000-0000-4000-8000-000000000000"
    } else if has(&["date", "day"]) {
        "2026-01-01"
    } else if has(&["time", "timestamp", "datetime"]) || words.contains(&"at") || name.ends_with("At") {
        "2026-01-01T00:00:00Z"
    } else if has(&["lang", "locale", "language"]) {
        "en"
    } else if has(&["color", "colour"]) {
        "#000000"
    } else if has(&["phone"]) {
        "+15555550100"
    } else {
        return benign_value(ty);
    };
    serde_json::Value::String(value.to_string())
}

pub fn benign_value(ty: &str) -> serde_json::Value {
    let ty = ty.trim().trim_start_matches("Option<").trim_end_matches('>');
    match ty {
        "bool" => serde_json::Value::Bool(true),
        "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "i8" | "i16" | "i32" | "i64" | "i128" | "isize" => {
            serde_json::Value::from(1)
        }
        "f32" | "f64" => serde_json::Value::from(1.0),
        _ if ty.ends_with("Uuid") => serde_json::Value::String("00000000-0000-4000-8000-000000000000".to_string()),
        _ if ty.contains("DateTime") || ty.ends_with("OffsetDateTime") || ty.ends_with("Timestamp") => {
            serde_json::Value::String("2026-01-01T00:00:00Z".to_string())
        }
        _ if ty.ends_with("NaiveDate") || ty.ends_with("Date") => serde_json::Value::String("2026-01-01".to_string()),
        _ if ty.starts_with("Vec<") || ty.starts_with("HashSet<") || ty.starts_with('[') => serde_json::Value::Array(Vec::new()),
        _ if ty.contains("Map<") => serde_json::Value::Object(serde_json::Map::new()),
        _ => serde_json::Value::String("spector".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handler_that_reads_a_multipart_body_is_sent_one() {
        // aboooo12/dropboard: `upload(State(app), Path(board), mut mp: Multipart)`, attacked
        // through `board`. Sent without a multipart body, axum refused every request with
        // "Invalid `boundary` for `multipart/form-data` request" before the handler ran.
        let param = |index: usize, extractor: Extractor, inner: &str| crate::routes::ParamInfo {
            index,
            bindings: Vec::new(),
            extractor,
            inner_type: inner.to_string(),
            fields: Vec::new(),
            tuple_arity: None,
        };
        let params = [param(0, Extractor::State, "Shared"), param(1, Extractor::Path, "String"), param(2, Extractor::Multipart, "")];
        let siblings = sibling_inputs(&params);
        assert_eq!(siblings, vec![Sibling { location: InputLocation::Multipart, name: "file".to_string(), ty: "Multipart".to_string(), value: None }]);
        let plan = InputPlan { location: InputLocation::Path, names: Vec::new(), position: Some(0), siblings, encoding: None, prefix: None };
        let mut upload = Candidate {
            class: "path-traversal".to_string(),
            cwe: "CWE-22".to_string(),
            severity: Severity::High,
            confidence: "proven-flow".to_string(),
            analyzer: crate::model::Analyzer { name: "codeql".to_string(), version: None, rule: "rust/path-injection".to_string() },
            file: "src/api.rs".to_string(),
            function: Some("upload".to_string()),
            source: crate::model::Source { kind: "http".to_string(), expr: "board".to_string(), name: None, file: "src/api.rs".to_string(), line: 1, col: 1 },
            sink: crate::model::Sink { file: "src/api.rs".to_string(), api: "tokio::fs::create_dir_all::create_dir_all".to_string(), arg: None, line: 2, col: 1 },
            entry: Entry { kind: "http".to_string(), method: Some("POST".to_string()), route: Some("/api/boards/{id}/upload".to_string()), file: None, line: None, tool: None },
            auth: "none-detected".to_string(),
            trace: Vec::new(),
            fingerprint: "rss1-test".to_string(),
            title: String::new(),
            description: String::new(),
            remediation: String::new(),
            entry_alternatives: Vec::new(),
            input: Some(plan),
            undrivable: None,
            security_severity: None,
        };
        let spec = crate::exploit::place(&upload, 0, "../x", false).unwrap();
        assert_eq!(spec.path, "/api/boards/..%2Fx/upload");
        // A field whose uploaded file's name the flow reads (`file.original_filename`): the value
        // is that file part's name.
        let mut named = upload.clone();
        named.entry.route = Some("/upload".to_string());
        named.input = Some(InputPlan {
            location: InputLocation::Multipart,
            names: vec!["benefits[upload]".to_string()],
            position: None,
            siblings: vec![Sibling { location: InputLocation::Multipart, name: "benefits[upload]".to_string(), ty: "UploadedFile".to_string(), value: None }],
            encoding: None,
            prefix: None,
        });
        let named_spec = crate::exploit::place(&named, 0, "../../x", false).unwrap();
        assert!(named_spec.body.as_deref().unwrap().contains("name=\"benefits[upload]\"; filename=\"../../x\""), "{:?}", named_spec.body);
        let content_type = spec.headers.iter().find(|(key, _)| key == "Content-Type").map(|(_, value)| value.clone()).unwrap();
        let boundary = content_type.strip_prefix("multipart/form-data; boundary=").unwrap();
        let body = spec.body.unwrap();
        assert!(body.starts_with(&format!("--{boundary}\r\n")) && body.ends_with(&format!("--{boundary}--\r\n")), "{body}");
        assert!(body.contains("Content-Disposition: form-data; name=\"file\"; filename=\"spector.txt\""), "{body}");
        // A handler without one is sent no body.
        upload.input.as_mut().unwrap().siblings = sibling_inputs(&params[..2]);
        assert!(crate::exploit::place(&upload, 0, "../x", false).unwrap().body.is_none());
    }

    #[test]
    fn an_authenticating_extractor_is_recognized() {
        let param = |extractor: Extractor, inner: &str| crate::routes::ParamInfo {
            index: 0,
            bindings: Vec::new(),
            extractor,
            inner_type: inner.to_string(),
            fields: Vec::new(),
            tuple_arity: None,
        };
        let query = param(Extractor::Query, "Search");
        assert_eq!(auth_extractor(&[query.clone(), param(Extractor::Other("AuthUser".into()), "")]).as_deref(), Some("AuthUser"));
        assert_eq!(auth_extractor(&[param(Extractor::State, "Claims"), query.clone()]).as_deref(), Some("Extension<Claims>"));
        assert!(auth_extractor(&[param(Extractor::Header, "Authorization<Bearer>")]).is_some());
        assert!(auth_extractor(&[query, param(Extractor::State, "AppState")]).is_none());
    }

    #[test]
    fn a_number_cannot_carry_a_payload_and_an_unknown_type_might() {
        for ty in ["i64", "u32", "Option<u64>", "&usize", "uuid::Uuid", "Uuid", "bool", "std::num::NonZeroU32", "f64", "Option<Option<i32>>"] {
            assert!(cannot_hold_text(ty), "{ty}");
        }
        for ty in ["String", "Option<String>", "PathBuf", "UserId", "Vec<u8>", "serde_json::Value", "", "u8x"] {
            assert!(!cannot_hold_text(ty), "{ty}");
        }
        assert_eq!(tuple_elements("(String, u32)"), ["String", "u32"]);
        assert_eq!(tuple_elements("(HashMap<String, u8>, (i8, i8), Uuid)"), ["HashMap<String, u8>", "(i8, i8)", "Uuid"]);
        assert!(tuple_elements("i64").is_empty());
    }

    /// `plan_input` for the parameter at `needle` in a one-file project.
    fn plan_at(source: &str, needle: &str) -> Result<InputPlan, String> {
        let directory = util::temp_dir("rustspector-plan").unwrap();
        std::fs::create_dir_all(directory.join("src")).unwrap();
        std::fs::write(directory.join("src/main.rs"), source).unwrap();
        let project = crate::routes::Project::from_sources(vec![("src/main.rs".to_string(), source.to_string())]);
        let offset = source.find(needle).expect("the needle is in the source");
        let line = source[..offset].matches('\n').count() + 1;
        let col = offset - source[..offset].rfind('\n').map_or(0, |at| at + 1) + 1;
        let site = project.site_at("src/main.rs", line, col).expect("a handler encloses the position");
        let mut sources = Sources { root: &directory, cache: HashMap::new() };
        let location = Location {
            file: "src/main.rs".to_string(),
            in_source_root: true,
            line,
            col,
            end_line: line,
            end_col: col + needle.len(),
        };
        let planned = plan_input(&site, &[Step { location, message: String::new() }], &mut sources, false);
        let _ = std::fs::remove_dir_all(&directory);
        planned
    }

    #[test]
    fn an_input_that_can_only_be_a_number_is_not_driven() {
        let source = r#"
use axum::extract::{Path, Query};
#[derive(serde::Deserialize)]
struct Page { size: u32, name: String }
async fn remove(Path(id): Path<i64>) { let _ = std::fs::remove_dir_all(format!("data/{id}")); }
async fn pair(Path((kind, number)): Path<(String, u64)>) { let _ = std::fs::read(format!("{kind}/{number}")); }
async fn sized(Query(page): Query<Page>) { let _ = std::fs::read(format!("pages/{}", page.size)); }
async fn named(Query(page): Query<Page>) { let _ = std::fs::read(format!("pages/{}", page.name)); }
"#;
        let refused = plan_at(source, "Path(id)").unwrap_err();
        assert!(refused.contains("typed `i64`"), "{refused}");
        assert_eq!(plan_at(source, "Path((kind, number))").unwrap().position, Some(0), "the text element of a tuple is driven");
        let sized = plan_at(source, "Query(page): Query<Page>) { let _ = std::fs::read(format!(\"pages/{}\", page.size").unwrap();
        assert_eq!(sized.names, ["name"], "the numeric field is dropped and the text field of the same struct remains");
        assert_eq!(plan_at(source, "Query(page): Query<Page>) { let _ = std::fs::read(format!(\"pages/{}\", page.name").unwrap().names, ["name"]);
    }

    /// Candidates from a real CodeQL run over one of the fixture applications.
    fn fixture(app: &str) -> Vec<Candidate> {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let root = base.join("apps").join(app);
        let text = std::fs::read_to_string(base.join("sarif").join(format!("{app}.sarif"))).unwrap();
        let log = sarif::parse(&text).unwrap();
        assert!(log.complete());
        build(&root, &log, &Project::load(&root)).candidates
    }

    fn by_entry<'a>(candidates: &'a [Candidate], entry: &str) -> &'a Candidate {
        candidates
            .iter()
            .find(|candidate| candidate.entry.label().as_deref() == Some(entry))
            .unwrap_or_else(|| panic!("no candidate for {entry}"))
    }

    #[test]
    fn axum_fixture_candidates_are_driveable() {
        let candidates = fixture("axum-vulnapp");
        assert_eq!(candidates.len(), 11);
        // Ranked: the two critical classes first.
        assert_eq!(candidates[0].severity, Severity::Critical);
        assert!(candidates.windows(2).all(|pair| pair[0].severity >= pair[1].severity));

        let ping = by_entry(&candidates, "GET /ping");
        assert_eq!((ping.class.as_str(), ping.cwe.as_str()), ("command-injection", "CWE-78"));
        assert_eq!(ping.sink.api, "<std::process::Command>::arg");
        let plan = ping.input.as_ref().unwrap();
        assert_eq!((plan.location, plan.names[0].as_str()), (InputLocation::Query, "host"));
        assert!(ping.undrivable.is_none());
        assert_eq!(ping.function.as_deref(), Some("ping"));
        assert_eq!(ping.source.kind, "http");

        // `base.join(&name)`: reported through the branch's taint step for a reference to
        // tainted data (upstream models `join` for an owned argument only).
        let files = by_entry(&candidates, "GET /files");
        assert_eq!(files.sink.api, "std::fs::read_to_string");
        assert_eq!(files.input.as_ref().unwrap().names, vec!["name"]);

        let download = by_entry(&candidates, "GET /download/{name}");
        let plan = download.input.as_ref().unwrap();
        assert_eq!((plan.location, plan.position), (InputLocation::Path, Some(0)));

        let notes = by_entry(&candidates, "POST /notes");
        let plan = notes.input.as_ref().unwrap();
        assert_eq!((plan.location, plan.names[0].as_str()), (InputLocation::Json, "title"));
        assert!(plan.siblings.iter().any(|sibling| sibling.name == "body"));
        assert_eq!(classes::path_effect(&notes.sink.api), classes::PathEffect::Write);

        assert_eq!(by_entry(&candidates, "GET /users").sink.api, "<rusqlite::Connection>::prepare");
        assert_eq!(by_entry(&candidates, "GET /fetch").class, "ssrf");
        assert_eq!(by_entry(&candidates, "GET /greet").class, "xss");
        assert!(by_entry(&candidates, "GET /guarded/files").undrivable.is_none());

        // Through a `&str` parameter and `format!`: the reference taint step.
        let echo = by_entry(&candidates, "GET /echo");
        assert_eq!((echo.class.as_str(), echo.function.as_deref()), ("command-injection", Some("shell_echo")));
        assert_eq!(echo.input.as_ref().unwrap().names, vec!["host"]);
        // A query taken as a map: the adapter's rows for `HashMap::get`, `Option::map` with a
        // function passed by its path, and `Option::cloned`. The key is read from the handler.
        for entry in ["GET /search", "GET /lookup"] {
            let found = by_entry(&candidates, entry);
            assert_eq!(found.class, "sql-injection", "{entry}");
            assert!(found.undrivable.is_none(), "{entry}: {:?}", found.undrivable);
        }
        assert_eq!(by_entry(&candidates, "GET /search").input.as_ref().unwrap().names, vec!["q"]);
        assert_eq!(by_entry(&candidates, "GET /lookup").input.as_ref().unwrap().names, vec!["name"]);

        let mut fingerprints: Vec<&str> = candidates.iter().map(|candidate| candidate.fingerprint.as_str()).collect();
        fingerprints.sort_unstable();
        fingerprints.dedup();
        assert_eq!(fingerprints.len(), 11, "every finding has its own fingerprint");
        assert!(candidates.iter().all(|candidate| !candidate.trace.is_empty() && candidate.title.contains(" reaches ")));
    }

    #[test]
    fn the_key_read_from_a_whole_collection_follows_it_on_the_line() {
        let field = |text: &str, line: &str| field_read(text, line).map(|(_, field)| field);
        let key = |rest: &str| key_after(rest).map(|(key, literal)| format!("{key}{}", if literal { "" } else { " (variable)" }));
        assert_eq!(key("[:name].to_s))").as_deref(), Some("name"));
        assert_eq!(key("[\"file\"]").as_deref(), Some("file"));
        assert_eq!(key(".fetch(:path, nil)").as_deref(), Some("path"));
        assert_eq!(key(".get('url')").as_deref(), Some("url"));
        assert_eq!(key(".name);").as_deref(), Some("name"));
        assert_eq!(key("?.host)").as_deref(), Some("host"));
        assert_eq!(key("[name];").as_deref(), Some("name (variable)"));
        assert_eq!(call_literal("param(req, \"host\")").as_deref(), Some("host"));
        assert_eq!(call_literal("value === undefined ? \"\" : String(value)"), None);
        assert_eq!(call_literal("getParam(req, '', 'file')").as_deref(), Some("file"));
        assert_eq!(call_literal("value"), None);
        assert_eq!(field("hlsUrl", "    const { hlsUrl, description } = request.body;").as_deref(), Some("hlsUrl"));
        assert_eq!(field("alias", "const { url: alias } = req.body;"), None);
        assert_eq!(field("url", "const { url: alias } = req.body;").as_deref(), Some("url"));
        assert_eq!(field("data[\"target\"]", "").as_deref(), Some("target"));
        assert_eq!(field("payload.get('url')", "").as_deref(), Some("url"));
        assert_eq!(field("other", "const x = 1"), None);
        assert_eq!(field("schema.parse(req.body)", ""), None, "a method, not a field");
        assert_eq!(field("z.object({ url: z.string() })", ""), None);
        assert_eq!(field("body.trim()", ""), None);
        assert_eq!(field("body.url.trim()", "").as_deref(), Some("url"));
        assert_eq!(collection_location("request.body", "src/server.js"), Some(InputLocation::Json));
        assert_eq!(collection_location("request.body", "app/views.py"), Some(InputLocation::Form));
        assert_eq!(collection_location("req.query", "a.ts"), Some(InputLocation::Query));
        assert_eq!(key_after(".to_s"), None);
        assert_eq!(key("[:user][:id]").as_deref(), Some("user[id]"), "a Rails nested parameter");
        assert_eq!(key("[:user]").as_deref(), Some("user"));
        assert_eq!(key("[\"a\"][\"b\"]").as_deref(), Some("a"), "string keys are a JSON body's, not a form's nesting");
        assert_eq!(key_after(")"), None);
        assert!(COLLECTIONS.contains(&request_input_name("params").as_str()));
    }

    #[test]
    fn a_request_inputs_name_is_guessed_from_the_expression_that_reads_it() {
        assert_eq!(request_input_name("request.args.get(\"file\")"), "file");
        assert!(is_request_import("from flask import request") && !is_request_import("request.args.get('f')"));
        assert_eq!(request_accessor("request.form['path']"), Some(InputLocation::Form));
        assert_eq!(request_accessor("request.get_json()['url']"), Some(InputLocation::Json));
        assert_eq!(request_accessor("request.args.get('name')"), Some(InputLocation::Query));
        assert_eq!(request_accessor("request"), None, "no named field");
        assert_eq!(request_input_name("r.URL.Query().Get(\"name\")"), "name");
        assert_eq!(request_input_name("req.query.file"), "file");
        assert_eq!(request_input_name("c.Param('id')"), "id");
    }

    /// The candidates of a scan of one file whose results are given as (rule, sink, steps), each
    /// a (line, text) located by that text on that line of `source`.
    fn flow_candidates(file: &str, source: &str, results: &[(&str, (usize, &str), Vec<(usize, &str)>)]) -> Vec<Candidate> {
        let root = util::temp_dir("spector-request-inputs").unwrap();
        std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
        std::fs::write(root.join(file), source).unwrap();
        let location = |(line, text): (usize, &str)| {
            let row = source.lines().nth(line - 1).unwrap();
            let start = row.find(text).unwrap_or_else(|| panic!("`{text}` is not on line {line}")) + 1;
            format!(
                "{{\"artifactLocation\": {{\"uri\": \"{file}\", \"uriBaseId\": \"%SRCROOT%\"}}, \"region\": {{\"startLine\": {line}, \"startColumn\": {start}, \"endColumn\": {}}}}}",
                start + text.len()
            )
        };
        let results: Vec<String> = results
            .iter()
            .map(|(rule, sink, steps)| {
                let steps: Vec<String> = steps
                    .iter()
                    .map(|step| format!("{{\"location\": {{\"physicalLocation\": {}, \"message\": {{\"text\": {}}}}}}}", location(*step), serde_json::to_string(step.1).unwrap()))
                    .collect();
                format!(
                    "{{\"ruleId\": \"{rule}\", \"message\": {{\"text\": \"depends on a [user-provided value](1).\"}}, \"locations\": [{{\"physicalLocation\": {}}}], \"codeFlows\": [{{\"threadFlows\": [{{\"locations\": [{}]}}]}}]}}",
                    location(*sink),
                    steps.join(", ")
                )
            })
            .collect();
        let sarif = format!("{{\"version\": \"2.1.0\", \"runs\": [{{\"tool\": {{\"driver\": {{\"name\": \"CodeQL\", \"rules\": []}}}}, \"results\": [{}]}}]}}", results.join(", "));
        let candidates = build(&root, &sarif::parse(&sarif).unwrap(), &Project::load(&root)).candidates;
        let _ = std::fs::remove_dir_all(root);
        candidates
    }

    fn input_of(candidate: &Candidate) -> Option<(InputLocation, Vec<String>)> {
        candidate.input.as_ref().map(|plan| (plan.location, plan.names.clone()))
    }

    #[test]
    fn a_socket_a_managed_program_accepted_is_driven_over_its_port_and_one_it_opened_is_not() {
        let syslog = "import java.net.Socket;\nclass Handler {\n    public void onAccept(Connection conn, Socket s) {\n        new Thread(new Receiver(conn, s)).start();\n    }\n    private static class Receiver implements Runnable {\n        private final Socket s;\n        public void run() {\n            InputStream in = s.getInputStream();\n            LOG.info(\"message: {}\", read(in));\n        }\n    }\n}\n";
        assert_eq!(accepted_socket_read("s.getInputStream()", syslog), Some(true));
        let client = "HttpURLConnection connection = (HttpURLConnection) url.openConnection();\nInputStream is = connection.getInputStream();\n";
        assert_eq!(accepted_socket_read("connection.getInputStream()", client), Some(false));
        let servlet = "void doPost(HttpServletRequest request) {\n  InputStream in = request.getInputStream();\n}\n";
        assert_eq!(accepted_socket_read("request.getInputStream()", servlet), None);
        let python_server = "import socketserver\nclass H(socketserver.BaseRequestHandler):\n    def handle(self):\n        data = self.request.recv(1024)\n";
        assert_eq!(accepted_socket_read("self.request.recv(1024)", python_server), Some(true), "socketserver's accepted socket");
        let python_accept = "conn, addr = server.accept()\ndata = conn.recv(1024)\n";
        assert_eq!(accepted_socket_read("conn.recv(1024)", python_accept), Some(true));
        let python_client = "sock = socket.create_connection((host, port))\nreply = sock.recv(4096)\n";
        assert_eq!(accepted_socket_read("sock.recv(4096)", python_client), Some(false));
        let go = "ln, _ := net.Listen(\"tcp\", addr)\nconn, err := ln.Accept()\nn, _ := conn.Read(buf)\n";
        assert_eq!(accepted_socket_read("conn.Read(buf)", go), Some(true));
        assert_eq!(accepted_socket_read("in.read()", syslog), None, "no socket read");
        // End to end: the syslog receiver's flow is a socket entry, not a request with a
        // `getInputStream` query parameter.
        let flow = flow_candidates("net/Handler.java", syslog, &[("java/log-injection", (10, "read(in)"), vec![(9, "s.getInputStream()"), (10, "read(in)")])]).remove(0);
        assert_eq!(flow.entry.kind, "socket");
        assert_eq!(flow.source.kind, "socket");
        assert!(flow.undrivable.is_none(), "{:?}", flow.undrivable);
        let response = flow_candidates("tool/Client.java", client, &[("java/log-injection", (2, "connection.getInputStream()"), vec![(2, "connection.getInputStream()")])]).remove(0);
        assert_eq!(response.source.kind, "client");
        assert!(response.undrivable.is_some());
    }

    #[test]
    fn a_findings_words_read_as_a_sentence() {
        assert_eq!(without_sarif_links("Potential server-side request forgery due to a [user-provided value](1)."), "Potential server-side request forgery due to a user-provided value.");
        assert_eq!(without_sarif_links("Path from [this](1) and [that](2) to a[0](x)"), "Path from this and that to a[0](x)");
        assert_eq!(written_call("        final HttpURLConnection result = (HttpURLConnection) new URL(url).openConnection();").as_deref(), Some("new URL(url).openConnection()"));
        assert_eq!(written_call("    return connection.getInputStream();").as_deref(), Some("connection.getInputStream()"));
        assert_eq!(written_call("    value[lengthField] = 0;"), None, "an array write calls nothing");
    }

    #[test]
    fn an_express_route_parameter_is_sent_in_the_path() {
        assert_eq!(collection_location("req.params.face", "lib/server/clocks.js"), Some(InputLocation::Path));
        assert_eq!(collection_location("ctx.params.id", "src/routes.ts"), Some(InputLocation::Path));
        assert_eq!(collection_location("req.query.face", "lib/server/clocks.js"), Some(InputLocation::Query));
        assert_eq!(collection_location("request.params.get('q')", "app/views.py"), Some(InputLocation::Query), "Pyramid's params are the query's and the form's");
        // Nightscout's clock face: the marker in front of the log line ran, the value was sent
        // as `?face=`.
        let clocks = "function clock(req, res) {\n  let face = req.params.face;\n  console.log('Clockface requested:', face);\n  res.send(face);\n}\n";
        let flow = flow_candidates("lib/server/clocks.js", clocks, &[("js/log-injection", (3, "face"), vec![(2, "req.params.face"), (3, "face")])]).remove(0);
        assert_eq!(input_of(&flow), Some((InputLocation::Path, vec!["face".to_string()])));
    }

    #[test]
    fn a_native_read_marked_at_its_buffer_is_read_by_its_line() {
        // DCMTK's transport: CodeQL marks the buffer `::read` fills, not the call.
        let code = "ssize_t DcmTCPConnection::read(void *buf, size_t nbyte)\n{\n  return ::read(getSocket(), (char *)buf, nbyte);\n}\nvoid parse(char *p, size_t length) {\n  char *copy = (char *)malloc(length);\n}\n";
        let flow = flow_candidates("dcmnet/libsrc/dcmtrans.cc", code, &[("cpp/uncontrolled-allocation-size", (6, "length"), vec![(3, "(char *)buf"), (6, "length")])]).remove(0);
        assert_eq!(flow.entry.kind, "socket");
        assert_eq!(flow.source.kind, "socket");
    }

    #[test]
    fn a_native_flow_from_an_allocation_or_a_file_is_no_request() {
        let code = "void put(Uint32 lengthField) {\n    Uint8 *value = new (std::nothrow) Uint8[lengthField + 1];\n    if (value) {\n        value[lengthField] = 0;\n    }\n}\nint main(int argc, char **argv) {\n    char line[64];\n    fgets(line, sizeof(line), f);\n    strcpy(dest, line);\n}\n";
        let one = |rule: &str, sink: (usize, &str), steps: Vec<(usize, &str)>| flow_candidates("dcmdata/libsrc/dcbytstr.cc", code, &[(rule, sink, steps)]).remove(0);
        let allocation = one("cpp/invalid-pointer-deref", (4, "value[lengthField] = 0"), vec![(2, "new (std::nothrow) Uint8[lengthField + 1]"), (4, "value[lengthField] = 0")]);
        assert_eq!(allocation.source.kind, "library");
        assert_ne!(allocation.entry.kind, "request", "a native program has no request left to a model");
        assert!(allocation.undrivable.as_deref().is_some_and(|reason| reason.contains("allocation")), "{:?}", allocation.undrivable);
        let read = one("cpp/path-injection", (10, "strcpy(dest, line)"), vec![(9, "fgets(line, sizeof(line), f)"), (10, "line")]);
        assert_eq!(read.source.kind, "file");
        assert!(read.undrivable.is_some());
        // An embedded HTTP server's request body is still a request.
        let server = "void handle(struct mg_connection *conn) {\n    char body[256];\n    mg_read(conn, body, sizeof(body));\n    system(body);\n}\n";
        let request = flow_candidates("src/server.c", server, &[("cpp/command-line-injection", (4, "body"), vec![(3, "mg_read(conn, body, sizeof(body))"), (4, "body")])]).remove(0);
        assert_eq!(request.source.kind, "http");
    }

    #[test]
    fn a_cookie_or_header_read_by_name_is_sent_there_and_a_whole_request_is_not_sent() {
        let views = "import os\nfrom django.http import HttpResponse\n\n\ndef profile(request):\n    token = request.COOKIES.get(\"token\")\n    return HttpResponse(os.popen(\"echo \" + token).read())\n\n\ndef forwarded(request):\n    host = request.META.get(\"HTTP_X_FORWARDED_HOST\")\n    return HttpResponse(os.popen(\"ping \" + host).read())\n\n\ndef dump(request):\n    return HttpResponse(os.popen(request.get_full_path()).read())\n\n\ndef xxe_parse(request):\n    parser = make_parser()\n    doc = parseString(request.body.decode('utf-8'), parser=parser)\n    return HttpResponse(doc)\n\n\ndef load(request):\n    data = json.loads(request.body)\n    return HttpResponse(open(data[\"path\"]).read())\n";
        let one = |rule: &str, sink: (usize, &str), steps: Vec<(usize, &str)>| flow_candidates("app/views.py", views, &[(rule, sink, steps)]).remove(0);
        let cookie = Some((InputLocation::Cookie, vec!["token".to_string()]));
        // From the view's `request`: the read of the cookie by name names it (it went as `?COOKIES=`).
        let through_get = one(
            "py/command-line-injection",
            (7, "\"echo \" + token"),
            vec![(5, "request"), (6, "request.COOKIES"), (6, "request.COOKIES.get(\"token\")"), (7, "token")],
        );
        assert_eq!(input_of(&through_get), cookie);
        // The key right after the collection on its line.
        let after = one("py/command-line-injection", (7, "\"echo \" + token"), vec![(5, "request"), (6, "request.COOKIES"), (7, "token")]);
        assert_eq!(input_of(&after), cookie);
        // A source that is the collection.
        let collection = one("py/command-line-injection", (7, "\"echo \" + token"), vec![(6, "request.COOKIES"), (7, "token")]);
        assert_eq!(input_of(&collection), cookie);
        assert_eq!(collection.source.name.as_deref(), Some("token"));
        // Django's name for a header.
        let header = one("py/command-line-injection", (12, "\"ping \" + host"), vec![(11, "request.META"), (12, "host")]);
        assert_eq!(input_of(&header), Some((InputLocation::Header, vec!["X-Forwarded-Host".to_string()])));
        // The whole request object, no named input read from it: not sent as `?request=`.
        let whole = one("py/command-line-injection", (16, "request.get_full_path()"), vec![(15, "request"), (16, "request.get_full_path()")]);
        assert_eq!(whole.input, None);
        assert!(whole.undrivable.as_deref().is_some_and(|reason| reason.contains("request object")), "{:?}", whole.undrivable);
        // The raw body: the value is the body (the literal given to `decode` is no field).
        let raw = one(
            "py/xxe",
            (21, "request.body.decode('utf-8')"),
            vec![(19, "request"), (21, "request.body"), (21, "request.body.decode('utf-8')")],
        );
        assert_eq!(input_of(&raw), Some((InputLocation::Body, Vec::new())));
        assert!(raw.undrivable.is_none(), "{:?}", raw.undrivable);
        // A key read from the body the view parsed as JSON.
        let parsed = one(
            "py/path-injection",
            (27, "data[\"path\"]"),
            vec![(25, "request"), (26, "request.body"), (26, "json.loads(request.body)"), (26, "data"), (27, "data[\"path\"]")],
        );
        assert_eq!(input_of(&parsed), Some((InputLocation::Json, vec!["path".to_string()])));

        // Flask: from the imported request, a cookie read by name.
        let flask = "from flask import Flask, request\napp = Flask(__name__)\n\n\n@app.route('/session')\ndef session_view():\n    sid = request.cookies.get('session_id')\n    return os.popen('cat /tmp/' + sid).read()\n";
        let flask = flow_candidates(
            "app.py",
            flask,
            &[("py/command-line-injection", (8, "'cat /tmp/' + sid"), vec![(1, "request"), (7, "request.cookies"), (7, "request.cookies.get('session_id')"), (8, "sid")])],
        );
        assert_eq!(input_of(&flask[0]), Some((InputLocation::Cookie, vec!["session_id".to_string()])));

        // Express: a cookie and a header read as properties of their collections.
        let express = "const express = require('express');\nconst app = express();\napp.get('/profile', (req, res) => {\n  exec('echo ' + req.cookies.token);\n});\napp.get('/whoami', (req, res) => {\n  exec('echo ' + req.headers['x-user']);\n});\n";
        let cookie_read = flow_candidates("server.js", express, &[("js/command-line-injection", (4, "'echo ' + req.cookies.token"), vec![(4, "req.cookies"), (4, "req.cookies.token")])]);
        assert_eq!(input_of(&cookie_read[0]), cookie);
        let header_read =
            flow_candidates("server.js", express, &[("js/command-line-injection", (7, "'echo ' + req.headers['x-user']"), vec![(7, "req.headers"), (7, "req.headers['x-user']")])]);
        assert_eq!(input_of(&header_read[0]), Some((InputLocation::Header, vec!["x-user".to_string()])));
    }

    #[test]
    fn the_key_a_chain_of_collections_reads_is_the_input() {
        assert_eq!(collection_read(".COOKIES.get(\"token\")"), Some((Some(InputLocation::Cookie), "token".to_string(), true)));
        assert_eq!(collection_read(".headers[\"X-Token\"]"), Some((Some(InputLocation::Header), "X-Token".to_string(), true)));
        assert_eq!(collection_read(".GET.get('q')"), Some((None, "q".to_string(), true)));
        assert_eq!(collection_read(".body.decode('utf-8')"), Some((None, "body".to_string(), true)), "the collection, no key");
        assert_eq!(collection_read(".cookies[name]"), Some((Some(InputLocation::Cookie), "name".to_string(), false)));
        assert_eq!(request_chain("self.request.COOKIES.get('sid')"), Some((Some(InputLocation::Cookie), "sid".to_string(), true)));
        assert_eq!(request_chain("json.loads(request.body)"), Some((None, "body".to_string(), true)));
        assert_eq!(request_chain("requests.get(url)"), None, "not the request object");
        assert_eq!(header_name("HTTP_X_API_KEY"), "X-Api-Key");
        assert_eq!(header_name("x-token"), "x-token");
        assert_eq!(request_accessor("request.cookies.get('sid')"), Some(InputLocation::Cookie));
        assert_eq!(collection_location("req.cookies", "a.js"), Some(InputLocation::Cookie));
    }

    #[test]
    fn a_nestjs_parameter_decorator_places_the_input() {
        assert_eq!(nest_parameter("@Query('file') "), Some((InputLocation::Query, Some("file".to_string()))));
        assert_eq!(spring_parameter("@RequestBody DomainTestRequest "), Some((InputLocation::Json, None)));
        assert_eq!(spring_parameter("@RequestParam(\"q\") String "), Some((InputLocation::Query, Some("q".to_string()))));
        assert_eq!(spring_parameter("@PathVariable Long "), Some((InputLocation::Path, None)));
        assert_eq!(spring_parameter("@Valid "), None);
        // A page's own URL, read by its scripts: the fragment, or a named query parameter.
        assert_eq!(browser_source("window.location.hash"), Some(InputLocation::Fragment));
        assert_eq!(browser_source("document.URL"), Some(InputLocation::Fragment));
        assert_eq!(browser_source("new URLSearchParams(window.location.search)"), Some(InputLocation::Query));
        assert_eq!(browser_source("req.url"), None, "a server's request is no page's URL");
        assert_eq!(browser_source("window.name"), None);
        assert_eq!(url_parameter_read("const uid = params.get('StudyInstanceUIDs');").as_deref(), Some("StudyInstanceUIDs"));
        // A native server's own socket, not an embedded HTTP server's request.
        assert!(socket_read("n = recv(sock, buffer, sizeof(buffer), 0)"));
        assert!(socket_read("SSL_read(ssl, buf, len)"));
        assert!(socket_read("read(conn->fd, pdu, length)"));
        assert!(!socket_read("mg_read(conn, body, sizeof(body))"), "civetweb's body is an HTTP request's");
        assert!(!socket_read("fread(buf, 1, n, file)"));
        assert!(embedded_http_read("request->query_string") && embedded_http_read("request->http_headers[i].value"));
        assert!(!socket_read("read(request->query_string, fd)"), "civetweb's parsed request is no socket");
        // A native program's other inputs, and a flow from an allocation, which reads none.
        assert_eq!(native_source("argv[1]").0, "cli");
        assert_eq!(native_source("getenv(\"HOME\")").0, "env");
        assert_eq!(native_source("fgets(line, sizeof(line), f)").0, "file");
        assert_eq!(native_source("std::cin").0, "stdin");
        assert_eq!(native_source("fgets(line, sizeof(line), stdin)").0, "stdin");
        assert_eq!(native_source("n = scanf(\"%s\", buf)").0, "stdin");
        assert_eq!(native_source("new (std::nothrow) Uint8[lengthField + 1]").0, "library");
        assert_eq!(native_source("malloc(len)").0, "library");
        assert!(native_file("dcmdata/libsrc/dcbytstr.cc") && native_file("src/main.c") && !native_file("Program.cs"));
        assert_eq!(spring_parameter("@QueryParam(\"patientId\") String "), Some((InputLocation::Query, Some("patientId".to_string()))));
        assert_eq!(spring_parameter("@PathParam(\"study\") String "), Some((InputLocation::Path, Some("study".to_string()))));
        assert_eq!(spring_parameter("@FormParam(\"file\") InputStream "), Some((InputLocation::Form, Some("file".to_string()))));
        // vulnerable-java-application: CodeQL's source starts at the annotation (column 44).
        let line = "  public ResponseEntity<String> testDomain(@RequestBody DomainTestRequest request) {";
        let at = line.find("@RequestBody").unwrap();
        assert_eq!(parameter_at(line, at), "@RequestBody DomainTestRequest request");
        assert_eq!(parameter_at(line, line.find("request)").unwrap()), "@RequestBody DomainTestRequest request");
        let two = "f(@Valid @RequestBody(required = true) Body body, @RequestParam(\"q\") String q)";
        assert_eq!(parameter_at(two, two.find("body,").unwrap()), "@Valid @RequestBody(required = true) Body body");
        assert_eq!(parameter_at(two, two.rfind('q').unwrap()), " @RequestParam(\"q\") String q");
        assert_eq!(nest_parameter("@Param('id', ParseIntPipe)"), Some((InputLocation::Path, Some("id".to_string()))));
        assert_eq!(nest_parameter("@Body()"), Some((InputLocation::Json, None)));
        assert_eq!(nest_parameter("@Headers('x-token')"), Some((InputLocation::Header, Some("x-token".to_string()))));
        assert_eq!((nest_parameter("@UseGuards(AuthGuard)"), nest_parameter("@Query('q') q: string, ")), (None, None));
        // Through a flow: `@Body() dto` is the JSON body, its field the later step reads.
        let root = util::temp_dir("spector-nest-input").unwrap();
        let source = "import { Body, Controller, Post, Query } from '@nestjs/common';\n@Controller('cats')\nexport class CatsController {\n  @Post()\n  create(@Body() dto: CreateDto, @Query('file') file: string) {\n    exec(dto.cmd);\n    return readFileSync(file);\n  }\n}\n";
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/cats.controller.ts"), source).unwrap();
        let step = |line: usize, start: usize, end: usize, text: &str| {
            format!("{{\"location\": {{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": \"src/cats.controller.ts\", \"uriBaseId\": \"%SRCROOT%\"}}, \"region\": {{\"startLine\": {line}, \"startColumn\": {start}, \"endColumn\": {end}}}}}, \"message\": {{\"text\": \"{text}\"}}}}}}")
        };
        let result = |rule: &str, sink: (usize, usize, usize), steps: Vec<String>| {
            format!(
                "{{\"ruleId\": \"{rule}\", \"message\": {{\"text\": \"depends on a [user-provided value](1).\"}}, \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": \"src/cats.controller.ts\", \"uriBaseId\": \"%SRCROOT%\"}}, \"region\": {{\"startLine\": {}, \"startColumn\": {}, \"endColumn\": {}}}}}}}], \"codeFlows\": [{{\"threadFlows\": [{{\"locations\": [{}]}}]}}]}}",
                sink.0,
                sink.1,
                sink.2,
                steps.join(", ")
            )
        };
        let line5 = source.lines().nth(4).unwrap();
        let column = |line: &str, needle: &str| line.find(needle).unwrap() + 1;
        let dto = column(line5, "dto:");
        let file = column(line5, "file:");
        let results = [
            result("js/command-line-injection", (6, 10, 17), vec![step(5, dto, dto + 3, "dto"), step(6, 10, 17, "dto.cmd")]),
            result("js/path-injection", (7, 25, 29), vec![step(5, file, file + 4, "file"), step(7, 25, 29, "file")]),
        ];
        let sarif = format!("{{\"version\": \"2.1.0\", \"runs\": [{{\"tool\": {{\"driver\": {{\"name\": \"CodeQL\", \"rules\": []}}}}, \"results\": [{}]}}]}}", results.join(", "));
        let log = sarif::parse(&sarif).unwrap();
        let candidates = build(&root, &log, &Project::load(&root)).candidates;
        let plan = |class: &str| candidates.iter().find(|candidate| candidate.class == class).and_then(|candidate| candidate.input.clone()).map(|plan| (plan.location, plan.names));
        assert_eq!(plan("command-injection"), Some((InputLocation::Json, vec!["cmd".to_string()])));
        assert_eq!(plan("path-traversal"), Some((InputLocation::Query, vec!["file".to_string()])));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_hard_coded_jwt_key_is_driven_and_a_test_buffer_is_not() {
        // The jsonwebtoken model (`rust/ql/lib/codeql/rust/frameworks/jsonwebtoken.model.json`):
        // the fixture's `const JWT_SECRET` handed to `from_secret`.
        let candidates = fixture("jwt-vulnapp");
        let key = candidates.iter().find(|candidate| candidate.class == "hardcoded-cryptographic-value").unwrap();
        assert_eq!(key.undrivable, None, "{:?}", key.undrivable);
        assert_eq!(key.entry.kind, "credential");
        let text = "fn main() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        let key = [7u8; 32];\n    }\n}\nfn after() {}\n";
        assert!(util::in_test_item(text, 6));
        assert!(!util::in_test_item(text, 1));
        assert!(!util::in_test_item(text, 9));
    }

    #[test]
    fn mcp_fixture_tool_arguments_are_reported() {
        // The rmcp model (`rust/ql/lib/codeql/rust/frameworks/Rmcp.qll`): without it, CodeQL
        // reports none of these three flows from a tool call's arguments.
        let candidates = fixture("mcp-vulnapp");
        let mut classes: Vec<&str> = candidates.iter().map(|candidate| candidate.class.as_str()).collect();
        classes.sort_unstable();
        assert_eq!(classes, vec!["command-injection", "path-traversal", "ssrf"]);
        let read = candidates.iter().find(|candidate| candidate.class == "path-traversal").unwrap();
        assert_eq!(read.sink.api, "std::fs::read_to_string");
        assert_eq!(read.function.as_deref(), Some("read_note"));
        // Each is a call of its tool at the server's MCP endpoint, its argument by name.
        for (class, tool, argument) in [("path-traversal", "read_note", "path"), ("command-injection", "ping", "host"), ("ssrf", "fetch", "url")] {
            let candidate = candidates.iter().find(|candidate| candidate.class == class).unwrap();
            assert_eq!(candidate.undrivable, None, "{class}");
            assert_eq!(candidate.entry.kind, "mcp");
            assert_eq!(candidate.entry.route.as_deref(), Some("/mcp"));
            assert_eq!(candidate.entry.tool.as_deref(), Some(tool));
            let plan = candidate.input.as_ref().unwrap();
            assert_eq!((plan.location, plan.names.clone()), (InputLocation::Tool, vec![argument.to_string()]));
        }
        assert_eq!(read.entry.label().as_deref(), Some("MCP tool `read_note` at /mcp"));
    }

    #[test]
    fn actix_fixture_candidates_cover_attribute_routes_scopes_and_forms() {
        let candidates = fixture("actix-vulnapp");
        assert_eq!(candidates.len(), 5);

        let run = by_entry(&candidates, "GET /api/run");
        assert_eq!(run.class, "command-injection");
        assert_eq!(run.sink.api, "<std::process::Command>::new");
        assert_eq!(run.input.as_ref().unwrap().names, vec!["tool"]);

        let file = by_entry(&candidates, "GET /static/{name:.*}");
        assert_eq!(file.input.as_ref().unwrap().location, InputLocation::Path);

        let report = by_entry(&candidates, "POST /api/reports");
        let plan = report.input.as_ref().unwrap();
        assert_eq!(plan.location, InputLocation::Form);
        assert_eq!(plan.names[0], "name");
        assert!(plan.siblings.iter().any(|sibling| sibling.name == "content"));

        // Reported only with this branch's taint step for a field read through `Deref`.
        let legacy = by_entry(&candidates, "GET /api/run-legacy");
        assert_eq!(legacy.class, "command-injection");
        assert_eq!(legacy.input.as_ref().unwrap().names, vec!["tool"]);

        let delete = by_entry(&candidates, "DELETE /api/reports/{name}");
        assert_eq!(classes::path_effect(&delete.sink.api), classes::PathEffect::Delete);
        assert_eq!(delete.input.as_ref().unwrap().location, InputLocation::Path);
    }

    #[test]
    fn fingerprints_survive_a_shift_of_every_line() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let original = base.join("apps/axum-vulnapp");
        let text = std::fs::read_to_string(base.join("sarif/axum-vulnapp.sarif")).unwrap();
        // The same project with two lines added at the top, and the same results two lines down.
        let moved = util::temp_dir("rustspector-test").unwrap();
        std::fs::create_dir_all(moved.join("src")).unwrap();
        let source = std::fs::read_to_string(original.join("src/main.rs")).unwrap();
        std::fs::write(moved.join("src/main.rs"), format!("// moved\n// moved\n{source}")).unwrap();
        let mut shifted: serde_json::Value = serde_json::from_str(&text).unwrap();
        fn shift(value: &mut serde_json::Value) {
            match value {
                serde_json::Value::Object(map) => {
                    for (key, entry) in map.iter_mut() {
                        if key == "startLine" || key == "endLine" {
                            *entry = serde_json::json!(entry.as_u64().unwrap() + 2);
                        } else {
                            shift(entry);
                        }
                    }
                }
                serde_json::Value::Array(items) => items.iter_mut().for_each(shift),
                _ => {}
            }
        }
        shift(&mut shifted);
        let log = sarif::parse(&shifted.to_string()).unwrap();
        let after = build(&moved, &log, &Project::load(&moved)).candidates;
        let before = fixture("axum-vulnapp");
        let prints = |candidates: &[Candidate]| {
            let mut prints: Vec<String> = candidates.iter().map(|candidate| candidate.fingerprint.clone()).collect();
            prints.sort();
            prints
        };
        assert_eq!(prints(&before), prints(&after));
        assert_ne!(before[0].sink.line, after.iter().find(|c| c.fingerprint == before[0].fingerprint).unwrap().sink.line);
        std::fs::remove_dir_all(moved).unwrap();
    }

    #[test]
    fn finds_member_accesses() {
        assert_eq!(member_accesses("format!(\"{} {}\", params.host, count)", "params"), vec!["host"]);
        assert_eq!(member_accesses("&params.url", "params"), vec!["url"]);
        assert_eq!(member_accesses("params.get(\"k\")", "params"), Vec::<String>::new());
        assert_eq!(member_accesses("other_params.host", "params"), Vec::<String>::new());
        assert_eq!(member_accesses("note.title, note.body, note.title", "note"), vec!["title", "body"]);
    }

    #[test]
    fn reads_lookup_keys() {
        assert_eq!(string_arguments("q.get(\"file\").or(q.get( \"path\"))", ".get("), vec!["file", "path"]);
        assert!(string_arguments("q.get(key)", ".get(").is_empty());
    }

    #[test]
    fn recovers_the_written_callee() {
        let text = "    let text = std::fs::read_to_string(base.join(name))?;\n";
        let location = Location { file: "a.rs".into(), in_source_root: true, line: 1, col: 40, end_line: 1, end_col: 54 };
        assert_eq!(written_callee(text, &location).as_deref(), Some("std::fs::read_to_string"));
        let method = "    conn.prepare(&sql)?;\n";
        let location = Location { col: 18, ..location };
        assert_eq!(written_callee(method, &location).as_deref(), Some("conn.prepare"));
    }

    #[test]
    fn fingerprints_ignore_position_and_separate_fields() {
        let first = fingerprint(&["rule", "class", "src/a.rs", "f", "api", "arg", "http", "expr", "GET /x"], 0);
        assert_eq!(first, fingerprint(&["rule", "class", "src/a.rs", "f", "api", "arg", "http", "expr", "GET /x"], 0));
        assert_ne!(first, fingerprint(&["rule", "class", "src/a.rs", "f", "api", "arg", "http", "expr", "GET /x"], 1));
        // Length prefixes keep ("ab", "c") apart from ("a", "bc").
        assert_ne!(fingerprint(&["ab", "c"], 0), fingerprint(&["a", "bc"], 0));
        assert!(first.starts_with("rss1-") && first.len() == 21);
    }

    #[test]
    fn sibling_values_follow_the_type() {
        assert_eq!(benign_value("u8"), serde_json::json!(1));
        assert_eq!(benign_value("Option<bool>"), serde_json::json!(true));
        assert_eq!(benign_value("String"), serde_json::json!("spector"));
        assert_eq!(benign_value("Vec<String>"), serde_json::json!([]));
        // A field whose name says what is valid gets a valid value.
        assert_eq!(benign_field_value("cwd", "String"), serde_json::json!("/tmp"));
        assert_eq!(benign_field_value("working_dir", "PathBuf"), serde_json::json!("/tmp"));
        assert_eq!(benign_field_value("contactEmail", "String"), serde_json::json!("spector@example.com"));
        assert_eq!(benign_field_value("callback_url", "Option<String>"), serde_json::json!("https://example.com/"));
        assert_eq!(benign_field_value("created_at", "String"), serde_json::json!("2026-01-01T00:00:00Z"));
        assert_eq!(benign_field_value("title", "String"), serde_json::json!("spector"));
        assert_eq!(benign_field_value("updatedAt", "String"), serde_json::json!("2026-01-01T00:00:00Z"));
        assert_eq!(benign_field_value("chat", "String"), serde_json::json!("spector"));
        assert_eq!(benign_field_value("format", "String"), serde_json::json!("spector"));
        assert_eq!(benign_field_value("cwd", "u32"), serde_json::json!(1));
        assert_eq!(benign_field_value("sha256", "String"), serde_json::json!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        assert_eq!(benign_value("uuid::Uuid"), serde_json::json!("00000000-0000-4000-8000-000000000000"));
        assert_eq!(benign_value("DateTime<Utc>"), serde_json::json!("2026-01-01T00:00:00Z"));
    }

    #[test]
    fn identifiers_match_on_word_boundaries() {
        assert!(contains_identifier("join(name)", "name"));
        assert!(!contains_identifier("join(filename)", "name"));
        assert!(!contains_identifier("names", "name"));
    }
}

//! Repairing the other fields of a request from what the framework said was wrong with them.
//!
//! A handler's extractor rejects a body or a query that does not deserialize into its type
//! (axum answers 400 or 422 with serde's message), and the attack never reaches the code it
//! aims at. The message names what to change: a missing field, the variants an enum allows,
//! the type a value must have, with the column of the body it was found at, which points at
//! the field in the body the verifier built itself. Only the other fields change; the input
//! the attack goes through never does.

use crate::model::{Candidate, InputLocation, Sibling};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    Missing(String),
    Variant { expected: Vec<String>, column: Option<usize> },
    Type { expected: String, column: Option<usize> },
    /// The handler reads a JSON object as its body, and none came (FastAPI's `missing` or
    /// `model_attributes_type` at `loc: ["body"]`): the fields go in a JSON body.
    BodyObject,
}

/// What pydantic's validation errors (FastAPI's `{"detail": [{"type", "loc", "msg"}]}`) say is
/// wrong: a body that is not the JSON object the handler reads, a field missing from it, from
/// the query or from the form.
fn pydantic_problems(answer: &str) -> Vec<Problem> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(answer.trim()) else { return Vec::new() };
    let Some(details) = value.get("detail").and_then(serde_json::Value::as_array) else { return Vec::new() };
    let mut found = Vec::new();
    for detail in details {
        let kind = detail.get("type").and_then(serde_json::Value::as_str).unwrap_or_default();
        let loc: Vec<String> = detail
            .get("loc")
            .and_then(serde_json::Value::as_array)
            .map(|parts| parts.iter().map(|part| part.as_str().map(str::to_string).unwrap_or_else(|| part.to_string())).collect())
            .unwrap_or_default();
        let problem = match (kind, loc.as_slice()) {
            ("missing" | "model_attributes_type" | "dict_type" | "model_type" | "json_invalid", [place]) if place == "body" => Some(Problem::BodyObject),
            ("missing", [place, name, ..]) if matches!(place.as_str(), "body" | "query" | "form") => Some(Problem::Missing(name.clone())),
            _ => None,
        };
        if let Some(problem) = problem.filter(|problem| !found.contains(problem)) {
            found.push(problem);
        }
    }
    found
}

/// The names between backticks in `text`.
fn quoted(text: &str) -> Vec<String> {
    text.split('`').skip(1).step_by(2).map(str::to_string).collect()
}

fn column_of(text: &str) -> Option<usize> {
    let rest = text.split(" column ").nth(1)?;
    rest.chars().take_while(char::is_ascii_digit).collect::<String>().parse().ok()
}

/// What a serde message (in an axum rejection or any other answer), or pydantic's validation
/// errors, say is wrong.
pub fn problems(answer: &str) -> Vec<Problem> {
    let mut found = pydantic_problems(answer);
    for line in answer.lines() {
        if let Some(rest) = line.split("missing field `").nth(1) {
            if let Some(name) = rest.split('`').next().filter(|name| !name.is_empty()) {
                found.push(Problem::Missing(name.to_string()));
            }
        }
        if let Some(rest) = line.split("unknown variant `").nth(1) {
            let expected: Vec<String> = rest.split_once("expected").map(|(_, list)| quoted(list)).unwrap_or_default();
            if !expected.is_empty() {
                found.push(Problem::Variant { expected, column: column_of(line) });
            }
        }
        if let Some(rest) = line.split("invalid type: ").nth(1) {
            if let Some((_, expected)) = rest.split_once(", expected ") {
                let expected = expected.split(" at line").next().unwrap_or(expected).trim().to_string();
                found.push(Problem::Type { expected, column: column_of(line) });
            }
        }
    }
    found
}

/// The key of the JSON object `body` whose value the 1-based `column` falls in or right after.
pub fn field_at(body: &str, column: usize) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    let mut index = 0;
    while let Some(at) = body[index..].find('"') {
        let start = index + at + 1;
        let Some(length) = body[start..].find('"') else { break };
        let key = &body[start..start + length];
        let after = start + length + 1;
        if body[after..].trim_start().starts_with(':') && after <= column {
            best = Some((after, key.to_string()));
        }
        index = after;
    }
    best.map(|(_, key)| key)
}

/// The type a sibling must be declared with for a value of `expected` to be sent.
fn type_for(expected: &str) -> Option<&'static str> {
    let expected = expected.to_ascii_lowercase();
    if ["u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32", "i64", "isize", "integer"].iter().any(|word| expected.contains(word)) {
        Some("u32")
    } else if expected.contains("f32") || expected.contains("f64") || expected.contains("float") || expected.contains("number") {
        Some("f64")
    } else if expected.contains("bool") {
        Some("bool")
    } else if expected.contains("sequence") || expected.contains("array") {
        Some("Vec<String>")
    } else if expected.contains("map") || expected.contains("struct") {
        Some("HashMap<String, String>")
    } else if expected.contains("string") {
        Some("String")
    } else {
        None
    }
}

/// The candidate with its other fields repaired as `answer` asks, for the request whose body
/// was `sent`; `None` when the answer asks for nothing that can be changed (or for a change
/// to the input the attack goes through).
/// A value of the shape a validator's message asks of the attacked input, to write before the
/// verifier's own: what `must start with "X"` names, or a git URL, a URL or an e-mail address.
pub fn validator_prefix(answer: &str) -> Option<String> {
    // A type no value can be shaped into is no validator's shape.
    if type_refusal(answer).is_some() {
        return None;
    }
    // Links the message carries (pydantic's `"url":"https://errors.pydantic.dev/..."`) ask for
    // no URL.
    let answer: String = answer
        .split_whitespace()
        .flat_map(|word| word.split(',').map(|part| part.to_string()).collect::<Vec<_>>())
        .filter(|part| !part.contains("://"))
        .collect::<Vec<_>>()
        .join(" ");
    let answer = answer.as_str();
    let lower = answer.to_ascii_lowercase();
    for phrase in ["must start with", "must begin with", "should start with", "has to start with"] {
        if let Some(position) = lower.find(phrase) {
            let rest = answer[position + phrase.len()..].trim_start();
            let mark = rest.chars().next().filter(|mark| matches!(mark, '"' | '\'' | '`'))?;
            let literal = rest[1..].split(mark).next()?.to_string();
            let plain = !literal.is_empty() && literal.len() <= 40 && !literal.chars().any(|c| c.is_control() || c == ' ');
            return plain.then_some(literal);
        }
    }
    let asks = |words: &[&str]| words.iter().any(|word| lower.contains(word));
    if !asks(&["must be", "is required", "invalid", "expected", "should be", "not a valid", "must contain"]) {
        return None;
    }
    if asks(&["git url", "git repository", "git repo", "repository url"]) {
        Some("https://github.com/spector/spector.git".to_string())
    } else if asks(&["url", "uri", "http"]) {
        Some("https://example.com/".to_string())
    } else if asks(&["e-mail", "email"]) {
        Some("spector@example.com".to_string())
    } else if asks(&["domain", "hostname", "host name"]) {
        // A validator that finds a domain in the value (`Matcher.find()`, an unanchored
        // pattern) lets what follows it through: vulnerable-java-application's `ping`.
        Some("example.com".to_string())
    } else {
        None
    }
}

/// The type a framework's refusal says the input must be, when no payload can be one: pydantic's
/// `int_parsing` (`Input should be a valid integer`), Spring's failed conversion to `int`.
pub fn type_refusal(answer: &str) -> Option<&'static str> {
    let lower = answer.to_ascii_lowercase();
    let says = |words: &[&str]| words.iter().any(|word| lower.contains(word));
    if says(&["int_parsing", "valid integer", "must be an integer", "is not an integer", "to required type 'int'", "to required type 'long'", "to required type 'java.lang.integer'", "to required type 'java.lang.long'"]) {
        Some("an integer")
    } else if says(&["float_parsing", "decimal_parsing", "valid number", "must be a number", "is not a number", "numberformatexception"]) {
        Some("a number")
    } else if says(&["bool_parsing", "valid boolean", "must be a boolean"]) {
        Some("a boolean")
    } else if says(&["uuid_parsing", "valid uuid", "must be a uuid"]) {
        Some("a UUID")
    } else {
        None
    }
}

pub fn repair(candidate: &Candidate, sent: Option<&str>, answer: &str) -> Option<Candidate> {
    let mut shaped = candidate.clone();
    let plan = shaped.input.as_mut()?;
    let input = plan.names.first().cloned().unwrap_or_default();
    let location = match plan.location {
        InputLocation::Json | InputLocation::Form | InputLocation::Query => plan.location,
        _ => return None,
    };
    let mut changed = false;
    for problem in problems(answer) {
        match problem {
            Problem::BodyObject => {
                // The input and the other fields move to the JSON body the handler reads (a
                // pydantic model), as a 415 moves them for a body of another media type.
                if plan.location != InputLocation::Json {
                    plan.location = InputLocation::Json;
                    for sibling in plan.siblings.iter_mut().filter(|sibling| matches!(sibling.location, InputLocation::Query | InputLocation::Form)) {
                        sibling.location = InputLocation::Json;
                    }
                    changed = true;
                }
            }
            Problem::Missing(name) => {
                if name != input && !plan.siblings.iter().any(|sibling| sibling.name == name) {
                    plan.siblings.push(Sibling { location, name, ty: "String".to_string(), value: None });
                    changed = true;
                }
            }
            Problem::Variant { expected, column } => {
                let field = column.and_then(|column| sent.and_then(|body| field_at(body, column)));
                if field.as_deref() == Some(input.as_str()) {
                    return None;
                }
                // The field the column points at, else the first other field still sent by type.
                let target = plan.siblings.iter_mut().find(|sibling| match &field {
                    Some(field) => &sibling.name == field,
                    None => sibling.value.is_none() && !matches!(sibling.ty.as_str(), "String" | "&str" | "bool"),
                });
                if let (Some(target), Some(first)) = (target, expected.first()) {
                    if target.value.as_deref() != Some(first.as_str()) {
                        target.value = Some(first.clone());
                        changed = true;
                    }
                }
            }
            Problem::Type { expected, column } => {
                let Some(field) = column.and_then(|column| sent.and_then(|body| field_at(body, column))) else { continue };
                if field == input {
                    // The attacked input itself is a list: the value goes in one. Any other
                    // change to the attacked input is not the verifier's to make.
                    let list = expected.contains("sequence") || expected.contains("array");
                    if list && location == InputLocation::Json && plan.encoding.as_deref() != Some(crate::exploit::JSON_ARRAY) {
                        plan.encoding = Some(crate::exploit::JSON_ARRAY.to_string());
                        changed = true;
                        continue;
                    }
                    return None;
                }
                let (Some(ty), Some(target)) = (type_for(&expected), plan.siblings.iter_mut().find(|sibling| sibling.name == field)) else {
                    continue;
                };
                if target.ty != ty || target.value.is_some() {
                    target.ty = ty.to_string();
                    target.value = None;
                    changed = true;
                }
            }
        }
    }
    changed.then_some(shaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pydantics_errors_say_the_body_is_a_json_object_and_which_fields_it_lacks() {
        let missing_body = r#"{"detail":[{"type":"missing","loc":["body"],"msg":"Field required","input":null}]}"#;
        assert_eq!(problems(missing_body), vec![Problem::BodyObject]);
        let not_object = r#"{"detail":[{"type":"model_attributes_type","loc":["body"],"msg":"Input should be a valid dictionary or object to extract fields from","input":"x"}]}"#;
        assert_eq!(problems(not_object), vec![Problem::BodyObject]);
        let field = r#"{"detail":[{"type":"missing","loc":["body","project_id"],"msg":"Field required"},{"type":"missing","loc":["query","page"],"msg":"Field required"}]}"#;
        assert_eq!(problems(field), vec![Problem::Missing("project_id".into()), Problem::Missing("page".into())]);
        assert!(problems(r#"{"detail":[{"type":"int_parsing","loc":["path","order_id"]}]}"#).is_empty(), "a type the input must be is no repair");

        // FastAPI's `def upload(req: Upload)`: the value went in the query, the model wants a body.
        let mut candidate = crate::learned::tests_candidate();
        candidate.input = Some(crate::model::InputPlan {
            location: InputLocation::Query,
            names: vec!["path".into()],
            position: None,
            siblings: vec![Sibling { location: InputLocation::Query, name: "mode".into(), ty: "String".into(), value: Some("fast".into()) }],
            encoding: None,
            prefix: None,
        });
        let repaired = repair(&candidate, None, missing_body).expect("moved to a JSON body");
        let plan = repaired.input.unwrap();
        assert_eq!((plan.location, plan.siblings[0].location, plan.names.clone()), (InputLocation::Json, InputLocation::Json, vec!["path".to_string()]));
        assert!(repair(&crate::learned::tests_candidate(), None, "{}").is_none());
    }

    #[test]
    fn a_refusal_of_the_inputs_type_asks_for_no_prefix() {
        // Damn-Vulnerable-RESTaurant's `order_id: int`: pydantic's link is no URL to send.
        let pydantic = r#"{"detail":[{"type":"int_parsing","loc":["path","order_id"],"msg":"Input should be a valid integer, unable to parse string as an integer","input":"spector26b912","url":"https://errors.pydantic.dev/2.5/v/int_parsing"}]}"#;
        assert_eq!(type_refusal(pydantic), Some("an integer"));
        assert_eq!(validator_prefix(pydantic), None);
        let link_only = r#"{"detail":[{"type":"value_error","msg":"Value error, invalid name","url":"https://errors.pydantic.dev/2.5/v/value_error"}]}"#;
        assert_eq!(validator_prefix(link_only), None, "a link in the message is not a URL asked for");
        assert_eq!(validator_prefix(r#"{"error":"source must be a valid URL"}"#).as_deref(), Some("https://example.com/"));
        assert_eq!(type_refusal("Failed to convert value of type 'java.lang.String' to required type 'long'"), Some("an integer"));
        assert_eq!(type_refusal(r#"{"error":"name is required"}"#), None);
        assert_eq!(validator_prefix("Invalid domain name: spector26b912 - don't try to hack us!").as_deref(), Some("example.com"));
    }

    #[test]
    fn a_validators_message_says_what_the_value_must_look_like() {
        assert_eq!(validator_prefix("module source must be a git URL").as_deref(), Some("https://github.com/spector/spector.git"));
        assert_eq!(validator_prefix("invalid url: relative URL without a base").as_deref(), Some("https://example.com/"));
        assert_eq!(validator_prefix("the path must start with \"/srv/data\"").as_deref(), Some("/srv/data"));
        assert_eq!(validator_prefix("unknown theme"), None);
        assert_eq!(validator_prefix("module not found"), None);
    }

    #[test]
    fn reads_what_serde_said() {
        let answer = "Failed to deserialize the JSON body into the target type: missing field `project_id` at line 1 column 40";
        assert_eq!(problems(answer), vec![Problem::Missing("project_id".to_string())]);
        let variant = "Failed to deserialize the JSON body into the target type: kind: unknown variant `spector`, expected one of `full`, `incremental` at line 1 column 31";
        assert_eq!(
            problems(variant),
            vec![Problem::Variant { expected: vec!["full".to_string(), "incremental".to_string()], column: Some(31) }]
        );
        let typed = "invalid type: string \"spector\", expected u32 at line 1 column 26";
        assert_eq!(problems(typed), vec![Problem::Type { expected: "u32".to_string(), column: Some(26) }]);
    }

    #[test]
    fn an_input_that_is_a_list_gets_the_value_in_one() {
        let mut candidate = crate::learned::tests_candidate();
        candidate.input.as_mut().unwrap().names = vec!["hosts".to_string()];
        let answer = "Failed to deserialize the JSON body into the target type: hosts: invalid type: string \"2\", expected a sequence at line 1 column 12";
        let shaped = repair(&candidate, Some(r#"{"hosts":"2"}"#), answer).expect("a repair");
        let spec = crate::exploit::place(&shaped, 0, "../etc/passwd", false).unwrap();
        assert_eq!(spec.body.as_deref(), Some(r#"{"hosts":["../etc/passwd"]}"#));
    }

    #[test]
    fn a_column_points_at_the_field_the_verifier_sent() {
        let body = r#"{"kind":"spector","path":"../x","limit":"spector"}"#;
        assert_eq!(field_at(body, 17).as_deref(), Some("kind"));
        assert_eq!(field_at(body, 49).as_deref(), Some("limit"));
    }
}

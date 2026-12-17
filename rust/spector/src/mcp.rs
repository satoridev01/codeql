//! The Model Context Protocol over streamable HTTP, as a client needs it to call a tool: the
//! `initialize` request, the session the server hands out with it (`Mcp-Session-Id`), and the
//! `notifications/initialized` notice, after which `tools/call` requests are served. A tool's
//! arguments are the attacker's input; the attacks, oracles and controls are the same as for
//! any HTTP input.

use crate::driver::RequestSpec;
use crate::sandbox::Sandbox;

/// The header a streamable-HTTP server names its session in.
pub const SESSION_HEADER: &str = "Mcp-Session-Id";
/// What a streamable-HTTP client accepts: a JSON answer or an event stream.
pub const ACCEPT: &str = "application/json, text/event-stream";
/// The protocol revision the verifier speaks; a server answers with the one it chose.
const PROTOCOL_VERSION: &str = "2025-06-18";

fn request(endpoint: &str, body: serde_json::Value, headers: &[(String, String)]) -> RequestSpec {
    let mut spec = RequestSpec::get(endpoint.to_string());
    spec.method = "POST".to_string();
    spec.headers.push(("Content-Type".to_string(), "application/json".to_string()));
    spec.headers.push(("Accept".to_string(), ACCEPT.to_string()));
    for (key, value) in headers {
        if !spec.headers.iter().any(|(known, _)| known.eq_ignore_ascii_case(key)) {
            spec.headers.push((key.clone(), value.clone()));
        }
    }
    spec.body = Some(body.to_string());
    spec
}

/// The `initialize` request.
pub fn initialize(endpoint: &str, headers: &[(String, String)]) -> RequestSpec {
    request(
        endpoint,
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "codeql-spector", "version": "1"}}
        }),
        headers,
    )
}

/// The `notifications/initialized` notice.
pub fn initialized(endpoint: &str, headers: &[(String, String)]) -> RequestSpec {
    request(endpoint, serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}), headers)
}

/// The body of a `tools/call` request.
pub fn tool_call(tool: &str, arguments: serde_json::Map<String, serde_json::Value>) -> String {
    serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}).to_string()
}

/// Opens a session with the server at `endpoint` (with `auth`, the headers of a signed-in
/// session, when there are any): the headers every later request carries, empty for a server
/// that keeps no session.
pub fn open(sandbox: &mut dyn Sandbox, endpoint: &str, auth: &[(String, String)]) -> Result<Vec<(String, String)>, String> {
    let response = sandbox.send(&initialize(endpoint, auth));
    if !(200..300).contains(&response.status) {
        return Err(format!(
            "the MCP endpoint `{endpoint}` answered `initialize` with HTTP {}: {}",
            response.status,
            crate::util::clip(response.error.as_deref().unwrap_or(&response.body), 200)
        ));
    }
    if !response.body.contains("\"result\"") {
        return Err(format!("the MCP endpoint `{endpoint}` did not accept `initialize`: {}", crate::util::clip(&response.body, 200)));
    }
    let session: Vec<(String, String)> = response
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(SESSION_HEADER))
        .map(|(_, value)| vec![(SESSION_HEADER.to_string(), value.trim().to_string())])
        .unwrap_or_default();
    let mut headers = auth.to_vec();
    headers.extend(session.iter().cloned());
    let _ = sandbox.send(&initialized(endpoint, &headers));
    Ok(session)
}

/// The shell commands a PoC runs first: open a session and keep its identifier in `$SID`,
/// for the attack to send as `Mcp-Session-Id: $SID`.
pub fn poc_prefix(base: &str, endpoint: &str) -> String {
    let url = format!("{base}{endpoint}");
    let init = initialize(endpoint, &[]).body.unwrap_or_default();
    let done = initialized(endpoint, &[]).body.unwrap_or_default();
    format!(
        "SID=$(curl -s -D - -o /dev/null -X POST {url} -H 'Content-Type: application/json' -H 'Accept: {ACCEPT}' --data-raw '{init}' | tr -d '\\r' | sed -n 's/^[Mm]cp-[Ss]ession-[Ii]d: //p') && curl -s -o /dev/null -X POST {url} -H 'Content-Type: application/json' -H 'Accept: {ACCEPT}' -H \"Mcp-Session-Id: $SID\" --data-raw '{done}'"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_call_names_the_tool_and_its_arguments() {
        let mut arguments = serde_json::Map::new();
        arguments.insert("path".to_string(), serde_json::Value::String("../../etc/passwd".to_string()));
        let body: serde_json::Value = serde_json::from_str(&tool_call("read_note", arguments)).unwrap();
        assert_eq!(body["method"], "tools/call");
        assert_eq!(body["params"]["name"], "read_note");
        assert_eq!(body["params"]["arguments"]["path"], "../../etc/passwd");
        let init = initialize("/mcp", &[("Authorization".to_string(), "Bearer x".to_string())]);
        assert_eq!(init.method, "POST");
        assert!(init.headers.iter().any(|(key, value)| key == "Accept" && value.contains("text/event-stream")));
        assert!(init.headers.iter().any(|(key, _)| key == "Authorization"));
        let prefix = poc_prefix("http://127.0.0.1:8080", "/mcp");
        assert!(prefix.starts_with("SID=$(curl"), "{prefix}");
        assert!(prefix.contains("notifications/initialized"));
    }
}

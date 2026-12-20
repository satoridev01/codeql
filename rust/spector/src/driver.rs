//! One HTTP request to the application under test, delivered by `curl` from inside the
//! sandbox's network namespace, so no port is ever published and a server bound to loopback
//! is still reachable. The reported reproduction is the same `curl` command.

use crate::util;

const MAX_BODY_CHARS: usize = 262_144;
const REQUEST_SECONDS: u64 = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestSpec {
    pub method: String,
    /// Path and query, starting with `/`, already encoded.
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

impl RequestSpec {
    pub fn get(path: impl Into<String>) -> RequestSpec {
        RequestSpec { method: "GET".to_string(), path: path.into(), headers: Vec::new(), body: None }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Response {
    /// 0 when no HTTP response arrived.
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// Why no response arrived.
    pub error: Option<String>,
}

impl Response {
    pub fn answered(&self) -> bool {
        self.status != 0
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Status line, headers and the start of the body, for a transcript.
    pub fn excerpt(&self, limit: usize) -> String {
        if !self.answered() {
            return self.error.clone().unwrap_or_else(|| "no response".to_string());
        }
        let mut text = format!("HTTP {}\n", self.status);
        for (key, value) in &self.headers {
            if ["set-cookie", "www-authenticate", "proxy-authenticate"].contains(&key.to_ascii_lowercase().as_str()) {
                continue;
            }
            text.push_str(&format!("{key}: {value}\n"));
        }
        text.push('\n');
        text.push_str(&self.body);
        util::clip(&text, limit)
    }
}

/// The `curl` arguments for `spec` against `base` (`http://127.0.0.1:3000`). The body, when
/// there is one, is read from standard input.
pub fn curl_args(spec: &RequestSpec, base: &str) -> Vec<String> {
    let mut args: Vec<String> = [
        "-sS",
        "-i",
        "--path-as-is",
        "--globoff",
        "--max-time",
    ]
    .iter()
    .map(|arg| (*arg).to_string())
    .collect();
    args.push(REQUEST_SECONDS.to_string());
    args.push("-X".to_string());
    args.push(spec.method.clone());
    // Without this, curl waits for `100 Continue` before sending a larger body.
    args.push("-H".to_string());
    args.push("Expect:".to_string());
    for (key, value) in &spec.headers {
        args.push("-H".to_string());
        args.push(format!("{key}: {}", absolute_referer(key, value, base)));
    }
    if let Some(origin) = same_origin(spec, base) {
        args.push("-H".to_string());
        args.push(format!("Origin: {origin}"));
    }
    for (key, value) in fixed_headers(spec) {
        args.push("-H".to_string());
        args.push(format!("{key}: {value}"));
    }
    if spec.body.is_some() {
        args.push("--data-binary".to_string());
        args.push("@-".to_string());
    }
    args.push(format!("{base}{}", spec.path));
    args
}

/// Headers the program requires with a fixed value on every request (`signin::fixed_headers`),
/// learned once per run from its source.
static FIXED_HEADERS: std::sync::OnceLock<Vec<(String, String)>> = std::sync::OnceLock::new();

pub fn learn_fixed_headers(headers: Vec<(String, String)>) {
    FIXED_HEADERS.get_or_init(|| headers);
}

/// The learned fixed headers `spec` does not set itself.
fn fixed_headers(spec: &RequestSpec) -> Vec<(String, String)> {
    FIXED_HEADERS
        .get()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|(name, _)| !spec.headers.iter().any(|(key, _)| key.eq_ignore_ascii_case(name)))
        .cloned()
        .collect()
}

/// The `Origin` a browser sends with a state-changing request made from the site itself, for one
/// that does not set its own: programs that refuse a POST whose origin is missing or foreign (a
/// defence against cross-site requests) accept it, and every other program ignores it.
fn same_origin(spec: &RequestSpec, base: &str) -> Option<String> {
    let changes = !matches!(spec.method.as_str(), "GET" | "HEAD" | "OPTIONS");
    let set = spec.headers.iter().any(|(key, _)| key.eq_ignore_ascii_case("origin"));
    (changes && !set).then(|| base.trim_end_matches('/').to_string())
}

/// A `Referer` given as a path, made a URL of the program's own (`base`): a form posted from
/// its own page, which Django's CSRF check over HTTPS requires. Every other header as it is.
fn absolute_referer(key: &str, value: &str, base: &str) -> String {
    if key.eq_ignore_ascii_case("referer") && value.starts_with('/') {
        format!("{}{value}", base.trim_end_matches('/'))
    } else {
        value.to_string()
    }
}

/// The reproduction a person can paste, with the host left as `TARGET_HOST`.
pub fn poc_command(spec: &RequestSpec) -> String {
    // A program's own protocol: the bytes written to its port.
    if spec.method == "RAW" {
        let body = spec.body.as_deref().unwrap_or_default();
        let hex = body.strip_prefix("hex:").map(str::to_string).unwrap_or_else(|| util::hex(body.as_bytes()));
        return format!("printf '%s' {} | xxd -r -p | nc -w 3 TARGET_HOST TARGET_PORT", util::shell_quote(&hex));
    }
    let mut command = format!("curl -sS -i --path-as-is --globoff -X {}", spec.method);
    for (key, value) in &spec.headers {
        command.push_str(&format!(" -H {}", util::shell_quote(&format!("{key}: {}", absolute_referer(key, value, "http://TARGET_HOST")))));
    }
    if let Some(origin) = same_origin(spec, "http://TARGET_HOST") {
        command.push_str(&format!(" -H {}", util::shell_quote(&format!("Origin: {origin}"))));
    }
    for (key, value) in fixed_headers(spec) {
        command.push_str(&format!(" -H {}", util::shell_quote(&format!("{key}: {value}"))));
    }
    if let Some(body) = &spec.body {
        command.push_str(&format!(" --data-binary {}", util::shell_quote(body)));
    }
    command.push_str(&format!(" {}", util::shell_quote(&format!("http://TARGET_HOST{}", spec.path))));
    command
}

/// PoC commands (and the text that quotes them) for a program that serves HTTPS with a
/// certificate of its own.
pub fn over_tls(text: &str) -> String {
    text.replace("curl -sS -i ", "curl -k -sS -i ").replace("curl -s -", "curl -k -s -").replace("http://TARGET_HOST", "https://TARGET_HOST")
}

/// Reads what `curl -i` printed.
pub fn parse_response(output: &util::Output) -> Response {
    if let Some(error) = &output.spawn_error {
        return Response { error: Some(error.clone()), ..Response::default() };
    }
    let mut rest: &[u8] = &output.stdout;
    let mut status = 0u16;
    let mut headers = Vec::new();
    // Skip interim `1xx` responses: the last header block is the real one.
    loop {
        if !rest.starts_with(b"HTTP/") {
            break;
        }
        let (head, body) = match find(rest, b"\r\n\r\n") {
            Some(at) => (&rest[..at], &rest[at + 4..]),
            None => match find(rest, b"\n\n") {
                Some(at) => (&rest[..at], &rest[at + 2..]),
                None => (rest, &rest[rest.len()..]),
            },
        };
        let head = String::from_utf8_lossy(head);
        let mut lines = head.lines();
        let code = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        status = code;
        headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
            .collect();
        rest = body;
        if !(100..200).contains(&code) {
            break;
        }
    }
    if status == 0 {
        let reason = output.err();
        let reason = reason.trim();
        return Response {
            error: Some(if output.timed_out {
                "the request did not complete within its time limit".to_string()
            } else if reason.is_empty() {
                "no HTTP response".to_string()
            } else {
                util::clip(reason, 300)
            }),
            ..Response::default()
        };
    }
    let body = String::from_utf8_lossy(rest);
    Response { status, headers, body: util::clip(&body, MAX_BODY_CHARS), error: None }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(stdout: &[u8]) -> util::Output {
        util::Output { code: Some(0), stdout: stdout.to_vec(), ..util::Output::default() }
    }

    #[test]
    fn a_raw_message_reproduces_with_netcat() {
        let spec = RequestSpec { method: "RAW".to_string(), path: String::new(), headers: Vec::new(), body: Some("hex:313033203c3131303e3120".to_string()) };
        assert_eq!(poc_command(&spec), "printf '%s' 313033203c3131303e3120 | xxd -r -p | nc -w 3 TARGET_HOST TARGET_PORT");
        let text = RequestSpec { body: Some("hello".to_string()), ..spec };
        assert!(poc_command(&text).starts_with("printf '%s' 68656c6c6f |"));
        // Its finding names it as a connection, not as `RAW` and an empty route.
        let socket = crate::model::Entry { kind: "socket".to_string(), method: Some("RAW".to_string()), route: Some(String::new()), ..crate::model::Entry::default() };
        assert_eq!(socket.label().as_deref(), Some("a raw TCP connection"));
    }

    #[test]
    fn a_state_changing_request_comes_from_the_site_itself() {
        let mut post = RequestSpec::get("/api/login");
        post.method = "POST".to_string();
        let args = curl_args(&post, "http://127.0.0.1:8080");
        assert!(args.windows(2).any(|pair| pair[0] == "-H" && pair[1] == "Origin: http://127.0.0.1:8080"), "{args:?}");
        assert!(!curl_args(&RequestSpec::get("/x"), "http://127.0.0.1:8080").iter().any(|arg| arg.starts_with("Origin:")));
        // A form's own page as its Referer, given as a path.
        let mut referred = RequestSpec::get("/admin/login/");
        referred.headers.push(("Referer".to_string(), "/admin/login/".to_string()));
        assert!(curl_args(&referred, "https://127.0.0.1:8443").contains(&"Referer: https://127.0.0.1:8443/admin/login/".to_string()));
        assert!(poc_command(&referred).contains("'Referer: http://TARGET_HOST/admin/login/'"), "{}", poc_command(&referred));
        post.headers.push(("Origin".to_string(), "http://elsewhere".to_string()));
        assert_eq!(curl_args(&post, "http://127.0.0.1:8080").iter().filter(|arg| arg.starts_with("Origin:")).count(), 1);
        assert!(over_tls(&poc_command(&{ let mut spec = RequestSpec::get("/a"); spec.method = "POST".into(); spec })).contains("Origin: https://TARGET_HOST"));
    }

    #[test]
    fn a_poc_for_a_program_serving_https() {
        let command = poc_command(&RequestSpec::get("/files?name=../x"));
        let shown = over_tls(&format!("$ {command}\nHTTP/1.1 200 OK"));
        assert!(shown.starts_with("$ curl -k -sS -i "), "{shown}");
        assert!(shown.contains("https://TARGET_HOST/files?name=../x") && !shown.contains("http://"), "{shown}");
    }

    #[test]
    fn parses_status_headers_and_body() {
        let response = parse_response(&output(b"HTTP/1.1 404 Not Found\r\ncontent-type: text/plain\r\nX-A: b: c\r\n\r\nmissing\n"));
        assert_eq!(response.status, 404);
        assert_eq!(response.header("Content-Type"), Some("text/plain"));
        assert_eq!(response.header("x-a"), Some("b: c"));
        assert_eq!(response.body, "missing\n");
    }

    #[test]
    fn skips_interim_responses_and_keeps_a_body_that_looks_like_http() {
        let response = parse_response(&output(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nA: 1\r\n\r\nHTTP/1.1 500 in the body"));
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "HTTP/1.1 500 in the body");
    }

    #[test]
    fn a_failed_transfer_is_not_a_response() {
        let failed = util::Output { code: Some(7), stderr: b"curl: (7) Failed to connect".to_vec(), ..util::Output::default() };
        let response = parse_response(&failed);
        assert!(!response.answered());
        assert!(response.error.unwrap().contains("Failed to connect"));
    }

    #[test]
    fn builds_the_command_and_the_reproduction() {
        let spec = RequestSpec {
            method: "POST".to_string(),
            path: "/notes?x=1".to_string(),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: Some("{\"title\":\"it's\"}".to_string()),
        };
        let args = curl_args(&spec, "http://127.0.0.1:3000");
        assert!(args.contains(&"--path-as-is".to_string()));
        assert!(args.contains(&"@-".to_string()));
        assert_eq!(args.last().unwrap(), "http://127.0.0.1:3000/notes?x=1");
        let command = poc_command(&spec);
        assert!(command.starts_with("curl -sS -i --path-as-is --globoff -X POST -H 'Content-Type: application/json'"));
        assert!(command.contains("--data-binary '{\"title\":\"it'\\''s\"}'"));
        assert!(command.ends_with("'http://TARGET_HOST/notes?x=1'"));
    }

    #[test]
    fn transcripts_leave_out_credentials() {
        let response = Response {
            status: 200,
            headers: vec![("Set-Cookie".to_string(), "sid=secret".to_string()), ("A".to_string(), "b".to_string())],
            body: "ok".to_string(),
            error: None,
        };
        let excerpt = response.excerpt(200);
        assert!(!excerpt.contains("secret"));
        assert!(excerpt.contains("A: b"));
    }
}

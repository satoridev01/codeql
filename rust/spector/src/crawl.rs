//! The program's own pages: what a started program links to and the forms it serves, read by
//! following its index (`GET /`) breadth-first. A program that declares its routes from data (a
//! training app that builds `/cmdInjection/exec.Command/query/unsafe` from a table, an admin UI)
//! has no literal a convention reads, but its index usually links to every endpoint and its forms
//! name the inputs. The endpoints are ranked by how near they are to a finding (the sink's API, the
//! handler's name, the sink file's path, the class) and the nearest are tried as request shapes;
//! the attack, the sink marker and the oracles decide as for any other shape. No model.
//!
//! The crawl only reads: GET requests, never a form submitted, never a link that looks like it
//! signs out or deletes something.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::classes::Family;
use crate::driver::{RequestSpec, Response};
use crate::model::{Candidate, InputLocation, InputPlan, Sibling};

/// The most requests one crawl sends (pages, redirects, and pages that turn out to be no HTML).
pub const MAX_PAGES: usize = 40;
/// The most of a page's body read.
pub const MAX_PAGE_BYTES: usize = 128 * 1024;
/// The most endpoints tried for one finding, and input names tried per endpoint.
pub const MAX_ENDPOINTS: usize = 6;
pub const MAX_NAMES: usize = 3;
/// The most endpoints a crawl keeps, and inputs per endpoint.
const MAX_KEPT: usize = 400;
const MAX_INPUTS: usize = 24;

/// Where an endpoint was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A link (`href`, `src`).
    Link,
    /// A form's action.
    Form,
    /// An absolute path in an inline script (`fetch('/api/run')`), or an htmx attribute.
    Script,
}

/// An input a page names for an endpoint: a query parameter of a link, a field of a form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub name: String,
    /// The value the page gives it (a link's query value, a field's default, a select's first
    /// option), sent with the request when the attack is in another input.
    pub value: String,
    /// Whether the attack may carry its value in it: not a hidden field, a button or a token.
    pub attackable: bool,
    /// A file field of an upload form.
    pub file: bool,
}

/// A route the program's pages lead to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub kind: Kind,
    /// GET for a link and a GET form, a form's own method, the one a script names; `None` when
    /// the page does not say.
    pub method: Option<String>,
    /// The path, without its query.
    pub path: String,
    pub inputs: Vec<Input>,
    /// A form that uploads files (`multipart/form-data`).
    pub multipart: bool,
}

impl Endpoint {
    /// `GET /cmdi/query (inputs cmd)`, as the verify log says it, with the method a request
    /// shape sends it with.
    pub fn describe(&self, method: Option<&str>) -> String {
        let names: Vec<&str> = self.inputs.iter().map(|input| input.name.as_str()).collect();
        format!(
            "{} {} ({})",
            method.unwrap_or("ANY"),
            self.path,
            if names.is_empty() { "no inputs".to_string() } else { format!("inputs {}", names.join(", ")) }
        )
    }
}

/// What one page holds: its endpoints, and the pages it links to that the crawl may follow.
#[derive(Debug, Default)]
pub struct Page {
    pub endpoints: Vec<Endpoint>,
    pub follow: Vec<String>,
}

/// What a crawl read.
#[derive(Debug, Default)]
pub struct Site {
    pub endpoints: Vec<Endpoint>,
    /// Pages read as HTML, and requests sent.
    pub pages: usize,
    pub requests: usize,
}

/// Reads the program's pages through `send`, from `/`, breadth-first: at most `MAX_PAGES`
/// requests, each a GET with `auth`'s headers, only of the program's own origin, never a page
/// that looks like it signs out or deletes something, never a form. Stops early when `stop` says.
pub fn crawl(send: &mut dyn FnMut(&RequestSpec) -> Response, auth: &[(String, String)], stop: &dyn Fn() -> bool) -> Site {
    let mut site = Site::default();
    let mut queue: VecDeque<String> = VecDeque::from(["/".to_string()]);
    let mut seen: BTreeSet<String> = BTreeSet::from(["/".to_string()]);
    let mut unanswered = 0;
    while let Some(page) = queue.pop_front() {
        if site.requests >= MAX_PAGES || stop() {
            break;
        }
        let mut spec = RequestSpec::get(page.clone());
        spec.headers.push(("Accept".to_string(), "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8".to_string()));
        for (key, value) in auth {
            if !spec.headers.iter().any(|(known, _)| known.eq_ignore_ascii_case(key)) {
                spec.headers.push((key.clone(), value.clone()));
            }
        }
        let response = send(&spec);
        site.requests += 1;
        if !response.answered() {
            // A program that stopped answering is not read further.
            unanswered += 1;
            if unanswered >= 3 {
                break;
            }
            continue;
        }
        unanswered = 0;
        let mut next: Vec<String> = Vec::new();
        if (300..400).contains(&response.status) {
            next.extend(response.header("location").and_then(|location| resolve(location, &page)));
        } else if (200..300).contains(&response.status) && is_html(&response) {
            site.pages += 1;
            let parsed = parse(clip_bytes(&response.body, MAX_PAGE_BYTES), &page);
            for endpoint in parsed.endpoints {
                merge(&mut site.endpoints, endpoint);
            }
            next = parsed.follow;
        }
        for target in next {
            let path = target.split('?').next().unwrap_or_default().to_string();
            if destructive(&target) || is_asset(&path) || seen.len() >= MAX_PAGES * 4 {
                continue;
            }
            // Each path once: a link that only changes its query (`?page=2`) is the same page.
            if seen.insert(path) {
                queue.push_back(target);
            }
        }
    }
    site
}

fn is_html(response: &Response) -> bool {
    match response.header("content-type").map(str::to_ascii_lowercase) {
        Some(kind) if kind.contains("html") => true,
        Some(kind) if !kind.starts_with("text/plain") => false,
        _ => response.body.trim_start().starts_with('<'),
    }
}

/// The start of `text`, at most `limit` bytes, on a character boundary.
fn clip_bytes(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Adds `endpoint` to `endpoints`, or its inputs to the one of the same method and path.
fn merge(endpoints: &mut Vec<Endpoint>, endpoint: Endpoint) {
    if let Some(known) = endpoints.iter_mut().find(|known| known.method == endpoint.method && known.path == endpoint.path) {
        for input in endpoint.inputs {
            match known.inputs.iter().position(|other| other.name == input.name) {
                Some(at) if known.inputs[at].value.is_empty() => known.inputs[at].value = input.value,
                Some(_) => {}
                None if known.inputs.len() < MAX_INPUTS => known.inputs.push(input),
                None => {}
            }
        }
        if endpoint.kind == Kind::Form {
            known.kind = Kind::Form;
        }
        known.multipart |= endpoint.multipart;
        return;
    }
    if endpoints.len() < MAX_KEPT {
        endpoints.push(endpoint);
    }
}

// -- reading a page ----------------------------------------------------------------------------

/// A tag as written: its lowercase name, whether it closes an element, its attributes (names
/// lowercase, values with their entities decoded), and where it ends (after its `>`).
struct Tag {
    name: String,
    closing: bool,
    attributes: Vec<(String, String)>,
    end: usize,
}

impl Tag {
    fn get(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(known, _)| known == name).map(|(_, value)| value.as_str())
    }
}

fn read_tag(html: &str, start: usize) -> Option<Tag> {
    let bytes = html.as_bytes();
    let length = bytes.len();
    let mut index = start + 1;
    let closing = bytes.get(index) == Some(&b'/');
    if closing {
        index += 1;
    }
    let name_start = index;
    if !bytes.get(index).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    while index < length && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'-') {
        index += 1;
    }
    let name = html[name_start..index].to_ascii_lowercase();
    let mut attributes = Vec::new();
    loop {
        while index < length && (bytes[index].is_ascii_whitespace() || bytes[index] == b'/') {
            index += 1;
        }
        if index >= length {
            break;
        }
        if bytes[index] == b'>' {
            index += 1;
            break;
        }
        let attribute_start = index;
        while index < length && !bytes[index].is_ascii_whitespace() && !matches!(bytes[index], b'=' | b'>' | b'/') {
            index += 1;
        }
        if index == attribute_start {
            index += 1;
            continue;
        }
        let attribute = html[attribute_start..index].to_ascii_lowercase();
        while index < length && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let mut value = String::new();
        if index < length && bytes[index] == b'=' {
            index += 1;
            while index < length && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            if index < length && matches!(bytes[index], b'"' | b'\'') {
                let quote = bytes[index];
                index += 1;
                let value_start = index;
                while index < length && bytes[index] != quote {
                    index += 1;
                }
                value = decode_entities(&html[value_start..index]);
                index = (index + 1).min(length);
            } else {
                let value_start = index;
                while index < length && !bytes[index].is_ascii_whitespace() && bytes[index] != b'>' {
                    index += 1;
                }
                value = decode_entities(&html[value_start..index]);
            }
        }
        if attributes.len() < 64 {
            attributes.push((attribute, value));
        }
    }
    Some(Tag { name, closing, attributes, end: index })
}

/// `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;` and numeric references, decoded.
fn decode_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest[1..].find(';').map(|end| end + 1).filter(|end| *end <= 10);
        let decoded = end.and_then(|end| {
            let name = &rest[1..end];
            let character = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => name
                    .strip_prefix("#x")
                    .or_else(|| name.strip_prefix("#X"))
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                    .or_else(|| name.strip_prefix('#').and_then(|decimal| decimal.parse::<u32>().ok()))
                    .and_then(char::from_u32),
            };
            character.map(|character| (character, end))
        });
        match decoded {
            Some((character, end)) => {
                out.push(character);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Names a form sends that are no input of the request's own: anti-forgery tokens.
fn token_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["csrf", "xsrf", "authenticity_token", "_token", "requestverificationtoken", "nonce"].iter().any(|word| lower.contains(word))
}

/// The endpoints and links of the HTML page at `page` (its path, with its query).
pub fn parse(html: &str, page: &str) -> Page {
    let lower = html.to_ascii_lowercase();
    let mut out = Page::default();
    // The open form (`None` inside: a form of another origin, whose fields are left out), and
    // the open select with the value of its first or selected option.
    let mut form: Option<Option<Endpoint>> = None;
    let mut select: Option<(String, Option<String>)> = None;
    let mut at = 0;
    while let Some(offset) = lower[at..].find('<') {
        let start = at + offset;
        if lower[start..].starts_with("<!--") {
            at = lower[start + 4..].find("-->").map_or(html.len(), |end| start + 4 + end + 3);
            continue;
        }
        let Some(tag) = read_tag(html, start) else {
            at = start + 1;
            continue;
        };
        at = tag.end;
        if tag.closing {
            match tag.name.as_str() {
                "form" => {
                    if let Some(Some(done)) = form.take() {
                        out.endpoints.push(done);
                    }
                }
                "select" => {
                    if let (Some((name, value)), Some(Some(open))) = (select.take(), form.as_mut()) {
                        add_input(open, Input { name, value: value.unwrap_or_default(), attackable: true, file: false });
                    }
                }
                _ => {}
            }
            continue;
        }
        // Elements whose content is text, not tags: an inline script's is read for paths, a
        // textarea's is its field's default.
        let raw = matches!(tag.name.as_str(), "script" | "style" | "textarea" | "title");
        let mut content = "";
        if raw {
            let close = format!("</{}", tag.name);
            let end = lower[at..].find(&close).map_or(html.len(), |end| at + end);
            content = &html[at..end];
            at = lower[end..].find('>').map_or(html.len(), |close| end + close + 1);
        }
        match tag.name.as_str() {
            "a" | "area" => {
                if let Some(href) = tag.get("href") {
                    link(&mut out, href, page, true);
                }
            }
            "iframe" | "frame" => {
                if let Some(src) = tag.get("src") {
                    link(&mut out, src, page, true);
                }
            }
            "script" => {
                if tag.get("src").is_none() {
                    script_paths(content, page, &mut out);
                }
            }
            "form" => {
                if let Some(Some(done)) = form.take() {
                    out.endpoints.push(done);
                }
                form = Some(open_form(&tag, page));
            }
            "input" | "button" | "textarea" => {
                if let (Some(name), Some(Some(open))) = (tag.get("name").filter(|name| !name.is_empty()), form.as_mut()) {
                    let kind = tag.get("type").unwrap_or(if tag.name == "button" { "submit" } else { "text" }).to_ascii_lowercase();
                    let value = if tag.name == "textarea" { decode_entities(content) } else { tag.get("value").unwrap_or_default().to_string() };
                    match kind.as_str() {
                        "reset" | "image" => {}
                        "submit" | "button" | "hidden" => add_input(open, Input { name: name.to_string(), value, attackable: false, file: false }),
                        "checkbox" | "radio" => {
                            let value = if value.is_empty() { "on".to_string() } else { value };
                            add_input(open, Input { name: name.to_string(), value, attackable: !token_field(name), file: false })
                        }
                        "file" => add_input(open, Input { name: name.to_string(), value: String::new(), attackable: true, file: true }),
                        _ => add_input(open, Input { name: name.to_string(), value, attackable: !token_field(name), file: false }),
                    }
                }
            }
            "select" => {
                select = tag.get("name").filter(|name| !name.is_empty()).map(|name| (name.to_string(), None));
            }
            "option" => {
                if let Some((_, value)) = select.as_mut() {
                    if value.is_none() || tag.get("selected").is_some() {
                        let text = || decode_entities(html[at..].split('<').next().unwrap_or_default().trim());
                        *value = Some(tag.get("value").map(str::to_string).unwrap_or_else(text));
                    }
                }
            }
            _ => {}
        }
        if !matches!(tag.name.as_str(), "iframe" | "frame") {
            // Anything else a page loads from the program (an image a handler serves, a
            // download): an endpoint, never a page to read.
            if let Some(src) = tag.get("src") {
                link(&mut out, src, page, false);
            }
        }
        // htmx: the element itself requests the route, sending its own value under its name.
        for method in ["get", "post", "put", "patch", "delete"] {
            let Some(target) = tag.get(&format!("hx-{method}")) else { continue };
            let Some(resolved) = resolve(target, page) else { continue };
            let (path, query) = split_query(&resolved);
            if is_asset(&path) || signs_out(&resolved) {
                continue;
            }
            let mut inputs = query_inputs(&query);
            if let Some(name) = tag.get("name").filter(|name| !name.is_empty()) {
                inputs.push(Input { name: name.to_string(), value: tag.get("value").unwrap_or_default().to_string(), attackable: true, file: false });
            }
            out.endpoints.push(Endpoint { kind: Kind::Script, method: Some(method.to_ascii_uppercase()), path, inputs, multipart: false });
        }
    }
    if let Some(Some(done)) = form.take() {
        out.endpoints.push(done);
    }
    out
}

/// The endpoint of a form, opened: `None` inside when it posts to another origin or by a method
/// no request has (`dialog`).
fn open_form(tag: &Tag, page: &str) -> Option<Endpoint> {
    let method = tag.get("method").filter(|method| !method.is_empty()).unwrap_or("get").to_ascii_uppercase();
    if !["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&method.as_str()) {
        return None;
    }
    let action = match tag.get("action").map(str::trim).filter(|action| !action.is_empty()) {
        Some(action) => resolve(action, page)?,
        None => normalize(page)?,
    };
    let (path, query) = split_query(&action);
    if signs_out(&action) {
        return None;
    }
    // A GET form's own fields replace its action's query; a POST form's action keeps it.
    let inputs = if method == "GET" { Vec::new() } else { query_inputs(&query) };
    let multipart = tag.get("enctype").is_some_and(|kind| kind.to_ascii_lowercase().contains("multipart"));
    Some(Endpoint { kind: Kind::Form, method: Some(method), path, inputs, multipart })
}

fn add_input(endpoint: &mut Endpoint, input: Input) {
    if endpoint.inputs.len() < MAX_INPUTS && !endpoint.inputs.iter().any(|known| known.name == input.name) {
        endpoint.inputs.push(input);
    }
}

/// A link of the page to `reference`: an endpoint (with its query's names), and a page to read
/// when `follow` says so and it is not one that signs out or deletes something.
fn link(out: &mut Page, reference: &str, page: &str, follow: bool) {
    let Some(resolved) = resolve(reference, page) else { return };
    let (path, query) = split_query(&resolved);
    if is_asset(&path) || signs_out(&resolved) {
        return;
    }
    out.endpoints.push(Endpoint { kind: Kind::Link, method: Some("GET".to_string()), path, inputs: query_inputs(&query), multipart: false });
    if follow && !destructive(&resolved) {
        out.follow.push(resolved);
    }
}

fn split_query(target: &str) -> (String, String) {
    match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target.to_string(), String::new()),
    }
}

/// The names of a query, with their values (a value a script computes is none).
fn query_inputs(query: &str) -> Vec<Input> {
    let mut inputs: Vec<Input> = Vec::new();
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = crate::util::percent_decode(name);
        if name.is_empty() || !name.chars().all(|character| character.is_ascii_alphanumeric() || "_-.[]".contains(character)) {
            continue;
        }
        let value = if value.contains(['$', '{', '}']) { String::new() } else { crate::util::percent_decode(value) };
        if inputs.len() < MAX_INPUTS && !inputs.iter().any(|known| known.name == name) {
            inputs.push(Input { attackable: !token_field(&name), name, value, file: false });
        }
    }
    inputs
}

/// The absolute paths an inline script names in its string literals (`fetch('/api/run?cmd=' +
/// cmd)`, `$.post("/api/items")`, `` `/api/x?q=${q}` ``), with the method the call says when it
/// says one.
fn script_paths(script: &str, page: &str, out: &mut Page) {
    let bytes = script.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let quote = bytes[index];
        if !matches!(quote, b'\'' | b'"' | b'`') {
            index += 1;
            continue;
        }
        let start = index + 1;
        let mut end = start;
        let mut one_line = true;
        while end < bytes.len() && bytes[end] != quote {
            if bytes[end] == b'\\' {
                end += 1;
            } else if bytes[end] == b'\n' && quote != b'`' {
                one_line = false;
                break;
            }
            end += 1;
        }
        if end >= bytes.len() {
            break;
        }
        if one_line && bytes[end] == quote {
            script_path(&script[start..end], &script[..index], &script[end + 1..], page, out);
        }
        index = end + 1;
    }
}

fn script_path(literal: &str, before: &str, after: &str, page: &str, out: &mut Page) {
    let (path, query) = match literal.split_once('?') {
        Some((path, query)) => (path, query),
        None => (literal, ""),
    };
    // A literal written up to where a script adds a value (`'/api/run?cmd=' + cmd`).
    let path_like = path.len() > 1
        && path.len() <= 200
        && path.starts_with('/')
        && path[1..].starts_with(|character: char| character.is_ascii_alphanumeric() || character == '_')
        && path.chars().all(|character| character.is_ascii_alphanumeric() || "/_-.~%".contains(character))
        && path.chars().any(|character| character.is_ascii_alphabetic());
    if !path_like {
        return;
    }
    let Some(resolved) = resolve(path, page) else { return };
    if is_asset(&resolved) || signs_out(literal) {
        return;
    }
    let method = call_method(before, after);
    out.endpoints.push(Endpoint { kind: Kind::Script, method, path: resolved, inputs: query_inputs(query), multipart: false });
}

/// The method of the call a literal is an argument of: `$.post(`, `axios.put(`, or a `method:
/// 'POST'` among the call's options.
fn call_method(before: &str, after: &str) -> Option<String> {
    let methods = ["GET", "POST", "PUT", "PATCH", "DELETE"];
    if let Some(call) = before.trim_end().strip_suffix('(') {
        let call = call.trim_end().to_ascii_lowercase();
        for method in methods {
            if call.ends_with(&format!(".{}", method.to_ascii_lowercase())) {
                return Some(method.to_string());
            }
        }
    }
    // The options of the same call, up to the end of its statement: `{ method: 'POST' }`.
    let statement: String = after.chars().take(200).take_while(|character| *character != ';').collect::<String>().to_ascii_lowercase();
    let at = statement.find("method")?;
    let rest = statement[at + 6..].trim_start_matches(['"', '\'']).trim_start();
    let rest = rest.strip_prefix([':', '='])?.trim_start().trim_start_matches(['"', '\'', '`']);
    let word: String = rest.chars().take_while(char::is_ascii_alphabetic).collect::<String>().to_ascii_uppercase();
    methods.contains(&word.as_str()).then_some(word)
}

// -- addresses ---------------------------------------------------------------------------------

/// Hosts that are the program itself when a page names its own absolute address.
fn loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "0.0.0.0" | "[::1]")
}

/// `reference` as the path (with its query) the program serves it at, resolved against the page
/// at `page`; `None` for another origin, another scheme (`mailto:`, `javascript:`), a fragment
/// of the page, or a path the verifier would read as a route template.
pub fn resolve(reference: &str, page: &str) -> Option<String> {
    let reference = reference.trim();
    let reference = reference.split('#').next().unwrap_or_default();
    if reference.is_empty() {
        return None;
    }
    let lower = reference.to_ascii_lowercase();
    let absolute = if lower.starts_with("//") {
        own_path(&reference[2..])?
    } else if let Some(colon) = scheme_end(&lower) {
        if !matches!(&lower[..colon], "http" | "https") {
            return None;
        }
        own_path(reference[colon + 1..].strip_prefix("//")?)?
    } else if reference.starts_with('/') {
        reference.to_string()
    } else if reference.starts_with('?') {
        format!("{}{reference}", page.split('?').next().unwrap_or("/"))
    } else {
        let path = page.split('?').next().unwrap_or("/");
        let directory = &path[..path.rfind('/').map_or(0, |at| at + 1)];
        format!("{}{reference}", if directory.is_empty() { "/" } else { directory })
    };
    normalize(&absolute)
}

/// Where a URL's scheme ends (its `:`), when it has one.
fn scheme_end(lower: &str) -> Option<usize> {
    let colon = lower.find(':')?;
    let scheme = &lower[..colon];
    (scheme.starts_with(|character: char| character.is_ascii_alphabetic())
        && scheme.chars().all(|character| character.is_ascii_alphanumeric() || "+.-".contains(character)))
    .then_some(colon)
}

/// The path of `rest` (a URL after its `//`) when its host is the program's own.
fn own_path(rest: &str) -> Option<String> {
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority.rsplit('@').next().unwrap_or_default();
    let host = if host.starts_with('[') { host.split_inclusive(']').next().unwrap_or_default() } else { host.split(':').next().unwrap_or_default() };
    if !loopback(&host.to_ascii_lowercase()) {
        return None;
    }
    let path = &rest[end..];
    Some(if path.is_empty() { "/".to_string() } else if path.starts_with('?') { format!("/{path}") } else { path.to_string() })
}

/// An absolute path with its dot segments and empty segments removed, its query kept; `None`
/// when it holds what a route template would read as a placeholder, or what no path holds.
fn normalize(target: &str) -> Option<String> {
    let (path, query) = split_query(target);
    if !path.starts_with('/') || path.chars().any(|character| character.is_whitespace() || "<>{}\"'\\*`|^$".contains(character)) {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.iter().any(|segment| segment.starts_with(':')) {
        return None;
    }
    let mut normal = format!("/{}", segments.join("/"));
    if path.ends_with('/') && normal != "/" {
        normal.push('/');
    }
    if !query.is_empty() {
        normal = format!("{normal}?{query}");
    }
    Some(normal)
}

/// File types a program serves as they are: never a route of a handler.
const ASSET_EXTENSIONS: &[&str] = &[
    "css", "js", "mjs", "cjs", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp", "woff", "woff2", "ttf", "otf", "eot",
    "mp3", "mp4", "webm", "ogg", "wav", "avi", "mov", "pdf", "zip", "gz", "tgz", "tar", "rar", "7z", "txt", "md", "csv", "wasm", "swf",
];

/// Whether `path` (without its query) names a static file by its extension.
pub fn is_asset(path: &str) -> bool {
    let last = path.split('?').next().unwrap_or_default().rsplit('/').next().unwrap_or_default();
    last.rsplit_once('.').is_some_and(|(stem, extension)| !stem.is_empty() && ASSET_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str()))
}

/// Whether a link signs the session out: never followed, never attacked.
fn signs_out(target: &str) -> bool {
    let words = raw_words(target);
    words.iter().any(|word| matches!(word.as_str(), "logout" | "signout" | "logoff" | "signoff"))
        || words.windows(2).any(|pair| matches!(pair[1].as_str(), "out" | "off") && matches!(pair[0].as_str(), "log" | "sign"))
}

/// Whether following a link may change the program's state: it signs out, deletes, removes,
/// destroys or resets something.
pub fn destructive(target: &str) -> bool {
    signs_out(target) || raw_words(target).iter().any(|word| matches!(word.as_str(), "delete" | "remove" | "destroy" | "reset"))
}

// -- ranking -----------------------------------------------------------------------------------

/// The words of `text`: split at what is no letter or digit and at camel-case humps, lowercase.
fn raw_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    for part in text.split(|character: char| !character.is_ascii_alphanumeric()) {
        let characters: Vec<char> = part.chars().collect();
        let mut word = String::new();
        for (at, character) in characters.iter().enumerate() {
            let previous = at.checked_sub(1).map(|before| characters[before]);
            let next = characters.get(at + 1);
            let hump = character.is_ascii_uppercase()
                && previous.is_some_and(|previous| {
                    previous.is_ascii_lowercase() || previous.is_ascii_digit() || (previous.is_ascii_uppercase() && next.is_some_and(char::is_ascii_lowercase))
                });
            if hump && !word.is_empty() {
                words.push(std::mem::take(&mut word).to_ascii_lowercase());
            }
            word.push(*character);
        }
        if !word.is_empty() {
            words.push(word.to_ascii_lowercase());
        }
    }
    words
}

/// Words that say nothing of what a route does.
const STOP_WORDS: &[&str] = &[
    "handler", "handle", "func", "function", "fn", "def", "get", "post", "put", "patch", "api", "request", "req", "response", "res", "resp",
    "controller", "route", "router", "view", "index", "main", "app", "application", "src", "lib", "internal", "pkg", "server", "serve",
    "service", "page", "the", "and", "for", "with", "www", "com", "org", "go", "rs", "py", "js", "ts", "jsx", "tsx", "java", "kt", "rb",
    "php", "cs", "new", "string", "str", "value", "input", "param", "data", "util", "helper", "common", "core", "module", "mod", "web",
];

/// The words of `text` that may say what a route does, singular.
fn words(text: &str) -> Vec<String> {
    raw_words(text)
        .into_iter()
        .map(|word| {
            if word.len() > 4 && word.ends_with("ies") {
                format!("{}y", &word[..word.len() - 3])
            } else if word.len() > 3 && word.ends_with('s') && !word.ends_with("ss") {
                word[..word.len() - 1].to_string()
            } else {
                word
            }
        })
        .filter(|word| {
            word.len() > 1
                && !STOP_WORDS.contains(&word.as_str())
                && !(word.starts_with('v') && word.len() <= 3 && word[1..].chars().all(|character| character.is_ascii_digit()))
        })
        .collect()
}

/// Words a route of a sink of `family` often holds.
fn family_words(family: Family) -> &'static [&'static str] {
    match family {
        Family::CommandInjection => &["cmd", "cmdi", "command", "exec", "shell", "run", "ping", "system"],
        Family::CodeInjection => &["eval", "code", "exec", "script", "expression"],
        Family::SqlInjection => &["sql", "sqli", "db", "database", "search"],
        Family::PathTraversal => &["path", "traversal", "file", "dir", "read", "download", "upload", "open"],
        Family::Ssrf => &["ssrf", "url", "fetch", "proxy", "http", "webhook", "remote"],
        Family::Xss => &["xss", "html", "reflect", "reflected", "echo", "render", "comment"],
        Family::Redirect => &["redirect", "url", "next", "return", "unvalidated", "forward"],
        Family::LogInjection => &["log", "logging"],
        Family::TemplateInjection => &["template", "ssti", "render"],
        Family::Xxe => &["xml", "xxe", "parse"],
        Family::XPath => &["xpath", "xml"],
        Family::NoSql => &["nosql", "mongo"],
        Family::HeaderInjection => &["header"],
        Family::Deserialization => &["deserialize", "unserialize", "pickle", "yaml", "serialize", "load"],
        _ => &[],
    }
}

/// What a finding says of the route that reaches it: words with their weight (the sink's API
/// most, then the handler's name, the class and the sink file's path, then where the input goes),
/// the sink's call as it would be written in a path (`exec.command`), and its input's names.
struct Wanted {
    words: BTreeMap<String, u32>,
    call: Option<String>,
    names: Vec<String>,
}

const LOCATION_WEIGHT: u32 = 1;

fn wanted(candidate: &Candidate) -> Wanted {
    let mut weighted: BTreeMap<String, u32> = BTreeMap::new();
    let mut add = |text: &str, weight: u32| {
        for word in words(text) {
            let known = weighted.entry(word).or_insert(0);
            *known = (*known).max(weight);
        }
    };
    add(&candidate.sink.api, 4);
    if let Some(function) = &candidate.function {
        add(function, 3);
    }
    if let Ok(family) = crate::exploit::family_of(candidate) {
        for word in family_words(family) {
            add(word, 2);
        }
    }
    let file = &candidate.sink.file;
    let stem = file.rsplit('/').next().unwrap_or_default();
    let stem = stem.rsplit_once('.').map_or(stem, |(stem, _)| stem);
    for directory in file.split('/').rev().skip(1) {
        // Go's `cmd/` holds programs, not commands.
        if directory != "cmd" {
            add(directory, 2);
        }
    }
    add(stem, 2);
    let plan = candidate.input.as_ref();
    for name in plan.map(|plan| plan.names.as_slice()).unwrap_or_default() {
        add(name, 2);
    }
    let location: &[&str] = match plan.map(|plan| plan.location) {
        Some(InputLocation::Query) => &["query"],
        Some(InputLocation::Form) => &["form", "body"],
        Some(InputLocation::Json) => &["json", "body"],
        Some(InputLocation::Body) => &["body"],
        Some(InputLocation::Header) => &["header"],
        Some(InputLocation::Cookie) => &["cookie"],
        Some(InputLocation::Multipart) => &["upload", "form"],
        _ => &[],
    };
    for word in location {
        add(word, LOCATION_WEIGHT);
    }
    let call = candidate.sink.api.trim_end_matches("()").rsplit('/').next().and_then(|last| {
        let parts: Vec<&str> = last.split(['.', ':']).filter(|part| !part.is_empty()).collect();
        let [.., package, name] = parts.as_slice() else { return None };
        let call = format!("{package}.{name}").to_ascii_lowercase();
        call.chars().all(|character| character.is_ascii_alphanumeric() || character == '_' || character == '.').then_some(call)
    });
    let names = plan.map(|plan| plan.names.iter().map(|name| name.to_ascii_lowercase()).collect()).unwrap_or_default();
    Wanted { words: weighted, call, names }
}

/// How near `endpoint` is to what `wanted` says, when near at all: each word of its path or its
/// inputs' names the finding says counts its weight, the sink's call written as a segment of its
/// path and an input of the finding's own name count more, and a word of its path the finding
/// does not say counts against it. `None` when nothing but where the input goes matches.
fn score(wanted: &Wanted, endpoint: &Endpoint) -> Option<i64> {
    let path_words: BTreeSet<String> = endpoint.path.split('/').flat_map(words).collect();
    let input_words: BTreeSet<String> =
        endpoint.inputs.iter().flat_map(|input| words(&input.name)).filter(|word| !path_words.contains(word)).collect();
    let (mut matched, mut telling, mut unmatched) = (0i64, 0i64, 0i64);
    for word in &path_words {
        match wanted.words.get(word) {
            Some(weight) => {
                matched += i64::from(*weight);
                if *weight > LOCATION_WEIGHT {
                    telling += i64::from(*weight);
                }
            }
            None => unmatched += 1,
        }
    }
    for word in &input_words {
        if let Some(weight) = wanted.words.get(word) {
            matched += i64::from(*weight);
            if *weight > LOCATION_WEIGHT {
                telling += i64::from(*weight);
            }
        }
    }
    if wanted.call.as_ref().is_some_and(|call| endpoint.path.split('/').any(|segment| segment.eq_ignore_ascii_case(call))) {
        matched += 6;
        telling += 6;
    }
    if endpoint.inputs.iter().any(|input| wanted.names.contains(&input.name.to_ascii_lowercase())) {
        matched += 3;
        telling += 3;
    }
    (telling >= 2).then_some(matched * 2 - unmatched)
}

/// The endpoints near the finding `candidate`, nearest first (then those that name inputs, then
/// as the crawl found them): their indexes in `endpoints`.
pub fn rank(candidate: &Candidate, endpoints: &[Endpoint]) -> Vec<usize> {
    let wanted = wanted(candidate);
    let mut scored: Vec<(i64, bool, usize)> = endpoints
        .iter()
        .enumerate()
        .filter_map(|(index, endpoint)| score(&wanted, endpoint).map(|score| (score, !endpoint.inputs.is_empty(), index)))
        .collect();
    scored.sort_by(|left, right| right.0.cmp(&left.0).then(right.1.cmp(&left.1)).then(left.2.cmp(&right.2)));
    scored.into_iter().map(|(_, _, index)| index).collect()
}

/// A request shape of a finding read from the program's pages.
#[derive(Debug, Clone)]
pub struct Shaped {
    pub candidate: Candidate,
    /// The endpoint, as the log says it, and the input that carries the value.
    pub endpoint: String,
    pub input: String,
}

/// The request shapes for `candidate` the nearest endpoints give, at most `limit`, in their
/// rank: an endpoint that names inputs once per input (the finding's own names first, then those
/// the finding's words name, then the page's order; at most `MAX_NAMES`), the others carrying the
/// finding's own input. Its other fields go with the values the page gives them. A shape that is
/// the finding's own request is left out.
pub fn shapes(candidate: &Candidate, endpoints: &[Endpoint], limit: usize) -> Vec<Shaped> {
    let Some(plan) = candidate.input.as_ref() else { return Vec::new() };
    // The request's own path is read by whatever serves it (a logger of every request, a handler
    // of a whole prefix): the root, then each page's own path, carries the value as a segment.
    if plan.location == InputLocation::Path && plan.names.first().map(String::as_str) == Some(crate::exploit::REQUEST_PATH) {
        let mut out: Vec<Shaped> = Vec::new();
        let mut paths: Vec<String> = vec!["/".to_string()];
        for endpoint in endpoints.iter().filter(|endpoint| endpoint.method.as_deref().is_none_or(|method| method == "GET")) {
            if !paths.contains(&endpoint.path) {
                paths.push(endpoint.path.clone());
            }
        }
        for path in paths.into_iter().take(limit.min(MAX_ENDPOINTS + 1)) {
            let mut shape = candidate.clone();
            shape.entry.route = Some(path.clone());
            shape.entry.method = Some("GET".to_string());
            shape.entry.kind = "http".to_string();
            out.push(Shaped { candidate: shape, endpoint: format!("GET {path}"), input: crate::exploit::REQUEST_PATH.to_string() });
        }
        return out;
    }
    let wanted = wanted(candidate);
    let mut out: Vec<Shaped> = Vec::new();
    for index in rank(candidate, endpoints).into_iter().take(MAX_ENDPOINTS) {
        let endpoint = &endpoints[index];
        let mut names: Vec<&Input> = endpoint.inputs.iter().filter(|input| input.attackable).collect();
        let order = |input: &&Input| {
            let lower = input.name.to_ascii_lowercase();
            if wanted.names.contains(&lower) {
                0
            } else if words(&input.name).iter().any(|word| wanted.words.get(word).is_some_and(|weight| *weight > LOCATION_WEIGHT)) {
                1
            } else {
                2
            }
        };
        names.sort_by_key(order);
        let mut shaped: Vec<(Candidate, String)> = Vec::new();
        // A request that changes the program's state (a form posted) is sent only to an input
        // the finding's own words name: Sisyphus/opencodepro's `POST /htmx/chaos/probability`,
        // posted while looking for an XSS's route, turned on its fault injection, and the attacks
        // that followed (two XSS the promoted revision verified) were answered with what it injected.
        let changes_state = |shape: &Candidate| shape.entry.method.as_deref().is_some_and(|method| !matches!(method, "GET" | "HEAD"));
        if names.is_empty() {
            shaped.extend(on_path(candidate, plan, endpoint).filter(|shape| !changes_state(shape)).map(|shape| {
                let name = plan.names.first().cloned().unwrap_or_default();
                (shape, name)
            }));
        } else {
            for input in names.into_iter().take(MAX_NAMES) {
                let shape = with_input(candidate, plan, endpoint, input);
                if changes_state(&shape) && order(&input) == 2 {
                    continue;
                }
                shaped.push((shape, input.name.clone()));
            }
        }
        for (shape, input) in shaped {
            let same = shape.entry.route == candidate.entry.route
                && shape.entry.method == candidate.entry.method
                && shape.input.as_ref().map(|plan| (plan.location, plan.names.first().cloned())) == Some((plan.location, plan.names.first().cloned()));
            if same || out.iter().any(|known| known.candidate.entry.route == shape.entry.route && known.candidate.entry.method == shape.entry.method && known.candidate.input == shape.input) {
                continue;
            }
            let described = endpoint.describe(shape.entry.method.as_deref());
            out.push(Shaped { candidate: shape, endpoint: described, input });
            if out.len() >= limit {
                return out;
            }
        }
    }
    out
}

fn body_location(location: InputLocation) -> bool {
    matches!(location, InputLocation::Json | InputLocation::Form | InputLocation::Body | InputLocation::Multipart)
}

fn routed(candidate: &Candidate, method: &str, path: &str) -> Candidate {
    let mut shaped = candidate.clone();
    shaped.entry.kind = "http".to_string();
    shaped.entry.method = Some(method.to_string());
    shaped.entry.route = Some(path.to_string());
    shaped.entry.file = Some(candidate.source.file.clone());
    shaped.entry.line = None;
    shaped.entry.tool = None;
    shaped
}

/// The finding's request to `endpoint` with its value in `input`, the endpoint's other inputs
/// beside it with the values the page gives them.
fn with_input(candidate: &Candidate, plan: &InputPlan, endpoint: &Endpoint, input: &Input) -> Candidate {
    let method = endpoint.method.clone().unwrap_or_else(|| if body_location(plan.location) { "POST".to_string() } else { "GET".to_string() });
    let location = match (endpoint.kind, method.as_str()) {
        (Kind::Form, "GET") | (Kind::Link, _) => InputLocation::Query,
        (_, "GET") => InputLocation::Query,
        (Kind::Form, _) if endpoint.multipart || input.file => InputLocation::Multipart,
        (Kind::Form, _) => InputLocation::Form,
        _ if body_location(plan.location) => plan.location,
        _ => InputLocation::Json,
    };
    let siblings = endpoint
        .inputs
        .iter()
        .filter(|other| other.name != input.name)
        .map(|other| Sibling {
            location,
            name: other.name.clone(),
            ty: if other.file { "file".to_string() } else { "String".to_string() },
            value: (!other.value.is_empty()).then(|| other.value.clone()),
        })
        .collect();
    let mut shaped = routed(candidate, &method, &endpoint.path);
    shaped.input = Some(InputPlan {
        location,
        names: vec![input.name.clone()],
        position: None,
        siblings,
        encoding: plan.encoding.clone(),
        prefix: plan.prefix.clone(),
    });
    shaped
}

/// The finding's own input placed on `endpoint`, which names none: in the query for a link, as
/// the finding plans it otherwise (a path input, which the endpoint's path has no place for, in
/// the query). `None` when the input has no name to send it under.
fn on_path(candidate: &Candidate, plan: &InputPlan, endpoint: &Endpoint) -> Option<Candidate> {
    // A route parameter (Express's `/clock/:face`): a page of the route (`/clock/bgclock`) has
    // the value in its last segment, which the finding's value takes; pages of the route that
    // differ only there make the one shape.
    if plan.location == InputLocation::Path {
        let trimmed = endpoint.path.trim_end_matches('/');
        if let (Some(name), Some((prefix, last))) = (plan.names.first(), trimmed.rsplit_once('/')) {
            if !prefix.is_empty() && !last.is_empty() && endpoint.method.as_deref().is_none_or(|method| method == "GET") {
                let mut shaped = routed(candidate, "GET", &format!("{prefix}/{{{name}}}"));
                let mut moved = plan.clone();
                moved.position = Some(0);
                shaped.input = Some(moved);
                return Some(shaped);
            }
        }
    }
    let location = if plan.location == InputLocation::Path { InputLocation::Query } else { plan.location };
    if plan.names.is_empty() && location != InputLocation::Body {
        return None;
    }
    let own = candidate.entry.method.clone().filter(|method| method != "ANY");
    let method = match (&endpoint.method, endpoint.kind) {
        (Some(method), Kind::Link) if body_location(location) => own.filter(|own| own != "GET").unwrap_or_else(|| if method == "GET" { "POST".to_string() } else { method.clone() }),
        (Some(method), _) => method.clone(),
        (None, _) => own.unwrap_or_else(|| if body_location(location) { "POST".to_string() } else { "GET".to_string() }),
    };
    let mut shaped = routed(candidate, &method, &endpoint.path);
    let mut moved = plan.clone();
    moved.location = location;
    moved.position = None;
    shaped.input = Some(moved);
    Some(shaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(endpoint: &Endpoint) -> Vec<&str> {
        endpoint.inputs.iter().map(|input| input.name.as_str()).collect()
    }

    fn find<'a>(page: &'a Page, path: &str) -> &'a Endpoint {
        page.endpoints.iter().find(|endpoint| endpoint.path == path).unwrap_or_else(|| panic!("{path} in {:?}", page.endpoints))
    }

    #[test]
    fn a_page_gives_its_links_with_their_query_names_and_the_pages_to_read() {
        let html = r##"<html><head><link rel="stylesheet" href="/static/app.css"><script src="/static/app.js"></script></head>
            <body><!-- <a href="/commented">x</a> -->
            <a href="cmdInjection">Command Injection</a>
            <A HREF='/files/view?name=readme&amp;mode=plain#top'>View</A>
            <a href="http://localhost:8080/ssrf?url=http%3A%2F%2Fexample.com">Fetch</a>
            <a href="https://github.com/Contrast-Security-OSS">Elsewhere</a>
            <a href="//cdn.example.com/lib.html">CDN</a>
            <a href="mailto:x@example.com">Mail</a> <a href="javascript:void(0)">Nothing</a> <a href="#section">Here</a>
            <a href="/logout">Log out</a> <a href="/items/7/delete">Delete</a> <a href="/admin/resetDatabase">Reset</a>
            <img src="/image?id=3"> <img src="/img/logo.png"> <a href="/docs/guide.pdf">Guide</a>
            <a href="/users/{{.ID}}">template</a> <a href="/api/:id">placeholder</a>
            </body></html>"##;
        let page = parse(html, "/labs/");
        let paths: Vec<&str> = page.endpoints.iter().map(|endpoint| endpoint.path.as_str()).collect();
        assert_eq!(paths, vec!["/labs/cmdInjection", "/files/view", "/ssrf", "/items/7/delete", "/admin/resetDatabase", "/image"], "{:?}", page.endpoints);
        assert_eq!(names(find(&page, "/files/view")), vec!["name", "mode"]);
        assert_eq!(find(&page, "/files/view").inputs[0].value, "readme");
        assert_eq!(find(&page, "/ssrf").inputs[0].value, "http://example.com", "a value is decoded");
        // Pages to read: same origin, no assets, nothing that signs out, deletes or resets.
        assert_eq!(page.follow, vec!["/labs/cmdInjection", "/files/view?name=readme&mode=plain", "/ssrf?url=http%3A%2F%2Fexample.com"]);
        // An image a handler serves is an endpoint, never a page.
        assert!(!page.follow.iter().any(|target| target.starts_with("/image")));
    }

    #[test]
    fn a_form_gives_its_action_method_and_fields() {
        let html = r#"<form method="GET" action="cmdInjection/exec.Command/query/unsafe" target="_blank">
              <input name="input" class="form-control" value="echo hello &amp;&amp; echo hack" />
              <button type="submit" class="btn">Submit</button></form>
            <form method="post" action="/upload" enctype="multipart/form-data">
              <input type="hidden" name="csrf_token" value="t0k3n"><input type="file" name="document">
              <input name="folder"><select name="kind"><option value="a">A</option><option value="b" selected>B</option></select>
              <textarea name="note">first &lt;note&gt;</textarea><input type="submit" name="Submit" value="Upload"></form>
            <form action="https://other.example/collect" method="post"><input name="email"></form>
            <form method="post"><input name="q"></form>
            <form method="POST" action="/logout"><input name="x"></form>"#;
        let page = parse(html, "/cmdInjection");
        let get = find(&page, "/cmdInjection/exec.Command/query/unsafe");
        assert_eq!((get.kind, get.method.as_deref(), names(get)), (Kind::Form, Some("GET"), vec!["input"]));
        assert_eq!(get.inputs[0].value, "echo hello && echo hack");
        let upload = find(&page, "/upload");
        assert!(upload.multipart);
        assert_eq!(names(upload), vec!["csrf_token", "document", "folder", "kind", "note", "Submit"]);
        let attackable: Vec<&str> = upload.inputs.iter().filter(|input| input.attackable).map(|input| input.name.as_str()).collect();
        assert_eq!(attackable, vec!["document", "folder", "kind", "note"], "never a token, a hidden field or a button");
        assert_eq!(upload.inputs[3].value, "b", "the selected option");
        assert_eq!(upload.inputs[4].value, "first <note>");
        assert!(upload.inputs[1].file);
        // A form of another origin, or one that signs out, is no endpoint; one without an action
        // posts to its own page.
        assert!(!page.endpoints.iter().any(|endpoint| endpoint.inputs.iter().any(|input| input.name == "email" || input.name == "x")));
        assert_eq!(names(page.endpoints.iter().find(|endpoint| endpoint.path == "/cmdInjection" && endpoint.kind == Kind::Form).unwrap()), vec!["q"]);
        assert!(page.follow.is_empty(), "a form is never submitted nor read: {:?}", page.follow);
    }

    #[test]
    fn an_inline_script_gives_the_absolute_paths_it_calls() {
        let html = r#"<script src="/static/jquery.js"></script>
            <script>
              // don't: '/not a path'
              fetch('/api/run?cmd=' + encodeURIComponent(cmd), { method: 'POST' });
              $.post("/api/items", { name: n });
              axios.get(`/api/files?path=${path}&raw=1`);
              const icon = '/static/icon.svg'; const sep = '/'; const re = '/\\d+/';
              fetch("/api/report");
            </script>
            <button hx-post="/htmx/skills/install" name="skill_id" value="1">Install</button>"#;
        let page = parse(html, "/");
        let run = find(&page, "/api/run");
        assert_eq!((run.kind, run.method.as_deref(), names(run)), (Kind::Script, Some("POST"), vec!["cmd"]));
        assert_eq!(find(&page, "/api/items").method.as_deref(), Some("POST"));
        let files = find(&page, "/api/files");
        assert_eq!((files.method.as_deref(), names(files)), (Some("GET"), vec!["path", "raw"]));
        assert_eq!(files.inputs[0].value, "", "a value the script computes is none");
        assert_eq!(find(&page, "/api/report").method, None, "the call does not say");
        let htmx = find(&page, "/htmx/skills/install");
        assert_eq!((htmx.method.as_deref(), names(htmx)), (Some("POST"), vec!["skill_id"]));
        let paths: Vec<&str> = page.endpoints.iter().map(|endpoint| endpoint.path.as_str()).collect();
        assert_eq!(paths.len(), 5, "no asset, no separator, no regular expression: {paths:?}");
        assert!(page.follow.is_empty(), "a script's path is never read as a page");
    }

    #[test]
    fn addresses_resolve_against_the_page_and_stay_on_the_program() {
        assert_eq!(resolve("cmdInjection", "/").as_deref(), Some("/cmdInjection"));
        assert_eq!(resolve("exec.Command/query", "/cmdInjection").as_deref(), Some("/exec.Command/query"));
        assert_eq!(resolve("../b/./c/", "/x/y/z").as_deref(), Some("/x/b/c/"));
        assert_eq!(resolve("../../../../etc", "/a/").as_deref(), Some("/etc"), "never above the root");
        assert_eq!(resolve("?page=2", "/list?page=1").as_deref(), Some("/list?page=2"));
        assert_eq!(resolve("http://127.0.0.1:3000", "/").as_deref(), Some("/"));
        assert_eq!(resolve("HTTP://LOCALHOST/a?b=1#c", "/").as_deref(), Some("/a?b=1"));
        assert_eq!(resolve("http://example.com/a", "/"), None);
        assert_eq!(resolve("//example.com/a", "/"), None);
        assert_eq!(resolve("data:text/html,x", "/"), None);
        assert_eq!(resolve("#top", "/"), None);
        assert!(is_asset("/static/app.CSS") && is_asset("/robots.txt") && !is_asset("/cmd/exec.Command") && !is_asset("/.env"));
        assert!(destructive("/account/signOut") && destructive("/log_out") && destructive("/users/1?action=remove"));
        assert!(!destructive("/preset/list") && !destructive("/catalog"));
    }

    #[test]
    fn a_crawl_reads_the_pages_breadth_first_once_each_and_only_with_get() {
        let mut sent: Vec<RequestSpec> = Vec::new();
        let mut send = |spec: &RequestSpec| {
            sent.push(spec.clone());
            let html = |body: &str| Response { status: 200, body: body.to_string(), ..Response::default() };
            match spec.path.as_str() {
                "/" => html(r#"<a href="/a">a</a><a href="/b?x=1">b</a><a href="/logout">out</a><a href="/s.css">s</a><form method="post" action="/submit"><input name="v"></form>"#),
                "/a" => html(r#"<a href="/b?x=2">b again</a><a href="/old">old</a>"#),
                "/old" => Response { status: 302, headers: vec![("Location".into(), "http://localhost/new".into())], ..Response::default() },
                "/new" => html("<a href='/a'>a</a>"),
                _ => html("<p>nothing</p>"),
            }
        };
        let auth = vec![("Cookie".to_string(), "session=s".to_string())];
        let site = crawl(&mut send, &auth, &|| false);
        let fetched: Vec<&str> = sent.iter().map(|spec| spec.path.as_str()).collect();
        assert_eq!(fetched, vec!["/", "/a", "/b?x=1", "/old", "/new"]);
        assert!(sent.iter().all(|spec| spec.method == "GET" && spec.body.is_none()));
        assert!(sent.iter().all(|spec| spec.headers.contains(&("Cookie".to_string(), "session=s".to_string()))), "with the session");
        assert_eq!((site.pages, site.requests), (4, 5));
        let submit = site.endpoints.iter().find(|endpoint| endpoint.path == "/submit").unwrap();
        assert_eq!(submit.method.as_deref(), Some("POST"));
        assert!(!site.endpoints.iter().any(|endpoint| endpoint.path == "/logout"));
    }

    #[test]
    fn a_crawl_stops_at_its_page_limit() {
        let mut count = 0;
        let mut send = |spec: &RequestSpec| {
            count += 1;
            let n: usize = spec.path.trim_start_matches("/p").parse().unwrap_or(0);
            Response { status: 200, body: format!("<a href='/p{}'>next</a><a href='/p{}'>other</a>", n + 1, n + 1000), ..Response::default() }
        };
        let site = crawl(&mut send, &[], &|| false);
        assert_eq!(count, MAX_PAGES);
        assert_eq!(site.requests, MAX_PAGES);
        let asked = std::cell::Cell::new(0);
        let site = crawl(&mut |_: &RequestSpec| Response { status: 200, body: "<a href='/x'>x</a>".into(), ..Response::default() }, &[], &|| {
            asked.set(asked.get() + 1);
            asked.get() > 1
        });
        assert_eq!(site.requests, 1, "stopped when asked");
        // A page larger than the limit is read up to it.
        let long = format!("<a href='/early'>e</a>{}<a href='/late'>l</a>", "x".repeat(MAX_PAGE_BYTES));
        let site = crawl(&mut |spec: &RequestSpec| Response { status: if spec.path == "/" { 200 } else { 404 }, body: long.clone(), ..Response::default() }, &[], &|| false);
        assert!(site.endpoints.iter().any(|endpoint| endpoint.path == "/early") && !site.endpoints.iter().any(|endpoint| endpoint.path == "/late"));
    }

    fn go_test_bench() -> Vec<Endpoint> {
        let mut html = String::from(r#"<a href="cmdInjection">Command Injection</a><a href="sqlInjection">SQL Injection</a><a href="pathTraversal">Path Traversal</a><a href="ssrf">SSRF</a>"#);
        for (base, sinks) in [
            ("cmdInjection", vec!["exec.CommandContext", "exec.Command"]),
            ("sqlInjection", vec!["sqlite3.Exec", "sqlite3.Query"]),
            ("pathTraversal", vec!["ioutil.ReadFile", "os.Open", "os.Create"]),
            ("ssrf", vec!["http.Get", "http.Post"]),
        ] {
            for sink in sinks {
                for input in ["query", "body"] {
                    let method = if input == "query" { "GET" } else { "POST" };
                    html.push_str(&format!(r#"<form method="{method}" action="{base}/{sink}/{input}/unsafe"><input name="input" value="x"/></form>"#));
                }
            }
        }
        parse(&html, "/").endpoints
    }

    fn finding(class: &str, api: &str, file: &str, function: &str) -> Candidate {
        let mut candidate = crate::learned::tests_candidate();
        candidate.class = class.into();
        candidate.sink.api = api.into();
        candidate.sink.file = file.into();
        candidate.function = Some(function.into());
        candidate.entry = crate::model::Entry { kind: "request".into(), ..Default::default() };
        candidate.input = Some(InputPlan { location: InputLocation::Query, names: vec!["input".into()], position: None, siblings: Vec::new(), encoding: None, prefix: None });
        candidate
    }

    #[test]
    fn a_route_parameter_takes_the_last_segment_of_the_routes_pages() {
        let mut clock = finding("log-injection", "console.log", "lib/server/clocks.js", "clock");
        clock.source.expr = "req.params.face".into();
        clock.input = Some(InputPlan { location: InputLocation::Path, names: vec!["face".into()], position: None, siblings: Vec::new(), encoding: None, prefix: None });
        let page = parse(r#"<a href="/clock/bgclock">BG clock</a><a href="/clock/clock-color">Color clock</a>"#, "/").endpoints;
        let shaped = shapes(&clock, &page, 12);
        let routes: Vec<&str> = shaped.iter().filter_map(|shape| shape.candidate.entry.route.as_deref()).collect();
        assert!(routes.contains(&"/clock/{face}"), "{routes:?}");
        assert_eq!(routes.iter().filter(|route| **route == "/clock/{face}").count(), 1, "the route's pages make one shape");
        let placed = shaped.iter().find(|shape| shape.candidate.entry.route.as_deref() == Some("/clock/{face}")).unwrap();
        assert_eq!(placed.candidate.input.as_ref().map(|plan| plan.location), Some(InputLocation::Path));
    }

    #[test]
    fn the_route_of_the_sinks_call_ranks_first() {
        let endpoints = go_test_bench();
        let cmdi = finding("command-injection", "exec.Command", "internal/injection/cmdi/cmd-injection.go", "execHandler");
        let ranked: Vec<String> = rank(&cmdi, &endpoints).into_iter().map(|index| endpoints[index].describe(endpoints[index].method.as_deref())).collect();
        assert_eq!(ranked[0], "GET /cmdInjection/exec.Command/query/unsafe (inputs input)", "{ranked:#?}");
        assert!(ranked[1].contains("/cmdInjection/exec.Command/body/unsafe"), "{ranked:#?}");
        assert!(ranked[..4].iter().all(|endpoint| endpoint.contains("/cmdInjection/")), "{ranked:#?}");
        let context = finding("command-injection", "os/exec.CommandContext", "internal/injection/cmdi/cmd-injection.go", "execHandlerCtx");
        assert_eq!(endpoints[rank(&context, &endpoints)[0]].path, "/cmdInjection/exec.CommandContext/query/unsafe");
        let read = finding("path-traversal", "io/ioutil.ReadFile", "internal/pathtraversal/path-traversal.go", "readFileHandler");
        assert_eq!(endpoints[rank(&read, &endpoints)[0]].path, "/pathTraversal/ioutil.ReadFile/query/unsafe");
        let ssrf = finding("ssrf", "net/http.Get", "internal/ssrf/ssrf.go", "httpGetHandler");
        assert_eq!(endpoints[rank(&ssrf, &endpoints)[0]].path, "/ssrf/http.Get/query/unsafe");
        // Pages that say nothing of the finding are not tried.
        let about = parse(r#"<a href="/about">About</a><a href="/contact">Contact</a><a href="/">Home</a>"#, "/").endpoints;
        assert!(rank(&cmdi, &about).is_empty());
    }

    #[test]
    fn the_shapes_carry_the_value_in_the_pages_inputs() {
        let endpoints = go_test_bench();
        let cmdi = finding("command-injection", "exec.Command", "internal/injection/cmdi/cmd-injection.go", "execHandler");
        let shaped = shapes(&cmdi, &endpoints, 12);
        let first = &shaped[0].candidate;
        assert_eq!((first.entry.method.as_deref(), first.entry.route.as_deref(), first.entry.kind.as_str()), (Some("GET"), Some("/cmdInjection/exec.Command/query/unsafe"), "http"));
        let plan = first.input.as_ref().unwrap();
        assert_eq!((plan.location, plan.names.clone()), (InputLocation::Query, vec!["input".to_string()]));
        let second = shaped[1].candidate.input.as_ref().unwrap();
        assert_eq!((shaped[1].candidate.entry.method.as_deref(), second.location), (Some("POST"), InputLocation::Form));
        assert!(shaped.len() <= MAX_ENDPOINTS * MAX_NAMES);
        // An endpoint that names no input carries the finding's own; another of its inputs goes
        // beside the value with the page's value.
        let page = parse(r#"<a href="/tools/ping">Ping</a><form method="post" action="/tools/exec"><input name="cmd"><input name="host" value="h"><input type="hidden" name="mode" value="fast"></form>"#, "/").endpoints;
        let mut own = cmdi.clone();
        own.input.as_mut().unwrap().names = vec!["target".into()];
        let shaped = shapes(&own, &page, 12);
        let exec = shaped.iter().find(|shape| shape.input == "cmd").unwrap();
        let plan = exec.candidate.input.as_ref().unwrap();
        assert_eq!(plan.location, InputLocation::Form);
        let sibling = |name: &str| plan.siblings.iter().find(|sibling| sibling.name == name).and_then(|sibling| sibling.value.clone());
        assert_eq!((sibling("host").as_deref(), sibling("mode").as_deref()), (Some("h"), Some("fast")));
        assert!(!shaped.iter().any(|shape| shape.input == "mode"), "a hidden field carries no value of the attack");
        let ping = shaped.iter().find(|shape| shape.candidate.entry.route.as_deref() == Some("/tools/ping")).unwrap();
        assert_eq!((ping.input.as_str(), ping.candidate.input.as_ref().unwrap().location), ("target", InputLocation::Query));
    }

    #[test]
    fn the_requests_own_path_is_tried_at_the_root_and_at_every_page() {
        // go-test-bench logs `r.URL.Path` in the handler of every route: any page's path carries it.
        let endpoints = go_test_bench();
        let mut logged = finding("log-injection", "log.Println", "pkg/servestd/servestd.go", "newHandler");
        logged.input = Some(crate::model::InputPlan {
            location: InputLocation::Path,
            names: vec![crate::exploit::REQUEST_PATH.into()],
            position: None,
            siblings: Vec::new(),
            encoding: None,
            prefix: None,
        });
        let shaped = shapes(&logged, &endpoints, 12);
        assert_eq!(shaped[0].candidate.entry.route.as_deref(), Some("/"));
        assert!(shaped.len() > 1 && shaped.iter().all(|shape| shape.candidate.entry.method.as_deref() == Some("GET")));
        let spec = crate::exploit::place(&shaped[1].candidate, 0, "spector\nFORGED", false).unwrap();
        assert!(spec.path.ends_with("/spector%0AFORGED") && spec.path.len() > "/spector%0AFORGED".len(), "{}", spec.path);
    }

    #[test]
    fn a_form_that_changes_state_is_posted_only_in_an_input_the_finding_names() {
        // Sisyphus (zerove/opencodepro): posting `probability` while looking for the route of an
        // XSS turned on the program's fault injection.
        let page = parse(
            r#"<a href="/htmx/dag?sop_id=1">DAG</a><form method="post" action="/htmx/chaos/probability"><input name="probability"></form><form method="post" action="/htmx/sops/run"><input name="sop_id"></form>"#,
            "/",
        )
        .endpoints;
        let mut xss = finding("xss", "Html", "webui/src/htmx.rs", "render_sop");
        xss.input.as_mut().unwrap().names = vec!["sop_id".into()];
        let shaped = shapes(&xss, &page, 12);
        assert!(!shaped.iter().any(|shape| shape.candidate.entry.route.as_deref() == Some("/htmx/chaos/probability")), "{:?}", shaped.iter().map(|shape| &shape.endpoint).collect::<Vec<_>>());
        assert!(shaped.iter().any(|shape| shape.candidate.entry.route.as_deref() == Some("/htmx/sops/run")), "a form of the finding's own input is posted");
    }
}

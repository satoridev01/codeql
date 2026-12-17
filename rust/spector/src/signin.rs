//! Signing in before an attack on a route behind authentication, as JSSpector and the
//! PySpector fork do: the program's own registration and login routes, read from its source,
//! create a throwaway account and open a session with it; the attack then carries the session
//! (a bearer token from the login's JSON answer, or its cookies).
//!
//! Only credential and identity fields are filled (a password and its confirmation, an e-mail
//! address, a user name); a field the handler requires beyond those gets a neutral value of
//! its type. The account never sets a role, a flag or any attribute a visitor could not choose.

use crate::driver::RequestSpec;
use crate::routes::{Extractor, Field, Project, Route};
use crate::sandbox::Sandbox;
use crate::util;

/// One request of the sign-in: a route and the body fields its handler reads.
#[derive(Debug, Clone)]
pub struct Step {
    pub method: String,
    pub path: String,
    pub json: bool,
    pub fields: Vec<Field>,
    /// The handler parses its body itself: the fields are a guess.
    pub untyped: bool,
    /// The page that holds the step's form, and so its anti-CSRF token, when it is not the
    /// step's own path (Devise registers at `POST /users` from `/users/sign_up`).
    pub page: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub register: Option<Step>,
    /// A first-run setup route that creates the program's first (administrator) account while
    /// it has none (`POST /api/auth/setup`).
    pub setup: Option<Step>,
    pub login: Step,
    /// The program creates an account from settings the verifier seeded (`seed_settings`).
    pub seeded: bool,
    /// Accounts the program's own source gives a default password (`source_credentials`).
    pub defaults: Vec<(String, String)>,
}

/// The account a program seeds from its own settings, as the PySpector fork sets them: a
/// sandbox-only identity and password.
pub const SEED_USERNAME: &str = "spectoradmin";
pub const SEED_EMAIL: &str = "spectoradmin@example.com";
/// Long, of every character class, and sharing nothing with the identity: strength checks
/// (zxcvbn and the like) refuse a password that contains the username or common words.
pub const SEED_PASSWORD: &str = "Rk7!vQ2m#Tz9xLp4@Wd8^Hn3";
/// The access token the verifier gives a program that guards its API with one of its settings.
pub const SEED_TOKEN: &str = "spectorseedtoken9c1e7b2d4f6a8c0e2b4d6f8a1c3e5f7a9b1d3f5e7c9a2b4d6";

/// Services whose keys a program holds to call them: never the program's own access token.
const THIRD_PARTY: &[&str] = &[
    "OPENAI", "ANTHROPIC", "CLAUDE", "GEMINI", "GROK", "DEVIN", "MISTRAL", "COHERE", "HF", "HUGGINGFACE", "OPENROUTER",
    "TELEGRAM", "DISCORD", "SLACK", "TWILIO", "SENDGRID", "RESEND", "POSTMARK", "MAILGUN", "CLOUDFLARE", "VERCEL",
    "NETLIFY", "SENTRY", "DATADOG", "NEWRELIC", "PAYPAL", "SHOPIFY", "NOTION", "LINEAR", "JIRA", "GITLAB", "BITBUCKET",
    "SPOTIFY", "YOUTUBE", "TWITTER", "X", "FACEBOOK", "META", "WHATSAPP", "MAPBOX", "ALGOLIA", "PINECONE", "QDRANT",
    "WEAVIATE", "BRAVE", "SERP", "SERPAPI", "TAVILY", "EXA", "JINA", "VOYAGE", "REPLICATE", "TOGETHER", "GROQ", "DEEPSEEK",
];
const TOKEN_ENDINGS: &[&str] =
    &["AUTH_TOKEN", "API_TOKEN", "ACCESS_TOKEN", "ACCESS_KEY", "API_KEY", "ADMIN_TOKEN", "BEARER_TOKEN", "SECRET_TOKEN"];

/// The settings that hold the program's own access token, set to the seed token: a bare
/// `API_KEY`, `AUTH_TOKEN`, `ACCESS_KEY` … or one prefixed with the program's own name
/// (`OPENRUSTBOT_ACCESS_KEY` for `openrustbot`), never a key for another service.
pub fn token_settings(variables: &[String], program_names: &[&str]) -> Vec<(String, String)> {
    let own: Vec<String> = program_names
        .iter()
        .flat_map(|name| name.split(['-', '_']).map(str::to_ascii_uppercase).collect::<Vec<_>>())
        .filter(|token| token.len() >= 3)
        .collect();
    variables
        .iter()
        .filter(|name| {
            let tokens: Vec<&str> = name.split('_').collect();
            let prefixed = tokens.first().is_some_and(|first| own.iter().any(|token| token == first));
            // The program's own name and `_TOKEN` (`CUEMESH_TOKEN`): its token, nothing else's.
            if prefixed && tokens.len() == 2 && tokens[1] == "TOKEN" {
                return true;
            }
            let ending = TOKEN_ENDINGS.iter().find(|ending| name.ends_with(*ending));
            let Some(ending) = ending else { return false };
            let bare = name.as_str() == *ending;
            (bare || prefixed)
                && !tokens.iter().any(|token| THIRD_PARTY.contains(token) || SERVICE_TOKENS.contains(token))
        })
        .map(|name| (name.clone(), SEED_TOKEN.to_string()))
        .collect()
}

/// Arguments that hand the program its own access token (`--api-token X`, `--auth-token=X`,
/// `--token X`, never a key for another service), set to the seed token so that the token the
/// verifier presents is the one the program checks. The names of the options replaced.
pub fn seed_token_arguments(args: &mut [String]) -> Vec<String> {
    let names_token = |flag: &str| {
        let name = flag.trim_start_matches('-').replace('-', "_").to_ascii_uppercase();
        let third_party = name.split('_').next().is_some_and(|first| THIRD_PARTY.contains(&first));
        flag.starts_with("--") && !third_party && (name == "TOKEN" || TOKEN_ENDINGS.iter().any(|ending| name.ends_with(ending)))
    };
    let mut replaced = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if let Some((flag, _)) = args[index].split_once('=') {
            if names_token(flag) {
                let flag = flag.to_string();
                args[index] = format!("{flag}={SEED_TOKEN}");
                replaced.push(flag);
            }
        } else if names_token(&args[index]) && index + 1 < args.len() && !args[index + 1].starts_with('-') {
            args[index + 1] = SEED_TOKEN.to_string();
            replaced.push(args[index].clone());
            index += 1;
        }
        index += 1;
    }
    replaced
}

/// The headers that present the seed token, the ways programs commonly read one.
pub fn token_headers() -> Vec<(String, String)> {
    headers_for_token(SEED_TOKEN)
}

/// The headers that present `token` the ways programs commonly read one, and in the headers of
/// its own the program reads a token from (`learn_token_headers`).
pub fn headers_for_token(token: &str) -> Vec<(String, String)> {
    let mut headers = vec![("Authorization".to_string(), format!("Bearer {token}")), ("X-API-Key".to_string(), token.to_string())];
    for name in TOKEN_HEADERS.get().map(Vec::as_slice).unwrap_or_default() {
        if !headers.iter().any(|(known, _)| known.eq_ignore_ascii_case(name)) {
            headers.push((name.clone(), token.to_string()));
        }
    }
    headers
}

/// The program's own token headers, for every session of this run.
static TOKEN_HEADERS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// Learns, once per run, the headers of its own the program reads a token from, and the fixed
/// headers it requires of every request (`crate::driver::learn_fixed_headers`).
pub fn learn_token_headers(root: &std::path::Path) {
    let sources = crate::util::rust_sources(root, 3000);
    TOKEN_HEADERS.get_or_init(|| token_header_names(&sources));
    crate::driver::learn_fixed_headers(fixed_headers(&sources));
}

/// Headers of its own a program requires with a fixed value, as a defence against cross-site
/// requests its own client passes (`headers.get("x-orqella") … != Some("1")` answers 403):
/// `x-…` names compared to a short literal where the source reads them. Not a credential's.
pub fn fixed_headers(sources: &[(String, String)]) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for (_, text) in sources {
        for (index, _) in text.match_indices(".get(\"") {
            let rest = &text[index + 6..];
            let Some(name) = rest.split('"').next() else { continue };
            let lower = name.to_ascii_lowercase();
            let shaped = lower.starts_with("x-")
                && lower.len() <= 40
                && lower.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
            let credential = ["token", "key", "secret", "auth", "password", "session"].iter().any(|word| lower.contains(word));
            let forwarding = ["forwarded", "real-ip", "request-id", "correlation", "trace"].iter().any(|word| lower.contains(word));
            if !shaped || credential || forwarding || found.iter().any(|(known, _)| *known == lower) {
                continue;
            }
            // The comparison on the same expression: up to its block or statement.
            let after = &rest[name.len() + 1..];
            let end = after.find(['{', ';']).unwrap_or(after.len()).min(240);
            let expression = &after[..end];
            let value = ["Some(\"", "== \"", "!= \""].iter().find_map(|marker| {
                let position = expression.find(marker)?;
                let literal = expression[position + marker.len()..].split('"').next()?;
                let plain = !literal.is_empty()
                    && literal.len() <= 40
                    && literal.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
                plain.then(|| literal.to_string())
            });
            if let Some(value) = value {
                found.push((lower, value));
            }
        }
    }
    found.truncate(3);
    found
}

/// Header names of the program's own that carry a credential: `x-…` literals whose name says
/// token, key, secret or auth, where the source reads a header (`.get("x-orqella-admin-token")`,
/// `HeaderName::from_static(..)`) or its own client sends one (`.header("X-…-Token", ..)`).
pub fn token_header_names(sources: &[(String, String)]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for (_, text) in sources {
        for call in [".get(\"", "from_static(\"", ".header(\"", "HEADER: &str = \""] {
            for (index, _) in text.match_indices(call) {
                let rest = &text[index + call.len()..];
                let Some(name) = rest.split('"').next() else { continue };
                let lower = name.to_ascii_lowercase();
                let shaped = lower.starts_with("x-")
                    && lower.len() <= 60
                    && lower.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
                let credential = ["token", "key", "secret", "auth", "password"].iter().any(|word| lower.contains(word));
                if shaped && credential && lower != "x-api-key" && !names.contains(&lower) {
                    names.push(lower);
                }
            }
        }
    }
    names.truncate(4);
    names
}

/// Credentials of another service the program connects to, never an account of its own.
const SERVICE_TOKENS: &[&str] = &[
    "DB", "DATABASE", "POSTGRES", "PG", "PGADMIN", "MYSQL", "MARIADB", "MONGO", "MONGODB", "REDIS", "RABBIT", "RABBITMQ",
    "AMQP", "SMTP", "MAIL", "LDAP", "S3", "MINIO", "AWS", "GCP", "AZURE", "KEYCLOAK", "ELASTIC", "ES", "OPENSEARCH",
    "KAFKA", "NEO4J", "INFLUX", "GRAFANA", "FTP", "SSH", "SFTP", "VAULT", "BROKER", "SUPABASE", "FIREBASE", "OAUTH",
    "OIDC", "GITHUB", "GOOGLE", "OPENAI", "STRIPE",
];
const ACCOUNT_STEMS: &[&str] =
    &["ADMIN", "SUPERUSER", "SUPER_USER", "ROOT_USER", "OWNER", "DEFAULT_USER", "INITIAL_USER", "SEED_USER", "DEMO_USER", "FIRST_USER"];
/// The words of a password setting that is the program's own sign-in, for a program with a
/// single password and no accounts (`INITIAL_PASSWORD`, `DASHBOARD_PASSWORD`, `UI_PASS`).
const SIGN_IN_PASSWORD_WORDS: &[&str] =
    &["INITIAL", "DEFAULT", "LOGIN", "AUTH", "DASHBOARD", "UI", "WEB", "PANEL", "CONSOLE", "SITE", "ACCESS", "MASTER", "APP"];

/// The settings of the program's own first account among the variables it reads, set to the
/// seed identity and password: a password setting (`ADMIN_PASSWORD`, `APP_SUPERUSER_PASS`)
/// and the identity settings of the same account (`ADMIN_EMAIL`, `ADMIN_USERNAME`, `ADMIN`).
/// Nothing without a password setting: an identity alone opens no session.
pub fn seed_settings(variables: &[String], program_names: &[&str]) -> Vec<(String, String)> {
    let own: Vec<String> = program_names
        .iter()
        .flat_map(|name| name.split(['-', '_']).map(str::to_ascii_uppercase).collect::<Vec<_>>())
        .filter(|token| token.len() >= 3)
        .collect();
    let account = |name: &str| {
        let tokens: Vec<&str> = name.split('_').collect();
        let program_password = tokens.len() == 2 && own.iter().any(|token| token == tokens[0]);
        !tokens.iter().any(|token| SERVICE_TOKENS.contains(token)) && (program_password || ACCOUNT_STEMS.iter().any(|stem| name.contains(stem)))
    };
    let password = |name: &str| ["PASSWORD", "PASS", "PASSWD", "PWD"].iter().any(|suffix| name.ends_with(&format!("_{suffix}")) || name.ends_with(suffix));
    let sign_in = |name: &str| {
        let tokens: Vec<&str> = name.split('_').collect();
        !tokens.iter().any(|token| SERVICE_TOKENS.contains(token) || THIRD_PARTY.contains(token))
            && tokens.iter().any(|token| SIGN_IN_PASSWORD_WORDS.contains(token))
    };
    let passwords: Vec<&String> = variables.iter().filter(|name| (account(name) || sign_in(name)) && password(name)).collect();
    if passwords.is_empty() {
        return Vec::new();
    }
    let mut settings: Vec<(String, String)> = passwords.iter().map(|name| ((*name).clone(), SEED_PASSWORD.to_string())).collect();
    for name in variables.iter().filter(|name| account(name) && !password(name)) {
        let value = if name.ends_with("EMAIL") || name.ends_with("MAIL") {
            SEED_EMAIL
        } else if ["USERNAME", "USER", "NAME", "LOGIN", "ADMIN", "SUPERUSER", "OWNER"].iter().any(|suffix| name.ends_with(suffix)) {
            SEED_USERNAME
        } else {
            continue;
        };
        settings.push((name.clone(), value.to_string()));
    }
    settings
}

impl Plan {
    /// The routes, for a report: `POST /register, POST /login`.
    pub fn describe(&self) -> String {
        let mut steps: Vec<String> =
            self.setup.iter().chain(self.register.iter()).map(|step| format!("{} {}", step.method, step.path)).collect();
        steps.push(format!("{} {}", self.login.method, self.login.path));
        steps.join(", ")
    }
}

fn credential(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.contains("pass") || lower.contains("pwd") {
        Some("password")
    } else if lower.contains("mail") {
        Some("email")
    } else if ["first", "last", "full", "display"].iter().any(|word| lower.contains(word)) {
        Some("display")
    } else if ["user", "login", "name", "nick", "handle", "identifier", "account"].iter().any(|word| lower.contains(word)) {
        Some("username")
    } else {
        None
    }
}

fn last_segments(path: &str) -> String {
    path.to_ascii_lowercase()
}

fn is_login(path: &str) -> bool {
    let path = last_segments(path);
    // A session or a token is a login only as the route's own last segment (`POST /api/sessions`,
    // `/oauth/token`), not as a resource under another (`/fleet/sessions/meta`): every failed
    // try counts against a lockout.
    let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
    !path.contains("logout")
        && !path.contains("sign-out")
        && (["login", "signin", "sign-in", "sign_in", "authenticate"].iter().any(|word| path.contains(word))
            || ["session", "sessions", "token", "tokens"].contains(&last))
}

/// A first-run setup route: the last segment names a first start (`setup`, `install`,
/// `initialize`, `onboarding`, `bootstrap`, `first-run`), never a second factor's setup.
fn is_setup(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    let Some((last, before)) = segments.split_last() else { return false };
    // The program's own first start, not the installation of something inside it (a plugin, a
    // site): every segment before the last is a generic prefix.
    let generic = |segment: &&str| {
        segment.is_empty()
            || ["api", "auth", "account", "accounts", "system", "server", "app", "admin", "user", "users"].contains(segment)
            || (segment.len() <= 3 && segment.starts_with('v') && segment[1..].bytes().all(|byte| byte.is_ascii_digit()))
    };
    ["setup", "install", "initialize", "init", "onboard", "onboarding", "bootstrap", "first-run", "first_run"].contains(last)
        && before.iter().all(generic)
        && !["totp", "2fa", "mfa", "otp", "passkey", "webauthn"].iter().any(|word| path.contains(word))
}

fn is_register(path: &str) -> bool {
    let path = last_segments(path);
    ["register", "signup", "sign-up", "sign_up", "/users", "/accounts"].iter().any(|word| path.ends_with(word) || path.contains(&format!("{word}/")))
        || ["register", "signup", "sign-up", "sign_up"].iter().any(|word| path.contains(word))
}

/// The step a route stands for, when its handler reads a JSON or form body with a password.
fn step(project: &Project, route: &Route) -> Option<Step> {
    if !(route.method == "POST" || route.method == "ANY") || route.path.contains(['{', '<', ':', '*']) {
        return None;
    }
    let params = project.params_of(&route.handler);
    let Some(body) = params.iter().find(|param| matches!(param.extractor, Extractor::Json | Extractor::Form) && !param.fields.is_empty()) else {
        // A body the handler parses itself (`Bytes`, `String`, `Json<Value>`): the fields
        // sign-in bodies commonly have, as JSON; the handler reads the ones it knows.
        let untyped = params.iter().any(|param| param.extractor == Extractor::Body || (param.extractor == Extractor::Json && param.fields.is_empty()));
        if !untyped {
            return None;
        }
        let field = |name: &str| Field { name: name.to_string(), ty: "String".to_string(), optional: false };
        return Some(Step {
            method: "POST".to_string(),
            path: route.path.clone(),
            json: true,
            fields: vec![field("username"), field("email"), field("password")],
            untyped: true,
            page: None,
        });
    };
    if !body.fields.iter().any(|field| credential(&field.name) == Some("password")) {
        return None;
    }
    Some(Step { method: "POST".to_string(), path: route.path.clone(), json: body.extractor == Extractor::Json, fields: body.fields.clone(), untyped: false, page: None })
}

/// The program's registration and login, when its source has a login route that reads a
/// password from its body.
/// A Rails program's Devise sign-in, from `devise_for :users` in its route table: registration
/// at `POST /users` (its form at `/users/sign_up`) and sign-in at `POST /users/sign_in`, with
/// the scope's nested fields and Rails' form token.
pub fn devise_plan(root: &std::path::Path) -> Option<Plan> {
    let routes = std::fs::read_to_string(root.join("config/routes.rb")).ok()?;
    let resource = routes.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("devise_for")?.trim_start().strip_prefix(':')?;
        let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        (!name.is_empty()).then_some(name)
    })?;
    let scope = resource.strip_suffix('s').unwrap_or(&resource).to_string();
    let field = |name: &str| Field { name: format!("{scope}[{name}]"), ty: "String".to_string(), optional: false };
    let login = Step {
        method: "POST".to_string(),
        path: format!("/{resource}/sign_in"),
        json: false,
        fields: vec![field("email"), field("password")],
        untyped: false,
        page: None,
    };
    let register = Step {
        method: "POST".to_string(),
        path: format!("/{resource}"),
        json: false,
        fields: vec![field("email"), field("password"), field("password_confirmation")],
        untyped: false,
        page: Some(format!("/{resource}/sign_up")),
    };
    Some(Plan { register: Some(register), setup: None, login, seeded: false, defaults: Vec::new() })
}

pub fn plan(project: &Project) -> Option<Plan> {
    let routes = project.routes();
    let login = routes.iter().filter(|route| is_login(&route.path)).find_map(|route| step(project, route))?;
    let register = routes
        .iter()
        .filter(|route| is_register(&route.path) && route.path != login.path)
        .find_map(|route| step(project, route));
    let setup = routes
        .iter()
        .filter(|route| is_setup(&route.path) && route.path != login.path)
        .find_map(|route| step(project, route));
    Some(Plan { register, setup, login, seeded: false, defaults: Vec::new() })
}

struct Account {
    username: String,
    email: String,
    password: String,
}

#[cfg(test)]
fn request(step: &Step, account: &Account, use_email: bool) -> RequestSpec {
    request_with(step, account, use_email, &Csrf::default())
}

/// The anti-CSRF token a form page handed out: the cookies it set, and the token its form
/// carries in a hidden field (or a cookie whose name says it is one).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Csrf {
    cookies: Vec<String>,
    field: Option<String>,
    token: Option<String>,
}

/// The header that carries the anti-CSRF token in a session's headers.
pub const CSRF_HEADER: &str = "X-CSRF-Token";

/// Whether a field or cookie name is an anti-CSRF token's (`csrf`, `_csrf_token`,
/// `csrfmiddlewaretoken`, `XSRF-TOKEN`, `authenticity_token`, `_token`).
pub fn is_csrf_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("csrf") || lower.contains("xsrf") || lower == "authenticity_token" || lower == "_token"
}

/// The value of attribute `name` in an HTML tag.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(at) = lower[from..].find(&format!("{name}=")) {
        let start = from + at;
        from = start + name.len() + 1;
        if start > 0 && !lower.as_bytes()[start - 1].is_ascii_whitespace() {
            continue;
        }
        let rest = &tag[from..];
        let quote = rest.chars().next()?;
        return if quote == '"' || quote == '\'' {
            rest[1..].split(quote).next().map(str::to_string)
        } else {
            rest.split(|c: char| c.is_whitespace() || c == '>' || c == '/').next().map(str::to_string)
        };
    }
    None
}

/// What a form page's answer hands out for CSRF protection.
pub fn csrf_of(response: &crate::driver::Response) -> Csrf {
    let cookies: Vec<String> = response
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, value)| value.split(';').next().map(str::trim).filter(|pair| pair.contains('=')).map(str::to_string))
        .collect();
    let mut csrf = Csrf { cookies, ..Csrf::default() };
    let lower = response.body.to_ascii_lowercase();
    let mut from = 0;
    while let Some(at) = lower[from..].find("<input") {
        let start = from + at;
        let end = lower[start..].find('>').map_or(lower.len(), |end| start + end);
        let tag = &response.body[start..end];
        from = end;
        if let (Some(name), Some(value)) = (attribute(tag, "name"), attribute(tag, "value")) {
            if is_csrf_name(&name) && (8..=512).contains(&value.len()) {
                csrf.field = Some(name);
                csrf.token = Some(value);
                return csrf;
            }
        }
    }
    csrf.token = csrf.cookies.iter().find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (is_csrf_name(name) && value.len() >= 8).then(|| util::percent_decode(value))
    });
    csrf
}

/// The form page of a step, asked first for the anti-CSRF token its POST needs.
fn fetch_csrf(sandbox: &mut dyn Sandbox, step: &Step) -> Csrf {
    csrf_of(&sandbox.send(&RequestSpec::get(step.page.clone().unwrap_or_else(|| step.path.clone()))))
}

/// `session` (a sign-in's headers) with the anti-CSRF cookies and token the program handed
/// out, for the requests that follow.
fn with_csrf(mut session: Vec<(String, String)>, csrf: &Csrf) -> Vec<(String, String)> {
    if !csrf.cookies.is_empty() {
        let opened: Vec<String> = session
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, value)| value.split("; ").map(str::to_string).collect::<Vec<_>>())
            .collect();
        let names: Vec<&str> = opened.iter().filter_map(|pair| pair.split('=').next()).collect();
        let mut jar: Vec<String> = csrf.cookies.iter().filter(|pair| !names.contains(&pair.split('=').next().unwrap_or_default())).cloned().collect();
        jar.extend(opened.iter().cloned());
        session.retain(|(key, _)| !key.eq_ignore_ascii_case("cookie"));
        session.push(("Cookie".to_string(), jar.join("; ")));
    }
    if let Some(token) = &csrf.token {
        session.push((CSRF_HEADER.to_string(), token.clone()));
    }
    session
}

/// `spec` with its anti-CSRF fields carrying `token`, in a form or a JSON body.
pub fn fill_csrf(spec: &mut RequestSpec, token: &str) {
    let Some(body) = spec.body.as_mut() else { return };
    if let Ok(serde_json::Value::Object(mut object)) = serde_json::from_str::<serde_json::Value>(body) {
        let names: Vec<String> = object.keys().filter(|name| is_csrf_name(name)).cloned().collect();
        if names.is_empty() {
            return;
        }
        for name in names {
            object.insert(name, serde_json::Value::String(token.to_string()));
        }
        *body = serde_json::Value::Object(object).to_string();
        return;
    }
    if body.contains('=') {
        let pairs: Vec<String> = body
            .split('&')
            .map(|pair| match pair.split_once('=') {
                Some((name, _)) if is_csrf_name(&util::percent_decode(name)) => format!("{name}={}", util::percent_encode(token)),
                _ => pair.to_string(),
            })
            .collect();
        *body = pairs.join("&");
    }
}

fn request_with(step: &Step, account: &Account, use_email: bool, csrf: &Csrf) -> RequestSpec {
    let mut object = serde_json::Map::new();
    for field in &step.fields {
        if let (true, Some(token)) = (is_csrf_name(&field.name), &csrf.token) {
            object.insert(field.name.clone(), serde_json::Value::String(token.clone()));
            continue;
        }
        let value = match credential(&field.name) {
            Some("password") => serde_json::Value::String(account.password.clone()),
            Some("email") => serde_json::Value::String(account.email.clone()),
            Some("display") => serde_json::Value::String("Spector".to_string()),
            Some(_) if use_email && !field.name.to_ascii_lowercase().contains("name") => serde_json::Value::String(account.email.clone()),
            Some(_) => serde_json::Value::String(account.username.clone()),
            None if field.optional => continue,
            None => crate::candidates::benign_field_value(&field.name, &field.ty),
        };
        object.insert(field.name.clone(), value);
    }
    if let (Some(field), Some(token)) = (&csrf.field, &csrf.token) {
        object.entry(field.clone()).or_insert_with(|| serde_json::Value::String(token.clone()));
    }
    let (content_type, body) = if step.json {
        ("application/json", serde_json::Value::Object(object).to_string())
    } else {
        let pairs: Vec<String> = object
            .iter()
            .map(|(key, value)| {
                let text = match value {
                    serde_json::Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                format!("{}={}", util::percent_encode(key), util::percent_encode(&text))
            })
            .collect();
        ("application/x-www-form-urlencoded", pairs.join("&"))
    };
    let mut headers = vec![("Content-Type".to_string(), content_type.to_string())];
    if !csrf.cookies.is_empty() {
        headers.push(("Cookie".to_string(), csrf.cookies.join("; ")));
    }
    if let Some(token) = &csrf.token {
        for name in [CSRF_HEADER, "X-XSRF-TOKEN", "X-CSRFToken"] {
            headers.push((name.to_string(), token.clone()));
        }
    }
    RequestSpec { method: step.method.clone(), path: step.path.clone(), headers, body: Some(body) }
}

/// A bearer token in a JSON answer: the value of a key that names one, up to three levels deep.
fn token_in(value: &serde_json::Value, depth: usize) -> Option<String> {
    let serde_json::Value::Object(object) = value else { return None };
    for (key, item) in object {
        let lower = key.to_ascii_lowercase().replace(['_', '-'], "");
        if ["token", "accesstoken", "jwt", "idtoken", "authtoken", "sessiontoken", "bearer"].contains(&lower.as_str()) {
            if let Some(text) = item.as_str().filter(|text| text.len() >= 8 && !text.contains(char::is_whitespace)) {
                return Some(text.to_string());
            }
        }
    }
    if depth == 0 {
        return None;
    }
    object.values().find_map(|item| token_in(item, depth - 1))
}

/// The session a response opened: its bearer token, its cookies, or both.
fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn session_of(response: &crate::driver::Response) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&response.body) {
        if let Some(token) = token_in(&value, 3) {
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
    }
    let cookies: Vec<String> = response
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, value)| value.split(';').next().map(str::trim).filter(|pair| pair.contains('=')).map(str::to_string))
        .collect();
    if !cookies.is_empty() {
        headers.push(("Cookie".to_string(), cookies.join("; ")));
    }
    headers
}

/// The privileges a session carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    /// An account anyone can register.
    Low,
    /// The program's administrator: its seeded or first-run account, or its own access token.
    High,
}

impl Privilege {
    pub fn name(self) -> &'static str {
        match self {
            Privilege::Low => "low",
            Privilege::High => "high",
        }
    }
}

/// Registers a throwaway account (when the program has a registration route) and signs in
/// with it. The headers that carry the session and its privileges, or why none was opened.
/// The account the verifier registers, one per run: signing in again (after the account was
/// promoted, so its new role is in the session) signs the same account in, and a restarted
/// program, with a fresh database, registers it anew.
fn run_account() -> Account {
    static ACCOUNT: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    let (nonce, password) = ACCOUNT.get_or_init(|| {
        (
            util::hex(&util::random_bytes(4)),
            format!("Tz{}!Qa{}#9w", util::hex(&util::random_bytes(6)), util::hex(&util::random_bytes(3)).to_ascii_uppercase()),
        )
    });
    Account { username: format!("spector{nonce}"), email: format!("spector{nonce}@example.com"), password: password.clone() }
}

pub fn sign_in(sandbox: &mut dyn Sandbox, plan: &Plan) -> Result<(Vec<(String, String)>, Privilege), String> {
    let account = run_account();
    // A program that protects its forms against CSRF hands the token out on the form's page.
    let csrf = fetch_csrf(sandbox, &plan.login);
    let opened_with = |session: Vec<(String, String)>| with_csrf(session, &csrf);
    // What each step was answered, for the reason when no session opens.
    let mut answers: Vec<String> = Vec::new();
    let limited = |answers: &[String]| {
        let protection = if csrf.token.is_some() { "; the login page handed out an anti-CSRF token" } else { "" };
        format!(
            "signing in through {} opened no session: the login answered 429, it limits sign-in attempts ({}{protection})",
            plan.describe(),
            answers.join(", ")
        )
    };
    // A program without an account yet creates its first one through its setup route: the
    // seed identity becomes its administrator, signed in as the seeded account is below.
    let mut set_up = false;
    if let Some(setup) = &plan.setup {
        let form = match fetch_csrf(sandbox, setup) {
            found if found.token.is_some() => found,
            _ => csrf.clone(),
        };
        let first = Account { username: SEED_USERNAME.to_string(), email: SEED_EMAIL.to_string(), password: SEED_PASSWORD.to_string() };
        let mut spec = request_with(setup, &first, false, &form);
        // A setup that asks for the code the program wrote at its first start, for whoever reads
        // its files (`setup.code` for a field `code`): what the host's operator would type.
        let codes = sandbox.created_codes();
        for field in setup.fields.iter().filter(|field| credential(&field.name).is_none()) {
            if let Some(value) = code_for(&field.name, &codes) {
                fill_field(&mut spec, &field.name, &value);
            }
        }
        let response = sandbox.send(&spec);
        answers.push(format!("setup {} {} answered {}", setup.method, setup.path, response.status));
        set_up = response.status / 100 == 2 || is_redirect(response.status);
        // Some setups open the administrator's session at once.
        let session = session_of(&response);
        if set_up && !session.is_empty() {
            return Ok((opened_with(session), Privilege::High));
        }
    }
    // The account the program seeded from the settings the verifier set comes first.
    if plan.seeded || set_up {
        // The seeded identity, then the fixed ones a program that reads only a password
        // setting gives its first account (`admin`, `admin@example.com`).
        let identities = [(SEED_USERNAME, SEED_EMAIL), ("admin", "admin@example.com"), ("administrator", "administrator@example.com"), ("root", "root@example.com")];
        for (index, (username, email)) in identities.into_iter().enumerate() {
            let seed = Account { username: username.to_string(), email: email.to_string(), password: SEED_PASSWORD.to_string() };
            for use_email in [false, true] {
                // The password alone (a program with one password and no accounts) only once.
                for spec in login_requests(&plan.login, &seed, use_email, &csrf, index == 0) {
                    match tried(sandbox, &spec) {
                        Tried::Session(session) => return Ok((opened_with(session), Privilege::High)),
                        Tried::Limited => return Err(limited(&answers)),
                        Tried::Refused(..) => {}
                    }
                }
            }
        }
    }
    // The accounts the program's own source gives a default password (`admin` / `admin1234`):
    // what an operator who kept the defaults runs with. Before an account of the verifier's
    // own, whose failed login would count against a lockout.
    for (username, password) in plan.defaults.iter().take(MAX_SOURCE_DEFAULTS) {
        let account = Account { username: username.clone(), email: if username.contains('@') { username.clone() } else { format!("{username}@example.com") }, password: password.clone() };
        for spec in login_requests(&plan.login, &account, username.contains('@'), &csrf, false) {
            match tried(sandbox, &spec) {
                Tried::Session(session) => return Ok((opened_with(session), Privilege::High)),
                Tried::Limited => return Err(limited(&answers)),
                Tried::Refused(..) => {}
            }
        }
    }
    let mut opened = Vec::new();
    if plan.register.is_none() && !set_up && !plan.defaults.is_empty() {
        // No account of the verifier's own can exist: a login with one only counts a failure.
        for spec in default_attempts(plan, &csrf) {
            match tried(sandbox, &spec) {
                Tried::Session(session) => return Ok((opened_with(session), Privilege::High)),
                Tried::Limited => return Err(limited(&answers)),
                Tried::Refused(..) => {}
            }
        }
        let protection = if csrf.token.is_some() { "; the login page handed out an anti-CSRF token" } else { "" };
        return Err(format!("signing in through {} opened no session ({}{protection})", plan.describe(), answers.join(", ")));
    }
    if let Some(register) = &plan.register {
        // The registration form is often served on a page of its own (`/users/sign_up`), not on
        // the path it posts to: the login page's token, valid for the session, stands in.
        let mut form = fetch_csrf(sandbox, register);
        if form.token.is_none() && csrf.token.is_some() {
            form = csrf.clone();
        }
        let response = sandbox.send(&request_with(register, &account, false, &form));
        answers.push(format!("registration {} {} answered {}", register.method, register.path, response.status));
        // Some programs open the session at registration already.
        opened = session_of(&response);
    }
    for use_email in [false, true] {
        for spec in login_requests(&plan.login, &account, use_email, &csrf, false) {
            match tried(sandbox, &spec) {
                Tried::Session(session) => return Ok((opened_with(session), Privilege::Low)),
                Tried::Limited => return Err(limited(&answers)),
                Tried::Refused(status, said) if !use_email && !answers.iter().any(|answer| answer.starts_with("login")) => {
                    // A login answered 2xx without a session says why in its body.
                    let why = if status / 100 == 2 && !said.is_empty() { format!(": {said}") } else { String::new() };
                    answers.push(format!("login answered {status}{why}"))
                }
                Tried::Refused(..) => {}
            }
        }
    }
    if !opened.is_empty() {
        return Ok((opened_with(opened), Privilege::Low));
    }
    // A first account the program creates with a password of its own: the published first-run
    // defaults, as JSSpector tries them. Few, since a login that counts failures locks.
    for spec in default_attempts(plan, &csrf) {
        match tried(sandbox, &spec) {
            Tried::Session(session) => return Ok((opened_with(session), Privilege::High)),
            Tried::Limited => return Err(limited(&answers)),
            Tried::Refused(..) => {}
        }
    }
    let protection = if csrf.token.is_some() { "; the login page handed out an anti-CSRF token" } else { "" };
    Err(format!("signing in through {} opened no session ({}{protection})", plan.describe(), answers.join(", ")))
}

/// The content of the first-start code file a setup field names: a file whose name contains the
/// field's (`setup.code` for `code`, `invite_code.txt` for `invite_code`).
fn code_for(field: &str, codes: &[(String, String)]) -> Option<String> {
    let lower = field.to_ascii_lowercase();
    let codeish = ["code", "token", "key", "pin", "otp", "secret"].iter().any(|word| lower.contains(word));
    if !codeish {
        return None;
    }
    codes
        .iter()
        .find(|(path, _)| path.rsplit('/').next().unwrap_or_default().to_ascii_lowercase().replace(['-', '.'], "_").contains(&lower))
        .map(|(_, value)| value.clone())
}

/// `spec` with the JSON or form field `name` set to `value`.
fn fill_field(spec: &mut RequestSpec, name: &str, value: &str) {
    let Some(body) = spec.body.as_mut() else { return };
    if let Ok(serde_json::Value::Object(mut object)) = serde_json::from_str::<serde_json::Value>(body) {
        object.insert(name.to_string(), serde_json::Value::String(value.to_string()));
        *body = serde_json::Value::Object(object).to_string();
        return;
    }
    let pairs: Vec<String> = body
        .split('&')
        .filter(|pair| pair.split('=').next() != Some(name))
        .map(str::to_string)
        .chain(std::iter::once(format!("{}={}", util::percent_encode(name), util::percent_encode(value))))
        .collect();
    *body = pairs.join("&");
}

/// What a sign-in request got.
enum Tried {
    Session(Vec<(String, String)>),
    /// Answered 429: the program limits sign-in attempts, and more of them only lock it longer.
    Limited,
    /// The status, and the start of the answer when it said why.
    Refused(u16, String),
}

/// How long a 429 asks the client to wait, in seconds (`Retry-After`, or the
/// `x-ratelimit-after` of tower-governor and its kin).
fn retry_after(response: &crate::driver::Response) -> Option<u64> {
    response
        .headers
        .iter()
        .find(|(key, _)| ["retry-after", "x-ratelimit-after", "ratelimit-reset", "x-ratelimit-reset-after"].contains(&key.to_ascii_lowercase().as_str()))
        .and_then(|(_, value)| value.trim().parse::<f64>().ok())
        .map(|seconds| seconds.ceil().max(1.0) as u64)
}

/// The longest wait for a limiter the sign-in honours, and the wait when it names none.
const MAX_LIMIT_WAIT_S: u64 = 65;
const DEFAULT_LIMIT_WAIT_S: u64 = 15;

fn tried(sandbox: &mut dyn Sandbox, spec: &RequestSpec) -> Tried {
    let mut response = sandbox.send(spec);
    if response.status == 429 {
        // The attacks before the sign-in may have spent a limiter's allowance: it is waited
        // for once, as long as it asks (a minute at most), and a second 429 ends it, so a
        // program that locks out longer is not hammered.
        let wait = retry_after(&response).unwrap_or(DEFAULT_LIMIT_WAIT_S);
        if wait > MAX_LIMIT_WAIT_S {
            return Tried::Limited;
        }
        std::thread::sleep(std::time::Duration::from_secs(wait));
        response = sandbox.send(spec);
        if response.status == 429 {
            return Tried::Limited;
        }
    }
    if response.status / 100 == 2 || is_redirect(response.status) {
        let session = session_of(&response);
        if !session.is_empty() {
            return Tried::Session(session);
        }
    }
    let said: String = response.body.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(100).collect();
    Tried::Refused(response.status, said)
}

/// The requests a login is tried with for `account`: the step's own, and, for a handler that
/// parses its body itself (`body: String`), the password alone, as `text/plain` and as the only
/// field of a JSON object, when `alone` asks for it.
fn login_requests(step: &Step, account: &Account, use_email: bool, csrf: &Csrf, alone: bool) -> Vec<RequestSpec> {
    let own = request_with(step, account, use_email, csrf);
    let mut requests = vec![own.clone()];
    if step.untyped && alone && !use_email && csrf.token.is_none() {
        let mut plain = own.clone();
        plain.headers.retain(|(key, _)| !key.eq_ignore_ascii_case("content-type"));
        plain.headers.push(("Content-Type".to_string(), "text/plain".to_string()));
        plain.body = Some(account.password.clone());
        let mut minimal = own;
        minimal.body = Some(serde_json::json!({ "password": account.password }).to_string());
        requests.push(plain);
        requests.push(minimal);
    }
    requests
}

/// First-run passwords programs ship and expect their operator to change, the empty one for a
/// first start that accepts any password.
const DEFAULT_PASSWORDS: &[&str] = &["admin", "123456", "password", "changeme", "admin123", ""];
/// Signs in as `username` with `password` through the plan's login: the session's headers,
/// `None` when the login refuses them, an error when it limits attempts (429).
pub fn login_as(sandbox: &mut dyn Sandbox, plan: &Plan, username: &str, password: &str) -> Result<Option<Vec<(String, String)>>, String> {
    let csrf = fetch_csrf(sandbox, &plan.login);
    let email = if username.contains('@') { username.to_string() } else { format!("{username}@example.com") };
    let account = Account { username: username.to_string(), email, password: password.to_string() };
    for use_email in [false, true] {
        for spec in login_requests(&plan.login, &account, use_email, &csrf, false) {
            match tried(sandbox, &spec) {
                Tried::Session(session) => return Ok(Some(with_csrf(session, &csrf))),
                Tried::Limited => return Err(format!("the login {} limits sign-in attempts (429)", plan.login.path)),
                Tried::Refused(..) => {}
            }
        }
    }
    Ok(None)
}

/// The usernames worth trying with a default password: those the source names, then the
/// common first accounts.
pub fn default_usernames(plan: &Plan) -> Vec<String> {
    let mut names: Vec<String> = plan.defaults.iter().map(|(username, _)| username.clone()).collect();
    for fixed in ["admin", "administrator", "root", "operator"] {
        if !names.iter().any(|name| name == fixed) {
            names.push(fixed.to_string());
        }
    }
    names.truncate(4);
    names
}

/// The most default accounts from the source tried, a login that counts failures in mind.
const MAX_SOURCE_DEFAULTS: usize = 4;

/// Accounts the program's source gives a default password, outside test code, as (username,
/// password): a function named for a default or admin password returning a literal
/// (`default_admin_password() -> "admin1234"`), a password constant, the default of a
/// password setting (`env::var("ADMIN_PASSWORD").unwrap_or("changeme")`), a literal handed to
/// a password hash, or an account literal's `password` field. The usernames found the same way,
/// or `admin`, go with each.
pub fn source_credentials(sources: &[(String, String)]) -> Vec<(String, String)> {
    let mut passwords: Vec<String> = Vec::new();
    let mut usernames: Vec<String> = Vec::new();
    let literal = |text: &str| -> Option<String> {
        let start = text.find('"')?;
        let rest = &text[start + 1..];
        let value = &rest[..rest.find('"')?];
        (value.len() >= 4 && value.len() <= 64 && !value.chars().any(|c| c.is_control() || c == '{' || c == '\\')).then(|| value.to_string())
    };
    let push = |list: &mut Vec<String>, value: Option<String>| {
        if let Some(value) = value {
            if !list.contains(&value) {
                list.push(value);
            }
        }
    };
    for (file, text) in sources {
        let lower_file = file.to_ascii_lowercase();
        if ["test", "bench", "example", "fixture", "mock"].iter().any(|word| lower_file.contains(word)) {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            let lower = line.to_ascii_lowercase();
            if !(lower.contains("pass") || lower.contains("user") || lower.contains("admin") || lower.contains("login") || lower.contains("email")) {
                continue;
            }
            if crate::util::in_test_item(text, index + 1) {
                continue;
            }
            let password_name = |name: &str| {
                let name = name.to_ascii_lowercase();
                (name.contains("password") || name.contains("passwd") || name.ends_with("_pass") || name == "pass") && !name.contains("hash") && !name.contains("salt")
            };
            let user_name = |name: &str| {
                let name = name.to_ascii_lowercase();
                (name.contains("username") || name.ends_with("_user") || name.contains("admin_email") || name.contains("admin_login") || name == "user") && !name.contains("password")
            };
            let trimmed = line.trim();
            // fn default_admin_password() -> String { "admin1234".into() }
            if let Some(rest) = trimmed.strip_prefix("pub fn ").or_else(|| trimmed.strip_prefix("fn ")).or_else(|| trimmed.strip_prefix("pub(crate) fn ")) {
                let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                let body = lines[index..(index + 6).min(lines.len())].join(" ");
                let after = body.split_once('{').map(|(_, after)| after).unwrap_or_default();
                if password_name(&name) && (name.contains("default") || name.contains("admin") || name.contains("initial")) {
                    push(&mut passwords, literal(after));
                } else if user_name(&name) && (name.contains("default") || name.contains("admin") || name.contains("initial")) {
                    push(&mut usernames, literal(after));
                }
                continue;
            }
            // const ADMIN_PASSWORD: &str = "changeme";
            if let Some(rest) = trimmed.strip_prefix("pub ").unwrap_or(trimmed).strip_prefix("const ").or_else(|| trimmed.strip_prefix("pub ").unwrap_or(trimmed).strip_prefix("static ")) {
                let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                let value = rest.split_once('=').and_then(|(_, value)| literal(value));
                if password_name(&name) {
                    push(&mut passwords, value);
                } else if user_name(&name) {
                    push(&mut usernames, value);
                }
                continue;
            }
            // env::var("ADMIN_PASSWORD").unwrap_or("changeme") / .unwrap_or_else(|_| "changeme".into())
            if let Some(position) = line.find("var(\"") {
                let rest = &line[position + 5..];
                let name = rest.split('"').next().unwrap_or_default();
                let statement = [rest, lines.get(index + 1).copied().unwrap_or_default()].join(" ");
                if let Some(default) = ["unwrap_or(", "unwrap_or_else("].iter().find_map(|call| statement.find(call).map(|at| &statement[at..])) {
                    if password_name(name) {
                        push(&mut passwords, literal(default));
                    } else if user_name(name) {
                        push(&mut usernames, literal(default));
                    }
                }
                continue;
            }
            // hash_password("admin123") / password: "admin123".to_string()
            for marker in ["hash_password(\"", "hash(\"", "password: \"", "password: String::from(\"", "username: \""] {
                if let Some(position) = line.find(marker) {
                    let value = literal(&line[position + marker.len() - 1..]);
                    if marker.starts_with("username") {
                        push(&mut usernames, value);
                    } else {
                        push(&mut passwords, value);
                    }
                }
            }
        }
    }
    if usernames.is_empty() {
        usernames.push("admin".to_string());
    }
    let mut pairs = Vec::new();
    for password in passwords.iter().take(MAX_SOURCE_DEFAULTS) {
        for username in usernames.iter().take(2) {
            pairs.push((username.clone(), password.clone()));
        }
    }
    pairs.truncate(MAX_SOURCE_DEFAULTS);
    pairs
}

/// The login requests that try the first-run defaults: the `admin` account with each default
/// password, by name and, when the login reads a name, by email as well.
fn default_attempts(plan: &Plan, csrf: &Csrf) -> Vec<RequestSpec> {
    // An identifier field that takes either (`login`, `identifier`, `user`): the email too.
    let either = plan.login.fields.iter().any(|field| credential(&field.name) == Some("username") && !field.name.to_ascii_lowercase().contains("name"));
    let mut attempts = Vec::new();
    for password in DEFAULT_PASSWORDS {
        let account = Account { username: "admin".to_string(), email: "admin@example.com".to_string(), password: password.to_string() };
        attempts.push(request_with(&plan.login, &account, false, csrf));
        if either {
            attempts.push(request_with(&plan.login, &account, true, csrf));
        }
    }
    attempts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rails_program_signs_in_through_devise() {
        let root = crate::util::temp_dir("spector-devise").unwrap();
        std::fs::create_dir_all(root.join("config")).unwrap();
        std::fs::write(root.join("config/routes.rb"), "Rails.application.routes.draw do\n  devise_for :users\n  get 'download', to: 'downloads#show'\nend\n").unwrap();
        let plan = devise_plan(&root).unwrap();
        assert_eq!(plan.login.path, "/users/sign_in");
        assert_eq!(plan.login.fields.iter().map(|field| field.name.as_str()).collect::<Vec<_>>(), vec!["user[email]", "user[password]"]);
        let register = plan.register.unwrap();
        assert_eq!((register.path.as_str(), register.page.as_deref()), ("/users", Some("/users/sign_up")));
        assert_eq!(credential("user[password_confirmation]"), Some("password"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_limiter_says_how_long_to_wait() {
        let mut response = crate::driver::Response::default();
        response.status = 429;
        assert_eq!(retry_after(&response), None);
        response.headers.push(("x-ratelimit-after".to_string(), "3".to_string()));
        assert_eq!(retry_after(&response), Some(3));
        response.headers = vec![("Retry-After".to_string(), "0.4".to_string())];
        assert_eq!(retry_after(&response), Some(1));
    }

    #[test]
    fn a_token_the_program_is_started_with_is_the_seed_token() {
        let mut args: Vec<String> = ["--listen", "0.0.0.0:8080", "--api-token", "test-token-1234", "--admin-token=abc", "--openai-api-key", "sk-x", "--token", "t"]
            .iter()
            .map(|arg| arg.to_string())
            .collect();
        let replaced = seed_token_arguments(&mut args);
        assert_eq!(replaced, vec!["--api-token", "--admin-token", "--token"]);
        assert_eq!(args[3], SEED_TOKEN);
        assert_eq!(args[4], format!("--admin-token={SEED_TOKEN}"));
        assert_eq!(args[6], "sk-x", "a key for another service is left alone");
        assert_eq!(args[1], "0.0.0.0:8080");
    }

    #[test]
    fn the_programs_default_accounts_are_read_from_its_source() {
        let sources = vec![
            ("backend/src/config/mod.rs".to_string(), "fn default_admin_password() -> String {\n    \"admin1234\".to_string()\n}\nfn default_admin_username() -> String { \"admin\".into() }\n".to_string()),
            ("crates/daemon/src/main.rs".to_string(), "let password = std::env::var(\"REPOSYNC_ADMIN_PASSWORD\").unwrap_or_else(|_| \"changeme\".to_string());\n#[cfg(test)]\nmod tests {\n    const TEST_PASSWORD: &str = \"hunter2\";\n}\n".to_string()),
            ("tests/login.rs".to_string(), "const PASSWORD: &str = \"testonly\";".to_string()),
        ];
        let found = source_credentials(&sources);
        assert_eq!(found, vec![("admin".to_string(), "admin1234".to_string()), ("admin".to_string(), "changeme".to_string())]);
    }

    #[test]
    fn the_fixed_headers_a_program_requires_are_found() {
        let sources = vec![(
            "src/http.rs".to_string(),
            "if method == Method::POST && request\n    .headers()\n    .get(\"x-orqella\")\n    .and_then(|v| v.to_str().ok())\n    != Some(\"1\")\n{ return forbidden(); }\nlet admin = headers.get(\"x-orqella-admin-token\").and_then(|v| v.to_str().ok()) == Some(\"x\");\nlet ip = headers.get(\"x-forwarded-for\") == Some(\"1.2.3.4\");\nlet mode = headers.get(\"x-app-mode\");".to_string(),
        )];
        assert_eq!(fixed_headers(&sources), vec![("x-orqella".to_string(), "1".to_string())]);
    }

    #[test]
    fn the_programs_own_token_headers_are_found() {
        let sources = vec![(
            "src/http.rs".to_string(),
            "let given = headers.get(\"x-orqella-admin-token\"); let mode = headers.get(\"x-orqella-app-mode\"); let f = headers.get(\"x-forwarded-for\");\nclient.post(url).header(\"X-Orqella-Peer-Token\", t);".to_string(),
        )];
        assert_eq!(token_header_names(&sources), vec!["x-orqella-admin-token", "x-orqella-peer-token"]);
    }

    #[test]
    fn finds_the_registration_and_the_login_of_a_program() {
        let source = r#"
            use axum::{routing::{get, post}, Json, Router};
            #[derive(serde::Deserialize)] struct Credentials { username: String, password: String }
            #[derive(serde::Deserialize)] struct NewUser { username: String, email: String, password: String, display_name: Option<String> }
            async fn login(Json(body): Json<Credentials>) -> String { String::new() }
            async fn register(Json(body): Json<NewUser>) -> String { String::new() }
            async fn logout() -> String { String::new() }
            pub fn app() -> Router {
                Router::new()
                    .route("/api/auth/login", post(login))
                    .route("/api/auth/register", post(register))
                    .route("/api/auth/logout", post(logout))
            }
        "#;
        let project = Project::from_sources(vec![("src/main.rs".to_string(), source.to_string())]);
        let plan = plan(&project).expect("a sign-in plan");
        assert_eq!(plan.login.path, "/api/auth/login");
        assert_eq!(plan.register.as_ref().map(|step| step.path.as_str()), Some("/api/auth/register"));
        let account = Account { username: "u1".into(), email: "u1@example.com".into(), password: "pw".into() };
        let body = request(plan.register.as_ref().unwrap(), &account, false).body.unwrap();
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["username"], "u1");
        assert_eq!(value["email"], "u1@example.com");
        assert_eq!(value["password"], "pw");
        assert!(value.get("display_name").is_some_and(|name| name == "Spector"));
    }

    #[test]
    fn a_form_protected_against_csrf_gets_the_token_its_page_handed_out() {
        let page = crate::driver::Response {
            status: 200,
            headers: vec![("set-cookie".into(), "__Host-bf_csrf=t0k3n-AAAAAAAA; Path=/; Secure; HttpOnly".into())],
            body: r#"<form method="post"><input type="hidden" name="csrf" value="t0k3n-AAAAAAAA"><input name="login"></form>"#.into(),
            ..Default::default()
        };
        let csrf = csrf_of(&page);
        assert_eq!(csrf.token.as_deref(), Some("t0k3n-AAAAAAAA"));
        assert_eq!(csrf.field.as_deref(), Some("csrf"));
        let field = |name: &str| Field { name: name.to_string(), ty: "String".to_string(), optional: false };
        let login = Step { method: "POST".into(), path: "/login".into(), json: false, fields: vec![field("csrf"), field("login"), field("password")], untyped: false, page: None };
        let account = Account { username: "u1".into(), email: "u1@example.com".into(), password: "pw".into() };
        let spec = request_with(&login, &account, false, &csrf);
        assert!(spec.body.as_deref().unwrap().contains("csrf=t0k3n-AAAAAAAA"), "{:?}", spec.body);
        assert!(spec.headers.contains(&("Cookie".to_string(), "__Host-bf_csrf=t0k3n-AAAAAAAA".to_string())));
        // The session keeps the token's cookie beside its own, and the token for later forms.
        let session = with_csrf(vec![("Cookie".into(), "bf_session=s1".into())], &csrf);
        assert!(session.contains(&("Cookie".to_string(), "__Host-bf_csrf=t0k3n-AAAAAAAA; bf_session=s1".to_string())), "{session:?}");
        let mut attack = RequestSpec { method: "POST".into(), path: "/post".into(), headers: Vec::new(), body: Some("csrf=spector&title=..%2Fx".into()) };
        fill_csrf(&mut attack, "t0k3n-AAAAAAAA");
        assert_eq!(attack.body.as_deref(), Some("csrf=t0k3n-AAAAAAAA&title=..%2Fx"));
        // A framework that hands the token out only as a cookie (`XSRF-TOKEN`).
        let cookie_only = crate::driver::Response {
            status: 200,
            headers: vec![("Set-Cookie".into(), "XSRF-TOKEN=abc%3D123456789; Path=/".into())],
            ..Default::default()
        };
        assert_eq!(csrf_of(&cookie_only).token.as_deref(), Some("abc=123456789"));
        assert_eq!(util::percent_decode("a%2Fb+c%zz"), "a/b c%zz");
    }

    #[test]
    fn the_first_run_defaults_are_tried_last_and_few() {
        let field = |name: &str| Field { name: name.to_string(), ty: "String".to_string(), optional: false };
        let login = Step { method: "POST".into(), path: "/api/login".into(), json: true, fields: vec![field("login"), field("password")], untyped: false, page: None };
        let attempts = default_attempts(&Plan { register: None, setup: None, login, seeded: false, defaults: Vec::new() }, &Csrf::default());
        assert!(attempts.len() <= 12, "{}", attempts.len());
        let bodies: Vec<serde_json::Value> = attempts.iter().map(|spec| serde_json::from_str(spec.body.as_deref().unwrap()).unwrap()).collect();
        assert_eq!((bodies[0]["login"].as_str(), bodies[0]["password"].as_str()), (Some("admin"), Some("admin")));
        assert!(bodies.iter().any(|body| body["password"] == "123456" && body["login"] == "admin@example.com"));
        assert!(bodies.iter().any(|body| body["password"] == ""));
        // A `username` field takes no email: one request per password.
        let named = Step { method: "POST".into(), path: "/api/login".into(), json: true, fields: vec![field("username"), field("password")], untyped: false, page: None };
        assert_eq!(default_attempts(&Plan { register: None, setup: None, login: named, seeded: false, defaults: Vec::new() }, &Csrf::default()).len(), DEFAULT_PASSWORDS.len());
    }

    #[test]
    fn a_setup_code_the_program_wrote_fills_its_field() {
        let codes = vec![("/data/setup.code".to_string(), "7G2KQ9".to_string()), ("/tmp/x.pin".to_string(), "1234".to_string())];
        assert_eq!(code_for("code", &codes).as_deref(), Some("7G2KQ9"));
        assert_eq!(code_for("pin", &codes).as_deref(), Some("1234"));
        assert_eq!(code_for("username", &codes), None);
        let mut spec = RequestSpec { method: "POST".into(), path: "/api/setup".into(), headers: Vec::new(), body: Some(r#"{"code":"spector","username":"a"}"#.into()) };
        fill_field(&mut spec, "code", "7G2KQ9");
        assert_eq!(spec.body.as_deref(), Some(r#"{"code":"7G2KQ9","username":"a"}"#));
    }

    #[test]
    fn a_first_run_setup_creates_the_administrator() {
        let source = r#"
            use axum::{routing::post, Json, Router};
            #[derive(serde::Deserialize)] struct AuthSetupReq { username: String, password: String }
            #[derive(serde::Deserialize)] struct LoginReq { username: String, password: String }
            #[derive(serde::Deserialize)] struct TotpSetup { password: String, code: String }
            async fn auth_setup(Json(req): Json<AuthSetupReq>) -> String { String::new() }
            async fn auth_login(Json(req): Json<LoginReq>) -> String { String::new() }
            async fn totp_setup(Json(req): Json<TotpSetup>) -> String { String::new() }
            pub fn app() -> Router {
                Router::new()
                    .route("/api/auth/totp/setup", post(totp_setup))
                    .route("/api/auth/setup", post(auth_setup))
                    .route("/api/auth/login", post(auth_login))
            }
        "#;
        let project = Project::from_sources(vec![("src/main.rs".to_string(), source.to_string())]);
        let plan = plan(&project).expect("a sign-in plan");
        assert_eq!(plan.setup.as_ref().map(|step| step.path.as_str()), Some("/api/auth/setup"));
        assert!(plan.register.is_none());
        assert!(is_setup("/install") && is_setup("/api/v1/onboarding/") && !is_setup("/api/auth/totp/setup") && !is_setup("/settings"));
        assert!(is_setup("/api/setup") && is_setup("/setup") && is_setup("/api/v2/admin/setup"));
        assert!(!is_setup("/api/v1/admin/plugins/install") && !is_setup("/hostings/wp/install"), "something installed inside the program");
    }

    #[test]
    fn a_login_through_the_projects_own_json_extractor() {
        let source = r#"
            use axum::{routing::post, Router};
            pub struct ApiJson<T>(pub T);
            #[derive(serde::Deserialize)] struct LoginBody { username: String, password: String }
            #[derive(serde::Deserialize)] struct Signup { email: String, password: String }
            async fn login(headers: axum::http::HeaderMap, ApiJson(body): ApiJson<LoginBody>) -> String { String::new() }
            async fn signup(axum_valid::Valid(axum::Json(body)): axum_valid::Valid<axum::Json<Signup>>) -> String { String::new() }
            pub fn app() -> Router { Router::new().route("/auth/login", post(login)).route("/auth/signup", post(signup)) }
        "#;
        let project = Project::from_sources(vec![("src/main.rs".to_string(), source.to_string())]);
        let plan = plan(&project).expect("a sign-in plan");
        let names: Vec<&str> = plan.login.fields.iter().map(|field| field.name.as_str()).collect();
        assert_eq!(names, vec!["username", "password"]);
        assert!(plan.login.json);
        let register = plan.register.expect("the registration behind a validating wrapper");
        assert_eq!(register.fields.iter().map(|field| field.name.as_str()).collect::<Vec<_>>(), vec!["email", "password"]);
    }

    #[test]
    fn a_login_that_parses_its_body_itself() {
        let source = r#"
            use axum::{body::Bytes, routing::post, Router};
            async fn auth_login(headers: axum::http::HeaderMap, body: Bytes) -> String { String::new() }
            pub fn app() -> Router { Router::new().route("/api/auth/login", post(auth_login)) }
        "#;
        let project = Project::from_sources(vec![("src/main.rs".to_string(), source.to_string())]);
        let plan = plan(&project).expect("a sign-in plan");
        let account = Account { username: "u1".into(), email: "u1@example.com".into(), password: "pw".into() };
        let body = request(&plan.login, &account, false).body.unwrap();
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!((value["username"].as_str(), value["password"].as_str()), (Some("u1"), Some("pw")));
        // A handler that parses its body itself may take the password alone.
        let tries = login_requests(&plan.login, &account, false, &Csrf::default(), true);
        assert_eq!(tries.len(), 3);
        assert_eq!(tries[1].body.as_deref(), Some("pw"));
        assert!(tries[1].headers.contains(&("Content-Type".to_string(), "text/plain".to_string())));
        assert_eq!(tries[2].body.as_deref(), Some("{\"password\":\"pw\"}"));
        assert_eq!(login_requests(&plan.login, &account, true, &Csrf::default(), true).len(), 1);
    }

    #[test]
    fn the_programs_own_first_account_is_seeded() {
        let variables: Vec<String> = ["APP_ADMIN_EMAIL", "APP_ADMIN_PASSWORD", "DATABASE_PASSWORD", "SMTP_PASS", "PORT", "ADMIN_TOKEN"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        let seeded = seed_settings(&variables, &[]);
        assert!(seeded.contains(&("APP_ADMIN_PASSWORD".to_string(), SEED_PASSWORD.to_string())));
        assert!(seeded.contains(&("APP_ADMIN_EMAIL".to_string(), SEED_EMAIL.to_string())));
        assert!(!seeded.iter().any(|(name, _)| name == "DATABASE_PASSWORD" || name == "SMTP_PASS" || name == "ADMIN_TOKEN"));
        assert!(seed_settings(&["ADMIN_EMAIL".to_string()], &[]).is_empty(), "an identity alone opens no session");
        // A program with a single password and no accounts.
        let single: Vec<String> = ["INITIAL_PASSWORD", "REDIS_PASSWORD", "OPENAI_API_KEY"].iter().map(|name| name.to_string()).collect();
        assert_eq!(seed_settings(&single, &[]), vec![("INITIAL_PASSWORD".to_string(), SEED_PASSWORD.to_string())]);
        // The program's own password setting (`CHHOTO_PASSWORD` of `chhoto-url`).
        let own: Vec<String> = ["CHHOTO_PASSWORD", "CHHOTO_URL", "DB_PASSWORD"].iter().map(|name| name.to_string()).collect();
        assert_eq!(seed_settings(&own, &["chhoto-url"]), vec![("CHHOTO_PASSWORD".to_string(), SEED_PASSWORD.to_string())]);
    }

    #[test]
    fn the_programs_own_access_token_is_seeded() {
        let variables: Vec<String> =
            ["OPENRUSTBOT_ACCESS_KEY", "OPENAI_API_KEY", "API_KEY", "GITHUB_TOKEN", "TODEX_AGENTD_AUTH_TOKEN", "CUEMESH_TOKEN", "CUEMESH_MONICA_TOKEN", "PORT"]
                .iter()
                .map(|name| name.to_string())
                .collect();
        let names: Vec<String> = token_settings(&variables, &["openrustbot-server", "todex", "cuemesh"]).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, vec!["OPENRUSTBOT_ACCESS_KEY", "API_KEY", "TODEX_AGENTD_AUTH_TOKEN", "CUEMESH_TOKEN"]);
    }

    #[test]
    fn a_session_is_a_token_or_cookies() {
        let response = crate::driver::Response {
            status: 200,
            headers: vec![("Set-Cookie".into(), "sid=abc123; HttpOnly; Path=/".into())],
            body: r#"{"data": {"access_token": "eyJhbGciOiJIUzI1NiJ9.e30.x"}}"#.into(),
            error: None,
        };
        let session = session_of(&response);
        assert_eq!(session[0], ("Authorization".to_string(), "Bearer eyJhbGciOiJIUzI1NiJ9.e30.x".to_string()));
        assert_eq!(session[1], ("Cookie".to_string(), "sid=abc123".to_string()));
        assert!(session_of(&crate::driver::Response { status: 200, headers: vec![], body: "ok".into(), error: None }).is_empty());
    }
}

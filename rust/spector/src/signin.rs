//! Signing in before an attack on a route behind authentication, as JSSpector and the
//! PySpector fork do: the program's own registration and login routes, read from its source,
//! create a throwaway account and open a session with it; the attack then carries the session
//! (a bearer token from the login's JSON answer, or its cookies).
//!
//! Only credential and identity fields are filled (a password and its confirmation, an e-mail
//! address, a user name); a field the handler requires beyond those gets a neutral value of
//! its type. The account never sets a role, a flag or any attribute a visitor could not choose.

use serde::{Deserialize, Serialize};

use crate::driver::RequestSpec;
use crate::routes::{Extractor, Field, Project, Route};
use crate::sandbox::Sandbox;
use crate::util;

/// One request of the sign-in: a route and the body fields its handler reads.
#[derive(Debug, Clone, Default)]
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
    /// Fields sent with a value of their own (Django's `next`).
    pub fixed: Vec<(String, String)>,
    /// Headers the step is sent with; a `Referer` given as a path is made absolute against
    /// the program's address (`driver::curl_args`), as Django's CSRF check over HTTPS wants.
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default)]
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
    /// The operator the ledger names a session of this plan's registered or seeded account
    /// with (`identity-register`); `sign-in` when empty.
    pub operator: String,
    /// Other spellings of the login, tried after it with a known account and after a
    /// registration (`POST /login?useCookies=true`, a project's own login view).
    pub also: Vec<Step>,
    /// Accounts the web framework configures or the verifier creates in the program's own
    /// store (Spring Boot's user, a Django superuser), tried first, each under its operator.
    pub accounts: Vec<Known>,
    /// The known accounts may also be presented with HTTP Basic (Spring Security).
    pub basic: bool,
    /// A route that hands a signed-in account an API token (Django REST framework).
    pub token: Option<TokenStep>,
    /// A page read with the new session for the anti-CSRF token that belongs to it: a
    /// framework that issues another one at sign-in (Spring Security, ASP.NET antiforgery).
    pub token_page: Option<String>,
    /// After a registration redirected to a page with a link to confirm the account (ASP.NET
    /// Core Identity in development, with no e-mail sender), the link containing this is followed.
    pub confirm: Option<String>,
    /// What the source says that limits the plan, for the reason when no session opens.
    pub notes: Vec<String>,
    /// The web framework whose sign-in this is (`spring`, `django`, `aspnet-identity`,
    /// `rails-devise`); for the program's own routes, empty until verify names them
    /// `<language>-routes`. The request book keeps sessions by it.
    pub framework: String,
    /// The account an earlier run's session was opened with (`registered`, `seeded`,
    /// `source-default`, `default`, `setup`), tried before the others (`prefer`).
    pub first: Option<String>,
    /// The seeded identity or source default's user name that earlier session took, tried first.
    pub identity_first: Option<String>,
    /// That session's login took the e-mail address: by e-mail first.
    pub email_first: bool,
}

/// How a session was opened, for the request book: the requests and the names of what carried
/// it, never a password or a token (those are the run's own and are made anew every run).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    /// The web framework whose sign-in it is (`django`, `spring`, `aspnet-identity`,
    /// `rails-devise`), or `<language>-routes` for the program's own routes.
    #[serde(default)]
    pub framework: String,
    /// The operator the ledger names the session with (`sign-in`, `django-superuser`,
    /// `seeded-token` ...).
    pub operator: String,
    /// Whose account: `known` (the framework's, or one created in the program's store), `setup`
    /// (created through the program's first-run setup), `seeded` (from the settings the
    /// verifier seeded), `source-default` (a default the source gives), `registered` (the
    /// verifier's own), `default` (a published first-run default), `token` (a token presented
    /// without a login).
    pub account: String,
    /// The user name the login took when it is not the run's own: the seeded identity
    /// (`spectoradmin`), a source default's or the framework's (`admin`, `user`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    /// The login request that opened the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<FlowStep>,
    /// The request that created the account first (a registration, a first-run setup, the
    /// framework's command).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<FlowStep>,
    /// The login took the e-mail address as the user name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_email: bool,
    /// Where the anti-CSRF token came from: the form's field (`field:csrfmiddlewaretoken`) or a
    /// cookie (`cookie:XSRF-TOKEN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf: Option<String>,
    /// What carries the session: `cookie:<name>`, `header:<name>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session: Vec<String>,
}

/// A request of a sign-in flow: its route and the names of the fields it sends.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowStep {
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub json: bool,
}

impl FlowStep {
    fn of(step: &Step) -> FlowStep {
        FlowStep {
            method: step.method.clone(),
            path: step.path.clone(),
            fields: step.fields.iter().map(|field| field.name.clone()).collect(),
            json: step.json,
        }
    }
}

/// The accounts a learned flow may put first in the program's own sign-in routes.
const FIRST_KINDS: &[&str] = &["setup", "seeded", "source-default", "registered", "default"];

/// The names of what carries a session (`cookie:sessionid`, `header:Authorization`), never
/// their values.
pub fn session_names(headers: &[(String, String)]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for (key, value) in headers {
        let found: Vec<String> = if key.eq_ignore_ascii_case("cookie") {
            value.split(';').filter_map(|pair| pair.split('=').next()).map(str::trim).filter(|name| !name.is_empty()).map(|name| format!("cookie:{name}")).collect()
        } else {
            vec![format!("header:{key}")]
        };
        for name in found {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// Where a form's anti-CSRF token came from, by name only.
fn csrf_source(csrf: &Csrf) -> Option<String> {
    csrf.token.as_ref()?;
    if let Some(field) = &csrf.field {
        return Some(format!("field:{field}"));
    }
    csrf.cookies.iter().filter_map(|pair| pair.split('=').next()).find(|name| is_csrf_name(name)).map(|name| format!("cookie:{name}"))
}

/// The flow of a session the program's own routes opened.
fn routes_flow(account: &str, login: Option<&Step>, created_by: Option<&Step>, identity: Option<&str>, by_email: bool, csrf: &Csrf, headers: &[(String, String)]) -> Flow {
    Flow {
        account: account.to_string(),
        identity: identity.map(str::to_string),
        login: login.map(FlowStep::of),
        created_by: created_by.map(FlowStep::of),
        by_email,
        csrf: csrf_source(csrf),
        session: session_names(headers),
        ..Flow::default()
    }
}

/// An account the program has without a registration of the verifier's: the user a web
/// framework configures (Spring Boot's `user`), or one the verifier creates in the program's
/// own store before signing in (a Django superuser).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// The user name; `None` for the run's own account (`run_account`).
    pub username: Option<String>,
    pub password: Secret,
    /// The login takes the e-mail address as the user name (a Django user model whose
    /// `USERNAME_FIELD` is `email`).
    pub by_email: bool,
    /// The operator the ledger names a session of this account with.
    pub operator: String,
    /// How the account is created in the program, before each sign-in.
    pub provision: Option<Provision>,
    /// The account is the program's administrator by construction (a Django superuser, a user
    /// the configuration gives an administrator's role): there is no role to promote it to.
    pub admin: bool,
}

/// Where a known account's password comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Secret {
    /// The program's configuration or source gives it.
    Given(String),
    /// The program prints it at start after this text (`Using generated security password: `).
    Logged(String),
    /// The run's own password (`run_account`), for an account the verifier creates.
    Run,
}

/// The creation of an account in the program's own store, in its container, after it started:
/// Django's `manage.py migrate` then `createsuperuser --noinput`, the password on standard
/// input (never on a command line or in a log).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provision {
    /// The directory of `manage.py`, relative to the repository root.
    pub dir: String,
    /// Fields a custom user model requires beyond its identity (`REQUIRED_FIELDS`).
    pub required: Vec<String>,
}

/// A route that exchanges an account's credentials for an API token, and how the token is
/// presented (`Authorization: Token <key>` for Django REST framework's `obtain_auth_token`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenStep {
    pub path: String,
    /// The answer's key that holds the token (`token`, `access`).
    pub key: String,
    /// The scheme of the `Authorization` header (`Token`, `Bearer`).
    pub scheme: String,
}

/// A session a sign-in opened: its headers, its privileges and the operator that opened it.
#[derive(Debug, Clone)]
pub struct Signed {
    pub headers: Vec<(String, String)>,
    pub privileges: Privilege,
    pub operator: String,
    /// The account is an administrator by construction (`Known::admin`).
    pub admin: bool,
    /// How it was opened, for the request book.
    pub flow: Flow,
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
        let mut steps: Vec<String> = Vec::new();
        if self.accounts.iter().any(|known| known.provision.is_some()) {
            steps.push("manage.py createsuperuser".to_string());
        }
        steps.extend(self.setup.iter().chain(self.register.iter()).map(|step| format!("{} {}", step.method, step.path)));
        steps.push(format!("{} {}", self.login.method, self.login.path));
        steps.extend(self.also.iter().map(|step| format!("{} {}", step.method, step.path)));
        if self.basic && !self.accounts.is_empty() {
            steps.push("HTTP Basic".to_string());
        }
        if let Some(token) = &self.token {
            steps.push(format!("POST {}", token.path));
        }
        steps.join(", ")
    }

    /// The operator a session of the registered or seeded account is named with.
    pub fn operator(&self) -> &str {
        if self.operator.is_empty() { "sign-in" } else { &self.operator }
    }

    /// Every operator a session of this plan may be named with, for the exploit recipes.
    pub fn operators(&self) -> Vec<String> {
        let mut names: Vec<String> = vec![self.operator().to_string()];
        for known in &self.accounts {
            if !names.contains(&known.operator) {
                names.push(known.operator.clone());
            }
        }
        names
    }

    /// Puts first what opened an earlier run's session (`flow`), of this repository (`own`) or of
    /// another program of the same framework: the framework's account of its operator, its login
    /// among the plan's logins, its user name and whether the login took the e-mail address; and,
    /// for this repository's own flow only, its account of the program's own routes (seeded,
    /// source-default, registered, first-run), whose privileges another program's says nothing
    /// of. Only the order changes: every step of the plan is still tried after those, and nothing
    /// is added. Whether anything of `flow` applies to this plan.
    pub fn prefer(&mut self, flow: &Flow, own: bool) -> bool {
        let mut applies = false;
        if let Some(at) = self.accounts.iter().position(|known| known.operator == flow.operator) {
            let known = self.accounts.remove(at);
            self.accounts.insert(0, known);
            applies = true;
        }
        if let Some(login) = &flow.login {
            if let Some(at) = self.also.iter().position(|step| step.method == login.method && step.path == login.path) {
                let step = self.also.remove(at);
                let earlier = std::mem::replace(&mut self.login, step);
                self.also.insert(0, earlier);
                applies = true;
            } else if self.login.method == login.method && self.login.path == login.path {
                applies = true;
            }
        }
        // An account of the program's own routes, when the plan has the step that makes it.
        let possible = match flow.account.as_str() {
            "setup" => self.setup.is_some(),
            "seeded" => self.seeded,
            "source-default" => !self.defaults.is_empty(),
            "registered" => self.register.is_some(),
            "default" => self.operator.is_empty(),
            _ => false,
        };
        if own && possible && FIRST_KINDS.contains(&flow.account.as_str()) {
            self.first = Some(flow.account.clone());
            applies = true;
        }
        if let Some(identity) = &flow.identity {
            if let Some(at) = self.defaults.iter().position(|(username, _)| username == identity) {
                let default = self.defaults.remove(at);
                self.defaults.insert(0, default);
            }
            self.identity_first = Some(identity.clone());
        }
        self.email_first = flow.by_email;
        applies
    }
}

/// What the report says of the session an operator opened, after "the requests carried":
/// `account` is the kind of account of the program's own routes it signed in (`Flow::account`),
/// `plan` the sign-in whose routes it went through.
pub fn session_how(operator: &str, account: Option<&str>, plan: Option<&Plan>) -> String {
    let routes = plan.map(|plan| format!(" ({})", plan.describe())).unwrap_or_default();
    match operator {
        "spring-default-user" => format!("the session of the user Spring Boot configures, with the password the program printed at start{routes}"),
        "spring-configured-user" => format!("the session of the user the program's own Spring Security configuration sets{routes}"),
        "django-superuser" => format!("the session of a superuser the verifier created with the program's `manage.py createsuperuser`{routes}"),
        "identity-register" | "identity-api" => format!("the session of an account the verifier registered through ASP.NET Core Identity{routes}"),
        "seeded-token" => "the access token the verifier gave the program in its own token settings".to_string(),
        "written-token" => "the token the program wrote at its start for its own clients, as an operator of its host reads it".to_string(),
        "forged-token" => "a token signed with a secret the verifier knows (one the program was given, or a key its source writes), with no account".to_string(),
        _ => match account {
            Some("seeded") => format!("the session of the account the program created from the settings the verifier seeded{routes}"),
            Some("setup") => format!("the session of the administrator the verifier created through the program's first-run setup{routes}"),
            Some("source-default") => format!("the session of an account with the default password the program's source gives it{routes}"),
            Some("default") => format!("the session of an account with a published first-run default password{routes}"),
            _ => format!("the session of an account the verifier registered and signed in with{routes}"),
        },
    }
}

pub(crate) fn credential(name: &str) -> Option<&'static str> {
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

pub(crate) fn is_login(path: &str) -> bool {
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

pub(crate) fn is_register(path: &str) -> bool {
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
            ..Step::default()
        });
    };
    if !body.fields.iter().any(|field| credential(&field.name) == Some("password")) {
        return None;
    }
    Some(Step { method: "POST".to_string(), path: route.path.clone(), json: body.extractor == Extractor::Json, fields: body.fields.clone(), ..Step::default() })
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
        ..Step::default()
    };
    let register = Step {
        method: "POST".to_string(),
        path: format!("/{resource}"),
        json: false,
        fields: vec![field("email"), field("password"), field("password_confirmation")],
        page: Some(format!("/{resource}/sign_up")),
        ..Step::default()
    };
    Some(Plan { register: Some(register), login, framework: "rails-devise".to_string(), ..Plan::default() })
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
    Some(Plan { register, setup, login, ..Plan::default() })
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
    /// The page's hidden inputs (`next`, `_handler`, a checkbox's `false`), which a form
    /// posts as the page gave them.
    hidden: Vec<(String, String)>,
}

/// The header that carries the anti-CSRF token in a session's headers.
pub const CSRF_HEADER: &str = "X-CSRF-Token";

/// Whether a field or cookie name is an anti-CSRF token's (`csrf`, `_csrf_token`,
/// `csrfmiddlewaretoken`, `XSRF-TOKEN`, `authenticity_token`, `_token`, ASP.NET's
/// `__RequestVerificationToken`).
pub fn is_csrf_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("csrf") || lower.contains("xsrf") || lower == "authenticity_token" || lower == "_token" || lower.contains("requestverificationtoken")
}

/// A cookie that guards against forged requests rather than carrying a session: an anti-CSRF
/// token's, or ASP.NET's antiforgery cookie.
fn is_csrf_cookie(name: &str) -> bool {
    is_csrf_name(name) || name.to_ascii_lowercase().starts_with(".aspnetcore.antiforgery")
}

/// The headers a framework reads its anti-CSRF token from, beside `CSRF_HEADER` (which Spring
/// Security and Rails read): Django's `X-CSRFToken`, ASP.NET's `RequestVerificationToken`,
/// Angular-style `X-XSRF-TOKEN`.
fn csrf_header_names(field: Option<&str>, cookies: &[String]) -> Vec<&'static str> {
    let mut names = vec![CSRF_HEADER];
    let field = field.unwrap_or_default().to_ascii_lowercase();
    let cookie = |wanted: &str| cookies.iter().any(|pair| pair.split('=').next().is_some_and(|name| name.eq_ignore_ascii_case(wanted)));
    if field == "csrfmiddlewaretoken" || cookie("csrftoken") {
        names.push("X-CSRFToken");
    }
    if field.contains("requestverificationtoken") {
        names.push("RequestVerificationToken");
    }
    if cookie("XSRF-TOKEN") {
        names.push("X-XSRF-TOKEN");
    }
    names
}

/// Whether a session header carries the anti-CSRF token.
fn is_csrf_header(name: &str) -> bool {
    [CSRF_HEADER, "X-CSRFToken", "RequestVerificationToken", "X-XSRF-TOKEN"].iter().any(|known| known.eq_ignore_ascii_case(name))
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

/// The `name=value` pairs of the cookies an answer sets, leaving out those it clears (an
/// empty value, `Max-Age=0`, an expiry in 1970: a sign-out of another scheme is no session).
fn live_cookies(response: &crate::driver::Response) -> Vec<String> {
    response
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, value)| {
            let mut parts = value.split(';');
            let pair = parts.next()?.trim();
            let (_, content) = pair.split_once('=')?;
            let attributes = parts.map(|part| part.trim().to_ascii_lowercase()).collect::<Vec<_>>();
            let cleared = content.trim_matches('"').is_empty()
                || attributes.iter().any(|attribute| attribute.replace(' ', "") == "max-age=0" || (attribute.starts_with("expires=") && attribute.contains("1970")));
            (!cleared).then(|| pair.to_string())
        })
        .collect()
}

/// `&amp;` and the other entities an attribute value is written with.
fn unescape_html(value: &str) -> String {
    value.replace("&#x2B;", "+").replace("&#43;", "+").replace("&#x2F;", "/").replace("&#x3D;", "=").replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&")
}

/// What a form page's answer hands out for CSRF protection.
pub fn csrf_of(response: &crate::driver::Response) -> Csrf {
    let mut csrf = Csrf { cookies: live_cookies(response), ..Csrf::default() };
    let lower = response.body.to_ascii_lowercase();
    // The hidden inputs of the form that asks for a password, when the page has one; another
    // form of the page (a `button_to` with `_method=delete`) posts elsewhere.
    let forms: Vec<(usize, usize)> = lower
        .match_indices("<form")
        .map(|(start, _)| (start, lower[start..].find("</form").map_or(lower.len(), |end| start + end)))
        .collect();
    let password_form = forms.iter().find(|(start, end)| lower[*start..*end].contains("type=\"password\"") || lower[*start..*end].contains("type='password'")).copied();
    let mut from = 0;
    while let Some(at) = lower[from..].find("<input") {
        let start = from + at;
        let end = lower[start..].find('>').map_or(lower.len(), |end| start + end);
        let tag = &response.body[start..end];
        from = end;
        let (Some(name), Some(value)) = (attribute(tag, "name"), attribute(tag, "value")) else { continue };
        let value = unescape_html(&value);
        if csrf.token.is_none() && is_csrf_name(&name) && (8..=512).contains(&value.len()) {
            csrf.field = Some(name.clone());
            csrf.token = Some(value.clone());
        }
        let hidden = attribute(tag, "type").is_some_and(|kind| kind.eq_ignore_ascii_case("hidden"));
        let in_form = password_form.is_none_or(|(form_start, form_end)| (form_start..form_end).contains(&start));
        let method_override = name.eq_ignore_ascii_case("_method");
        if hidden && in_form && !method_override && csrf.hidden.len() < 16 && !csrf.hidden.iter().any(|(known, _)| *known == name) {
            csrf.hidden.push((name, value));
        }
    }
    if csrf.token.is_some() {
        return csrf;
    }
    // Rails's and Laravel's layouts: `<meta name="csrf-token" content="...">`, named for its
    // form field by `<meta name="csrf-param" content="authenticity_token">`.
    let meta = |wanted: &str| {
        lower.match_indices("<meta").find_map(|(start, _)| {
            let end = lower[start..].find('>').map_or(lower.len(), |end| start + end);
            let tag = &response.body[start..end];
            attribute(tag, "name").filter(|name| name.eq_ignore_ascii_case(wanted)).and_then(|_| attribute(tag, "content")).map(|value| unescape_html(&value))
        })
    };
    if let Some(token) = meta("csrf-token").filter(|token| (8..=512).contains(&token.len())) {
        csrf.field = Some(meta("csrf-param").unwrap_or_else(|| "authenticity_token".to_string()));
        csrf.token = Some(token);
        return csrf;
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
    // A framework that issues a new token at sign-in sets its cookie on the login's answer
    // (Django rotates `csrftoken`): that one, not the login page's, is valid from then on.
    let own: Vec<String> = session
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, value)| value.split("; ").map(str::to_string).collect::<Vec<_>>())
        .collect();
    let rotated = own.iter().find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (is_csrf_name(name) && value.len() >= 8).then(|| util::percent_decode(value))
    });
    let names = csrf_header_names(csrf.field.as_deref(), &csrf.cookies.iter().chain(own.iter()).cloned().collect::<Vec<_>>());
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
    if let Some(token) = rotated.or_else(|| csrf.token.clone()) {
        session.retain(|(key, _)| !is_csrf_header(key));
        for name in names {
            session.push((name.to_string(), token.clone()));
        }
    }
    session
}

/// `session` with the anti-CSRF token of `page` read with it: the token a framework issues to
/// the signed-in account (Spring Security and ASP.NET antiforgery refuse the anonymous one), and
/// the cookies the page set, which replace those of the same name.
fn refreshed(sandbox: &mut dyn Sandbox, page: &str, mut session: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut spec = RequestSpec::get(page.to_string());
    spec.headers = session.clone();
    let mut answer = sandbox.send(&spec);
    // A signed-in account is often sent on from the sign-in page (to its dashboard): once.
    if (300..400).contains(&answer.status) {
        if let Some(next) = answer.header("location").map(|location| location.split("://").nth(1).map_or(location.to_string(), |rest| rest.find('/').map_or("/".to_string(), |at| rest[at..].to_string()))) {
            if next.starts_with('/') {
                let mut again = RequestSpec::get(next);
                again.headers = session.clone();
                answer = sandbox.send(&again);
            }
        }
    }
    let fresh = csrf_of(&answer);
    let Some(token) = fresh.token.clone() else { return session };
    if !fresh.cookies.is_empty() {
        let names: Vec<&str> = fresh.cookies.iter().filter_map(|pair| pair.split('=').next()).collect();
        let mut jar: Vec<String> = session
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, value)| value.split("; ").map(str::to_string).collect::<Vec<_>>())
            .filter(|pair| !names.contains(&pair.split('=').next().unwrap_or_default()))
            .collect();
        jar.extend(fresh.cookies.iter().cloned());
        session.retain(|(key, _)| !key.eq_ignore_ascii_case("cookie"));
        session.push(("Cookie".to_string(), jar.join("; ")));
    }
    let mut names = csrf_header_names(fresh.field.as_deref(), &fresh.cookies);
    for (key, _) in session.iter().filter(|(key, _)| is_csrf_header(key)) {
        if let Some(known) = [CSRF_HEADER, "X-CSRFToken", "RequestVerificationToken", "X-XSRF-TOKEN"].into_iter().find(|known| known.eq_ignore_ascii_case(key)) {
            if !names.contains(&known) {
                names.push(known);
            }
        }
    }
    session.retain(|(key, _)| !is_csrf_header(key));
    for name in names {
        session.push((name.to_string(), token.clone()));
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
    for (name, value) in &step.fixed {
        object.insert(name.clone(), serde_json::Value::String(value.clone()));
    }
    if let (Some(field), Some(token)) = (&csrf.field, &csrf.token) {
        object.entry(field.clone()).or_insert_with(|| serde_json::Value::String(token.clone()));
    }
    // A form posts its hidden inputs as its page gave them (Django's `next`, a Blazor form's
    // `_handler`, the `false` of an unticked checkbox), after the fields the step fills.
    if !step.json {
        for (name, value) in &csrf.hidden {
            object.entry(name.clone()).or_insert_with(|| serde_json::Value::String(value.clone()));
        }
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
    headers.extend(step.headers.iter().cloned());
    RequestSpec { method: step.method.clone(), path: step.path.clone(), headers, body: Some(body) }
}

/// A bearer token in a JSON answer: the value of a key that names one, up to three levels deep.
pub fn token_in(value: &serde_json::Value, depth: usize) -> Option<String> {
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
    // A cookie is a session only beside one that is not an anti-CSRF token's: a page that
    // refused the login still renews the token's cookie (Django sets `csrftoken` again).
    let cookies = live_cookies(response);
    if cookies.iter().any(|pair| !is_csrf_cookie(pair.split('=').next().unwrap_or_default())) {
        headers.push(("Cookie".to_string(), cookies.join("; ")));
    }
    headers
}

/// Whether a login's redirect sends the client back to sign in: to the form it posted
/// (Spring Security's `/login?error`, Devise's `/users/sign_in`) or to a page of failure.
fn refused_redirect(path: &str, response: &crate::driver::Response) -> bool {
    let Some(location) = response.header("location") else { return false };
    let lower = location.to_ascii_lowercase();
    let target = lower.split_once("://").map_or(lower.as_str(), |(_, rest)| rest.find('/').map_or("/", |slash| &rest[slash..]));
    let target_path = target.split(['?', '#']).next().unwrap_or_default().trim_end_matches('/');
    let posted = path.to_ascii_lowercase();
    let posted = posted.split('?').next().unwrap_or_default().trim_end_matches('/');
    target_path == posted || ["error", "lockout", "failure", "denied"].iter().any(|word| target.contains(word))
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

/// The run's own user name and password (made once per run, never a constant), for a setting
/// the verifier must give the program's account (`spring.security.user.password=${ADMIN_PASSWORD}`).
pub fn run_identity() -> (String, String) {
    let account = run_account();
    (account.username, account.password)
}

/// Opens a session with `plan`: an account the web framework configures or the verifier
/// creates in the program's store first, then the program's own setup, seeded, default and
/// registered accounts. The session's headers, its privileges and the operator that opened it,
/// or why none was opened.
pub fn sign_in(sandbox: &mut dyn Sandbox, plan: &Plan) -> Result<Signed, String> {
    let mut answers: Vec<String> = Vec::new();
    if !plan.accounts.is_empty() {
        if let Some(mut signed) = known_accounts(sandbox, plan, &mut answers)? {
            signed.flow.framework = plan.framework.clone();
            signed.flow.session = session_names(&signed.headers);
            return Ok(signed);
        }
        // Nothing of the program's own to try beyond them: a login with an account of the
        // verifier's would only count a failure against a lockout.
        if plan.register.is_none() && plan.setup.is_none() && !plan.seeded && plan.defaults.is_empty() {
            return Err(format!("signing in through {} opened no session ({}{})", plan.describe(), answers.join(", "), limits(plan)));
        }
    }
    let (headers, privileges, mut flow) = sign_in_routes(sandbox, plan).map_err(|reason| {
        let earlier = if answers.is_empty() { String::new() } else { format!("; before it, {}", answers.join(", ")) };
        format!("{reason}{earlier}{}", limits(plan))
    })?;
    let headers = match &plan.token_page {
        Some(page) => refreshed(sandbox, page, headers),
        None => headers,
    };
    flow.operator = plan.operator().to_string();
    flow.framework = plan.framework.clone();
    flow.session = session_names(&headers);
    Ok(Signed { headers, privileges, operator: plan.operator().to_string(), admin: false, flow })
}

/// What the source says that limits the plan, for a reason.
fn limits(plan: &Plan) -> String {
    plan.notes.iter().map(|note| format!("; {note}")).collect()
}

/// The account a known account stands for, with its password: the run's own, the one the
/// configuration gives, or the one the program printed at start. Why not, when there is none.
fn resolve(sandbox: &mut dyn Sandbox, known: &Known) -> Result<Account, String> {
    let run = run_account();
    let password = match &known.password {
        Secret::Given(password) => password.clone(),
        Secret::Run => run.password.clone(),
        Secret::Logged(marker) => logged_value(&sandbox.logs(), marker).ok_or_else(|| format!("{}: the program printed no `{}` at start", known.operator, marker.trim()))?,
    };
    let (username, email) = match &known.username {
        Some(name) => (name.clone(), name.clone()),
        None if known.by_email => (run.email.clone(), run.email.clone()),
        None => (run.username.clone(), run.email.clone()),
    };
    Ok(Account { username, email, password })
}

/// The last value a program printed after `marker` on a line of its output (Spring Boot's
/// `Using generated security password: 7c1e…`): the word that follows it.
pub fn logged_value(logs: &str, marker: &str) -> Option<String> {
    logs.lines().rev().find_map(|line| {
        let (_, rest) = line.split_once(marker.trim_end())?;
        let value: String = rest.trim_start().chars().take_while(|c| !c.is_whitespace()).collect();
        (value.len() >= 6 && value.len() <= 128).then_some(value)
    })
}

/// Signs in with the accounts a framework configures or the verifier creates, each through the
/// plan's logins, then HTTP Basic, then the token route. `Ok(None)` when none opened a session.
fn known_accounts(sandbox: &mut dyn Sandbox, plan: &Plan, answers: &mut Vec<String>) -> Result<Option<Signed>, String> {
    for known in &plan.accounts {
        let account = match resolve(sandbox, known) {
            Ok(account) => account,
            Err(why) => {
                answers.push(why);
                continue;
            }
        };
        if let Some(provision) = &known.provision {
            match provision.run(sandbox, &account) {
                Ok(()) => answers.push(format!("{}: created in the program's store", known.operator)),
                Err(why) => {
                    answers.push(format!("{}: {why}", known.operator));
                    continue;
                }
            }
        }
        // The account's flow: a framework's own user is named (`user`); a password never is.
        let created_by = known.provision.as_ref().map(|_| FlowStep { method: "RUN".to_string(), path: "manage.py createsuperuser".to_string(), ..FlowStep::default() });
        let flow = |login: Option<FlowStep>, csrf: Option<String>| Flow {
            operator: known.operator.clone(),
            account: "known".to_string(),
            identity: known.username.clone(),
            login,
            created_by: created_by.clone(),
            by_email: known.by_email,
            csrf,
            ..Flow::default()
        };
        let signed = |headers: Vec<(String, String)>, flow: Flow| Signed { headers, privileges: Privilege::High, operator: known.operator.clone(), admin: known.admin, flow };
        let token_path = plan.token.as_ref().map(|token| token.path.as_str());
        let token_step = plan.token.as_ref().map(|token| FlowStep {
            method: "POST".to_string(),
            path: token.path.clone(),
            fields: vec!["username".to_string(), "password".to_string()],
            json: true,
        });
        for step in std::iter::once(&plan.login).chain(plan.also.iter()).filter(|step| Some(step.path.as_str()) != token_path) {
            let form = fetch_csrf(sandbox, step);
            for spec in login_requests(step, &account, false, &form, false) {
                match tried(sandbox, &spec) {
                    Tried::Session(session) => {
                        let mut headers = with_csrf(session, &form);
                        if let Some(page) = &plan.token_page {
                            headers = refreshed(sandbox, page, headers);
                        }
                        // An API token too, for the routes that read one rather than the session.
                        if let Some(header) = plan.token.as_ref().and_then(|token| token_header(sandbox, token, &account)) {
                            headers.retain(|(key, _)| !key.eq_ignore_ascii_case("authorization"));
                            headers.push(header);
                        }
                        return Ok(Some(signed(headers, flow(Some(FlowStep::of(step)), csrf_source(&form)))));
                    }
                    Tried::Limited => return Err(format!("signing in through {} opened no session: the login answered 429 ({})", plan.describe(), answers.join(", "))),
                    Tried::Refused(status, _) => answers.push(format!("{}: {} {} answered {status}", known.operator, step.method, step.path)),
                }
            }
        }
        if plan.basic {
            match basic_session(sandbox, &account) {
                Some(headers) => return Ok(Some(signed(headers, flow(None, None)))),
                None => answers.push(format!("{}: HTTP Basic was not accepted", known.operator)),
            }
        }
        if let Some(token) = &plan.token {
            match token_header(sandbox, token, &account) {
                Some(header) => return Ok(Some(signed(vec![header], flow(token_step.clone(), None)))),
                None => answers.push(format!("{}: POST {} handed out no token", known.operator, token.path)),
            }
        }
    }
    Ok(None)
}

/// The `Authorization` header with the API token `token`'s route hands `account`.
fn token_header(sandbox: &mut dyn Sandbox, token: &TokenStep, account: &Account) -> Option<(String, String)> {
    let body = serde_json::json!({ "username": account.username, "password": account.password }).to_string();
    let spec = RequestSpec {
        method: "POST".to_string(),
        path: token.path.clone(),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: Some(body),
    };
    let response = sandbox.send(&spec);
    if response.status / 100 != 2 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(&response.body).ok()?;
    let key = value.get(&token.key)?.as_str().filter(|key| key.len() >= 8 && !key.contains(char::is_whitespace))?;
    Some(("Authorization".to_string(), format!("{} {key}", token.scheme)))
}

/// HTTP Basic with `account`, when the program checks it: its credentials are not refused and
/// the same user with a password minted now is (401), so the header is what lets a request in.
fn basic_session(sandbox: &mut dyn Sandbox, account: &Account) -> Option<Vec<(String, String)>> {
    basic_at(sandbox, "/", &account.username, &account.password)
}

/// HTTP Basic with `username` and `password` at `path`, when the program checks them there: the
/// credentials are not refused and another password is.
pub fn basic_at(sandbox: &mut dyn Sandbox, path: &str, username: &str, password: &str) -> Option<Vec<(String, String)>> {
    let header = |password: &str| ("Authorization".to_string(), format!("Basic {}", util::base64_encode(format!("{username}:{password}").as_bytes())));
    let mut spec = RequestSpec::get(path);
    spec.headers = vec![header(password)];
    // Refused: a 401, or a redirect to the sign-in (the program takes no HTTP Basic there).
    let right = sandbox.send(&spec);
    if !right.answered() || crate::exploit::asks_to_sign_in(&right) {
        return None;
    }
    spec.headers = vec![header(&format!("Wq{}!x{}", util::hex(&util::random_bytes(6)), util::hex(&util::random_bytes(2))))];
    crate::exploit::asks_to_sign_in(&sandbox.send(&spec)).then(|| vec![header(password)])
}

/// The sources that create a program's first accounts, by their names (`DefaultAdminUserPopulator.java`,
/// `seed.py`, `bootstrap.ts`), in any language, outside test code: what `source_credentials`
/// reads beside the Rust sources. At most `limit` files.
pub fn seed_sources(root: &std::path::Path, limit: usize) -> Vec<(String, String)> {
    const EXTENSIONS: &[&str] = &["java", "kt", "js", "ts", "mjs", "py", "rb", "php", "go", "cs"];
    const NAMES: &[&str] = &["admin", "default", "seed", "populat", "bootstrap", "initial", "superuser", "firstrun", "first_run"];
    let mut sources = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    let mut total = 0usize;
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if !name.starts_with('.') && !["node_modules", "target", "vendor", "build", "dist", "test", "tests", "__tests__"].contains(&name.as_str()) {
                    pending.push(path);
                }
                continue;
            }
            let wanted = name.rsplit_once('.').is_some_and(|(stem, extension)| EXTENSIONS.contains(&extension) && NAMES.iter().any(|word| stem.contains(word)));
            if !wanted || sources.len() >= limit || total > 4_000_000 {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(&path) {
                total += text.len();
                sources.push((path.strip_prefix(root).unwrap_or(&path).to_string_lossy().into_owned(), text));
            }
        }
    }
    sources
}

/// The accounts tried with HTTP Basic on a route that asks for it, in order, at most two
/// passwords per user name (a program may lock an account after a few failures): the seed
/// identity a plan installs the program with (`spectoradmin`, and `admin`, with the seed
/// password), those the program's source gives a default password, and those its README
/// documents as the default sign-in.
pub fn basic_accounts(source_defaults: &[(String, String)], root: &std::path::Path) -> Vec<(String, String)> {
    let mut accounts: Vec<(String, String)> =
        vec![(SEED_USERNAME.to_string(), SEED_PASSWORD.to_string()), ("admin".to_string(), SEED_PASSWORD.to_string())];
    let seeded = source_credentials(&seed_sources(root, 200));
    for pair in source_defaults.iter().cloned().chain(seeded).chain(documented_credentials(root)) {
        let tried = accounts.iter().filter(|(user, _)| *user == pair.0).count();
        if !accounts.contains(&pair) && tried < 2 {
            accounts.push(pair);
        }
    }
    accounts.truncate(8);
    accounts
}

/// The default sign-in a repository's README documents: a user name and a password written
/// together on a line about signing in (`admin` / `district`, `admin:Admin123`, "username
/// `admin`, password `Admin123`"). At most four pairs.
pub fn documented_credentials(root: &std::path::Path) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    let readmes = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().to_ascii_lowercase().starts_with("readme"))
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .map(|text| text.chars().take(200_000).collect::<String>());
    for text in readmes {
        for line in text.lines() {
            for pair in credentials_on(line) {
                if !found.contains(&pair) && found.len() < 4 {
                    found.push(pair);
                }
            }
        }
    }
    found
}

/// The user name and password a line about signing in gives, by the two shapes READMEs write
/// them in: `user / password` (or `user:password`) after a user name an administrator has, and
/// `username … X … password … Y`.
fn credentials_on(line: &str) -> Vec<(String, String)> {
    let lower = line.to_ascii_lowercase();
    if !["login", "log in", "sign in", "username", "user name", "credential", "password", "default"].iter().any(|word| lower.contains(word)) {
        return Vec::new();
    }
    let clean = |token: &str| -> Option<String> {
        let token = token.trim_matches(|c: char| matches!(c, '`' | '\'' | '"' | '*' | ',' | ';' | '.' | ')' | '(' | '[' | ']'));
        (token.len() >= 3 && token.len() <= 40 && !token.contains("://") && token.chars().all(|c| c.is_ascii_graphic())).then(|| token.to_string())
    };
    let mut pairs = Vec::new();
    // `admin` / `district`, admin:Admin123.
    for user in ["admin", "administrator", "superuser", "sysadmin", "root", "demo"] {
        let mut from = 0;
        while let Some(at) = lower[from..].find(user).map(|at| at + from) {
            from = at + user.len();
            let before_ok = at == 0 || !lower.as_bytes()[at - 1].is_ascii_alphanumeric();
            let rest = line[from..].trim_start_matches(['`', '\'', '"', '*']).trim_start();
            let Some(after) = rest.strip_prefix('/').or_else(|| rest.strip_prefix(':')) else { continue };
            let after = after.trim_start();
            if !before_ok || after.is_empty() {
                continue;
            }
            if let Some(password) = after.split_whitespace().next().and_then(clean) {
                pairs.push((line[at..at + user.len()].to_string(), password));
            }
        }
    }
    // username `admin` … password `Admin123`.
    let value_after = |word: &str| -> Option<String> {
        let at = lower.find(word)? + word.len();
        let rest = line[at..].trim_start_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | '*'));
        let rest = rest.strip_prefix("is ").unwrap_or(rest);
        rest.split_whitespace().next().and_then(clean)
    };
    if let (Some(user), Some(password)) = (value_after("username").or_else(|| value_after("user name")), value_after("password")) {
        if !pairs.iter().any(|(known, _)| *known == user) {
            pairs.push((user, password));
        }
    }
    pairs
}

impl Provision {
    /// The shell script that creates the superuser in the program's container: `manage.py`'s
    /// directory, the project's interpreter (its virtualenv first), `migrate`, then
    /// `createsuperuser --noinput` with the identity in its settings and the password read
    /// from standard input.
    fn script(&self, account: &Account) -> String {
        let mut settings = vec![
            format!("DJANGO_SUPERUSER_USERNAME={}", util::shell_quote(&account.username)),
            format!("DJANGO_SUPERUSER_EMAIL={}", util::shell_quote(&account.email)),
        ];
        for field in &self.required {
            let name = field.to_ascii_uppercase();
            if name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') && !["USERNAME", "EMAIL", "PASSWORD"].contains(&name.as_str()) {
                settings.push(format!("DJANGO_SUPERUSER_{name}={}", util::shell_quote(&crate::candidates::benign_field_value(field, "String").as_str().map(str::to_string).unwrap_or_else(|| "Spector".to_string()))));
            }
        }
        let dir = if self.dir.is_empty() { ".".to_string() } else { util::shell_quote(&self.dir) };
        format!(
            "cd {dir} || exit 3; PY=; for p in ./.venv/bin/python ./venv/bin/python ../.venv/bin/python /app/.venv/bin/python /app/venv/bin/python python3 python; do \
             if [ -x \"$p\" ] || command -v \"$p\" >/dev/null 2>&1; then PY=$p; break; fi; done; [ -n \"$PY\" ] || {{ echo 'no Python interpreter'; exit 4; }}; \
             IFS= read -r DJANGO_SUPERUSER_PASSWORD; export DJANGO_SUPERUSER_PASSWORD {settings}; \
             \"$PY\" manage.py migrate --noinput >/dev/null 2>&1; \"$PY\" manage.py createsuperuser --noinput 2>&1 | tail -n 3",
            settings = settings.join(" ")
        )
    }

    /// Creates the superuser in the running program's container. An account that exists
    /// already (a second sign-in on the same start) is no failure.
    fn run(&self, sandbox: &mut dyn Sandbox, account: &Account) -> Result<(), String> {
        let said = sandbox.run_in_app(&self.script(account), Some(&format!("{}\n", account.password)))?;
        let lower = said.to_ascii_lowercase();
        if lower.contains("superuser created") || lower.contains("already taken") || lower.contains("already exists") {
            Ok(())
        } else {
            Err(format!("`manage.py createsuperuser` did not create it: {}", util::clip(said.trim(), 300)))
        }
    }
}

/// The accounts of the program's own sign-in routes, after its first-run setup, in the order
/// they are tried unless an earlier run's session puts one first (`Plan::first`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The account the program seeded from the settings the verifier set (or its setup made).
    Seeded,
    /// The accounts the program's own source gives a default password.
    SourceDefaults,
    /// An account the verifier registers, signed in through the login and its other spellings.
    Registered,
    /// The published first-run defaults.
    FirstRunDefaults,
}

impl Phase {
    /// The account kind a flow names this phase with (`Flow::account`).
    fn kind(self) -> &'static str {
        match self {
            Phase::Seeded => "seeded",
            Phase::SourceDefaults => "source-default",
            Phase::Registered => "registered",
            Phase::FirstRunDefaults => "default",
        }
    }
}

/// A session the program's own routes opened: its headers, its privileges and how it was opened.
type Opening = (Vec<(String, String)>, Privilege, Flow);

/// What a phase of the sign-in came to.
enum Opened {
    Session(Box<Opening>),
    /// A login answered 429.
    Limited,
    Nothing,
}

/// The program's own sign-in routes: setup, seeded and default accounts, then an account the
/// verifier registers; the account an earlier run's session was opened with first.
fn sign_in_routes(sandbox: &mut dyn Sandbox, plan: &Plan) -> Result<Opening, String> {
    let account = run_account();
    // A program that protects its forms against CSRF hands the token out on the form's page.
    let csrf = fetch_csrf(sandbox, &plan.login);
    // What each step was answered, for the reason when no session opens.
    let mut answers: Vec<String> = Vec::new();
    let protection = if csrf.token.is_some() { "; the login page handed out an anti-CSRF token" } else { "" };
    let limited = |answers: &[String]| {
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
            // The login page's token, not its form's other fields.
            _ => Csrf { hidden: Vec::new(), ..csrf.clone() },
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
            let headers = with_csrf(session, &csrf);
            let flow = routes_flow("setup", None, Some(setup), Some(SEED_USERNAME), false, &form, &headers);
            return Ok((headers, Privilege::High, flow));
        }
    }
    // No account of the verifier's own can exist when the program has no registration and its
    // source gives a default account: a login with one only counts a failure.
    let none_of_ours = plan.register.is_none() && !set_up && !plan.defaults.is_empty();
    let runs = |phase: Phase| match phase {
        Phase::Seeded => plan.seeded || set_up,
        Phase::SourceDefaults => !plan.defaults.is_empty(),
        Phase::Registered => !none_of_ours,
        // A framework's own accounts have no first-run defaults to try.
        Phase::FirstRunDefaults => none_of_ours || plan.operator.is_empty(),
    };
    let mut order = vec![Phase::Seeded, Phase::SourceDefaults, Phase::Registered, Phase::FirstRunDefaults];
    if let Some(at) = plan.first.as_deref().and_then(|kind| order.iter().position(|phase| phase.kind() == kind)) {
        let phase = order.remove(at);
        order.insert(0, phase);
    }
    for phase in order.into_iter().filter(|phase| runs(*phase)) {
        let opened = match phase {
            Phase::Seeded => seeded_account(sandbox, plan, &csrf, set_up),
            Phase::SourceDefaults => source_defaults(sandbox, plan, &csrf),
            Phase::Registered => registered_account(sandbox, plan, &csrf, &account, &mut answers),
            Phase::FirstRunDefaults => first_run_defaults(sandbox, plan, &csrf),
        };
        match opened {
            Opened::Session(opening) => return Ok(*opening),
            Opened::Limited => return Err(limited(&answers)),
            Opened::Nothing => {}
        }
    }
    let protection = if none_of_ours || plan.operator.is_empty() { protection } else { "" };
    Err(format!("signing in through {} opened no session ({}{protection})", plan.describe(), answers.join(", ")))
}

/// The account the program seeded from the settings the verifier set comes first: the seeded
/// identity, then the fixed ones a program that reads only a password setting gives its first
/// account (`admin`, `admin@example.com`); the one an earlier run signed in with first.
fn seeded_account(sandbox: &mut dyn Sandbox, plan: &Plan, csrf: &Csrf, set_up: bool) -> Opened {
    let mut identities = vec![(SEED_USERNAME, SEED_EMAIL), ("admin", "admin@example.com"), ("administrator", "administrator@example.com"), ("root", "root@example.com")];
    if let Some(at) = plan.identity_first.as_deref().and_then(|first| identities.iter().position(|(username, _)| *username == first)) {
        let identity = identities.remove(at);
        identities.insert(0, identity);
    }
    let emails = if plan.email_first { [true, false] } else { [false, true] };
    for (username, email) in identities {
        let seed = Account { username: username.to_string(), email: email.to_string(), password: SEED_PASSWORD.to_string() };
        for use_email in emails {
            // The password alone (a program with one password and no accounts) only once.
            for spec in login_requests(&plan.login, &seed, use_email, csrf, username == SEED_USERNAME) {
                match tried(sandbox, &spec) {
                    Tried::Session(session) => {
                        let headers = with_csrf(session, csrf);
                        let (kind, created) = if set_up { ("setup", plan.setup.as_ref()) } else { ("seeded", None) };
                        let flow = routes_flow(kind, Some(&plan.login), created, Some(username), use_email, csrf, &headers);
                        return Opened::Session(Box::new((headers, Privilege::High, flow)));
                    }
                    Tried::Limited => return Opened::Limited,
                    Tried::Refused(..) => {}
                }
            }
        }
    }
    Opened::Nothing
}

/// The accounts the program's own source gives a default password (`admin` / `admin1234`):
/// what an operator who kept the defaults runs with. Before an account of the verifier's own,
/// whose failed login would count against a lockout.
fn source_defaults(sandbox: &mut dyn Sandbox, plan: &Plan, csrf: &Csrf) -> Opened {
    for (username, password) in plan.defaults.iter().take(MAX_SOURCE_DEFAULTS) {
        let account = Account { username: username.clone(), email: if username.contains('@') { username.clone() } else { format!("{username}@example.com") }, password: password.clone() };
        for spec in login_requests(&plan.login, &account, username.contains('@'), csrf, false) {
            match tried(sandbox, &spec) {
                Tried::Session(session) => {
                    let headers = with_csrf(session, csrf);
                    let flow = routes_flow("source-default", Some(&plan.login), None, Some(username), username.contains('@'), csrf, &headers);
                    return Opened::Session(Box::new((headers, Privilege::High, flow)));
                }
                Tried::Limited => return Opened::Limited,
                Tried::Refused(..) => {}
            }
        }
    }
    Opened::Nothing
}

/// An account the verifier registers (when the program has a registration route), signed in
/// through the login, then its other spellings, each with the token of its own page.
fn registered_account(sandbox: &mut dyn Sandbox, plan: &Plan, csrf: &Csrf, account: &Account, answers: &mut Vec<String>) -> Opened {
    let mut opened = Vec::new();
    if let Some(register) = &plan.register {
        // The registration form is often served on a page of its own (`/users/sign_up`), not on
        // the path it posts to: the login page's token, valid for the session, stands in.
        let mut form = fetch_csrf(sandbox, register);
        if form.token.is_none() && csrf.token.is_some() {
            form = Csrf { hidden: Vec::new(), ..csrf.clone() };
        }
        let response = sandbox.send(&request_with(register, account, false, &form));
        answers.push(format!("registration {} {} answered {}", register.method, register.path, response.status));
        // Some programs open the session at registration already.
        opened = session_of(&response);
        if let Some(needle) = plan.confirm.as_deref().filter(|_| opened.is_empty()) {
            answers.push(confirm_account(sandbox, &response, needle));
        }
    }
    let others: Vec<(&Step, Csrf)> = plan.also.iter().map(|step| (step, fetch_csrf(sandbox, step))).collect();
    let logins = std::iter::once((&plan.login, csrf.clone())).chain(others);
    let emails = if plan.email_first { [true, false] } else { [false, true] };
    for (step, form) in logins {
        for use_email in emails {
            // A login without a user-name field takes the e-mail address either way.
            if use_email && !step.fields.iter().any(|field| credential(&field.name) == Some("username")) {
                continue;
            }
            for spec in login_requests(step, account, use_email, &form, false) {
                match tried(sandbox, &spec) {
                    Tried::Session(session) => {
                        let headers = with_csrf(session, &form);
                        let flow = routes_flow("registered", Some(step), plan.register.as_ref(), None, use_email, &form, &headers);
                        return Opened::Session(Box::new((headers, Privilege::Low, flow)));
                    }
                    Tried::Limited => return Opened::Limited,
                    Tried::Refused(status, said) if !use_email && !answers.iter().any(|answer| answer.starts_with("login")) => {
                        // A login answered 2xx without a session says why in its body.
                        let why = if status / 100 == 2 && !said.is_empty() { format!(": {said}") } else { String::new() };
                        answers.push(format!("login answered {status}{why}"))
                    }
                    Tried::Refused(..) => {}
                }
            }
        }
    }
    if !opened.is_empty() {
        let headers = with_csrf(opened, csrf);
        let flow = routes_flow("registered", None, plan.register.as_ref(), None, false, csrf, &headers);
        return Opened::Session(Box::new((headers, Privilege::Low, flow)));
    }
    Opened::Nothing
}

/// A first account the program creates with a password of its own: the published first-run
/// defaults, as JSSpector tries them. Few, since a login that counts failures locks.
fn first_run_defaults(sandbox: &mut dyn Sandbox, plan: &Plan, csrf: &Csrf) -> Opened {
    for spec in default_attempts(plan, csrf) {
        match tried(sandbox, &spec) {
            Tried::Session(session) => {
                let headers = with_csrf(session, csrf);
                let flow = routes_flow("default", Some(&plan.login), None, Some("admin"), false, csrf, &headers);
                return Opened::Session(Box::new((headers, Privilege::High, flow)));
            }
            Tried::Limited => return Opened::Limited,
            Tried::Refused(..) => {}
        }
    }
    Opened::Nothing
}

/// The path and query of `location` (a redirect's target), against the path `from` it answered.
fn local_path(from: &str, location: &str) -> String {
    let location = location.trim();
    if let Some((_, rest)) = location.split_once("://") {
        return rest.find('/').map_or("/".to_string(), |slash| rest[slash..].to_string());
    }
    if location.starts_with('/') {
        return location.to_string();
    }
    let directory = from.split('?').next().unwrap_or_default().rsplit_once('/').map_or("", |(directory, _)| directory);
    format!("{directory}/{}", location.trim_start_matches("./"))
}

/// Follows the link that confirms a registered account, on the page the registration
/// redirected to: ASP.NET Core Identity's `RegisterConfirmation` shows it in development when no
/// e-mail sender is configured. What came of it, for the reason when no session opens.
fn confirm_account(sandbox: &mut dyn Sandbox, registered: &crate::driver::Response, needle: &str) -> String {
    let Some(location) = registered.header("location") else { return "the registration redirected to no confirmation page".to_string() };
    let page_path = local_path("/", location);
    let page = sandbox.send(&RequestSpec::get(page_path.clone()));
    match confirmation_link(&page.body, needle) {
        Some(link) => {
            let confirmed = sandbox.send(&RequestSpec::get(local_path(&page_path, &link)));
            format!("the account confirmation link answered {}", confirmed.status)
        }
        None => format!("the confirmation page answered {} with no link to confirm the account", page.status),
    }
}

/// The first link of `html` whose target contains `needle` (`ConfirmEmail`), unescaped.
fn confirmation_link(html: &str, needle: &str) -> Option<String> {
    let lower_needle = needle.to_ascii_lowercase();
    html.split("href=").skip(1).find_map(|rest| {
        let quote = rest.chars().next().filter(|quote| *quote == '"' || *quote == '\'')?;
        let target = unescape_html(rest[1..].split(quote).next()?);
        target.to_ascii_lowercase().contains(&lower_needle).then_some(target)
    })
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
    if response.status / 100 == 2 || (is_redirect(response.status) && !refused_redirect(&spec.path, &response)) {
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
            // String password = "district"; / password = "district" / username = "admin"
            if let Some((left, right)) = trimmed.split_once('=') {
                let name: String = left.trim_end().chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<Vec<_>>().into_iter().rev().collect();
                let value = right.trim_start();
                if !right.starts_with('=') && !left.ends_with(['!', '<', '>', '=']) && value.starts_with(['"', '\'']) {
                    let value = literal(&value.replace('\'', "\""));
                    if password_name(&name) {
                        push(&mut passwords, value);
                    } else if user_name(&name) || name.eq_ignore_ascii_case("username") {
                        push(&mut usernames, value);
                    }
                }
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
    fn a_seeding_source_in_any_language_gives_its_default_account() {
        let root = crate::util::temp_dir("spector-seed-sources").unwrap();
        let dir = root.join("dhis-2/dhis-services/dhis-service-core/src/main/java/org/hisp/dhis/startup");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("DefaultAdminUserPopulator.java"),
            "public class DefaultAdminUserPopulator {\n  public void execute() {\n    String username = \"admin\";\n    String password = \"district\";\n    if (password == null) {}\n  }\n}\n",
        )
        .unwrap();
        std::fs::write(root.join("dhis-2/Unrelated.java"), "String password = \"not-a-seed\";\n").unwrap();
        let seeds = seed_sources(&root, 200);
        assert_eq!(seeds.len(), 1, "only the sources named for seeding");
        assert_eq!(source_credentials(&seeds), vec![("admin".to_string(), "district".to_string())]);
        assert!(basic_accounts(&[], &root).contains(&("admin".to_string(), "district".to_string())));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_readme_documents_the_default_sign_in() {
        assert_eq!(credentials_on("Log in with `admin` / `district` to explore the demo."), vec![("admin".to_string(), "district".to_string())]);
        assert_eq!(credentials_on("The default username is admin and password: Admin123"), vec![("admin".to_string(), "Admin123".to_string())]);
        assert_eq!(credentials_on("Default credentials: admin:changeme"), vec![("admin".to_string(), "changeme".to_string())]);
        assert!(credentials_on("See https://admin.example.com/docs for the admin/guide").is_empty(), "no line about signing in");
        assert!(credentials_on("Login at http://localhost:8080/admin/").is_empty(), "a path is no password");
        let root = crate::util::temp_dir("spector-readme-credentials").unwrap();
        std::fs::write(root.join("README.md"), "# App\n\nLog in with `admin` / `district`.\n").unwrap();
        let accounts = basic_accounts(&[("admin".to_string(), "Admin123".to_string())], &root);
        assert_eq!(accounts[0], (SEED_USERNAME.to_string(), SEED_PASSWORD.to_string()));
        assert_eq!(accounts[1], ("admin".to_string(), SEED_PASSWORD.to_string()));
        assert_eq!(accounts[2], ("admin".to_string(), "Admin123".to_string()));
        assert!(!accounts.contains(&("admin".to_string(), "district".to_string())), "two passwords at most per user name");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_layout_s_meta_tag_gives_the_anti_forgery_token() {
        let response = crate::driver::Response {
            status: 200,
            body: "<html><head><meta name=\"csrf-param\" content=\"authenticity_token\" /><meta name=\"csrf-token\" content=\"Zk9x2mQw7Lp4Rt8VbN1cYd3E\" /></head><body>Dashboard</body></html>".to_string(),
            ..crate::driver::Response::default()
        };
        let csrf = csrf_of(&response);
        assert_eq!((csrf.field.as_deref(), csrf.token.as_deref()), (Some("authenticity_token"), Some("Zk9x2mQw7Lp4Rt8VbN1cYd3E")));
    }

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
        let login = Step { method: "POST".into(), path: "/login".into(), json: false, fields: vec![field("csrf"), field("login"), field("password")], ..Step::default() };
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
        let login = Step { method: "POST".into(), path: "/api/login".into(), json: true, fields: vec![field("login"), field("password")], ..Step::default() };
        let attempts = default_attempts(&Plan { login, ..Plan::default() }, &Csrf::default());
        assert!(attempts.len() <= 12, "{}", attempts.len());
        let bodies: Vec<serde_json::Value> = attempts.iter().map(|spec| serde_json::from_str(spec.body.as_deref().unwrap()).unwrap()).collect();
        assert_eq!((bodies[0]["login"].as_str(), bodies[0]["password"].as_str()), (Some("admin"), Some("admin")));
        assert!(bodies.iter().any(|body| body["password"] == "123456" && body["login"] == "admin@example.com"));
        assert!(bodies.iter().any(|body| body["password"] == ""));
        // A `username` field takes no email: one request per password.
        let named = Step { method: "POST".into(), path: "/api/login".into(), json: true, fields: vec![field("username"), field("password")], ..Step::default() };
        assert_eq!(default_attempts(&Plan { login: named, ..Plan::default() }, &Csrf::default()).len(), DEFAULT_PASSWORDS.len());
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

    fn page(status: u16, cookies: &[&str], body: &str) -> crate::driver::Response {
        crate::driver::Response {
            status,
            headers: cookies.iter().map(|cookie| ("Set-Cookie".to_string(), cookie.to_string())).collect(),
            body: body.to_string(),
            error: None,
        }
    }

    fn redirect(location: &str, cookies: &[&str]) -> crate::driver::Response {
        let mut response = page(302, cookies, "");
        response.headers.push(("Location".to_string(), location.to_string()));
        response
    }

    fn form_fields(body: &str) -> Vec<(String, String)> {
        body.split('&').filter_map(|pair| pair.split_once('=')).map(|(name, value)| (util::percent_decode(name), util::percent_decode(value))).collect()
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }

    /// A program answered by a script, with what the sign-in sent and ran in its container.
    struct Scripted {
        answer: Box<dyn FnMut(&RequestSpec) -> crate::driver::Response>,
        logs: String,
        ran: Vec<(String, Option<String>)>,
        sent: Vec<RequestSpec>,
    }

    impl Scripted {
        fn new(logs: &str, answer: impl FnMut(&RequestSpec) -> crate::driver::Response + 'static) -> Scripted {
            Scripted { answer: Box::new(answer), logs: logs.to_string(), ran: Vec::new(), sent: Vec::new() }
        }
    }

    impl Sandbox for Scripted {
        fn plant_dir(&mut self, _name: &str) -> Result<String, String> {
            Err("not used by these tests".to_string())
        }
        fn list_dir(&mut self, _path: &str) -> Option<Vec<String>> {
            None
        }
        fn runtime(&self) -> &'static str {
            "scripted"
        }
        fn build(&mut self, _: &str) -> Result<(), crate::sandbox::StageError> {
            Ok(())
        }
        fn update_source(&mut self, _: &str, _: &str) -> Result<(), crate::sandbox::StageError> {
            Ok(())
        }
        fn start(&mut self, _: &str) -> Result<(), crate::sandbox::StageError> {
            Ok(())
        }
        fn set_env(&mut self, _: &str, _: &str) {}
        fn remove_env(&mut self, _: &str) {}
        fn set_args(&mut self, _: Vec<String>) {}
        fn set_workdir(&mut self, _: String) {}
        fn alive(&mut self) -> bool {
            true
        }
        fn send(&mut self, spec: &RequestSpec) -> crate::driver::Response {
            self.sent.push(spec.clone());
            (self.answer)(spec)
        }
        fn canary_dir(&self) -> String {
            "/spector-canary".to_string()
        }
        fn out_dir(&self) -> String {
            "/spector-out".to_string()
        }
        fn app_dir(&self) -> String {
            "/app".to_string()
        }
        fn plant(&mut self, _: &str, _: &str, _: bool) -> Result<String, String> {
            Err("scripted".to_string())
        }
        fn plant_in_app(&mut self, _: &str, _: &str) -> Result<(), String> {
            Err("scripted".to_string())
        }
        fn read_file(&mut self, _: &str) -> Option<String> {
            None
        }
        fn list_out(&mut self) -> Vec<String> {
            Vec::new()
        }
        fn find_in_app(&mut self, _: &str) -> Vec<String> {
            Vec::new()
        }
        fn run_in_app(&mut self, script: &str, input: Option<&str>) -> Result<String, String> {
            self.ran.push((script.to_string(), input.map(str::to_string)));
            Ok("Superuser created successfully.\n".to_string())
        }
        fn take_sink_hits(&mut self) -> Vec<String> {
            Vec::new()
        }
        fn marker_paths(&mut self) -> Vec<String> {
            Vec::new()
        }
        fn marker_base(&self, _: bool) -> Option<String> {
            None
        }
        fn logs(&mut self) -> String {
            self.logs.clone()
        }
        fn teardown(&mut self) {}
    }

    #[test]
    fn the_password_spring_boot_generates_is_read_from_its_start_log() {
        let logs = "2026-12-17T10:00:01.123Z  WARN 1 --- [main] .s.s.UserDetailsServiceAutoConfiguration : \n\nUsing generated security password: 3f1c2a9e-7b6d-4c1e-9a8f-0d2e4b6c8a1f\n\nThis generated password is for development use only. Your security configuration must be updated before running your application in production.\n";
        assert_eq!(logged_value(logs, crate::framework_signin::SPRING_GENERATED_PASSWORD).as_deref(), Some("3f1c2a9e-7b6d-4c1e-9a8f-0d2e4b6c8a1f"));
        // A restart in the same output: the last start's.
        let twice = format!("{logs}Using generated security password: 99999999-1111-2222-3333-444444444444\n");
        assert_eq!(logged_value(&twice, crate::framework_signin::SPRING_GENERATED_PASSWORD).as_deref(), Some("99999999-1111-2222-3333-444444444444"));
        assert_eq!(logged_value("Started App in 2.3 seconds", crate::framework_signin::SPRING_GENERATED_PASSWORD), None);
    }

    #[test]
    fn the_anti_forgery_tokens_of_django_spring_and_aspnet_pages_are_read() {
        // Django's admin login: the token in the form (masked) and its cookie (the secret).
        let django = page(
            200,
            &["csrftoken=Q7v2xS9kLm3Np8Rt4Wy6Za1Bc5De7Fg0; expires=Thu, 16 Dec 2027 10:00:00 GMT; Max-Age=31449600; Path=/; SameSite=Lax"],
            r#"<form action="/admin/login/?next=/admin/" method="post" id="login-form"><input type="hidden" name="csrfmiddlewaretoken" value="h3Jk9LmNpQrStUvWxYz0123456789abcdefGHIJKLMNOPqrstuvwxyzABCDEFGHIJ">
  <div class="form-row"><label for="id_username">Username:</label> <input type="text" name="username" autofocus autocapitalize="none" autocomplete="username" maxlength="150" required id="id_username"></div>
  <input type="hidden" name="next" value="/admin/"></form>"#,
        );
        let csrf = csrf_of(&django);
        assert_eq!(csrf.field.as_deref(), Some("csrfmiddlewaretoken"));
        assert_eq!(csrf.token.as_deref(), Some("h3Jk9LmNpQrStUvWxYz0123456789abcdefGHIJKLMNOPqrstuvwxyzABCDEFGHIJ"));
        assert!(csrf.hidden.contains(&("next".to_string(), "/admin/".to_string())));
        assert_eq!(csrf_header_names(csrf.field.as_deref(), &csrf.cookies), vec![CSRF_HEADER, "X-CSRFToken"]);
        // Spring Security's generated login page.
        let spring = page(200, &["JSESSIONID=8E1C4F; Path=/; HttpOnly"], r#"<form class="login-form" method="post" action="/login"><input type="text" id="username" name="username" placeholder="Username" required autofocus><input name="_csrf" type="hidden" value="Zx_9Kq2LmN8pR4sT6vW1yA3bC5dE7fG0hJ2kL4mN6pQ8rS0tU2vW4xY6zA8bC0dE" /></form>"#);
        assert_eq!(csrf_of(&spring).field.as_deref(), Some("_csrf"));
        assert_eq!(csrf_of(&spring).token.as_deref().map(str::len), Some(64));
        // ASP.NET Core Identity's login: the antiforgery field, the checkbox's hidden `false`,
        // and a cleared external-scheme cookie that is not handed back.
        let identity = page(
            200,
            &[".AspNetCore.Antiforgery.VyLW6ORzMgk=CfDJ8Cookie000; path=/; samesite=strict; httponly", "Identity.External=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/"],
            r#"<form id="account" method="post"><input class="form-control" autocomplete="username" aria-required="true" placeholder="name@example.com" type="email" data-val="true" id="Input_Email" name="Input.Email" value="" />
<input class="form-check-input" type="checkbox" data-val="true" id="Input_RememberMe" name="Input.RememberMe" value="true" />
<input name="__RequestVerificationToken" type="hidden" value="CfDJ8Request&#x2B;Token_0123456789" /><input name="Input.RememberMe" type="hidden" value="false" /></form>"#,
        );
        let csrf = csrf_of(&identity);
        assert_eq!(csrf.token.as_deref(), Some("CfDJ8Request+Token_0123456789"));
        assert_eq!(csrf.cookies, vec![".AspNetCore.Antiforgery.VyLW6ORzMgk=CfDJ8Cookie000".to_string()]);
        assert!(csrf.hidden.contains(&("Input.RememberMe".to_string(), "false".to_string())));
        assert_eq!(csrf_header_names(csrf.field.as_deref(), &csrf.cookies), vec![CSRF_HEADER, "RequestVerificationToken"]);
        // The antiforgery cookie alone is not a session.
        assert!(session_of(&page(200, &[".AspNetCore.Antiforgery.X=abc12345; path=/"], "")).is_empty());
        // Only the hidden inputs of the form that asks for the password are posted with it.
        let rails = page(
            200,
            &[],
            r#"<form class="button_to" method="post" action="/locale"><input type="hidden" name="_method" value="patch"><input type="hidden" name="locale" value="fr"><input type="hidden" name="authenticity_token" value="AbCdEf0123456789"></form>
<form action="/users/sign_in" method="post"><input type="hidden" name="authenticity_token" value="AbCdEf0123456789"><input type="email" name="user[email]"><input type="password" name="user[password]"><input name="user[remember_me]" type="hidden" value="0"></form>"#,
        );
        let csrf = csrf_of(&rails);
        assert_eq!(csrf.token.as_deref(), Some("AbCdEf0123456789"));
        assert_eq!(csrf.hidden, vec![("authenticity_token".to_string(), "AbCdEf0123456789".to_string()), ("user[remember_me]".to_string(), "0".to_string())]);
    }

    #[test]
    fn a_django_login_posts_its_form_as_the_admin_page_gave_it() {
        let django = page(200, &["csrftoken=Q7v2xS9kLm3Np8Rt4Wy6Za1Bc5De7Fg0; Path=/"], r#"<input type="hidden" name="csrfmiddlewaretoken" value="masked0123456789masked0123456789"><input type="hidden" name="next" value="/admin/">"#);
        let csrf = csrf_of(&django);
        let step = Step {
            method: "POST".into(),
            path: "/admin/login/".into(),
            fields: vec![Field { name: "username".into(), ty: "String".into(), optional: false }, Field { name: "password".into(), ty: "String".into(), optional: false }],
            fixed: vec![("next".into(), "/admin/".into())],
            headers: vec![("Referer".into(), "/admin/login/".into())],
            ..Step::default()
        };
        let account = Account { username: "spector1a2b".into(), email: "spector1a2b@example.com".into(), password: "Tz!pw#9w".into() };
        let spec = request_with(&step, &account, false, &csrf);
        let fields = form_fields(spec.body.as_deref().unwrap());
        for expected in [("csrfmiddlewaretoken", "masked0123456789masked0123456789"), ("username", "spector1a2b"), ("password", "Tz!pw#9w"), ("next", "/admin/")] {
            assert!(fields.contains(&(expected.0.to_string(), expected.1.to_string())), "{expected:?} in {fields:?}");
        }
        assert_eq!(fields.len(), 4);
        assert_eq!(header(&spec.headers, "Cookie"), Some("csrftoken=Q7v2xS9kLm3Np8Rt4Wy6Za1Bc5De7Fg0"));
        assert_eq!(header(&spec.headers, "Referer"), Some("/admin/login/"));
        assert_eq!(header(&spec.headers, "Content-Type"), Some("application/x-www-form-urlencoded"));
        // A refused login renders the form again and renews the token's cookie: no session.
        assert!(session_of(&page(200, &["csrftoken=Q7v2xS9kLm3Np8Rt4Wy6Za1Bc5De7Fg0; Path=/"], "<form>")).is_empty());
        // A signed-in session carries the token Django rotated at login, in its own header.
        let opened = session_of(&redirect("/admin/", &["csrftoken=Rotated0Rotated0Rotated0Rotated0; Path=/", "sessionid=k3y; HttpOnly; Path=/"]));
        let session = with_csrf(opened, &csrf);
        assert_eq!(header(&session, "X-CSRFToken"), Some("Rotated0Rotated0Rotated0Rotated0"));
        assert_eq!(header(&session, CSRF_HEADER), Some("Rotated0Rotated0Rotated0Rotated0"));
        assert_eq!(header(&session, "Cookie"), Some("csrftoken=Rotated0Rotated0Rotated0Rotated0; sessionid=k3y"));
    }

    #[test]
    fn a_login_sent_back_to_its_form_or_an_error_is_refused() {
        assert!(refused_redirect("/login", &redirect("/login?error", &[])));
        assert!(refused_redirect("/login", &redirect("http://127.0.0.1:8080/login?error", &[])));
        assert!(refused_redirect("/users/sign_in", &redirect("/users/sign_in", &["_app_session=x1; path=/"])));
        assert!(refused_redirect("/Identity/Account/Login", &redirect("./Lockout", &[])));
        assert!(!refused_redirect("/login", &redirect("http://127.0.0.1:8080/?continue", &[])));
        assert!(!refused_redirect("/admin/login/", &redirect("/admin/", &[])));
        assert!(!refused_redirect("/login", &page(302, &[], "")));
        // Cleared cookies are no session.
        assert!(session_of(&redirect("/", &["sid=; Max-Age=0; Path=/", "remember=deleted; expires=Thu, 01 Jan 1970 00:00:01 GMT"])).is_empty());
    }

    #[test]
    fn a_confirmation_link_is_found_and_followed_from_where_it_is() {
        let html = r#"<p>Please check your email to confirm your account.</p><p>This app does not currently have a real email sender registered. <a id="confirm-link" href="/Identity/Account/ConfirmEmail?userId=0b1c&amp;code=Q2ZESjhD&amp;returnUrl=%2F">Click here to confirm your account</a></p>"#;
        assert_eq!(confirmation_link(html, "ConfirmEmail").as_deref(), Some("/Identity/Account/ConfirmEmail?userId=0b1c&code=Q2ZESjhD&returnUrl=%2F"));
        assert_eq!(confirmation_link("<a href='/home'>home</a>", "ConfirmEmail"), None);
        assert_eq!(local_path("/", "http://localhost:8080/Identity/Account/RegisterConfirmation?email=a%40b"), "/Identity/Account/RegisterConfirmation?email=a%40b");
        assert_eq!(local_path("/Identity/Account/Register", "./RegisterConfirmation?email=x"), "/Identity/Account/RegisterConfirmation?email=x");
    }

    #[test]
    fn the_superuser_script_reads_its_password_from_standard_input() {
        let provision = Provision { dir: "backend".to_string(), required: vec!["team".to_string(), "bad;name".to_string()] };
        let account = Account { username: "spectorab12".into(), email: "spectorab12@example.com".into(), password: "TzSecretValue!Qa#9w".into() };
        let script = provision.script(&account);
        assert!(!script.contains("TzSecretValue"), "the password stays off the command line");
        assert!(script.starts_with("cd backend ||"), "{script}");
        for expected in ["DJANGO_SUPERUSER_USERNAME=spectorab12", "DJANGO_SUPERUSER_EMAIL=spectorab12@example.com", "DJANGO_SUPERUSER_TEAM=", "IFS= read -r DJANGO_SUPERUSER_PASSWORD", "manage.py migrate --noinput", "manage.py createsuperuser --noinput", "./.venv/bin/python"] {
            assert!(script.contains(expected), "{expected} in {script}");
        }
        assert!(!script.contains("BAD;NAME"));
        // The script runs as a shell would run it: the identity reaches createsuperuser.
        let root = crate::util::temp_dir("spector-provision").unwrap();
        std::fs::create_dir_all(root.join("backend")).unwrap();
        std::fs::write(root.join("backend/manage.py"), "").unwrap();
        let shim = root.join("backend/.venv/bin");
        std::fs::create_dir_all(&shim).unwrap();
        std::fs::write(shim.join("python"), "#!/bin/sh\n[ \"$2\" = createsuperuser ] && echo \"Superuser created successfully. $DJANGO_SUPERUSER_USERNAME ${#DJANGO_SUPERUSER_PASSWORD}\"\nexit 0\n").unwrap();
        let chmod = std::process::Command::new("chmod").arg("755").arg(shim.join("python")).status().unwrap();
        assert!(chmod.success());
        let mut child = std::process::Command::new("sh")
            .args(["-c", &script])
            .current_dir(&root)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child.stdin.take().unwrap().write_all(b"TzSecretValue!Qa#9w\n").unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "Superuser created successfully. spectorab12 19");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_django_superuser_signs_in_through_the_admin_and_gets_an_api_token() {
        let (username, password) = run_identity();
        let expected = (username.clone(), password.clone());
        let mut sandbox = Scripted::new("", move |spec| match (spec.method.as_str(), spec.path.as_str()) {
            ("GET", "/admin/login/") => page(200, &["csrftoken=Q7v2xS9kLm3Np8Rt4Wy6Za1Bc5De7Fg0; Path=/"], r#"<input type="hidden" name="csrfmiddlewaretoken" value="masked0123456789masked0123456789"><input type="hidden" name="next" value="/admin/">"#),
            ("POST", "/admin/login/") => {
                let fields = form_fields(spec.body.as_deref().unwrap_or_default());
                let has = |name: &str, value: &str| fields.contains(&(name.to_string(), value.to_string()));
                let cookie = header(&spec.headers, "Cookie").unwrap_or_default().contains("csrftoken=Q7v2");
                if cookie && has("csrfmiddlewaretoken", "masked0123456789masked0123456789") && has("username", &expected.0) && has("password", &expected.1) && has("next", "/admin/") {
                    redirect("/admin/", &["csrftoken=Rotated0Rotated0Rotated0Rotated0; Path=/", "sessionid=s3ss10n; HttpOnly; Path=/"])
                } else {
                    page(200, &["csrftoken=Q7v2xS9kLm3Np8Rt4Wy6Za1Bc5De7Fg0; Path=/"], "Please enter the correct username and password")
                }
            }
            ("POST", "/api/token-auth/") => page(200, &[], r#"{"token":"9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b"}"#),
            _ => page(404, &[], ""),
        });
        let superuser = Known { username: None, password: Secret::Run, by_email: false, operator: "django-superuser".into(), provision: Some(Provision { dir: String::new(), required: Vec::new() }), admin: true };
        let plan = Plan {
            login: Step {
                method: "POST".into(),
                path: "/admin/login/".into(),
                fields: vec![Field { name: "username".into(), ty: "String".into(), optional: false }, Field { name: "password".into(), ty: "String".into(), optional: false }],
                fixed: vec![("next".into(), "/admin/".into())],
                ..Step::default()
            },
            accounts: vec![superuser],
            token: Some(TokenStep { path: "/api/token-auth/".into(), key: "token".into(), scheme: "Token".into() }),
            ..Plan::default()
        };
        let signed = sign_in(&mut sandbox, &plan).expect("a session");
        assert_eq!((signed.operator.as_str(), signed.privileges), ("django-superuser", Privilege::High));
        assert_eq!(header(&signed.headers, "Authorization"), Some("Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b"));
        assert_eq!(header(&signed.headers, "X-CSRFToken"), Some("Rotated0Rotated0Rotated0Rotated0"));
        assert!(header(&signed.headers, "Cookie").unwrap().contains("sessionid=s3ss10n"));
        // The superuser was created first, its password given on standard input only.
        assert_eq!(sandbox.ran.len(), 1);
        assert!(!sandbox.ran[0].0.contains(&password));
        assert_eq!(sandbox.ran[0].1.as_deref(), Some(format!("{password}\n").as_str()));
        assert!(sandbox.ran[0].0.contains(&format!("DJANGO_SUPERUSER_USERNAME={username}")));
    }

    #[test]
    fn spring_boots_user_signs_in_with_the_password_it_logged_and_the_csrf_token_of_its_session() {
        let logs = "Using generated security password: 3f1c2a9e-7b6d-4c1e-9a8f-0d2e4b6c8a1f\n\nThis generated password is for development use only.";
        let form = |token: &str| format!(r#"<form method="post" action="/login"><input name="username"><input name="_csrf" type="hidden" value="{token}" /></form>"#);
        let mut sandbox = Scripted::new(logs, move |spec| {
            let cookie = header(&spec.headers, "Cookie").unwrap_or_default().to_string();
            match (spec.method.as_str(), spec.path.as_str()) {
                ("GET", "/login") if cookie.contains("JSESSIONID=authed") => page(200, &[], &form("tok-authed-0123456789")),
                ("GET", "/login") => page(200, &["JSESSIONID=anon; Path=/; HttpOnly"], &form("tok-anon-0123456789")),
                ("POST", "/login") => {
                    let fields = form_fields(spec.body.as_deref().unwrap_or_default());
                    let right = fields.contains(&("username".into(), "user".into()))
                        && fields.contains(&("password".into(), "3f1c2a9e-7b6d-4c1e-9a8f-0d2e4b6c8a1f".into()))
                        && fields.contains(&("_csrf".into(), "tok-anon-0123456789".into()))
                        && cookie.contains("JSESSIONID=anon");
                    if right { redirect("http://127.0.0.1:8080/?continue", &["JSESSIONID=authed; Path=/; HttpOnly"]) } else { redirect("/login?error", &[]) }
                }
                _ => page(404, &[], ""),
            }
        });
        let (plan, _) = {
            let root = crate::util::temp_dir("spector-spring-signin").unwrap();
            std::fs::write(root.join("pom.xml"), "<artifactId>spring-boot-starter-security</artifactId>").unwrap();
            let found = crate::framework_signin::plan(&root, crate::language::Language::Java, "", &[]).unwrap();
            let _ = std::fs::remove_dir_all(&root);
            found
        };
        let signed = sign_in(&mut sandbox, &plan).expect("a session");
        assert_eq!(signed.operator, "spring-default-user");
        assert_eq!(header(&signed.headers, "Cookie"), Some("JSESSIONID=authed"));
        assert_eq!(header(&signed.headers, CSRF_HEADER), Some("tok-authed-0123456789"), "the token issued to the signed-in session");
        // Without a form login, HTTP Basic: accepted for the user, refused for a wrong password.
        let mut basic = Scripted::new(logs, |spec| {
            let given = header(&spec.headers, "Authorization").unwrap_or_default().to_string();
            let right = format!("Basic {}", util::base64_encode(b"user:3f1c2a9e-7b6d-4c1e-9a8f-0d2e4b6c8a1f"));
            if spec.path == "/" && given == right {
                page(404, &[], "")
            } else {
                page(401, &[], "")
            }
        });
        let signed = sign_in(&mut basic, &plan).expect("HTTP Basic");
        assert_eq!(header(&signed.headers, "Authorization"), Some(format!("Basic {}", util::base64_encode(b"user:3f1c2a9e-7b6d-4c1e-9a8f-0d2e4b6c8a1f")).as_str()));
        // Nothing logged and nothing accepted: no session, and the reason names no password.
        let mut closed = Scripted::new("Started App", |_| page(401, &[], ""));
        let reason = sign_in(&mut closed, &plan).unwrap_err();
        assert!(reason.contains("spring-default-user") && !reason.contains("3f1c2a9e"), "{reason}");
    }

    #[test]
    fn an_identity_account_is_registered_confirmed_and_signed_in() {
        let (_, password) = run_identity();
        let mut confirmed = false;
        let mut sandbox = Scripted::new("", move |spec| {
            let cookie = header(&spec.headers, "Cookie").unwrap_or_default().to_string();
            let fields = form_fields(spec.body.as_deref().unwrap_or_default());
            let has = |name: &str, value: &str| fields.contains(&(name.to_string(), value.to_string()));
            let token = |value: &str| format!(r#"<form method="post"><input name="__RequestVerificationToken" type="hidden" value="{value}" /><input name="Input.RememberMe" type="hidden" value="false" /></form>"#);
            match (spec.method.as_str(), spec.path.split('?').next().unwrap_or_default()) {
                ("GET", "/Identity/Account/Login") => page(200, &[".AspNetCore.Antiforgery.Q=cookieA00; path=/", "Identity.External=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/"], &token("requestA0000")),
                ("GET", "/Identity/Account/Register") => page(200, &[".AspNetCore.Antiforgery.Q=cookieR00; path=/"], &token("requestR0000")),
                ("POST", "/Identity/Account/Register") => {
                    if cookie.contains("cookieR00") && has("__RequestVerificationToken", "requestR0000") && has("Input.Password", &password) && has("Input.ConfirmPassword", &password) {
                        redirect("/Identity/Account/RegisterConfirmation?email=x%40example.com&returnUrl=%2F", &[])
                    } else {
                        page(400, &[], "")
                    }
                }
                ("GET", "/Identity/Account/RegisterConfirmation") => page(200, &[], r#"<a id="confirm-link" href="/Identity/Account/ConfirmEmail?userId=u1&amp;code=c0de&amp;returnUrl=%2F">Click here</a>"#),
                ("GET", "/Identity/Account/ConfirmEmail") => {
                    confirmed = spec.path.contains("userId=u1&code=c0de");
                    page(200, &[], "Thank you for confirming your email.")
                }
                ("POST", "/Identity/Account/Login") => {
                    if confirmed && cookie.contains("cookieA00") && has("__RequestVerificationToken", "requestA0000") && has("Input.RememberMe", "false") && has("Input.Password", &password) {
                        redirect("/", &[".AspNetCore.Identity.Application=CfDJ8Session; path=/; httponly"])
                    } else {
                        page(200, &[], "Invalid login attempt.")
                    }
                }
                ("GET", "/Identity/Account/Manage") if cookie.contains("CfDJ8Session") => page(200, &[], &token("requestM0000")),
                _ => page(404, &[], ""),
            }
        });
        let field = |name: &str| Field { name: name.to_string(), ty: "String".to_string(), optional: false };
        let plan = Plan {
            register: Some(Step { method: "POST".into(), path: "/Identity/Account/Register".into(), fields: vec![field("Input.Email"), field("Input.Password"), field("Input.ConfirmPassword")], ..Step::default() }),
            login: Step { method: "POST".into(), path: "/Identity/Account/Login".into(), fields: vec![field("Input.Email"), field("Input.Password")], ..Step::default() },
            operator: "identity-register".into(),
            token_page: Some("/Identity/Account/Manage".into()),
            confirm: Some("ConfirmEmail".into()),
            ..Plan::default()
        };
        let signed = sign_in(&mut sandbox, &plan).expect("a session");
        assert_eq!((signed.operator.as_str(), signed.privileges), ("identity-register", Privilege::Low));
        assert!(header(&signed.headers, "Cookie").unwrap().contains(".AspNetCore.Identity.Application=CfDJ8Session"));
        assert_eq!(header(&signed.headers, "RequestVerificationToken"), Some("requestM0000"), "the antiforgery token of the signed-in user");
        assert_eq!(header(&signed.headers, CSRF_HEADER), Some("requestM0000"));
        // One login request: a login without a user-name field is not tried again by e-mail.
        assert_eq!(sandbox.sent.iter().filter(|spec| spec.method == "POST" && spec.path == "/Identity/Account/Login").count(), 1);
        assert_eq!(plan.operators(), vec!["identity-register".to_string()]);
        assert!(session_how("identity-register", Some("registered"), Some(&plan)).contains("ASP.NET Core Identity"));
    }

    /// A program whose login opens a session for the account registered as `name` only.
    fn registering(name: String) -> impl FnMut(&RequestSpec) -> crate::driver::Response {
        move |spec: &RequestSpec| {
            let body: serde_json::Value = serde_json::from_str(spec.body.as_deref().unwrap_or("null")).unwrap_or_default();
            match (spec.method.as_str(), spec.path.as_str()) {
                ("POST", "/api/register") => page(201, &[], "{}"),
                ("POST", "/api/login") if body["username"] == name.as_str() => page(200, &["sid=s3ss10n; HttpOnly"], r#"{"token": "eyJhbGciOiJIUzI1NiJ9.e30.c2ln"}"#),
                ("POST", "/api/login") => page(401, &[], "bad credentials"),
                _ => page(404, &[], ""),
            }
        }
    }

    #[test]
    fn the_account_an_earlier_run_signed_in_with_is_tried_first_and_its_flow_names_no_secret() {
        let field = |name: &str| Field { name: name.to_string(), ty: "String".to_string(), optional: false };
        let (username, password) = run_identity();
        let plan = || Plan {
            register: Some(Step { method: "POST".into(), path: "/api/register".into(), json: true, fields: vec![field("username"), field("password")], ..Step::default() }),
            login: Step { method: "POST".into(), path: "/api/login".into(), json: true, fields: vec![field("username"), field("password")], ..Step::default() },
            seeded: true,
            framework: "rust-routes".into(),
            ..Plan::default()
        };
        // Without the book: the seeded identities first, each a failed login, then the registration.
        let mut first = Scripted::new("", registering(username.clone()));
        let signed = sign_in(&mut first, &plan()).expect("a session");
        let posts: Vec<&str> = first.sent.iter().filter(|spec| spec.method == "POST").map(|spec| spec.path.as_str()).collect();
        assert!(posts.len() > 2 && posts[0] == "/api/login" && posts.contains(&"/api/register"), "{posts:?}");
        let flow = &signed.flow;
        assert_eq!((flow.framework.as_str(), flow.operator.as_str(), flow.account.as_str()), ("rust-routes", "sign-in", "registered"));
        assert_eq!(flow.login.as_ref().map(|step| (step.path.as_str(), step.fields.clone(), step.json)), Some(("/api/login", vec!["username".to_string(), "password".to_string()], true)));
        assert_eq!(flow.created_by.as_ref().map(|step| step.path.as_str()), Some("/api/register"));
        assert_eq!(flow.session, vec!["header:Authorization".to_string(), "cookie:sid".to_string()]);
        assert_eq!(flow.identity, None, "the run's own account is not named");
        let kept = serde_json::to_string(flow).unwrap();
        for secret in [password.as_str(), username.as_str(), "eyJhbGciOiJIUzI1NiJ9", "s3ss10n"] {
            assert!(!kept.contains(secret), "{secret} in {kept}");
        }
        // With it: the registration and the login that opened the session, and nothing before them.
        let mut elsewhere = plan();
        assert!(elsewhere.prefer(flow, false), "its login is this plan's");
        assert!(elsewhere.first.is_none(), "another program's account says nothing of the privileges this one's would have");
        let mut learned = plan();
        assert!(learned.prefer(flow, true));
        assert_eq!(learned.first.as_deref(), Some("registered"));
        let mut second = Scripted::new("", registering(username.clone()));
        let again = sign_in(&mut second, &learned).expect("a session");
        let posts: Vec<&str> = second.sent.iter().filter(|spec| spec.method == "POST").map(|spec| spec.path.as_str()).collect();
        assert_eq!(posts, vec!["/api/register", "/api/login"]);
        assert_eq!(&again.flow, flow);
        // When the program has changed, the rest of the plan still follows.
        let mut seeded_only = Scripted::new("", registering(SEED_USERNAME.to_string()));
        let fallback = sign_in(&mut seeded_only, &learned).expect("the seeded account after the registered one");
        assert_eq!((fallback.flow.account.as_str(), fallback.flow.identity.as_deref()), ("seeded", Some(SEED_USERNAME)));
    }

    #[test]
    fn a_learned_flow_puts_its_account_and_login_first_and_adds_nothing() {
        let known = |operator: &str| Known { username: None, password: Secret::Run, by_email: false, operator: operator.into(), provision: None, admin: false };
        let step = |path: &str| Step { method: "POST".into(), path: path.into(), ..Step::default() };
        let mut plan = Plan { login: step("/admin/login/"), also: vec![step("/accounts/login/")], accounts: vec![known("spring-default-user"), known("django-superuser")], ..Plan::default() };
        let flow = Flow {
            operator: "django-superuser".into(),
            account: "known".into(),
            login: Some(FlowStep { method: "POST".into(), path: "/accounts/login/".into(), ..FlowStep::default() }),
            by_email: true,
            ..Flow::default()
        };
        assert!(plan.prefer(&flow, false));
        assert_eq!((plan.login.path.as_str(), plan.also.len(), plan.also[0].path.as_str()), ("/accounts/login/", 1, "/admin/login/"));
        assert_eq!(plan.accounts.iter().map(|known| known.operator.as_str()).collect::<Vec<_>>(), vec!["django-superuser", "spring-default-user"]);
        assert!(plan.email_first && plan.first.is_none());
        // A flow that names nothing of the plan changes no order.
        let mut other = Plan { login: step("/login"), ..Plan::default() };
        assert!(!other.prefer(&Flow { operator: "identity-api".into(), account: "registered".into(), ..Flow::default() }, true));
        assert!(other.first.is_none(), "no registration to put first");
        let names = session_names(&[
            ("Cookie".into(), "sessionid=abc; csrftoken=xyz".into()),
            ("X-CSRFToken".into(), "xyz".into()),
            ("Authorization".into(), "Token 9944b0".into()),
        ]);
        assert_eq!(names, vec!["cookie:sessionid", "cookie:csrftoken", "header:X-CSRFToken", "header:Authorization"]);
    }
}

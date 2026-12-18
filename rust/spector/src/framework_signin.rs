//! Sign-in plans for web frameworks whose accounts and login the framework provides rather than
//! routes the program writes: Spring Security (the user Spring Boot configures), Django (a
//! superuser the verifier creates with the program's own `manage.py`, then the admin or login
//! view, and Django REST framework's token route) and ASP.NET Core Identity (registration and
//! login through `MapIdentityApi` or the Identity UI). Each stack is decided from the source:
//! its manifests, settings files and the calls that configure it, never from the repository's
//! name. A plan only opens a session; the attack behind it is decided by the oracles.

use std::path::{Path, PathBuf};

use crate::language::Language;
use crate::routes::Field;
use crate::signin::{Known, Plan, Provision, Secret, Step, TokenStep};

/// Directories that hold no part of the deployed program, or only what a build produced.
const SKIPPED: &[&str] = &[
    "node_modules", ".venv", "venv", "vendor", "target", "build", "dist", "bin", "obj", ".git", "test", "tests", "examples", "example",
    "samples", "sample", "docs", "testdata", "fixtures", "site-packages",
];

/// The sign-in plan the framework of `language` gives the program, and the settings the
/// program must be started with for it (a password setting its configuration names and gives
/// no default, set to the run's own password). `program_dir` is where the program starts,
/// relative to `root`: its framework configuration comes first. `env` is what the program is
/// started with.
pub fn plan(root: &Path, language: Language, program_dir: &str, env: &[(String, String)]) -> Option<(Plan, Vec<(String, String)>)> {
    match language {
        Language::Java => spring(root, program_dir, env),
        Language::Python => django(root, program_dir).map(|plan| (plan, Vec::new())),
        Language::CSharp => identity(root, program_dir).map(|plan| (plan, Vec::new())),
        _ => None,
    }
}

/// Files under `root`, at most `depth` directories deep, that `wanted` accepts, nearest first.
fn files(root: &Path, depth: usize, limit: usize, wanted: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    while let Some((directory, level)) = pending.pop() {
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if level < depth && !name.starts_with('.') && !SKIPPED.contains(&name.as_str()) {
                    pending.push((path, level + 1));
                }
            } else if found.len() < limit && path.is_file() && wanted(&path) {
                found.push(path);
            }
        }
    }
    found.sort_by_key(|path| (path.components().count(), path.clone()));
    found
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/")
}

/// How near a directory (relative to the root) is to the program's: the program's own first,
/// then one above or below it, then the rest.
fn nearness(directory: &str, program_dir: &str) -> u8 {
    if directory == program_dir {
        0
    } else if program_dir.starts_with(directory) || directory.starts_with(program_dir) {
        1
    } else {
        2
    }
}

fn field(name: &str) -> Field {
    Field { name: name.to_string(), ty: "String".to_string(), optional: false }
}

/// The first string literal on `text` (single or double quotes).
fn literal(text: &str) -> Option<String> {
    let start = text.find(['"', '\''])?;
    let quote = text[start..].chars().next()?;
    let rest = &text[start + 1..];
    Some(rest[..rest.find(quote)?].to_string())
}

/// The string literal right after `call` (`loginPage("/signin")`, Kotlin's `loginPage = "/signin"`).
fn literal_after(sources: &[(String, String)], calls: &[&str]) -> Option<String> {
    sources.iter().find_map(|(_, text)| {
        calls.iter().find_map(|call| {
            let at = text.find(call)?;
            let rest = text[at + call.len()..].trim_start();
            rest.starts_with('"').then(|| literal(rest)).flatten().filter(|value| !value.is_empty() && !value.contains(char::is_whitespace))
        })
    })
}

/// A path joined under a mount (`/ctx` + `/login`), always starting with `/`.
fn under(prefix: &str, path: &str) -> String {
    let joined = format!("{}/{}", prefix.trim_end_matches('/'), path.trim_start_matches('/'));
    if joined.starts_with('/') { joined } else { format!("/{joined}") }
}

// ---------------------------------------------------------------- Spring Security

/// Spring Boot's own text before the password it generates for its user when none is configured.
pub const SPRING_GENERATED_PASSWORD: &str = "Using generated security password:";

/// Whether a Maven or Gradle manifest builds a Spring Boot program with Spring Security.
fn uses_spring_security(manifest: &str) -> bool {
    manifest.contains("spring-boot-starter-security") || (manifest.contains("spring-security-") && manifest.contains("spring-boot"))
}

/// The settings of a Spring Boot `application.properties`, `key=value` (or `key: value`).
pub fn properties(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with('!'))
        .filter_map(|line| {
            let at = line.find(['=', ':'])?;
            let key = line[..at].trim();
            (!key.is_empty() && !key.contains(char::is_whitespace)).then(|| (key.to_string(), line[at + 1..].trim().to_string()))
        })
        .collect()
}

/// The scalar settings of a Spring Boot `application.yml`, flattened to dotted keys
/// (`spring:` / `  security:` / `    user:` / `      name: admin` is `spring.security.user.name`).
pub fn yaml_settings(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut stack: Vec<(usize, String)> = Vec::new();
    for raw in text.lines() {
        if raw.trim() == "---" {
            stack.clear();
            continue;
        }
        let content = raw.trim_start();
        if content.is_empty() || content.starts_with('#') || content.starts_with('-') {
            continue;
        }
        let indent = raw.len() - content.len();
        let Some((key, value)) = content.split_once(':') else { continue };
        let key = key.trim().trim_matches(['"', '\'']);
        if key.is_empty() || key.contains(char::is_whitespace) {
            continue;
        }
        while stack.last().is_some_and(|(level, _)| *level >= indent) {
            stack.pop();
        }
        // A value up to a comment, without its quotes.
        let value = value.trim();
        let value = if value.starts_with(['"', '\'']) { literal(value).unwrap_or_default() } else { value.split(" #").next().unwrap_or_default().trim().to_string() };
        let path: Vec<&str> = stack.iter().map(|(_, key)| key.as_str()).chain(std::iter::once(key)).collect();
        if value.is_empty() {
            stack.push((indent, key.to_string()));
        } else {
            found.push((path.join("."), value));
        }
    }
    found
}

/// The value of `${NAME:default}` and `${NAME}` in a setting: the program's environment, the
/// default, or (neither) the run's own value, which the program is then started with.
fn placeholder(value: &str, env: &[(String, String)], seeds: &mut Vec<(String, String)>, own: &str) -> String {
    let Some(inner) = value.trim().strip_prefix("${").and_then(|rest| rest.strip_suffix('}')) else { return value.to_string() };
    let (name, default) = match inner.split_once(':') {
        Some((name, default)) => (name.trim(), Some(default)),
        None => (inner.trim(), None),
    };
    if let Some((_, set)) = env.iter().chain(seeds.iter()).find(|(known, _)| known == name) {
        return set.clone();
    }
    match default {
        Some(default) if !default.contains("${") => default.to_string(),
        _ => {
            seeds.push((name.to_string(), own.to_string()));
            own.to_string()
        }
    }
}

/// Whether a role list names the program's administrator (`ADMIN`, `ROLE_ADMIN`, `Administrator`).
fn admin_role(roles: &str) -> bool {
    roles.split(',').map(|role| role.trim().trim_matches(['"', '\'', ' ']).to_ascii_uppercase()).any(|role| {
        let role = role.strip_prefix("ROLE_").unwrap_or(&role);
        ["ADMIN", "ADMINISTRATOR", "SUPERUSER", "SUPER_ADMIN"].contains(&role)
    })
}

/// The users a Spring Security configuration writes in its source (`User.withUsername("admin")
/// .password("{noop}secret")`, `.password(encoder.encode("secret"))`), as (username, password,
/// whether its `.roles(..)` or `.authorities(..)` make it an administrator); never one whose
/// password is stored as a hash.
pub fn spring_source_users(sources: &[(String, String)]) -> Vec<(String, String, bool)> {
    let mut users: Vec<(String, String, bool)> = Vec::new();
    for (path, text) in sources {
        let name = path.rsplit('/').next().unwrap_or_default();
        if path.contains("/test/") || name.ends_with("Test.java") || name.ends_with("Tests.java") || name.ends_with("Test.kt") {
            continue;
        }
        for call in ["withUsername(", ".username("] {
            for (at, _) in text.match_indices(call) {
                let rest = &text[at + call.len()..];
                let Some(username) = rest.trim_start().starts_with('"').then(|| literal(rest)).flatten() else { continue };
                // The rest of the builder, up to its statement's end.
                let window: String = rest.chars().take(400).collect();
                let window = window.split(';').next().unwrap_or_default();
                let Some(position) = window.find(".password(") else { continue };
                let argument = &window[position + ".password(".len()..];
                // A literal, or the literal an encoder is given (`encoder.encode("secret")`).
                let password = if argument.trim_start().starts_with('"') {
                    literal(argument)
                } else {
                    argument.find("encode(").filter(|at| *at < 80).and_then(|at| literal(&argument[at..]))
                };
                let Some(password) = password else { continue };
                let password = password.strip_prefix("{noop}").unwrap_or(&password).to_string();
                let hashed = password.starts_with('{') || password.starts_with("$2");
                let admin = [".roles(", ".authorities("].iter().any(|call| {
                    window.find(call).is_some_and(|at| window[at + call.len()..].split(')').next().is_some_and(admin_role))
                });
                if !hashed && !username.is_empty() && !password.is_empty() && !users.iter().any(|(known, _, _)| *known == username) {
                    users.push((username, password, admin));
                }
            }
        }
    }
    users.truncate(4);
    users
}

fn spring(root: &Path, program_dir: &str, env: &[(String, String)]) -> Option<(Plan, Vec<(String, String)>)> {
    let manifests = files(root, 4, 200, &|path| {
        path.file_name().is_some_and(|name| ["pom.xml", "build.gradle", "build.gradle.kts"].contains(&name.to_string_lossy().as_ref()))
    });
    let module = manifests
        .iter()
        .filter(|path| std::fs::read_to_string(path).is_ok_and(|text| uses_spring_security(&text)))
        .min_by_key(|path| (nearness(&relative(root, path.parent().unwrap_or(root)), program_dir), path.components().count()))?
        .parent()?
        .to_path_buf();
    let resources = module.join("src/main/resources");
    let mut settings = std::fs::read_to_string(resources.join("application.properties")).map(|text| properties(&text)).unwrap_or_default();
    for name in ["application.yml", "application.yaml"] {
        settings.extend(std::fs::read_to_string(resources.join(name)).map(|text| yaml_settings(&text)).unwrap_or_default());
    }
    // Spring Boot binds `SPRING_SECURITY_USER_NAME` from the environment over the file.
    let setting = |key: &str| {
        let variable = key.to_ascii_uppercase().replace(['.', '-'], "_");
        env.iter().find(|(name, _)| *name == variable).map(|(_, value)| value.clone()).or_else(|| settings.iter().rev().find(|(name, _)| name == key).map(|(_, value)| value.clone()))
    };
    let sources: Vec<(String, String)> = files(&module.join("src/main"), 12, 1500, &|path| path.extension().is_some_and(|extension| extension == "java" || extension == "kt"))
        .into_iter()
        .filter_map(|path| std::fs::read_to_string(&path).ok().map(|text| (relative(root, &path), text)))
        .collect();
    let (own_name, own_password) = crate::signin::run_identity();
    let mut seeds = Vec::new();
    let username = setting("spring.security.user.name").map(|value| placeholder(&value, env, &mut seeds, &own_name)).filter(|name| !name.is_empty()).unwrap_or_else(|| "user".to_string());
    let password = setting("spring.security.user.password").map(|value| placeholder(&value, env, &mut seeds, &own_password)).filter(|password| !password.is_empty());
    // The user Spring Boot configures has the roles its settings give it (none by default).
    let admin = setting("spring.security.user.roles").is_some_and(|roles| admin_role(&roles));
    let mut accounts = vec![match password {
        Some(password) => Known { username: Some(username), password: Secret::Given(password), by_email: false, operator: "spring-configured-user".to_string(), provision: None, admin },
        None => Known {
            username: Some(username),
            password: Secret::Logged(SPRING_GENERATED_PASSWORD.to_string()),
            by_email: false,
            operator: "spring-default-user".to_string(),
            provision: None,
            admin,
        },
    }];
    for (username, password, admin) in spring_source_users(&sources) {
        accounts.push(Known { username: Some(username), password: Secret::Given(password), by_email: false, operator: "spring-configured-user".to_string(), provision: None, admin });
    }
    // The form login as the source configures it, else Spring Security's defaults.
    let context = setting("server.servlet.context-path").filter(|path| path.starts_with('/')).unwrap_or_default();
    let page = literal_after(&sources, &["loginPage(", "loginPage = "]).filter(|path| path.starts_with('/'));
    let processing = literal_after(&sources, &["loginProcessingUrl(", "loginProcessingUrl = "]).filter(|path| path.starts_with('/'));
    let username_field = literal_after(&sources, &["usernameParameter(", "usernameParameter = "]).unwrap_or_else(|| "username".to_string());
    let password_field = literal_after(&sources, &["passwordParameter(", "passwordParameter = "]).unwrap_or_else(|| "password".to_string());
    let page_path = under(&context, page.as_deref().unwrap_or("/login"));
    let path = under(&context, processing.as_deref().or(page.as_deref()).unwrap_or("/login"));
    let login = Step {
        method: "POST".to_string(),
        page: (page_path != path).then(|| page_path.clone()),
        path,
        fields: vec![field(&username_field), field(&password_field)],
        ..Step::default()
    };
    let plan = Plan { login, accounts, basic: true, token_page: Some(page_path), framework: "spring".to_string(), ..Plan::default() };
    Some((plan, seeds))
}

// ---------------------------------------------------------------- Django

/// A Django URL pattern's literal as a path: `r'^admin/'` is `/admin/`.
fn url_path(pattern: &str) -> String {
    let trimmed = pattern.trim_start_matches('^').trim_end_matches('$');
    let path = under("", trimmed);
    if path.ends_with('/') { path } else { format!("{path}/") }
}

/// The mount of a URL configuration module (`api/urls.py` included as `path('api/',
/// include('api.urls'))`), through up to three includes; `""` for the root configuration.
fn mount_of(module: &str, sources: &[(String, String)], depth: usize) -> String {
    if depth == 0 {
        return String::new();
    }
    for (path, text) in sources {
        for line in text.lines() {
            let included = [format!("include('{module}')"), format!("include(\"{module}\")"), format!("include(('{module}'"), format!("include((\"{module}\"")];
            if included.iter().any(|call| line.replace(' ', "").contains(call.as_str())) {
                let prefix = literal(line).map(|pattern| url_path(&pattern)).unwrap_or_else(|| "/".to_string());
                let outer = module_name(path);
                return under(&mount_of(&outer, sources, depth - 1), &prefix);
            }
        }
    }
    String::new()
}

/// The dotted module name of a Python file relative to `manage.py`'s directory.
fn module_name(path: &str) -> String {
    path.trim_end_matches(".py").replace('/', ".")
}

/// Where a URL pattern on a line of `path` (relative to `manage.py`'s directory) is served:
/// its literal under its module's mount. A pattern named by a setting
/// (`path(settings.ADMIN_URL, admin.site.urls)`) is read from the settings.
fn route_of(path: &str, line: &str, sources: &[(String, String)], settings: &str) -> Option<String> {
    let pattern = literal(line).or_else(|| {
        let name = line.split("settings.").nth(1)?.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next()?;
        settings.lines().find(|setting| setting.trim_start().starts_with(&format!("{name} ")) || setting.trim_start().starts_with(&format!("{name}="))).and_then(literal)
    })?;
    let mount = mount_of(&module_name(path), sources, 3);
    Some(under(&mount, &url_path(&pattern)))
}

/// A Django setting's string value (`LOGIN_URL = "/accounts/login/"`).
fn django_setting(settings: &str, name: &str) -> Option<String> {
    settings.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix(name)?;
        let rest = rest.trim_start().strip_prefix('=')?;
        literal(rest)
    })
}

/// The names in a Python list assigned to `name` (`REQUIRED_FIELDS = ["first_name", "team"]`).
fn python_list(sources: &[(String, String)], name: &str) -> Vec<String> {
    for (_, text) in sources {
        let Some(at) = text.find(&format!("{name} =")).or_else(|| text.find(&format!("{name}="))) else { continue };
        let rest = &text[at..];
        let Some(open) = rest.find(['[', '(']) else { continue };
        let Some(close) = rest[open..].find([']', ')']) else { continue };
        return rest[open + 1..open + close]
            .split(',')
            .filter_map(literal)
            .filter(|item| !item.is_empty() && item.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
            .collect();
    }
    Vec::new()
}

fn django(root: &Path, program_dir: &str) -> Option<Plan> {
    let manage = files(root, 3, 40, &|path| path.file_name().is_some_and(|name| name == "manage.py"))
        .into_iter()
        .filter(|path| std::fs::read_to_string(path).is_ok_and(|text| text.contains("DJANGO_SETTINGS_MODULE")))
        .min_by_key(|path| (nearness(&relative(root, path.parent().unwrap_or(root)), program_dir), path.components().count()))?;
    let base = manage.parent()?.to_path_buf();
    let dir = relative(root, &base);
    let sources: Vec<(String, String)> = files(&base, 5, 1500, &|path| path.extension().is_some_and(|extension| extension == "py"))
        .into_iter()
        .filter_map(|path| std::fs::read_to_string(&path).ok().map(|text| (relative(&base, &path), text)))
        .collect();
    // The settings module `manage.py` names (`mysite.settings`, a module or a package).
    let manage_text = std::fs::read_to_string(&manage).ok()?;
    let module = manage_text.split("DJANGO_SETTINGS_MODULE").nth(1).and_then(|rest| rest.split_once(',')).and_then(|(_, rest)| literal(rest));
    let settings: String = sources
        .iter()
        .filter(|(path, _)| match &module {
            Some(module) => {
                let file = module.replace('.', "/");
                *path == format!("{file}.py") || path.starts_with(&format!("{file}/"))
            }
            None => path.ends_with("settings.py") || path.contains("settings/"),
        })
        .map(|(_, text)| text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    // No accounts without Django's authentication application.
    if !settings.contains("django.contrib.auth") {
        return None;
    }
    let urls: Vec<&(String, String)> = sources.iter().filter(|(_, text)| text.contains("urlpatterns")).collect();
    let routed = |needle: &str| {
        urls.iter().find_map(|(path, text)| {
            text.lines()
                .filter(|line| {
                    let line = line.trim_start();
                    line.contains(needle) && !line.starts_with('#') && !line.starts_with("from ") && !line.starts_with("import ")
                })
                .find_map(|line| route_of(path, line, &sources, &settings))
        })
    };
    let login_step = |path: String, next: Option<String>| Step {
        method: "POST".to_string(),
        headers: vec![("Referer".to_string(), path.clone())],
        fixed: next.map(|next| vec![("next".to_string(), next)]).unwrap_or_default(),
        path,
        fields: vec![field("username"), field("password")],
        ..Step::default()
    };
    // The admin's login (a superuser is staff), the project's own login view, Django's.
    let mut steps: Vec<Step> = Vec::new();
    if let Some(admin) = routed("admin.site.urls") {
        steps.push(login_step(format!("{admin}login/"), Some(admin)));
    }
    if let Some(login_url) = django_setting(&settings, "LOGIN_URL").filter(|url| url.starts_with('/')) {
        steps.push(login_step(login_url, None));
    }
    if let Some(accounts) = routed("django.contrib.auth.urls") {
        steps.push(login_step(format!("{accounts}login/"), None));
    }
    let mut seen = Vec::new();
    steps.retain(|step| {
        let new = !seen.contains(&step.path);
        seen.push(step.path.clone());
        new
    });
    // Django REST framework's token, where the project routes the view that hands it out.
    let token = if settings.contains("rest_framework.authtoken") {
        routed("obtain_auth_token").or_else(|| routed("ObtainAuthToken")).map(|path| TokenStep { path, key: "token".to_string(), scheme: "Token".to_string() })
    } else {
        None
    }
    .or_else(|| routed("TokenObtainPairView").map(|path| TokenStep { path, key: "access".to_string(), scheme: "Bearer".to_string() }));
    let login = if steps.is_empty() {
        let token = token.as_ref()?;
        Step { method: "POST".to_string(), path: token.path.clone(), json: true, fields: vec![field("username"), field("password")], ..Step::default() }
    } else {
        steps.remove(0)
    };
    let by_email = sources.iter().any(|(_, text)| {
        text.lines().any(|line| {
            let compact = line.replace(' ', "");
            compact.starts_with("USERNAME_FIELD=") && literal(&compact).is_some_and(|value| value == "email")
        })
    });
    let required: Vec<String> = python_list(&sources, "REQUIRED_FIELDS").into_iter().filter(|name| name != "email" && name != "username").collect();
    let superuser = Known {
        username: None,
        password: Secret::Run,
        by_email,
        operator: "django-superuser".to_string(),
        provision: Some(Provision { dir, required }),
        admin: true,
    };
    Some(Plan { login, also: steps, accounts: vec![superuser], token, framework: "django".to_string(), ..Plan::default() })
}

// ---------------------------------------------------------------- ASP.NET Core Identity

/// The mount of `MapIdentityApi` (`app.MapGroup("/account").MapIdentityApi<User>()`, or a group
/// held by a variable), `""` at the root.
fn identity_api_prefix(text: &str) -> Option<String> {
    let at = text.find(".MapIdentityApi<")?;
    let statement_start = text[..at].rfind([';', '{', '}']).map_or(0, |end| end + 1);
    let receiver = text[statement_start..at].trim();
    if let Some(group) = receiver.find("MapGroup(") {
        return Some(literal(&receiver[group..]).unwrap_or_default());
    }
    let variable: String = receiver.chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<Vec<_>>().into_iter().rev().collect();
    if !variable.is_empty() && variable != "app" {
        for line in text[..at].lines().rev() {
            let compact = line.replace(' ', "");
            if compact.contains(&format!("{variable}=")) && compact.contains("MapGroup(") {
                return Some(literal(&line[line.find("MapGroup(").unwrap_or(0)..]).unwrap_or_default());
            }
        }
    }
    Some(String::new())
}

/// The route of a Razor component (`@page "/Account/Login"`) in a file named `name`.
fn razor_page(sources: &[(String, String)], name: &str) -> Option<String> {
    sources.iter().filter(|(path, _)| path.rsplit('/').next() == Some(name)).find_map(|(_, text)| {
        text.lines().find_map(|line| line.trim_start().strip_prefix("@page").and_then(literal)).filter(|path| path.starts_with('/'))
    })
}

fn identity(root: &Path, program_dir: &str) -> Option<Plan> {
    let base = if program_dir.is_empty() || !root.join(program_dir).is_dir() { root.to_path_buf() } else { root.join(program_dir) };
    let mut sources: Vec<(String, String)> = files(&base, 8, 3000, &|path| path.extension().is_some_and(|extension| ["cs", "razor", "cshtml"].contains(&extension.to_string_lossy().as_ref())))
        .into_iter()
        .filter_map(|path| std::fs::read_to_string(&path).ok().map(|text| (relative(root, &path), text)))
        .collect();
    if sources.iter().all(|(_, text)| !text.contains("Identity<")) && base != root {
        sources = files(root, 8, 3000, &|path| path.extension().is_some_and(|extension| ["cs", "razor", "cshtml"].contains(&extension.to_string_lossy().as_ref())))
            .into_iter()
            .filter_map(|path| std::fs::read_to_string(&path).ok().map(|text| (relative(root, &path), text)))
            .collect();
    }
    let code: Vec<&(String, String)> = sources.iter().filter(|(path, _)| path.ends_with(".cs")).collect();
    // ASP.NET Core Identity registered in the program's services.
    let registered = ["AddIdentity<", "AddDefaultIdentity<", "AddIdentityCore<", "AddIdentityApiEndpoints<", "MapIdentityApi<"];
    if !code.iter().any(|(_, text)| registered.iter().any(|call| text.contains(call))) {
        return None;
    }
    let compact = |text: &str| text.split_whitespace().collect::<String>();
    // Development lets an unconfirmed account sign in unless the source requires confirmation.
    let confirmation = code.iter().any(|(_, text)| {
        let text = compact(text);
        text.contains("RequireConfirmedAccount=true") || text.contains("RequireConfirmedEmail=true")
    });
    let api = code.iter().find_map(|(_, text)| identity_api_prefix(text));
    let ui = code.iter().any(|(_, text)| text.contains("AddDefaultIdentity<") || text.contains(".AddDefaultUI()"))
        || sources.iter().any(|(path, _)| path.contains("Areas/Identity/Pages/Account/Login."));
    let razor_pages = code.iter().any(|(_, text)| text.contains("MapRazorPages(") || text.contains("UseMvcWithDefaultRoute") || text.contains("MapDefaultControllerRoute"));
    let input = |name: &str| field(&format!("Input.{name}"));
    let form = |path: &str, fields: Vec<Field>| Step { method: "POST".to_string(), path: path.to_string(), fields, ..Step::default() };
    if let Some(prefix) = api {
        let json = |path: String| Step { method: "POST".to_string(), path, json: true, fields: vec![field("email"), field("password")], ..Step::default() };
        let mut notes = Vec::new();
        if confirmation {
            notes.push("the program requires a confirmed account (RequireConfirmedAccount or RequireConfirmedEmail in its source), whose link goes out by e-mail".to_string());
        }
        return Some(Plan {
            register: Some(json(under(&prefix, "/register"))),
            login: json(under(&prefix, "/login")),
            // A session cookie where the program's routes read the cookie scheme only.
            also: vec![json(under(&prefix, "/login?useCookies=true"))],
            operator: "identity-api".to_string(),
            notes,
            framework: "aspnet-identity".to_string(),
            ..Plan::default()
        });
    }
    // The Identity UI, as the package serves it or as a project scaffolded it, or the account
    // pages of a Blazor project (`@page "/Account/Login"`).
    let (register, login, manage) = if ui && razor_pages {
        ("/Identity/Account/Register".to_string(), "/Identity/Account/Login".to_string(), "/Identity/Account/Manage".to_string())
    } else {
        let login = razor_page(&sources, "Login.razor")?;
        let register = razor_page(&sources, "Register.razor")?;
        let manage = razor_page(&sources, "Index.razor").filter(|path| path.to_ascii_lowercase().contains("manage")).unwrap_or_else(|| "/Account/Manage".to_string());
        (register, login, manage)
    };
    Some(Plan {
        register: Some(form(&register, vec![input("Email"), input("Password"), input("ConfirmPassword")])),
        login: form(&login, vec![input("Email"), input("Password")]),
        operator: "identity-register".to_string(),
        token_page: Some(manage),
        confirm: confirmation.then(|| "ConfirmEmail".to_string()),
        framework: "aspnet-identity".to_string(),
        ..Plan::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, path: &str, text: &str) {
        let full = root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }

    #[test]
    fn spring_settings_are_read_from_properties_and_yaml() {
        let read = properties("# comment\nserver.port=8080\nspring.security.user.name = admin\nspring.security.user.password: ${ADMIN_PASSWORD:changeme}\n! other\n");
        assert!(read.contains(&("spring.security.user.name".to_string(), "admin".to_string())));
        assert!(read.contains(&("spring.security.user.password".to_string(), "${ADMIN_PASSWORD:changeme}".to_string())));
        let yaml = "server:\n  port: 8080\nspring:\n  security:\n    user:\n      name: \"ops\"   \n      password: 's3cret' # the operator's\n  datasource:\n    url: jdbc:h2:mem:x\n---\nspring.security.user.roles: ADMIN\n";
        let settings = yaml_settings(yaml);
        assert!(settings.contains(&("spring.security.user.name".to_string(), "ops".to_string())), "{settings:?}");
        assert!(settings.contains(&("spring.security.user.password".to_string(), "s3cret".to_string())), "{settings:?}");
        assert!(settings.contains(&("spring.datasource.url".to_string(), "jdbc:h2:mem:x".to_string())), "{settings:?}");
        assert!(settings.contains(&("spring.security.user.roles".to_string(), "ADMIN".to_string())), "{settings:?}");
        // A placeholder: the environment, its default, or the run's own value seeded.
        let mut seeds = Vec::new();
        assert_eq!(placeholder("${ADMIN_PASSWORD:changeme}", &[], &mut seeds, "own"), "changeme");
        assert_eq!(placeholder("${ADMIN_PASSWORD:changeme}", &[("ADMIN_PASSWORD".into(), "set".into())], &mut seeds, "own"), "set");
        assert_eq!(placeholder("${APP_PASS}", &[], &mut seeds, "own"), "own");
        assert_eq!(seeds, vec![("APP_PASS".to_string(), "own".to_string())]);
        assert_eq!(placeholder("literal", &[], &mut seeds, "own"), "literal");
    }

    #[test]
    fn a_spring_security_program_signs_in_as_the_user_spring_boot_configures() {
        let root = crate::util::temp_dir("spector-spring").unwrap();
        write(&root, "pom.xml", "<project><parent><artifactId>spring-boot-starter-parent</artifactId></parent><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>");
        write(&root, "src/main/java/demo/App.java", "@SpringBootApplication public class App {}");
        let (plan, seeds) = super::plan(&root, Language::Java, "", &[]).expect("a Spring Security plan");
        assert!(seeds.is_empty());
        assert_eq!((plan.login.method.as_str(), plan.login.path.as_str(), plan.login.json), ("POST", "/login", false));
        assert_eq!(plan.login.fields.iter().map(|field| field.name.as_str()).collect::<Vec<_>>(), vec!["username", "password"]);
        assert!(plan.basic);
        assert_eq!(plan.token_page.as_deref(), Some("/login"));
        assert_eq!(plan.accounts.len(), 1);
        assert_eq!(plan.accounts[0].username.as_deref(), Some("user"));
        assert_eq!(plan.accounts[0].password, Secret::Logged(SPRING_GENERATED_PASSWORD.to_string()));
        assert_eq!(plan.accounts[0].operator, "spring-default-user");
        // Users the configuration names, a form login of the program's own, a context path.
        write(&root, "src/main/resources/application.yml", "server:\n  servlet:\n    context-path: /app\nspring:\n  security:\n    user:\n      name: ops\n      password: ${OPS_PASSWORD}\n");
        write(
            &root,
            "src/main/java/demo/Security.java",
            "http.formLogin(form -> form.loginPage(\"/signin\").loginProcessingUrl(\"/auth\").usernameParameter(\"email\"));\nUserDetails admin = User.withUsername(\"boss\").password(\"{noop}hunter22\").roles(\"ADMIN\").build();\nUserDetails hashed = User.withUsername(\"h\").password(\"{bcrypt}$2a$10$abc\").build();",
        );
        let (plan, seeds) = super::plan(&root, Language::Java, "", &[]).expect("a Spring Security plan");
        assert_eq!(seeds.len(), 1, "the password setting the configuration names gets the run's value");
        assert_eq!(seeds[0].0, "OPS_PASSWORD");
        assert_eq!(plan.accounts[0].operator, "spring-configured-user");
        assert_eq!(plan.accounts[0].username.as_deref(), Some("ops"));
        assert_eq!(plan.accounts[0].password, Secret::Given(seeds[0].1.clone()));
        assert_eq!(plan.accounts[1].username.as_deref(), Some("boss"));
        assert_eq!(plan.accounts[1].password, Secret::Given("hunter22".to_string()));
        assert!(plan.accounts[1].admin && !plan.accounts[0].admin, "an administrator by the role its builder gives it");
        assert_eq!(plan.accounts.len(), 2, "a hashed password is not a usable one");
        assert_eq!((plan.login.path.as_str(), plan.login.page.as_deref()), ("/app/auth", Some("/app/signin")));
        assert_eq!(plan.login.fields[0].name, "email");
        // The environment overrides the file, as Spring Boot binds it.
        let env = vec![("SPRING_SECURITY_USER_NAME".to_string(), "fromenv".to_string()), ("OPS_PASSWORD".to_string(), "pw-from-env".to_string())];
        let (plan, seeds) = super::plan(&root, Language::Java, "", &env).unwrap();
        assert!(seeds.is_empty());
        assert_eq!(plan.accounts[0].username.as_deref(), Some("fromenv"));
        assert_eq!(plan.accounts[0].password, Secret::Given("pw-from-env".to_string()));
        // Not Spring Security, or not this language: no plan.
        assert!(super::plan(&root, Language::Python, "", &[]).is_none());
        write(&root, "pom.xml", "<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>");
        assert!(super::plan(&root, Language::Java, "", &[]).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_spring_password_from_the_source_is_kept_out_of_hashes() {
        let sources = vec![(
            "src/main/java/a/Config.java".to_string(),
            "return new InMemoryUserDetailsManager(User.builder().username(\"alice\").password(passwordEncoder().encode(\"wonder1and\")).roles(\"USER\").build());".to_string(),
        )];
        assert_eq!(spring_source_users(&sources), vec![("alice".to_string(), "wonder1and".to_string(), false)]);
        // An administrator's role makes the account one by construction; another role does not.
        let roles = vec![(
            "src/main/java/a/Config.java".to_string(),
            "UserDetails boss = User.withUsername(\"boss\").password(\"{noop}hunter22\").roles(\"USER\", \"ADMIN\").build();\nUserDetails ops = User.withUsername(\"ops\").password(\"{noop}hunter33\").authorities(\"ROLE_OPERATOR\").build();".to_string(),
        )];
        assert_eq!(
            spring_source_users(&roles),
            vec![("boss".to_string(), "hunter22".to_string(), true), ("ops".to_string(), "hunter33".to_string(), false)]
        );
        assert!(admin_role("ROLE_ADMIN") && admin_role("USER,ADMIN") && !admin_role("USER") && !admin_role("ADMINS_VIEWER"));
        let tests = vec![("src/test/java/a/ConfigTest.java".to_string(), "User.withUsername(\"t\").password(\"{noop}x\").build();".to_string())];
        assert!(spring_source_users(&tests).is_empty());
    }

    #[test]
    fn a_django_project_signs_in_as_a_superuser_through_its_admin() {
        let root = crate::util::temp_dir("spector-django").unwrap();
        write(&root, "backend/manage.py", "import os\nos.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"mysite.settings\")\n");
        write(&root, "backend/mysite/settings.py", "INSTALLED_APPS = [\n  'django.contrib.admin',\n  'django.contrib.auth',\n  'rest_framework',\n  'rest_framework.authtoken',\n]\nLOGIN_URL = '/accounts/login/'\nADMIN_URL = 'ops-admin/'\n");
        write(&root, "backend/mysite/urls.py", "from django.urls import path, include\nurlpatterns = [\n    path(settings.ADMIN_URL, admin.site.urls),\n    path('api/', include('api.urls')),\n    path('accounts/', include('django.contrib.auth.urls')),\n]\n");
        write(&root, "backend/api/urls.py", "from rest_framework.authtoken.views import obtain_auth_token\nurlpatterns = [\n    path('token-auth/', obtain_auth_token),\n]\n");
        write(&root, "backend/users/models.py", "class User(AbstractUser):\n    USERNAME_FIELD = 'email'\n    REQUIRED_FIELDS = ['username', 'team']\n");
        let (plan, seeds) = super::plan(&root, Language::Python, "backend", &[]).expect("a Django plan");
        assert!(seeds.is_empty());
        assert_eq!(plan.login.path, "/ops-admin/login/");
        assert_eq!(plan.login.fixed, vec![("next".to_string(), "/ops-admin/".to_string())]);
        assert_eq!(plan.login.headers, vec![("Referer".to_string(), "/ops-admin/login/".to_string())]);
        assert_eq!(plan.also.iter().map(|step| step.path.as_str()).collect::<Vec<_>>(), vec!["/accounts/login/"], "LOGIN_URL and auth.urls are one view");
        let token = plan.token.as_ref().expect("the token route");
        assert_eq!((token.path.as_str(), token.key.as_str(), token.scheme.as_str()), ("/api/token-auth/", "token", "Token"));
        let superuser = &plan.accounts[0];
        assert_eq!(superuser.operator, "django-superuser");
        assert!(superuser.by_email);
        assert_eq!(superuser.provision, Some(Provision { dir: "backend".to_string(), required: vec!["team".to_string()] }));
        assert_eq!(superuser.password, Secret::Run);
        assert!(superuser.admin, "a superuser has every permission: no role to promote it to");
        assert!(plan.describe().starts_with("manage.py createsuperuser, POST /ops-admin/login/"), "{}", plan.describe());
        // Without Django's authentication application there is no account to create.
        write(&root, "backend/mysite/settings.py", "INSTALLED_APPS = ['django.contrib.staticfiles']\n");
        assert!(super::plan(&root, Language::Python, "backend", &[]).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_identity_api_registers_and_signs_in_through_its_endpoints() {
        let root = crate::util::temp_dir("spector-identity-api").unwrap();
        write(&root, "Api/Api.csproj", "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>");
        write(
            &root,
            "Api/Program.cs",
            "builder.Services.AddIdentityApiEndpoints<IdentityUser>().AddEntityFrameworkStores<AppDb>();\nvar app = builder.Build();\nvar account = app.MapGroup(\"/account\");\naccount.MapIdentityApi<IdentityUser>();\napp.MapGet(\"/files\", (string name) => File.ReadAllText(name)).RequireAuthorization();\n",
        );
        let (plan, _) = super::plan(&root, Language::CSharp, "Api", &[]).expect("an Identity plan");
        assert_eq!(plan.operator, "identity-api");
        let register = plan.register.as_ref().unwrap();
        assert_eq!((register.path.as_str(), register.json), ("/account/register", true));
        assert_eq!(plan.login.path, "/account/login");
        assert_eq!(plan.also[0].path, "/account/login?useCookies=true");
        assert!(plan.notes.is_empty());
        assert_eq!(identity_api_prefix("app.MapGroup(\"/identity\").MapIdentityApi<User>();").as_deref(), Some("/identity"));
        assert_eq!(identity_api_prefix("app.MapIdentityApi<User>();").as_deref(), Some(""));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_identity_ui_registers_and_follows_the_confirmation_link_when_required() {
        let root = crate::util::temp_dir("spector-identity-ui").unwrap();
        write(&root, "Web/Web.csproj", "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><ItemGroup><PackageReference Include=\"Microsoft.AspNetCore.Identity.UI\" /></ItemGroup></Project>");
        write(&root, "Web/Program.cs", "builder.Services.AddDefaultIdentity<IdentityUser>(options => options.SignIn.RequireConfirmedAccount = true)\n    .AddEntityFrameworkStores<ApplicationDbContext>();\napp.MapRazorPages();\n");
        let (plan, _) = super::plan(&root, Language::CSharp, "Web", &[]).expect("an Identity UI plan");
        assert_eq!(plan.operator, "identity-register");
        assert_eq!(plan.register.as_ref().unwrap().path, "/Identity/Account/Register");
        assert_eq!(plan.login.path, "/Identity/Account/Login");
        assert_eq!(plan.login.fields.iter().map(|field| field.name.as_str()).collect::<Vec<_>>(), vec!["Input.Email", "Input.Password"]);
        assert_eq!(plan.confirm.as_deref(), Some("ConfirmEmail"));
        assert_eq!(plan.token_page.as_deref(), Some("/Identity/Account/Manage"));
        // Without the requirement, no link is followed.
        write(&root, "Web/Program.cs", "builder.Services.AddDefaultIdentity<IdentityUser>(o => o.SignIn.RequireConfirmedAccount = false);\napp.MapRazorPages();\n");
        assert_eq!(plan_of(&root).confirm, None);
        // A Blazor project's account pages.
        write(&root, "Web/Program.cs", "builder.Services.AddIdentityCore<ApplicationUser>().AddSignInManager();\napp.MapRazorComponents<App>();\n");
        write(&root, "Web/Components/Account/Pages/Login.razor", "@page \"/Account/Login\"\n<EditForm FormName=\"login\" />");
        write(&root, "Web/Components/Account/Pages/Register.razor", "@page \"/Account/Register\"\n");
        let blazor = plan_of(&root);
        assert_eq!((blazor.login.path.as_str(), blazor.register.as_ref().unwrap().path.as_str()), ("/Account/Login", "/Account/Register"));
        assert_eq!(blazor.token_page.as_deref(), Some("/Account/Manage"));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn plan_of(root: &Path) -> Plan {
        plan(root, Language::CSharp, "Web", &[]).expect("a plan").0
    }
}

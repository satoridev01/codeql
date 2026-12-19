//! Sign-in for a program in any language from the routes its framework declares, where
//! `conventions::route` finds any handler's route: a registration (`POST /register`, `/signup`,
//! `/api/auth/register`, `/users`) and a login (`POST /login`, `/signin`, `/api/auth/login`, an
//! OAuth2 password form at `/token`), each with the fields its handler reads from the body
//! (`req.body.username`, a Pydantic model's fields, `request.form['password']`, `@RequestParam`,
//! a form object's fields). The verifier registers a throwaway account of its own through the
//! one and signs in with it through the other, as any visitor could; the session is what the
//! login answers (its cookies, or a token of its JSON answer presented as `Authorization:
//! Bearer`). The run's password goes into those requests and nowhere else.

use std::path::Path;

use crate::language::Language;
use crate::routes::Field;
use crate::signin::{Plan, Step};

/// Directories that hold no part of the deployed program.
const SKIPPED: &[&str] = &[
    "node_modules", ".venv", "venv", "vendor", "target", "build", "dist", "bin", "obj", ".git", "test", "tests", "__tests__", "spec", "specs",
    "examples", "example", "docs", "site-packages", "migrations", "static", "public", "fixtures", "testdata",
];
const MAX_FILES: usize = 3000;
const MAX_FILE_BYTES: u64 = 512 * 1024;
/// The most declarations whose route is looked up (a lookup may read the program's other files).
const MAX_DECLARATIONS: usize = 24;
/// The most lines of a handler read for the fields it takes.
const HANDLER_LINES: usize = 60;

fn extensions(language: Language) -> &'static [&'static str] {
    match language {
        Language::Python => &["py"],
        Language::JavaScript => &["js", "mjs", "cjs", "ts", "mts"],
        Language::Java => &["java", "kt"],
        Language::Ruby => &["rb"],
        Language::CSharp => &["cs"],
        // Rust's routes are read by `signin::plan`; Go's have no convention.
        Language::Rust | Language::Go | Language::Cpp => &[],
    }
}

/// The program's source files with one of `extensions`, relative to `root`, nearest first.
fn sources(root: &Path, extensions: &[&str]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut pending = std::collections::VecDeque::from([(root.to_path_buf(), 0usize)]);
    while let Some((directory, depth)) = pending.pop_front() {
        let mut entries: Vec<_> = std::fs::read_dir(&directory).into_iter().flatten().flatten().collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() {
                if depth < 10 && !name.starts_with('.') && !SKIPPED.contains(&name.as_str()) {
                    pending.push_back((entry.path(), depth + 1));
                }
                continue;
            }
            let wanted = extensions.iter().any(|extension| name.rsplit_once('.').is_some_and(|(_, found)| found == *extension));
            let test = name.contains(".test.") || name.contains(".spec.") || name.starts_with("test_") || name.ends_with("Test.java") || name.ends_with("Tests.cs");
            if !wanted || test || name.ends_with(".min.js") || name.ends_with(".d.ts") || found.len() >= MAX_FILES {
                continue;
            }
            if entry.metadata().is_ok_and(|metadata| metadata.len() <= MAX_FILE_BYTES) {
                if let (Ok(text), Ok(relative)) = (std::fs::read_to_string(entry.path()), entry.path().strip_prefix(root)) {
                    found.push((relative.to_string_lossy().replace('\\', "/"), text));
                }
            }
        }
    }
    found
}

/// The quoted literals of a line, in order.
fn literals(line: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = line;
    while let Some(start) = rest.find(['"', '\'', '`']) {
        let quote = rest[start..].chars().next().unwrap_or('"');
        let after = &rest[start + 1..];
        let Some(end) = after.find(quote) else { break };
        found.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    found
}

/// What a route declaration's literal names: a login, a registration, or neither. A template
/// (`login.html`) or a page's name (`url_for('login')`) is no route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Login,
    Register,
}

fn kind_of(literal: &str) -> Option<Kind> {
    let shaped = !literal.is_empty()
        && literal.len() <= 80
        && literal.bytes().any(|byte| byte.is_ascii_alphabetic())
        && literal.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'-' | b'.'));
    let extension = literal.rsplit_once('.').map(|(_, extension)| extension.to_ascii_lowercase()).unwrap_or_default();
    let page = ["html", "htm", "ejs", "hbs", "jinja", "jinja2", "j2", "pug", "jade", "erb", "haml", "twig", "cshtml", "vue", "js", "css", "svg", "png", "py"].contains(&extension.as_str());
    if !shaped || page {
        return None;
    }
    let path = format!("/{}", literal.trim_start_matches('/'));
    if crate::signin::is_register(&path) {
        Some(Kind::Register)
    } else if crate::signin::is_login(&path) {
        Some(Kind::Login)
    } else {
        None
    }
}

/// Whether a line declares a route (a registration call, a decorator, an annotation, an
/// attribute, a URL pattern, a Sinatra or Rails verb), rather than only naming one.
/// The fields of the form a Rails controller's `new` view renders (`app/views/users/new.html.erb`):
/// `f.text_field :email` in `form_for @user` is `user[email]`.
fn rails_form_fields(root: &Path, controller: &str) -> Vec<String> {
    let Some(resource) = Path::new(controller).file_stem().and_then(|stem| stem.to_str()).and_then(|stem| stem.strip_suffix("_controller")) else { return Vec::new() };
    let Ok(view) = std::fs::read_to_string(root.join("app/views").join(resource).join("new.html.erb")) else { return Vec::new() };
    let after = |marker: &str| view.split(marker).nth(1).map(|rest| rest.trim_start_matches(['(', ' ', ':', '@']).chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<String>());
    let model = after("form_for")
        .or_else(|| after("form_with(model:"))
        .or_else(|| after("form_with model:"))
        .filter(|model| !model.is_empty())
        .unwrap_or_else(|| resource.trim_end_matches('s').to_string());
    let mut names: Vec<String> = Vec::new();
    for (at, _) in view.match_indices("f.") {
        let rest = &view[at + 2..];
        let helper: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if !(helper.ends_with("_field") || helper == "text_area" || helper == "select" || helper == "check_box") || helper == "hidden_field" {
            continue;
        }
        let argument = rest[helper.len()..].trim_start_matches(['(', ' ']);
        let Some(name) = argument.strip_prefix(':').map(|name| name.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<String>()) else { continue };
        let full = format!("{model}[{name}]");
        if !name.is_empty() && !names.contains(&full) {
            names.push(full);
        }
    }
    names
}

/// A declaration's text: its line and, when it opens a parenthesis it does not close there (a
/// black-formatted `@router.post(\n    "/register",`), the lines up to the one that closes it.
fn declaration(lines: &[&str], index: usize) -> String {
    let mut text = lines[index].to_string();
    let mut depth: i32 = lines[index].matches('(').count() as i32 - lines[index].matches(')').count() as i32;
    for line in lines.iter().skip(index + 1).take(8) {
        if depth <= 0 {
            break;
        }
        text.push(' ');
        text.push_str(line.trim());
        depth += line.matches('(').count() as i32 - line.matches(')').count() as i32;
    }
    text
}

fn declares(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [".post(", ".route(", ".all(", "mapping(", "@post", "[http", "[route(", "path(", "url(", ".map", "post '", "post \"", "post(", "match '", "match \""]
        .iter()
        .any(|word| lower.contains(word))
}

/// The preferred of several declarations: a login's own word before an authentication or a token
/// route, a registration's before a resource's collection (`/users`).
fn rank(kind: Kind, path: &str) -> u8 {
    let lower = path.to_ascii_lowercase();
    match kind {
        Kind::Login if ["login", "signin", "sign-in", "sign_in", "log-in"].iter().any(|word| lower.contains(word)) => 0,
        Kind::Login if lower.contains("authenticate") => 1,
        Kind::Login => 2,
        Kind::Register if ["register", "signup", "sign-up", "sign_up"].iter().any(|word| lower.contains(word)) => 0,
        Kind::Register => 1,
    }
}

/// Where a handler is defined: (file, 0-based line).
fn definition(sources: &[(String, String)], name: &str) -> Option<(String, usize)> {
    let patterns = [
        format!("def {name}("),
        format!("function {name}("),
        format!("{name} = function"),
        format!("{name} = async function"),
        format!("{name} = async ("),
        format!("{name} = ("),
        format!("{name}: function"),
        format!("{name}: async"),
        format!("exports.{name} ="),
        format!("async {name}("),
    ];
    sources.iter().find_map(|(file, text)| {
        text.lines().position(|line| patterns.iter().any(|pattern| line.contains(pattern.as_str()))).map(|index| (file.clone(), index))
    })
}

/// The handlers a declaration names after its path (`views.register`, `authHandler.userRegister`,
/// `register`): the last segment of each name outside the line's literals.
fn referenced(line: &str, literal: &str) -> Vec<String> {
    let after = line.split_once(literal).map_or("", |(_, after)| after);
    // The literals after the path are values (`name='register'`, a redirect's target), not names.
    let mut code = String::new();
    let mut quote: Option<char> = None;
    for character in after.chars().skip(1) {
        match quote {
            Some(open) if character == open => quote = None,
            Some(_) => {}
            None if matches!(character, '"' | '\'' | '`') => quote = Some(character),
            None => code.push(character),
        }
    }
    const NOT_HANDLERS: &[&str] = &[
        "name", "methods", "function", "async", "await", "req", "res", "next", "ctx", "request", "response", "to", "as", "via", "on", "authenticate",
        "passport", "true", "false", "null", "None", "True", "False", "new", "return", "status_code", "response_model", "url", "path", "include",
    ];
    let mut names: Vec<String> = Vec::new();
    for word in code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')) {
        let last = word.rsplit('.').next().unwrap_or_default();
        if last.len() > 2 && last.starts_with(|c: char| c.is_ascii_alphabetic()) && !NOT_HANDLERS.contains(&last) && !names.iter().any(|known| known == last) {
            names.push(last.to_string());
        }
    }
    names.truncate(3);
    names
}

/// The declaration of the function a handler's text holds (the first line, after decorators and
/// annotations, with a parameter list), up to the end of its parameters' line(s).
fn signature(handler: &str) -> String {
    let lines: Vec<&str> = handler.lines().collect();
    let Some(start) = lines.iter().position(|line| {
        let trimmed = line.trim_start();
        !trimmed.starts_with('@') && !trimmed.starts_with('[') && trimmed.contains('(')
    }) else {
        return String::new();
    };
    let mut text = String::new();
    for line in &lines[start..(start + 6).min(lines.len())] {
        text.push_str(line);
        text.push(' ');
        if line.contains('{') || line.trim_end().ends_with(':') || line.contains("=>") {
            break;
        }
    }
    text
}

/// The parameters of a signature, split at its top-level commas.
fn parameters(signature: &str) -> Vec<String> {
    let Some(open) = signature.find('(') else { return Vec::new() };
    let mut depth = 0i32;
    let mut current = String::new();
    let mut found = Vec::new();
    for character in signature[open + 1..].chars() {
        match character {
            '(' | '[' | '<' | '{' => depth += 1,
            ')' | ']' | '>' | '}' if depth == 0 => break,
            ')' | ']' | '>' | '}' => depth -= 1,
            ',' if depth == 0 => {
                found.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(character);
    }
    found.push(current);
    found.into_iter().map(|parameter| parameter.trim().to_string()).filter(|parameter| !parameter.is_empty()).collect()
}

/// The lines of a handler from `start`: up to the next declaration of a route, or the next
/// function or decorator at its indentation.
fn handler_window(lines: &[&str], start: usize) -> String {
    let indentation = |line: &str| line.len() - line.trim_start().len();
    let own = lines.get(start).map_or(0, |line| indentation(line));
    let mut window = Vec::new();
    // A decorator's own function: decorators and the first `def` after the declaration are its
    // (a black-formatted `@router.post(\n    "/register",\n)` then `async def register_user(`);
    // only after it does another decorator or `def` start the next handler.
    let is_def = |trimmed: &str| trimmed.starts_with("def ") || trimmed.starts_with("async def ");
    let mut own_def = lines.get(start).is_some_and(|line| is_def(line.trim_start()));
    for (offset, line) in lines.iter().enumerate().skip(start).take(HANDLER_LINES) {
        let trimmed = line.trim_start();
        if offset > start && !own_def && is_def(trimmed) && indentation(line) <= own {
            own_def = true;
            window.push(*line);
            continue;
        }
        if offset > start + 1 && indentation(line) <= own && !trimmed.is_empty() {
            let next = ((trimmed.starts_with('@') || is_def(trimmed)) && own_def) || trimmed.starts_with("[Http");
            let declared = declares(line) && literals(line).iter().any(|literal| literal.starts_with('/'));
            if next || declared {
                break;
            }
        }
        window.push(*line);
    }
    window.join("\n")
}

/// The route a declaration on `index` (0-based) of `file` stands for, by the framework's own
/// conventions: its method and path, and the text of its handler. The declaration's own line
/// (Express, Spring, ASP.NET, Sinatra), the function a decorator stands above (Flask, FastAPI),
/// or the view a URL pattern names (Django's `path('register/', views.register)`).
fn declared_route(root: &Path, sources: &[(String, String)], file: &str, lines: &[&str], index: usize, literal: &str) -> Option<(String, String, String)> {
    let wanted = literal.trim_matches('/').to_ascii_lowercase();
    let matches = |route: &str| {
        let route = route.trim_end_matches('/').to_ascii_lowercase();
        route == format!("/{wanted}") || route.ends_with(&format!("/{wanted}"))
    };
    let mut tries: Vec<(String, usize, String)> = vec![(file.to_string(), index, handler_window(lines, index))];
    if let Some(def) = (index + 1..(index + 9).min(lines.len())).find(|at| {
        let trimmed = lines[*at].trim_start();
        trimmed.starts_with("def ") || trimmed.starts_with("async def ")
    }) {
        tries.push((file.to_string(), def, handler_window(lines, def)));
    }
    for name in referenced(lines[index], literal) {
        if let Some((defined_in, at)) = definition(sources, &name) {
            let text = sources.iter().find(|(path, _)| *path == defined_in).map(|(_, text)| text.as_str()).unwrap_or_default();
            let their: Vec<&str> = text.lines().collect();
            tries.push((defined_in, at, handler_window(&their, at)));
        }
    }
    // The declaration's own line names the method a decorator's list gives (`methods=["GET",
    // "POST"]`), which the convention reads as its first.
    let posts = lines[index..(index + 3).min(lines.len())].iter().any(|line| line.contains("POST") || line.contains("Post") || line.to_ascii_lowercase().contains(".post("));
    let mut handler = String::new();
    let mut route: Option<(String, String)> = None;
    for (at_file, at, text) in &tries {
        if route.is_none() {
            if let Some((method, path)) = crate::conventions::route(root, at_file, at + 1).filter(|(_, path)| matches(path)) {
                route = Some((method, path));
            }
        }
        // The handler's text: the declaration's, then a function it names (another module's).
        handler.push_str(text);
        handler.push('\n');
    }
    let (method, path) = route?;
    let method = if method == "POST" || method == "ANY" || posts { "POST".to_string() } else { method };
    Some((method, path, handler))
}

/// A field of the given name, as the sign-in fills it (`String`, or the number or flag its
/// declared type says).
fn field(name: &str, ty: &str, optional: bool) -> Field {
    let lower = ty.to_ascii_lowercase();
    let ty = if ["int", "integer", "long", "short"].iter().any(|word| lower == *word || lower.starts_with(word)) {
        "i64"
    } else if lower.starts_with("bool") {
        "bool"
    } else if ["float", "double", "decimal"].iter().any(|word| lower.starts_with(word)) {
        "f64"
    } else {
        "String"
    };
    Field { name: name.to_string(), ty: ty.to_string(), optional }
}

fn identifier(text: &str) -> String {
    text.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect()
}

/// The names that follow `marker` in `text` (`req.body.` → `username`, `request.form['` →
/// `password`).
fn after_marker(text: &str, marker: &str, into: &mut Vec<String>) {
    for (at, _) in text.match_indices(marker) {
        let rest = text[at + marker.len()..].trim_start_matches(['\'', '"', ':']);
        let name = identifier(rest);
        if !name.is_empty() && !into.contains(&name) && !["get", "keys", "items", "values", "copy", "to_dict", "getlist"].contains(&name.as_str()) {
            into.push(name);
        }
    }
}

/// The fields of a class (a Pydantic model, a Java or C# form object), when `sources` define it:
/// (name, type, optional).
fn class_fields(sources: &[(String, String)], class: &str) -> Vec<(String, String, bool)> {
    class_fields_in(sources, class, None, 0)
}

/// The module a file imports `class` from (`from apis.auth.schemas import UserCreate`), as the
/// path it ends with (`apis/auth/schemas.py`).
fn imported_from(imports: &str, class: &str) -> Option<String> {
    imports.lines().find_map(|line| {
        let (module, names) = line.trim().strip_prefix("from ")?.split_once(" import ")?;
        names.split(',').any(|name| name.trim().split(" as ").next().unwrap_or_default().trim() == class).then(|| format!("{}.py", module.trim().replace('.', "/")))
    })
}

/// A class's fields, its bases' first (a Python `class UserCreate(UserBase)`, a Java `extends`),
/// from the module `preferred` names when two modules declare it (an API schema and a database
/// one), else from the first that does.
fn class_fields_in(sources: &[(String, String)], class: &str, preferred: Option<&str>, depth: usize) -> Vec<(String, String, bool)> {
    let indentation = |line: &str| line.len() - line.trim_start().len();
    let mut ordered: Vec<&(String, String)> = sources.iter().collect();
    if let Some(module) = preferred {
        ordered.sort_by_key(|(path, _)| !path.ends_with(module));
    }
    for (_, text) in ordered {
        let lines: Vec<&str> = text.lines().collect();
        let declares_class = |line: &str| {
            line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).collect::<Vec<_>>().windows(2).any(|pair| pair[0] == "class" && pair[1] == class)
        };
        let Some(start) = lines.iter().position(|line| declares_class(line)) else { continue };
        let own = indentation(lines[start]);
        // A Java or C# class ends at its closing brace; a Python one where its indentation does.
        let braced = !lines[start].trim_end().ends_with(':');
        let mut fields: Vec<(String, String, bool)> = Vec::new();
        for line in lines.iter().skip(start + 1).take(80) {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed == "{" || trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with('@') || trimmed.starts_with('[') {
                continue;
            }
            if indentation(line) <= own && (!braced || trimmed.starts_with('}')) {
                break;
            }
            if trimmed.starts_with("def ") || trimmed.starts_with("async def ") || trimmed.starts_with("class ") {
                // A model's fields come before its methods.
                break;
            }
            if braced {
                // Java `private String name;`, Kotlin `val name: String`, C# `public string Name { get; set; }`;
                // never a method (`String getName() {`).
                let declaration = trimmed.split(['=', ';', '{']).next().unwrap_or_default().trim();
                if declaration.contains('(') {
                    continue;
                }
                if let Some((name, ty)) = declaration.split_once(':').filter(|(name, _)| name.starts_with("val ") || name.starts_with("var ")) {
                    let name = identifier(name[4..].trim());
                    fields.push((name, ty.trim().trim_end_matches('?').to_string(), ty.trim().ends_with('?')));
                    continue;
                }
                let words: Vec<&str> = declaration.split_whitespace().filter(|word| !word.starts_with('@') && !["private", "public", "protected", "internal", "final", "required", "readonly", "transient"].contains(word)).collect();
                if let [ty, name] = words.as_slice() {
                    if (trimmed.ends_with(';') || trimmed.contains("get;")) && !words.contains(&"static") {
                        fields.push((identifier(name), ty.trim_end_matches('?').to_string(), ty.ends_with('?')));
                    }
                }
            } else if let Some((name, ty)) = trimmed.split_once(':').filter(|(name, _)| name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')) {
                // Python `name: str`, `first_name: str | None = None`, `x: Optional[int] = Field(..)`.
                if !name.starts_with('_') && name != "model_config" && name != "Config" {
                    let optional = ty.contains("Optional") || ty.contains("None") || ty.contains('=');
                    fields.push((name.to_string(), identifier(ty.trim().trim_start_matches("Optional[")), optional));
                }
            }
        }
        fields.retain(|(name, _, _)| !name.is_empty());
        // The bases' fields first, when they are the project's own classes.
        let declaration = lines[start];
        let bases: Vec<String> = if let Some(inside) = declaration.split_once('(').and_then(|(_, rest)| rest.rsplit_once(')')).map(|(inside, _)| inside) {
            inside.split(',').map(|base| identifier(base.trim())).collect()
        } else if let Some(rest) = declaration.split_once(" extends ").map(|(_, rest)| rest) {
            vec![identifier(rest.trim())]
        } else {
            Vec::new()
        };
        if depth < 3 {
            for base in bases.iter().filter(|base| base.starts_with(|c: char| c.is_ascii_uppercase()) && !["BaseModel", "Model", "Schema", "Generic", "Enum", "SQLModel", "Object"].contains(&base.as_str())) {
                let inherited = class_fields_in(sources, base, None, depth + 1);
                let own = std::mem::take(&mut fields);
                fields = inherited.into_iter().filter(|(name, _, _)| !own.iter().any(|(known, _, _)| known == name)).collect();
                fields.extend(own);
            }
        }
        if !fields.is_empty() {
            return fields;
        }
    }
    Vec::new()
}

/// The fields a handler reads from its body, and whether the body is JSON (`None` when nothing
/// in the handler says).
fn handler_fields(handler: &str, sources: &[(String, String)], language: Language, imports: &str) -> (Vec<Field>, Option<bool>) {
    let mut names: Vec<String> = Vec::new();
    let mut json: Option<bool> = None;
    let mut typed: Vec<Field> = Vec::new();
    match language {
        Language::JavaScript => {
            for marker in ["req.body.", "req.body['", "req.body[\"", "request.body.", "ctx.request.body."] {
                after_marker(handler, marker, &mut names);
            }
            // `const { username, password } = req.body`
            for collection in ["= req.body", "= request.body", "= ctx.request.body"] {
                for (at, _) in handler.match_indices(collection) {
                    let before = &handler[..at];
                    if let (Some(open), Some(close)) = (before.rfind('{'), before.rfind('}')) {
                        if open < close {
                            for part in before[open + 1..close].split(',') {
                                let name = identifier(part.trim());
                                if !name.is_empty() && !names.contains(&name) {
                                    names.push(name);
                                }
                            }
                        }
                    }
                }
            }
            // A login passport authenticates: the fields its local strategy names, else its own.
            if names.is_empty() && handler.contains("passport.authenticate(") {
                let option = |key: &str| {
                    sources.iter().find_map(|(_, text)| text.split(key).nth(1).and_then(|rest| literals(rest.lines().next().unwrap_or_default()).into_iter().next()))
                };
                names.push(option("usernameField").unwrap_or_else(|| "username".to_string()));
                names.push(option("passwordField").unwrap_or_else(|| "password".to_string()));
            }
        }
        Language::Python => {
            for marker in ["request.form['", "request.form[\"", "request.form.get('", "request.form.get(\"", "request.values.get('", "request.values.get(\"", "request.POST['", "request.POST[\"", "request.POST.get('", "request.POST.get(\""] {
                let before = names.len();
                after_marker(handler, marker, &mut names);
                if names.len() > before {
                    json = Some(false);
                }
            }
            for marker in ["request.json['", "request.json[\"", "request.json.get('", "request.json.get(\"", "request.get_json()['", "request.get_json().get('", "request.data['", "request.data.get('", "request.data[\"", "request.data.get(\""] {
                let before = names.len();
                after_marker(handler, marker, &mut names);
                if names.len() > before {
                    json = Some(true);
                }
            }
            // `data = request.get_json()` then `data['username']`.
            for line in handler.lines() {
                let Some((variable, value)) = line.split_once('=') else { continue };
                let variable = variable.trim();
                let value = value.trim();
                let is_json = ["request.get_json(", "request.json", "json.loads(request.body", "request.data"].iter().any(|source| value.starts_with(source));
                let is_form = ["request.form", "request.POST"].iter().any(|source| value.starts_with(source));
                if (is_json || is_form) && !variable.is_empty() && variable.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    let before = names.len();
                    for marker in [format!("{variable}['"), format!("{variable}[\""), format!("{variable}.get('"), format!("{variable}.get(\"")] {
                        after_marker(handler, &marker, &mut names);
                    }
                    if names.len() > before {
                        json = Some(is_json);
                    }
                }
            }
            // FastAPI: the signature's form fields, OAuth2's password form, or a model's fields.
            let signature = signature(handler);
            if signature.contains("OAuth2PasswordRequestForm") {
                for name in ["username", "password"] {
                    if !names.iter().any(|known| known == name) {
                        names.push(name.to_string());
                    }
                }
                json = Some(false);
            }
            for parameter in parameters(&signature) {
                let Some((name, annotation)) = parameter.split_once(':') else { continue };
                let name = identifier(name.trim());
                let annotation = annotation.trim();
                if annotation.contains("Form(") {
                    names.push(name);
                    json = Some(false);
                } else if !annotation.contains("OAuth2PasswordRequestForm") {
                    let class = identifier(annotation.trim_start_matches("Annotated["));
                    if class.starts_with(|c: char| c.is_ascii_uppercase()) && !["Request", "Session", "Response", "BackgroundTasks"].contains(&class.as_str()) {
                        let fields = class_fields_in(sources, &class, imported_from(imports, &class).as_deref(), 0);
                        if !fields.is_empty() {
                            typed.extend(fields.iter().map(|(name, ty, optional)| field(name, ty, *optional)));
                            json = Some(true);
                        }
                    }
                }
            }
        }
        Language::Java => {
            json = Some(handler.contains("@RequestBody"));
            // `@RequestParam("name")`, `@RequestParam String name`, or a form object's (or a
            // request body's) fields.
            const FRAMEWORK: &[&str] = &["String", "Model", "ModelMap", "BindingResult", "HttpServletRequest", "HttpServletResponse", "HttpSession", "Principal", "RedirectAttributes", "Authentication", "Locale", "Errors"];
            for parameter in parameters(&signature(handler)) {
                let named = ["@RequestParam(\"", "@RequestParam(value = \"", "@RequestParam(name = \"", "@RequestParam(value=\"", "@RequestParam(name=\""]
                    .iter()
                    .find_map(|marker| parameter.split_once(marker).map(|(_, rest)| identifier(rest)));
                let words: Vec<&str> = parameter.split_whitespace().filter(|word| !word.starts_with('@') && !word.starts_with('"') && !word.ends_with(')') && *word != "final").collect();
                if parameter.contains("@RequestParam") {
                    if let Some(name) = named.or_else(|| words.last().map(|word| identifier(word))).filter(|name| !name.is_empty()) {
                        names.push(name);
                    }
                } else if let [.., class, _] = words.as_slice() {
                    let class = identifier(class);
                    if class.starts_with(|c: char| c.is_ascii_uppercase()) && !FRAMEWORK.contains(&class.as_str()) {
                        typed.extend(class_fields(sources, &class).iter().map(|(name, ty, optional)| field(name, ty, *optional)));
                    }
                }
            }
        }
        Language::CSharp => {
            json = Some(handler.contains("[FromBody]"));
            for parameter in parameters(&signature(handler)) {
                let words: Vec<&str> = parameter.split_whitespace().filter(|word| !word.starts_with('[')).collect();
                if let [class, name] = words.as_slice() {
                    let class = identifier(class);
                    if class.starts_with(|c: char| c.is_ascii_uppercase()) && class != "String" {
                        typed.extend(class_fields(sources, &class).iter().map(|(name, ty, optional)| field(name, ty, *optional)));
                    } else {
                        names.push(identifier(name));
                    }
                }
            }
        }
        Language::Ruby => {
            json = Some(false);
            // `params[:user][:email]` is the form field `user[email]`.
            for (at, _) in handler.match_indices("params[:") {
                let rest = &handler[at + 8..];
                let first = identifier(rest);
                let nested = rest[first.len()..].strip_prefix("][:").map(identifier);
                let name = match nested {
                    Some(inner) if !inner.is_empty() => format!("{first}[{inner}]"),
                    _ => first,
                };
                if !name.is_empty() && !names.contains(&name) {
                    names.push(name);
                }
            }
            for (at, _) in handler.match_indices("params.require(:") {
                let rest = &handler[at + 16..];
                let scope = identifier(rest);
                if let Some(permitted) = rest.split(".permit(").nth(1).and_then(|rest| rest.split(')').next()) {
                    for name in permitted.split(',').map(|name| identifier(name.trim().trim_start_matches(':'))).filter(|name| !name.is_empty()) {
                        names.push(format!("{scope}[{name}]"));
                    }
                }
            }
        }
        Language::Rust | Language::Go | Language::Cpp => {}
    }
    let mut fields: Vec<Field> = names.iter().map(|name| field(name, "String", false)).collect();
    for typed in typed {
        if !fields.iter().any(|known| known.name == typed.name) {
            fields.push(typed);
        }
    }
    (fields, json)
}

/// Whether a JavaScript program parses form bodies rather than JSON ones, for a route under
/// `path` whose handler says neither: a program that only parses forms posts forms; one that
/// parses both posts forms except to its API.
fn javascript_forms(sources: &[(String, String)], path: &str) -> bool {
    let forms = sources.iter().any(|(_, text)| text.contains("urlencoded("));
    let json = sources.iter().any(|(_, text)| text.contains(".json()") && (text.contains("express.json") || text.contains("bodyParser.json") || text.contains("koaBody") || text.contains("fastify")));
    forms && (!json || !path.contains("/api"))
}

/// The registration and login a program of `language` declares, by its framework's conventions,
/// when it declares a login that reads a password (or whose handler parses its body itself).
pub fn plan(root: &Path, language: Language) -> Option<Plan> {
    let extensions = extensions(language);
    if extensions.is_empty() {
        return None;
    }
    let sources = sources(root, extensions);
    let mut found: Vec<(Kind, u8, Step)> = Vec::new();
    let mut looked = 0;
    let mut seen: Vec<String> = Vec::new();
    'files: for (file, text) in &sources {
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if !declares(line) {
                continue;
            }
            for literal in literals(&declaration(&lines, index)) {
                let Some(kind) = kind_of(&literal) else { continue };
                if looked >= MAX_DECLARATIONS {
                    break 'files;
                }
                looked += 1;
                let Some((method, path, handler)) = declared_route(root, &sources, file, &lines, index, &literal) else { continue };
                if method != "POST" || path.contains(['{', '<', '*']) || path.split('/').any(|segment| segment.starts_with(':')) || seen.contains(&path) {
                    continue;
                }
                seen.push(path.clone());
                let (mut fields, json) = handler_fields(&handler, &sources, language, text);
                let untyped = fields.is_empty();
                if untyped {
                    // A handler that parses its body itself: the fields sign-in bodies have.
                    fields = ["username", "email", "password"].iter().map(|name| field(name, "String", false)).collect();
                } else if !fields.iter().any(|field| crate::signin::credential(&field.name) == Some("password")) {
                    // Not an account's form: a reset, a lookup, a search.
                    continue;
                }
                let json = json.unwrap_or(match language {
                    Language::JavaScript => !javascript_forms(&sources, &path),
                    Language::Python => !(text.contains("flask") || text.contains("django")),
                    _ => false,
                });
                let step = Step { method: "POST".to_string(), path: path.clone(), json, fields, untyped, ..Step::default() };
                found.push((kind, rank(kind, &path), step));
            }
        }
    }
    if language == Language::Ruby {
        // Rails declares an account's routes without their paths: `resources :sessions` and
        // `resources :users` route `POST /sessions` and `POST /users` to the controllers' `create`.
        for (file, text) in &sources {
            if !(file.starts_with("app/controllers/") && file.ends_with("_controller.rb")) {
                continue;
            }
            let lines: Vec<&str> = text.lines().collect();
            for (index, line) in lines.iter().enumerate() {
                if line.trim_start() != "def create" && !line.trim_start().starts_with("def create ") && !line.trim_start().starts_with("def create(") {
                    continue;
                }
                let Some((method, path)) = crate::conventions::route(root, file, index + 1) else { continue };
                let Some(kind) = kind_of(path.trim_start_matches('/')) else { continue };
                if !(method == "POST" || method == "ANY") || path.contains(['{', '<', '*']) || path.split('/').any(|segment| segment.starts_with(':')) || seen.contains(&path) {
                    continue;
                }
                // The action and the methods it calls in its controller (`user_params`, where
                // strong parameters name the fields).
                let mut handler = handler_window(&lines, index);
                for (at, other) in lines.iter().enumerate() {
                    let name = other.trim_start().strip_prefix("def ").map(|rest| rest.split(['(', ' ']).next().unwrap_or_default()).unwrap_or_default();
                    if !name.is_empty() && name != "create" && handler.contains(name) {
                        handler.push('\n');
                        handler.push_str(&handler_window(&lines, at));
                    }
                }
                let (mut fields, json) = handler_fields(&handler, &sources, language, text);
                if !fields.iter().any(|field| crate::signin::credential(&field.name) == Some("password")) {
                    // Strong parameters that name no field (`permit!`): the action's form does.
                    fields = rails_form_fields(root, file).iter().map(|name| field(name, "String", false)).collect();
                }
                if !fields.iter().any(|field| crate::signin::credential(&field.name) == Some("password")) {
                    continue;
                }
                seen.push(path.clone());
                // The form, and so its `authenticity_token`, is the controller's `new` action's page
                // (`sessions#new` at `/login`), not `GET /sessions`.
                let page = lines.iter().position(|line| {
                    let trimmed = line.trim_start();
                    trimmed == "def new" || trimmed.starts_with("def new ") || trimmed.starts_with("def new(")
                })
                .and_then(|at| crate::conventions::route(root, file, at + 1))
                .filter(|(method, page)| (method == "GET" || method == "ANY") && !page.split('/').any(|segment| segment.starts_with(':')))
                .map(|(_, page)| page);
                let step = Step { method: "POST".to_string(), path: path.clone(), json: json.unwrap_or(false), fields, untyped: false, page, ..Step::default() };
                found.push((kind, rank(kind, &path), step));
            }
        }
    }
    let best = |wanted: Kind| found.iter().filter(|(kind, _, _)| *kind == wanted).min_by_key(|(_, rank, _)| *rank).map(|(_, _, step)| step.clone());
    let login = best(Kind::Login)?;
    let register = best(Kind::Register).filter(|step| step.path != login.path);
    // A framework that rotates its anti-forgery token with the session (Rails resets it at
    // sign-in) is asked for the signed-in account's from the sign-in form's page.
    let token_page = (language == Language::Ruby).then(|| login.page.clone()).flatten();
    Some(Plan { register, login, token_page, ..Plan::default() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, path: &str, text: &str) {
        let full = root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }

    fn names(step: &Step) -> Vec<&str> {
        step.fields.iter().map(|field| field.name.as_str()).collect()
    }

    #[test]
    fn a_model_s_fields_come_from_its_bases_and_from_the_module_its_handler_imports() {
        // Damn-Vulnerable-RESTaurant: two `UserCreate`s, a database one inheriting its fields and
        // the API's, which the handler imports.
        let sources = vec![
            ("app/db/schemas.py".to_string(), "class UserBase(BaseModel):\n    username: str\n    role: UserRole\n\nclass UserCreate(UserBase):\n    password: str\n".to_string()),
            ("app/apis/auth/schemas.py".to_string(), "class UserCreate(BaseModel):\n    username: str\n    password: str\n    phone_number: str\n".to_string()),
        ];
        let names = |fields: Vec<(String, String, bool)>| fields.into_iter().map(|(name, _, _)| name).collect::<Vec<_>>();
        assert_eq!(names(class_fields(&sources, "UserCreate")), vec!["username", "role", "password"], "the base's fields first");
        let imports = "from apis.auth.schemas import UserCreate, UserRead\nfrom db.session import get_db\n";
        assert_eq!(imported_from(imports, "UserCreate").as_deref(), Some("apis/auth/schemas.py"));
        assert_eq!(names(class_fields_in(&sources, "UserCreate", imported_from(imports, "UserCreate").as_deref(), 0)), vec!["username", "password", "phone_number"]);
    }

    #[test]
    fn a_rails_program_registers_and_signs_in_through_its_resources() {
        // railsgoat: `resources :sessions` and `resources :users`; the fields come from the
        // actions and the strong parameters they call.
        let root = crate::util::temp_dir("spector-convention-rails").unwrap();
        write(&root, "Gemfile", "gem 'rails'\n");
        write(&root, "config/routes.rb", "Rails.application.routes.draw do\n  get \"login\" => \"sessions#new\"\n  resources :sessions\n  resources :users\nend\n");
        write(&root, "app/controllers/sessions_controller.rb", "class SessionsController < ApplicationController\n  def new\n  end\n\n  def create\n    user = User.authenticate(params[:email], params[:password])\n    session[:user_id] = user.id\n  end\nend\n");
        write(&root, "app/controllers/users_controller.rb", "class UsersController < ApplicationController\n  def create\n    user = User.new(user_params)\n    user.save\n  end\n\n  private\n\n  def user_params\n    params.require(:user).permit(:email, :first_name, :password, :password_confirmation)\n  end\nend\n");
        let plan = plan(&root, Language::Ruby).expect("a register-then-login plan");
        assert_eq!(plan.login.path, "/sessions");
        assert!(plan.login.page.as_deref().is_some_and(|page| page == "/sessions/new" || page == "/login"), "{:?}", plan.login.page);
        assert_eq!(plan.token_page, plan.login.page, "Rails rotates its token at sign-in: read again from the form's page");
        assert_eq!(names(&plan.login), vec!["email", "password"]);
        let register = plan.register.as_ref().expect("the registration");
        assert_eq!(register.path, "/users");
        assert!(names(register).contains(&"user[password]") && names(register).contains(&"user[email]"), "{:?}", names(register));
        // Strong parameters that name no field (`permit!`): the `new` view's form does.
        write(&root, "app/controllers/users_controller.rb", "class UsersController < ApplicationController\n  def new\n    @user = User.new\n  end\n\n  def create\n    user = User.new(user_params)\n  end\n\n  private\n\n  def user_params\n    params.require(:user).permit!\n  end\nend\n");
        write(&root, "app/views/users/new.html.erb", "<%= form_for @user, html: { id: \"signup\" } do |f| %>\n  <%= f.text_field :email, { class: \"x\" } %>\n  <%= f.hidden_field :admin %>\n  <%= f.password_field :password %>\n  <%= f.password_field :password_confirmation %>\n<% end %>\n");
        let permitted = super::plan(&root, Language::Ruby).expect("a plan");
        let register = permitted.register.as_ref().expect("the registration from the form");
        assert_eq!(names(register), vec!["user[email]", "user[password]", "user[password_confirmation]"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_fastapi_program_registers_with_its_model_and_signs_in_through_its_oauth2_form() {
        // Damn-Vulnerable-RESTaurant: `POST /register` takes a Pydantic model, `POST /token` the
        // OAuth2 password form, both on a router the application includes.
        let root = crate::util::temp_dir("spector-convention-fastapi").unwrap();
        write(&root, "requirements.txt", "fastapi\nuvicorn\n");
        write(&root, "app/main.py", "from fastapi import FastAPI\nfrom app.apis.auth import router as auth_router\napp = FastAPI()\napp.include_router(auth_router)\n");
        write(
            &root,
            "app/apis/auth/schemas.py",
            "from pydantic import BaseModel\n\nclass UserRegister(BaseModel):\n    username: str\n    password: str\n    phone_number: str\n    first_name: str | None = None\n\nclass Token(BaseModel):\n    access_token: str\n    token_type: str\n",
        );
        write(
            &root,
            "app/apis/auth/__init__.py",
            "from fastapi import APIRouter, Depends\nfrom typing import Annotated\nfrom fastapi.security import OAuth2PasswordRequestForm\nfrom .schemas import UserRegister, Token\n\nrouter = APIRouter()\n\n@router.post(\n    \"/register\",\n    status_code=201,\n)\ndef register_user(user: UserRegister, db: Session = Depends(get_db)):\n    return create_user(db, user)\n\n@router.post(\"/token\", response_model=Token)\ndef login(form_data: Annotated[OAuth2PasswordRequestForm, Depends()], db: Session = Depends(get_db)):\n    return {\"access_token\": token, \"token_type\": \"bearer\"}\n\n@router.get(\"/logout\")\ndef logout():\n    return {}\n",
        );
        let plan = plan(&root, Language::Python).expect("a register-then-login plan");
        assert_eq!((plan.login.method.as_str(), plan.login.path.as_str(), plan.login.json), ("POST", "/token", false));
        assert_eq!(names(&plan.login), vec!["username", "password"]);
        let register = plan.register.as_ref().expect("the registration");
        assert_eq!((register.path.as_str(), register.json), ("/register", true));
        assert_eq!(names(register), vec!["username", "password", "phone_number", "first_name"]);
        assert!(register.fields[3].optional && !register.fields[2].optional);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_express_program_with_passport_registers_and_signs_in_with_its_forms() {
        // dvna: routes mounted under `/`, a registration handler exported from another module,
        // and passport's local strategy for the login; the program parses forms.
        let root = crate::util::temp_dir("spector-convention-express").unwrap();
        write(&root, "package.json", "{\"dependencies\": {\"express\": \"4\", \"passport\": \"0.4\"}}");
        write(&root, "server.js", "var express = require('express')\nvar bodyParser = require('body-parser')\nvar app = express()\napp.use(bodyParser.urlencoded({ extended: false }))\napp.use('/', require('./routes/main')(passport))\napp.listen(9090)\n");
        write(
            &root,
            "routes/main.js",
            "var router = require('express').Router()\nvar authHandler = require('../core/authHandler')\nvar passport = require('passport')\n\nmodule.exports = function () {\n    router.get('/login', authHandler.isNotAuthenticated, function (req, res) {\n        res.render('login')\n    })\n    router.post('/login', passport.authenticate('login', {\n        successRedirect: '/learn',\n        failureRedirect: '/login'\n    }))\n    router.post('/register', authHandler.userRegister)\n    return router\n}\n",
        );
        write(
            &root,
            "core/authHandler.js",
            "module.exports.userRegister = function (req, res) {\n    if (req.body.password != req.body.cpassword) {\n        return res.redirect('/register')\n    }\n    db.User.create({ name: req.body.name, login: req.body.login, email: req.body.email, password: hash(req.body.password) })\n}\n",
        );
        write(&root, "core/passport.js", "passport.use('login', new LocalStrategy({\n    usernameField: 'login',\n    passwordField: 'password',\n    passReqToCallback: true\n}, function (req, username, password, done) {}))\n");
        let plan = plan(&root, Language::JavaScript).expect("a register-then-login plan");
        assert_eq!((plan.login.path.as_str(), plan.login.json, plan.login.untyped), ("/login", false, false));
        assert_eq!(names(&plan.login), vec!["login", "password"]);
        let register = plan.register.as_ref().expect("the registration");
        assert_eq!((register.path.as_str(), register.json), ("/register", false));
        assert_eq!(names(register), vec!["password", "cpassword", "name", "login", "email"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_spring_registration_form_and_a_flask_login_are_read_from_their_handlers() {
        let root = crate::util::temp_dir("spector-convention-spring").unwrap();
        write(
            &root,
            "src/main/java/org/app/RegistrationController.java",
            "@Controller\npublic class RegistrationController {\n  @PostMapping(\"/register.mvc\")\n  public String registration(@ModelAttribute(\"userForm\") @Valid UserForm userForm, BindingResult bindingResult) {\n    userService.addUser(userForm.getUsername(), userForm.getPassword());\n    return \"redirect:/attack\";\n  }\n  @PostMapping(\"/login\")\n  public String login(@RequestParam String username, @RequestParam(\"password\") String password) {\n    return \"home\";\n  }\n}\n",
        );
        write(&root, "src/main/java/org/app/UserForm.java", "public class UserForm {\n  @NotNull\n  private String username;\n  private String password;\n  private String matchingPassword;\n  private String agree;\n}\n");
        let plan = plan(&root, Language::Java).expect("a plan");
        let register = plan.register.as_ref().unwrap();
        assert_eq!((register.path.as_str(), register.json), ("/register.mvc", false));
        assert_eq!(names(register), vec!["username", "password", "matchingPassword", "agree"]);
        assert_eq!(names(&plan.login), vec!["username", "password"]);
        // Flask: a route that takes both methods posts its form.
        let flask = crate::util::temp_dir("spector-convention-flask").unwrap();
        write(&flask, "app.py", "from flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/signup', methods=['GET', 'POST'])\ndef signup():\n    name = request.form['username']\n    pw = request.form.get('password')\n    return 'ok'\n\n@app.route('/login', methods=['GET', 'POST'])\ndef login():\n    data = request.form\n    user = data['username']\n    return check(user, data['password'])\n\n@app.route('/reset', methods=['POST'])\ndef reset_password():\n    return request.form['email']\n");
        let plan = super::plan(&flask, Language::Python).expect("a Flask plan");
        assert_eq!((plan.login.path.as_str(), plan.login.method.as_str(), plan.login.json), ("/login", "POST", false));
        assert_eq!(names(&plan.login), vec!["username", "password"]);
        assert_eq!(plan.register.as_ref().map(|step| step.path.as_str()), Some("/signup"));
        // No login route: no plan; Rust and Go are not read here.
        write(&flask, "app.py", "@app.route('/signup', methods=['POST'])\ndef signup():\n    return request.form['password']\n");
        assert!(super::plan(&flask, Language::Python).is_none());
        assert!(super::plan(&flask, Language::Rust).is_none());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&flask);
    }

    #[test]
    fn the_account_registered_through_the_declared_routes_signs_in_with_the_token_the_login_answers() {
        use crate::sandbox::fake::Fake;
        use std::{cell::RefCell, rc::Rc};
        let root = crate::util::temp_dir("spector-convention-signin").unwrap();
        write(
            &root,
            "main.py",
            "from fastapi import FastAPI, Form\nfrom pydantic import BaseModel\napp = FastAPI()\n\nclass NewUser(BaseModel):\n    username: str\n    password: str\n\n@app.post(\"/api/auth/register\")\nasync def register(user: NewUser):\n    return {}\n\n@app.post(\"/api/auth/login\")\nasync def login(username: str = Form(...), password: str = Form(...)):\n    return {\"access_token\": make_token(username)}\n",
        );
        let plan = plan(&root, Language::Python).expect("a plan");
        // The program: an account registered by JSON signs in with its form and gets a token.
        let accounts: Rc<RefCell<Vec<(String, String)>>> = Rc::new(RefCell::new(Vec::new()));
        let known = accounts.clone();
        let program: crate::sandbox::fake::Handler = Box::new(move |spec, _| {
            let body = spec.body.clone().unwrap_or_default();
            match (spec.method.as_str(), spec.path.as_str()) {
                ("POST", "/api/auth/register") => {
                    let value: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                    known.borrow_mut().push((value["username"].as_str().unwrap_or_default().to_string(), value["password"].as_str().unwrap_or_default().to_string()));
                    (Fake::answer(201, "{}"), false)
                }
                ("POST", "/api/auth/login") => {
                    let fields: Vec<(String, String)> = body.split('&').filter_map(|pair| pair.split_once('=')).map(|(key, value)| (crate::util::percent_decode(key), crate::util::percent_decode(value))).collect();
                    let field = |name: &str| fields.iter().find(|(key, _)| key == name).map(|(_, value)| value.clone()).unwrap_or_default();
                    if known.borrow().contains(&(field("username"), field("password"))) {
                        (Fake::answer(200, "{\"access_token\":\"eyJhbGciOiJIUzI1NiJ9.e30.c2lnbmF0dXJl\",\"token_type\":\"bearer\"}"), false)
                    } else {
                        (Fake::answer(401, "{\"detail\":\"Incorrect username or password\"}"), false)
                    }
                }
                _ => (Fake::answer(404, ""), false),
            }
        });
        let mut sandbox = Fake::new("rss1-signin", program);
        let signed = crate::signin::sign_in(&mut sandbox, &plan).expect("a session");
        assert_eq!(signed.headers, vec![("Authorization".to_string(), "Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2lnbmF0dXJl".to_string())]);
        assert_eq!((signed.operator.as_str(), signed.privileges), ("sign-in", crate::signin::Privilege::Low));
        assert_eq!(signed.flow.account, "registered");
        // The account is the run's own, and its password stays in the requests.
        let (username, password) = accounts.borrow()[0].clone();
        assert!(username.starts_with("spector"));
        assert!(!serde_json::to_string(&signed.flow).unwrap().contains(&password));
        assert!(!plan.describe().contains(&password));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn only_route_declarations_name_a_sign_in() {
        assert_eq!(kind_of("/api/auth/login"), Some(Kind::Login));
        assert_eq!(kind_of("/token"), Some(Kind::Login));
        assert_eq!(kind_of("register/"), Some(Kind::Register));
        assert_eq!(kind_of("/register.mvc"), Some(Kind::Register));
        assert_eq!(kind_of("login.html"), None, "a template");
        assert_eq!(kind_of("/logout"), None);
        assert_eq!(kind_of("please log in"), None);
        assert!(declares("router.post('/login', passport.authenticate('login'))"));
        assert!(!declares("return redirect(url_for('login'))"));
        assert_eq!(referenced("router.post('/register', authHandler.userRegister)", "/register"), vec!["userRegister"]);
        assert_eq!(referenced("    path('register/', views.register, name='register'),", "register/"), vec!["register"]);
    }
}

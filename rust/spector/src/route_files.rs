//! Routes a program declares in another file than its handler's: Django's url confs (followed
//! from the project's `ROOT_URLCONF` through every `include`) and Django Ninja's routers and
//! API; Rails' `config/routes.rb` (resources, namespaces, scopes, nested blocks, concerns,
//! shallow nesting); the prefixes a FastAPI or Flask program includes a router or blueprint
//! under, and the mount of a FastAPI sub-application; the paths an Express or Koa program
//! mounts a router at (nested routers, routers a factory returns), the registration that names a
//! handler another module exports (or the same file declares), a Hono application's
//! `route` mounts and base paths, a Fastify plugin's registrations (and autoload); a NestJS
//! handler's controller, global prefix, version and RouterModule path; and the `[Route]` of an
//! ASP.NET controller declared on another part of a partial class or on its base class.
//! `conventions::route` asks here when the declaration next to the handler is missing, or is
//! only the end of the route.
//!
//! Every search is bounded (dependency, build, test, migration and example directories are
//! skipped; files, depth and sizes are capped), because it runs for each candidate on real
//! repositories; a mapping that is not certain gives `None` (the model recovers the request)
//! rather than a guess.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::rc::Rc;

use crate::conventions::{indentation, join_route, method_of};

/// Directories never searched for route declarations.
const SKIPPED: &[&str] = &[
    "node_modules", "vendor", ".venv", "venv", "env", "site-packages", "__pycache__", "target", "build", "dist", "out", "bin", "obj", "coverage",
    "public", "static", "assets", "test", "tests", "__tests__", "spec", "specs", "testdata", "fixtures", "migrations", "examples", "example",
    "docs", "e2e", "cypress",
];
const MAX_FILES: usize = 4000;
const MAX_DIRECTORIES: usize = 5000;
const MAX_FILE_BYTES: u64 = 512 * 1024;
const MAX_TOTAL_BYTES: usize = 64 << 20;
const MAX_DEPTH: usize = 10;
/// How many includes or mounts deep a route is followed.
const MAX_NESTING: usize = 8;

/// Where a router is served, as far as the other files say.
#[derive(Debug, PartialEq)]
pub enum Mounted {
    /// Not a router the other files can mount (or nothing to add): the same-file route stands.
    Unknown,
    /// The prefixes it is served under (each a full prefix from the program's root).
    At(Vec<String>),
    /// It is mounted under a prefix that cannot be read (an expression): no route is certain.
    Unresolvable,
}

/// The route that names the fewest placeholders to fill, then the most literal segments; the
/// remaining ties (several equally specific routes, each of which reaches the handler) are
/// broken by order, so the choice is stable.
pub fn most_specific(routes: Vec<(String, String)>) -> Option<(String, String)> {
    routes.into_iter().min_by_key(|(method, route)| {
        let segments: Vec<&str> = route.split('/').filter(|segment| !segment.is_empty()).collect();
        let holes = segments.iter().filter(|segment| crate::exploit::placeholder_name(segment).is_some()).count();
        (holes, std::cmp::Reverse(segments.len() - holes), route.clone(), method.clone())
    })
}

// ---------------------------------------------------------------------------------------------
// Source scanning: comments, strings, balanced arguments.

#[derive(Clone, Copy, PartialEq, Debug)]
enum Syntax {
    Python,
    Script,
    Ruby,
    CSharp,
}

fn is_ident(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

/// The end (exclusive) of the string literal (or JavaScript regular expression) that starts at
/// `at`, when one does.
fn literal_end(bytes: &[u8], at: usize, syntax: Syntax) -> Option<usize> {
    let quote = bytes[at];
    let quoted = match syntax {
        Syntax::Python | Syntax::Ruby => quote == b'\'' || quote == b'"',
        Syntax::Script => quote == b'\'' || quote == b'"' || quote == b'`',
        Syntax::CSharp => quote == b'"' || quote == b'\'',
    };
    if quoted {
        let triple = syntax == Syntax::Python && bytes.get(at + 1) == Some(&quote) && bytes.get(at + 2) == Some(&quote);
        let verbatim = syntax == Syntax::CSharp && quote == b'"' && at > 0 && bytes[at - 1] == b'@';
        let mut index = at + if triple { 3 } else { 1 };
        while index < bytes.len() {
            let byte = bytes[index];
            if byte == b'\\' && !verbatim {
                index += 2;
                continue;
            }
            if triple {
                if byte == quote && bytes.get(index + 1) == Some(&quote) && bytes.get(index + 2) == Some(&quote) {
                    return Some(index + 3);
                }
            } else if byte == quote {
                if verbatim && bytes.get(index + 1) == Some(&quote) {
                    index += 2;
                    continue;
                }
                return Some(index + 1);
            } else if byte == b'\n' && quote != b'`' && !verbatim {
                return Some(index);
            }
            index += 1;
        }
        return Some(bytes.len());
    }
    if syntax == Syntax::Script && quote == b'/' && !matches!(bytes.get(at + 1), Some(b'/' | b'*')) {
        // A regular expression where an operand is expected; a division otherwise.
        let before = bytes[..at].iter().rev().find(|byte| !byte.is_ascii_whitespace());
        if !before.is_none_or(|byte| b"(,=:[!&|?{};".contains(byte)) {
            return None;
        }
        let mut index = at + 1;
        let mut class = false;
        while index < bytes.len() && bytes[index] != b'\n' {
            match bytes[index] {
                b'\\' => index += 1,
                b'[' => class = true,
                b']' => class = false,
                b'/' if !class => return Some(index + 1),
                _ => {}
            }
            index += 1;
        }
    }
    None
}

/// `text` with its comments blanked (newlines kept, so lines still match the file's).
fn blank_comments(text: &str, syntax: Syntax) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if let Some(end) = literal_end(bytes, index, syntax) {
            out.extend_from_slice(&bytes[index..end]);
            index = end;
            continue;
        }
        let byte = bytes[index];
        let line_comment = match syntax {
            Syntax::Python | Syntax::Ruby => byte == b'#',
            Syntax::Script | Syntax::CSharp => byte == b'/' && bytes.get(index + 1) == Some(&b'/'),
        };
        if line_comment {
            while index < bytes.len() && bytes[index] != b'\n' {
                out.push(b' ');
                index += 1;
            }
            continue;
        }
        if matches!(syntax, Syntax::Script | Syntax::CSharp) && byte == b'/' && bytes.get(index + 1) == Some(&b'*') {
            while index < bytes.len() && !(bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/')) {
                out.push(if bytes[index] == b'\n' { b'\n' } else { b' ' });
                index += 1;
            }
            out.extend_from_slice(b"  ");
            index += 2;
            continue;
        }
        out.push(byte);
        index += 1;
    }
    out.truncate(bytes.len());
    String::from_utf8(out).unwrap_or_default()
}

/// The index of the bracket that closes the one at `open`, skipping strings.
fn closing(text: &str, open: usize, syntax: Syntax) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut index = open;
    while index < bytes.len() {
        if let Some(end) = literal_end(bytes, index, syntax) {
            index = end;
            continue;
        }
        match bytes[index] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// `text` split at the top-level occurrences of `separator` (outside strings and brackets).
fn split_top<'t>(text: &'t str, separator: &str, syntax: Syntax) -> Vec<&'t str> {
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        if let Some(end) = literal_end(bytes, index, syntax) {
            index = end;
            continue;
        }
        match bytes[index] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 && bytes[index..].starts_with(separator.as_bytes()) => {
                parts.push(text[start..index].trim());
                index += separator.len();
                start = index;
                continue;
            }
            _ => {}
        }
        index += 1;
    }
    let last = text[start..].trim();
    if !last.is_empty() {
        parts.push(last);
    }
    parts
}

/// A call `<receiver>.<name>(…)` (or `<name>(…)`, receiver empty): its arguments' text.
struct Call<'t> {
    receiver: &'t str,
    name: &'t str,
    args: &'t str,
    /// Where the call's name starts.
    at: usize,
}

/// The calls of one of `names` in `text` (comments blanked), outside strings. The scan goes on
/// after each call's arguments: a call inside another's arguments is the caller's to parse.
fn calls<'t>(text: &'t str, names: &[&str], syntax: Syntax) -> Vec<Call<'t>> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if let Some(end) = literal_end(bytes, index, syntax) {
            index = end;
            continue;
        }
        if !is_ident(bytes[index]) || (index > 0 && is_ident(bytes[index - 1])) {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len() && is_ident(bytes[index]) {
            index += 1;
        }
        let name = &text[start..index];
        if !names.contains(&name) {
            continue;
        }
        let open = index + bytes[index..].iter().take_while(|byte| **byte == b' ' || **byte == b'\t').count();
        if bytes.get(open) != Some(&b'(') {
            continue;
        }
        let definition = ["def ", "function ", "fn "].iter().any(|keyword| text[..start].ends_with(keyword));
        let Some(close) = closing(text, open, syntax) else { break };
        if !definition {
            let receiver = if start > 0 && bytes[start - 1] == b'.' {
                let end = start - 1;
                let begin = end - bytes[..end].iter().rev().take_while(|byte| is_ident(**byte) || **byte == b'.').count();
                &text[begin..end]
            } else {
                ""
            };
            found.push(Call { receiver, name, args: &text[open + 1..close], at: start });
        }
        index = close + 1;
    }
    found
}

/// The calls of one of `names` in `text`, those in another call's arguments too (a plugin
/// registered inside an inline plugin), in order; each `at` is an offset in `text`.
fn nested_calls<'t>(text: &'t str, names: &[&str], syntax: Syntax) -> Vec<Call<'t>> {
    let mut found = Vec::new();
    let mut pending = vec![(text, 0usize)];
    while let Some((slice, base)) = pending.pop() {
        if found.len() > 2000 {
            break;
        }
        for mut call in calls(slice, names, syntax) {
            pending.push((call.args, base + offset_in(slice, call.args)));
            call.at += base;
            found.push(call);
        }
    }
    found.sort_by_key(|call| call.at);
    found
}

/// The value of a plain string literal (`'x'`, `"x"`, Python's `r'x'`, a template without
/// substitutions, C#'s `@"x"`), as written between its quotes.
fn literal(expression: &str, syntax: Syntax) -> Option<String> {
    let mut text = expression.trim();
    match syntax {
        Syntax::Python => text = text.trim_start_matches(['r', 'R', 'u', 'U', 'b', 'B']),
        Syntax::CSharp => text = text.trim_start_matches('@'),
        _ => {}
    }
    let quote = text.chars().next()?;
    let allowed = match syntax {
        Syntax::Script => "'\"`",
        _ => "'\"",
    };
    if !allowed.contains(quote) || literal_end(text.as_bytes(), 0, syntax) != Some(text.len()) {
        return None;
    }
    let width = if syntax == Syntax::Python && text.len() >= 6 && text.starts_with(&quote.to_string().repeat(3)) { 3 } else { 1 };
    let inner = text.get(width..text.len().checked_sub(width)?)?;
    if quote == '`' && inner.contains("${") || syntax == Syntax::Ruby && quote == '"' && inner.contains("#{") {
        return None;
    }
    Some(inner.to_string())
}

/// The value of keyword argument `key` (`key=…` in Python, `key: …` in an object or Ruby).
fn keyword<'t>(args: &[&'t str], key: &str, separator: char) -> Option<&'t str> {
    args.iter().find_map(|arg| {
        let rest = arg.strip_prefix(key)?.trim_start();
        let value = rest.strip_prefix(separator)?;
        (!value.starts_with(separator) && !value.starts_with('=')).then_some(value.trim())
    })
}

/// The byte offset of `inner`, a slice of `outer`, in `outer`.
fn offset_in(outer: &str, inner: &str) -> usize {
    (inner.as_ptr() as usize).saturating_sub(outer.as_ptr() as usize).min(outer.len())
}

// ---------------------------------------------------------------------------------------------
// The files of a program.

struct Tree<'r> {
    root: &'r Path,
    syntax: Syntax,
    /// Paths relative to the root, `/`-separated, nearest the base first.
    files: Vec<String>,
    texts: RefCell<HashMap<String, Option<Rc<str>>>>,
    budget: Cell<usize>,
}

fn is_test_file(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    name.contains(".test.") || name.contains(".spec.") || stem.starts_with("test_") || stem.ends_with("_test") || stem.ends_with("_spec") || stem.ends_with("Tests")
}

impl<'r> Tree<'r> {
    /// The files below `base` (relative to `root`) with one of `extensions`, breadth first.
    fn walk(root: &'r Path, base: &str, extensions: &[&str], syntax: Syntax) -> Self {
        let mut files = Vec::new();
        let mut pending = VecDeque::from([(root.join(base), 0usize)]);
        let mut listed = 0;
        while let Some((directory, depth)) = pending.pop_front() {
            listed += 1;
            if files.len() >= MAX_FILES || listed > MAX_DIRECTORIES {
                break;
            }
            let mut entries: Vec<_> = std::fs::read_dir(&directory).into_iter().flatten().flatten().collect();
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let name = entry.file_name().to_string_lossy().into_owned();
                let Ok(kind) = entry.file_type() else { continue };
                if kind.is_dir() {
                    if depth < MAX_DEPTH && !name.starts_with('.') && !SKIPPED.contains(&name.as_str()) {
                        pending.push_back((entry.path(), depth + 1));
                    }
                } else if kind.is_file()
                    && files.len() < MAX_FILES
                    && extensions.iter().any(|extension| name.rsplit_once('.').is_some_and(|(_, found)| found == *extension))
                    && !name.ends_with(".min.js")
                    && !name.ends_with(".d.ts")
                    && !is_test_file(&name)
                {
                    if let Ok(relative) = entry.path().strip_prefix(root) {
                        files.push(relative.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
        Tree { root, syntax, files, texts: RefCell::new(HashMap::new()), budget: Cell::new(MAX_TOTAL_BYTES) }
    }

    /// A file's text with its comments blanked; `None` past the size limits.
    fn text(&self, file: &str) -> Option<Rc<str>> {
        if let Some(known) = self.texts.borrow().get(file) {
            return known.clone();
        }
        let path = self.root.join(file);
        let read = std::fs::metadata(&path)
            .ok()
            .filter(|metadata| metadata.is_file() && metadata.len() <= MAX_FILE_BYTES && (metadata.len() as usize) <= self.budget.get())
            .and_then(|_| std::fs::read_to_string(&path).ok());
        if let Some(text) = &read {
            self.budget.set(self.budget.get().saturating_sub(text.len()));
        }
        let text: Option<Rc<str>> = read.map(|text| Rc::from(blank_comments(&text, self.syntax)));
        self.texts.borrow_mut().insert(file.to_string(), text.clone());
        text
    }

    /// The files whose text contains `needle`, `first` (when given) before the others.
    fn containing(&self, needle: &str, first: Option<&str>) -> Vec<(String, Rc<str>)> {
        let ordered = first.map(str::to_string).into_iter().chain(self.files.iter().filter(|file| Some(file.as_str()) != first).cloned());
        ordered.filter_map(|file| self.text(&file).filter(|text| text.contains(needle)).map(|text| (file, text))).collect()
    }
}

/// The directory (relative to `root`) nearest above `file` for which `holds` is true.
fn nearest(root: &Path, file: &str, holds: impl Fn(&Path) -> bool) -> Option<String> {
    let mut directory = Path::new(file).parent().map(Path::to_path_buf).unwrap_or_default();
    loop {
        if holds(&root.join(&directory)) {
            return Some(directory.to_string_lossy().replace('\\', "/"));
        }
        if !directory.pop() {
            return None;
        }
    }
}

fn holds_any(names: &'static [&'static str]) -> impl Fn(&Path) -> bool {
    move |directory: &Path| names.iter().any(|name| directory.join(name).is_file())
}

fn holds_extension(extension: &'static str) -> impl Fn(&Path) -> bool {
    move |directory: &Path| {
        std::fs::read_dir(directory).into_iter().flatten().flatten().any(|entry| entry.path().extension().is_some_and(|found| found == extension))
    }
}

const PYTHON_MANIFESTS: &[&str] = &["manage.py", "pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "Pipfile"];

fn common_directories(left: &str, right: &str) -> usize {
    left.split('/').zip(right.split('/')).take_while(|(a, b)| a == b).count()
}

// ---------------------------------------------------------------------------------------------
// Python modules and imports.

/// A module an import names: dotted parts, `anchored` when a relative import placed them from
/// the repository root (else they end some file's path).
#[derive(Clone, Debug, PartialEq)]
struct Module {
    parts: Vec<String>,
    anchored: bool,
}

/// One name an import binds: `local` (`*` for a star import) to `module`, or to its `member`.
#[derive(Clone, Debug)]
struct Import {
    local: String,
    module: Module,
    member: Option<String>,
}

/// The module path of a Python file (`pkg/views.py` → pkg.views, `pkg/__init__.py` → pkg).
fn py_components(file: &str) -> Vec<String> {
    let mut parts: Vec<String> = file.trim_end_matches(".py").split('/').filter(|part| !part.is_empty()).map(str::to_string).collect();
    if parts.last().is_some_and(|last| last == "__init__") {
        parts.pop();
    }
    parts
}

fn py_module(importer: &str, written: &str) -> Option<Module> {
    let dots = written.chars().take_while(|c| *c == '.').count();
    let rest: Vec<String> = written[dots..].split('.').map(str::trim).filter(|part| !part.is_empty()).map(str::to_string).collect();
    if dots == 0 {
        return (!rest.is_empty()).then_some(Module { parts: rest, anchored: false });
    }
    let mut package: Vec<String> = importer.split('/').map(str::to_string).collect();
    package.pop();
    for _ in 1..dots {
        package.pop()?;
    }
    package.extend(rest);
    (!package.is_empty()).then_some(Module { parts: package, anchored: true })
}

fn py_imports(file: &str, text: &str) -> Vec<Import> {
    let lines: Vec<&str> = text.lines().collect();
    let mut imports = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        let mut statement = lines[at].trim().to_string();
        at += 1;
        if !statement.starts_with("import ") && !statement.starts_with("from ") {
            continue;
        }
        // `from x import (\n a,\n b,\n)` and backslash continuations, a few lines at most.
        let mut joined = 0;
        while (statement.ends_with('\\') || statement.matches('(').count() > statement.matches(')').count()) && at < lines.len() && joined < 200 {
            statement = format!("{} {}", statement.trim_end_matches('\\'), lines[at].trim());
            at += 1;
            joined += 1;
        }
        let split_as = |item: &str| -> (String, Option<String>) {
            match item.split_once(" as ") {
                Some((name, alias)) => (name.trim().to_string(), Some(alias.trim().to_string())),
                None => (item.trim().to_string(), None),
            }
        };
        if let Some(rest) = statement.strip_prefix("import ") {
            for item in rest.split(',') {
                let (name, alias) = split_as(item);
                let Some(module) = py_module(file, &name) else { continue };
                match alias {
                    Some(alias) => imports.push(Import { local: alias, module, member: None }),
                    None => {
                        // `import a.b` binds `a` (and `a.b` resolves through it).
                        let first = Module { parts: vec![module.parts[0].clone()], anchored: false };
                        imports.push(Import { local: name.clone(), module, member: None });
                        imports.push(Import { local: first.parts[0].clone(), module: first, member: None });
                    }
                }
            }
        } else if let Some(rest) = statement.strip_prefix("from ") {
            let Some((written, names)) = rest.split_once(" import ") else { continue };
            let Some(module) = py_module(file, written.trim()) else { continue };
            for item in names.trim().trim_start_matches('(').trim_end_matches(')').split(',') {
                let (name, alias) = split_as(item);
                if name.is_empty() {
                    continue;
                }
                if name == "*" {
                    imports.push(Import { local: "*".to_string(), module: module.clone(), member: None });
                } else {
                    imports.push(Import { local: alias.unwrap_or_else(|| name.clone()), module: module.clone(), member: Some(name) });
                }
            }
        }
    }
    imports
}

/// The module a dotted expression denotes through the file's imports.
fn py_module_of(dotted: &str, imports: &[Import]) -> Option<Module> {
    let parts: Vec<&str> = dotted.split('.').map(str::trim).collect();
    (1..=parts.len()).rev().find_map(|end| {
        let key = parts[..end].join(".");
        imports.iter().find(|import| import.local == key).map(|import| {
            let mut module = import.module.clone();
            module.parts.extend(import.member.iter().cloned());
            module.parts.extend(parts[end..].iter().map(|part| part.to_string()));
            module
        })
    })
}

/// True when `module` is `file`'s module, or a package that holds it (and re-exports from it).
fn names_file(module: &Module, file: &str) -> bool {
    let components = py_components(file);
    if module.parts.is_empty() {
        return false;
    }
    if module.anchored {
        components.starts_with(&module.parts)
    } else {
        (module.parts.len()..=components.len()).any(|end| components[..end].ends_with(&module.parts))
    }
}

/// True when the dotted `reference`, written in `importer`, is `name` defined in `target`.
fn py_refers(reference: &str, imports: &[Import], importer: &str, target: &str, name: &str) -> bool {
    let reference = reference.trim();
    match reference.rsplit_once('.') {
        Some((qualifier, last)) => last == name && py_module_of(qualifier, imports).is_some_and(|module| names_file(&module, target)),
        None => {
            let bound: Vec<&Import> = imports.iter().filter(|import| import.local == reference).collect();
            if bound.is_empty() {
                // Defined in the importer itself, or brought by a star import.
                reference == name && (importer == target || imports.iter().any(|import| import.local == "*" && names_file(&import.module, target)))
            } else {
                // `from app.views import name` (or `… import other as name`).
                bound.iter().any(|import| import.member.as_deref() == Some(name) && names_file(&import.module, target))
            }
        }
    }
}

/// The file of a module, the one nearest `near` when several paths end with its name.
fn py_module_file(tree: &Tree, module: &Module, near: &str) -> Option<String> {
    let path = module.parts.join("/");
    if module.anchored {
        return [format!("{path}.py"), format!("{path}/__init__.py")].into_iter().find(|file| tree.root.join(file).is_file());
    }
    let mut found: Vec<&String> = tree.files.iter().filter(|file| py_components(file).ends_with(&module.parts)).collect();
    found.sort_by_key(|file| (std::cmp::Reverse(common_directories(file, near)), file.len()));
    found.first().map(|file| file.to_string())
}

/// The value of a Python expression that names a prefix: a literal, or a constant (`PREFIX`,
/// `settings.API_V1_STR`) assigned one literal in the program.
fn py_value(tree: &Tree, expression: &str) -> Result<String, ()> {
    if let Some(value) = literal(expression, Syntax::Python) {
        return Ok(value);
    }
    let name = expression.trim().rsplit('.').next().unwrap_or_default();
    if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Err(());
    }
    let mut values = BTreeSet::new();
    for (_, text) in tree.containing(name, None) {
        for line in text.lines() {
            let Some(rest) = line.trim_start().strip_prefix(name) else { continue };
            let rest = rest.trim_start();
            let rest = match rest.strip_prefix(':') {
                Some(annotated) => annotated.split_once('=').map(|(_, value)| value).unwrap_or(""),
                None => rest.strip_prefix('=').filter(|value| !value.starts_with('=')).unwrap_or(""),
            };
            if let Some(value) = literal(rest, Syntax::Python) {
                values.insert(value);
            }
        }
    }
    if values.len() == 1 {
        Ok(values.into_iter().next().unwrap_or_default())
    } else {
        Err(())
    }
}

/// `name = Constructor(…)` (or `name: T = Constructor(…)`) at the start of a line of `text`:
/// the constructor's last name and the offset of its opening parenthesis.
fn py_constructed(text: &str, name: &str) -> Option<(String, usize)> {
    if name.is_empty() {
        return None;
    }
    text.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix(name)?.trim_start();
        let value = match rest.strip_prefix(':') {
            Some(typed) => typed.split_once('=')?.1,
            None => rest.strip_prefix('=').filter(|value| !value.starts_with('='))?,
        };
        let value = value.trim_start();
        let constructor: String = value.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.').collect();
        value[constructor.len()..].starts_with('(').then_some(())?;
        let last = constructor.rsplit('.').next().unwrap_or_default().to_string();
        Some((last, offset_in(text, value) + constructor.len()))
    })
}

// ---------------------------------------------------------------------------------------------
// FastAPI and Flask: routers and blueprints included elsewhere.

/// The prefixes the router or blueprint `receiver` of `file` is served under: its own
/// (`APIRouter(prefix=…)`, `Blueprint(…, url_prefix=…)`) after the ones every
/// `include_router`/`register_blueprint` of it adds, in this file or another that imports it.
pub fn python_prefixes(root: &Path, file: &str, receiver: &str) -> Mounted {
    let base = nearest(root, file, holds_any(PYTHON_MANIFESTS)).unwrap_or_default();
    let tree = Tree::walk(root, &base, &["py"], Syntax::Python);
    let mut visited = HashSet::new();
    match py_prefixes(&tree, file, receiver, 0, &mut visited) {
        Ok(Some(prefixes)) => Mounted::At(prefixes),
        Ok(None) => Mounted::Unknown,
        Err(()) => Mounted::Unresolvable,
    }
}

fn py_prefixes(tree: &Tree, file: &str, receiver: &str, depth: usize, visited: &mut HashSet<(String, String)>) -> Result<Option<Vec<String>>, ()> {
    if depth > MAX_NESTING || !visited.insert((file.to_string(), receiver.to_string())) {
        return Ok(None);
    }
    let Some(text) = tree.text(file) else { return Ok(None) };
    let Some((constructor, open)) = py_constructed(&text, receiver) else { return Ok(None) };
    let own_key = match constructor.as_str() {
        "FastAPI" | "Starlette" => return py_mounted_app(tree, file, receiver, depth, visited).map(Some),
        "Flask" | "Quart" | "Sanic" => return Ok(Some(vec![String::new()])),
        "APIRouter" => "prefix",
        "Blueprint" | "APIBlueprint" => "url_prefix",
        _ => return Ok(None),
    };
    let blueprint = own_key == "url_prefix";
    // The constructor's arguments may span lines.
    let arguments = closing(&text, open, Syntax::Python).map(|end| &text[open + 1..end]).unwrap_or("");
    let arguments = split_top(arguments, ",", Syntax::Python);
    let own = match keyword(&arguments, own_key, '=') {
        Some(expression) => py_value(tree, expression)?,
        None => String::new(),
    };
    let mut prefixes = Vec::new();
    for (other, other_text) in tree.containing(if blueprint { "register_blueprint" } else { "include_router" }, Some(file)) {
        let imports = py_imports(&other, &other_text);
        for call in calls(&other_text, &["include_router", "register_blueprint"], Syntax::Python) {
            let args = split_top(call.args, ",", Syntax::Python);
            let Some(first) = args.first() else { continue };
            let first = ["router=", "blueprint="].iter().find_map(|key| first.strip_prefix(key)).unwrap_or(first);
            if call.receiver.is_empty() || first.contains('=') || !py_refers(first, &imports, &other, file, receiver) {
                continue;
            }
            let mount = match keyword(&args, if call.name == "include_router" { "prefix" } else { "url_prefix" }, '=') {
                Some(expression) => Some(py_value(tree, expression)?),
                None => None,
            };
            let parents = py_prefixes(tree, &other, call.receiver, depth + 1, visited)?.unwrap_or_else(|| vec![String::new()]);
            for parent in parents {
                // FastAPI prepends the include's prefix to the router's; Flask's registration
                // prefix replaces the blueprint's own.
                let tail = if blueprint { mount.clone().unwrap_or_else(|| own.clone()) } else { join_route(&mount.clone().unwrap_or_default(), &own) };
                prefixes.push(join_route(&parent, &tail));
            }
        }
    }
    if prefixes.is_empty() {
        prefixes.push(own);
    }
    Ok(Some(prefixes))
}

/// The arguments of a Python call that are not keyword arguments.
fn py_positional<'t>(args: &[&'t str]) -> Vec<&'t str> {
    args.iter()
        .copied()
        .filter(|arg| {
            let name: String = arg.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            let rest = arg[name.len()..].trim_start();
            name.is_empty() || !rest.starts_with('=') || rest.starts_with("==")
        })
        .filter(|arg| !arg.starts_with('*'))
        .collect()
}

/// The argument of a Python call by its position or its keyword.
fn py_argument<'t>(args: &[&'t str], position: usize, key: &str) -> Option<&'t str> {
    keyword(args, key, '=').or_else(|| py_positional(args).get(position).copied())
}

/// The prefixes a FastAPI (or Starlette) application `receiver` of `file` is served under: the
/// path of every `mount` of it on another application (a sub-application), else the root.
fn py_mounted_app(tree: &Tree, file: &str, receiver: &str, depth: usize, visited: &mut HashSet<(String, String)>) -> Result<Vec<String>, ()> {
    let mut prefixes = Vec::new();
    for (other, other_text) in tree.containing("ount(", Some(file)) {
        let imports = py_imports(&other, &other_text);
        for call in calls(&other_text, &["mount", "Mount"], Syntax::Python) {
            let args = split_top(call.args, ",", Syntax::Python);
            let Some(app) = py_argument(&args, 1, "app") else { continue };
            if !py_refers(app, &imports, &other, file, receiver) {
                continue;
            }
            // A Starlette `Mount(…)` in a list of routes: which application serves the list is
            // not read here.
            if call.name == "Mount" || call.receiver.is_empty() {
                return Err(());
            }
            // Only an application serves what is mounted on it (an included router drops it).
            let parent = tree.text(&other).and_then(|text| py_constructed(&text, call.receiver)).map(|(constructor, _)| constructor);
            if !matches!(parent.as_deref(), Some("FastAPI" | "Starlette")) {
                return Err(());
            }
            let path = py_value(tree, py_argument(&args, 0, "path").ok_or(())?)?;
            let parents = py_prefixes(tree, &other, call.receiver, depth + 1, visited)?.unwrap_or_else(|| vec![String::new()]);
            prefixes.extend(parents.iter().map(|parent| join_route(parent, &path)));
        }
    }
    if prefixes.is_empty() {
        prefixes.push(String::new());
    }
    Ok(prefixes)
}

// ---------------------------------------------------------------------------------------------
// Django: urls.py from the project's ROOT_URLCONF.

struct Signature {
    names: Vec<String>,
    required: Vec<String>,
    rest: bool,
}

struct PyView {
    name: String,
    method: &'static str,
    /// A function view's parameters after `request`: the patterns that can call it.
    signature: Option<Signature>,
    /// A class view's method that holds the line.
    member: Option<String>,
    /// The `@action` on that method (a REST framework view set): whether it acts on one
    /// object, and its URL path.
    action: Option<(bool, String)>,
    /// The URL keyword a view set's router names an object by (`lookup_url_kwarg`,
    /// `lookup_field`, else `pk`).
    lookup: String,
}

fn def_name(line: &str) -> Option<String> {
    let rest = line.trim_start().trim_start_matches("async ").strip_prefix("def ")?;
    let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

fn class_name(line: &str) -> Option<String> {
    let rest = line.trim_start().strip_prefix("class ")?;
    let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

/// The view that holds `index`: the module-level function, or the class and the method of it.
fn py_view(lines: &[&str], index: usize) -> Option<PyView> {
    // The headers that enclose the line, innermost first.
    let mut chain = Vec::new();
    let mut bound = indentation(lines[index]);
    for at in (0..=index).rev() {
        let line = lines[at];
        let header = def_name(line).is_some() || class_name(line).is_some();
        if header && (indentation(line) < bound || at == index) {
            chain.push(at);
            bound = indentation(line);
        }
        if bound == 0 {
            break;
        }
    }
    let outer = *chain.last()?;
    if indentation(lines[outer]) != 0 {
        return None;
    }
    if let Some(class) = class_name(lines[outer]) {
        let def = *chain.get(chain.len().checked_sub(2)?)?;
        let method = def_name(lines[def])?;
        let body: Vec<&str> = lines[outer + 1..].iter().take_while(|line| line.trim().is_empty() || indentation(line) > 0).copied().collect();
        let defines = |name: &str| body.iter().any(|line| def_name(line).as_deref() == Some(name));
        // The decorators above the method, which may span lines.
        let mut first = def;
        while first > outer + 1 && {
            let above = lines[first - 1].trim_start();
            above.starts_with('@') || above.starts_with(')') || indentation(lines[first - 1]) > indentation(lines[def]) && !above.is_empty()
        } {
            first -= 1;
        }
        // (The lines may start in the previous method's body: the nearest `@action` is this one's.)
        let decorators = lines[first..def].join("\n");
        let action = decorators.rfind("@action(").and_then(|at| {
            let open = at + "@action".len();
            let args = split_top(&decorators[open + 1..closing(&decorators, open, Syntax::Python)?], ",", Syntax::Python);
            let detail = keyword(&args, "detail", '=').is_some_and(|value| value == "True");
            let path = keyword(&args, "url_path", '=').and_then(|value| literal(value, Syntax::Python)).unwrap_or_else(|| method.clone());
            let verb = keyword(&args, "methods", '=').and_then(crate::conventions::first_literal).and_then(|verb| method_of(&verb)).unwrap_or("GET");
            Some((detail, path, verb))
        });
        let verb = match method.as_str() {
            _ if action.is_some() => action.as_ref().map_or("GET", |(_, _, verb)| verb),
            "get" | "list" | "retrieve" | "head" => "GET",
            "post" | "create" | "perform_create" | "form_valid" | "form_invalid" => "POST",
            "put" | "update" | "perform_update" => "PUT",
            "patch" | "partial_update" => "PATCH",
            "delete" | "destroy" | "perform_destroy" => "DELETE",
            name if name.starts_with("get_") => "GET",
            _ if defines("post") && !defines("get") => "POST",
            _ => "GET",
        };
        let attribute = |name: &str| {
            body.iter().find_map(|line| line.trim_start().strip_prefix(name)?.trim_start().strip_prefix('=').and_then(|value| literal(value, Syntax::Python)))
        };
        let lookup = attribute("lookup_url_kwarg").or_else(|| attribute("lookup_field")).unwrap_or_else(|| "pk".to_string());
        return Some(PyView {
            name: class,
            method: verb,
            signature: None,
            member: Some(method),
            action: action.map(|(detail, path, _)| (detail, path)),
            lookup,
        });
    }
    let name = def_name(lines[outer])?;
    let mut method = None;
    // Its decorators, each read whole (`@api_view(\n    ["POST"]\n)`).
    for (_, decorator) in crate::conventions::annotations_above(lines, outer, '@') {
        let decorator = decorator.as_str();
        if decorator.contains("require_POST") {
            method = Some("POST");
        } else if decorator.contains("require_GET") || decorator.contains("require_safe") {
            method = Some("GET");
        } else if decorator.starts_with("@require_http_methods") || decorator.starts_with("@api_view") {
            method = decorator.split_once('(').and_then(|(_, rest)| crate::conventions::first_literal(rest)).and_then(|verb| method_of(&verb)).or(method);
        }
    }
    let body: Vec<&str> = lines[outer + 1..].iter().take_while(|line| line.trim().is_empty() || indentation(line) > 0).copied().collect();
    let body = body.join("\n");
    // A view that reads a form, files, a parsed body, or the raw body (`request.body`,
    // `json.loads(request.body)`, `request.read()`, `request.stream`): a GET carries none.
    let posts = [
        "request.POST", "request.FILES", "request.data", "request.body", "request.read(", "request.readline", "request.stream", "method == \"POST\"",
        "method == 'POST'",
    ]
    .iter()
    .any(|read| body.contains(read));
    let method = method.unwrap_or(if posts { "POST" } else { "GET" });
    // The signature, up to its closing parenthesis.
    let header = lines[outer..].iter().take(30).copied().collect::<Vec<_>>().join("\n");
    let open = header.find('(')?;
    let close = closing(&header, open, Syntax::Python)?;
    let mut names = Vec::new();
    let mut required = Vec::new();
    let mut rest = false;
    for (position, parameter) in split_top(&header[open + 1..close], ",", Syntax::Python).into_iter().enumerate() {
        if parameter.starts_with("**") {
            rest = true;
            continue;
        }
        if position == 0 || parameter.starts_with('*') || parameter == "/" {
            continue;
        }
        let name: String = parameter.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        if !split_top(parameter, "=", Syntax::Python).get(1).is_some_and(|default| !default.is_empty()) {
            required.push(name.clone());
        }
        names.push(name);
    }
    Some(PyView { name, method, signature: Some(Signature { names, required, rest }), member: None, action: None, lookup: String::new() })
}

/// The route a REST framework router gives the view set method that holds the finding:
/// `<prefix>/` for the collection (`list`, `create`), `<prefix>/<lookup>/` for one object
/// (`retrieve`, `update`, `partial_update`, `destroy`), an `@action`'s URL path below either.
fn view_set_route(base: &str, view: &PyView, slash: &str) -> Option<String> {
    let collection = format!("{}{slash}", base.trim_end_matches('/'));
    let object = format!("{}/<{}>{slash}", base.trim_end_matches('/'), view.lookup);
    let member = view.member.as_deref()?;
    Some(match &view.action {
        Some((true, path)) => format!("{}/{path}{slash}", object.trim_end_matches('/')),
        Some((false, path)) => format!("{}/{path}{slash}", collection.trim_end_matches('/')),
        None => match member {
            "retrieve" | "update" | "partial_update" | "destroy" | "perform_update" | "perform_destroy" | "get_object" => object,
            "list" | "create" | "perform_create" => collection,
            // A helper both use (`get_queryset`, `get_serializer_class`): the collection's.
            name if name.starts_with("get_") || name.starts_with("filter_") => collection,
            _ => return None,
        },
    })
}

/// Records the routes of the view set `view` (in `target`) that the REST framework router
/// `router`, made in `file`, registers under `prefix`; true when `router` is such a router.
fn router_routes(tree: &Tree, file: &str, router: &str, prefix: &str, view: &PyView, target: &str, found: &mut Vec<(String, bool)>) -> bool {
    let Some(text) = tree.text(file) else { return false };
    let Some((constructor, open)) = py_constructed(&text, router) else { return false };
    if !constructor.ends_with("Router") {
        return false;
    }
    let arguments = closing(&text, open, Syntax::Python).map(|end| &text[open + 1..end]).unwrap_or("");
    let slash = if keyword(&split_top(arguments, ",", Syntax::Python), "trailing_slash", '=') == Some("False") { "" } else { "/" };
    let imports = py_imports(file, &text);
    for call in calls(&text, &["register"], Syntax::Python) {
        if call.receiver != router {
            continue;
        }
        let args = split_top(call.args, ",", Syntax::Python);
        let Some(registered) = args.first().and_then(|first| literal(first, Syntax::Python)) else { continue };
        let Some(view_set) = args.get(1).copied().or_else(|| keyword(&args, "viewset", '=')) else { continue };
        if !py_refers(view_set, &imports, file, target, &view.name) {
            continue;
        }
        let registered = registered.trim_start_matches('^').trim_end_matches('$').trim_matches('/');
        if let Some(route) = view_set_route(&format!("{prefix}{registered}"), view, slash) {
            found.push((format!("/{}", route.trim_start_matches('/')), false));
        }
    }
    true
}

/// A `re_path`/`url` regular expression as a route: named groups become placeholders; `None`
/// for one that matches more than one spelling (classes, repetitions, alternatives).
fn regex_route(pattern: &str) -> Option<String> {
    let mut text = pattern.strip_prefix('^').unwrap_or(pattern);
    if let Some(stripped) = text.strip_suffix('$') {
        if !stripped.ends_with('\\') {
            text = stripped;
        }
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        match chars[index] {
            '\\' => {
                let next = *chars.get(index + 1)?;
                if !"./-_~:@!,;=".contains(next) {
                    return None;
                }
                out.push(next);
                index += 2;
            }
            '(' => {
                let rest: String = chars[index..].iter().collect();
                let name = rest.strip_prefix("(?P<")?.split('>').next()?.to_string();
                let mut depth = 0;
                let mut class = false;
                let mut end = index;
                while end < chars.len() {
                    match chars[end] {
                        '\\' => end += 1,
                        '[' => class = true,
                        ']' => class = false,
                        '(' if !class => depth += 1,
                        ')' if !class => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    end += 1;
                }
                if end >= chars.len() || chars.get(end + 1) == Some(&'?') {
                    return None;
                }
                out.push_str(&format!("<{name}>"));
                index = end + 1;
            }
            '?' if out.ends_with('/') && index + 1 == chars.len() => index += 1,
            '[' | ']' | ')' | '*' | '+' | '?' | '|' | '{' | '}' | '^' | '$' => return None,
            other => {
                out.push(other);
                index += 1;
            }
        }
    }
    Some(out)
}

/// The route of the view that holds `index` of `file`, from the url confs the project's
/// `ROOT_URLCONF` includes (method by the view: a class view's method, a function view's
/// decorators or what its body reads).
pub fn django(root: &Path, file: &str, lines: &[&str], index: usize) -> Option<(String, String)> {
    let view = py_view(lines, index)?;
    let base = nearest(root, file, holds_any(&["manage.py"])).or_else(|| nearest(root, file, holds_any(PYTHON_MANIFESTS))).unwrap_or_default();
    let tree = Tree::walk(root, &base, &["py"], Syntax::Python);
    let found = django_routes(&tree, &Target { file, wanted: Wanted::View(&view) });
    let callable: Vec<(String, String)> = found
        .into_iter()
        .filter(|(route, extra)| {
            let Some(signature) = &view.signature else { return true };
            let names: Vec<&str> = route.split('/').filter_map(crate::exploit::placeholder_name).collect();
            names.iter().all(|name| signature.rest || signature.names.iter().any(|parameter| parameter == name))
                && (*extra || signature.required.iter().all(|parameter| names.contains(&parameter.as_str())))
        })
        .map(|(route, _)| (view.method.to_string(), route))
        .collect();
    most_specific(callable)
}

/// The project's root url confs: the modules `ROOT_URLCONF` names, else the `urls.py` beside a
/// settings or server module, else the only `urls.py`.
fn root_urlconfs(tree: &Tree) -> Vec<String> {
    let settings = |file: &&String| file.contains("settings");
    let mut modules = BTreeSet::new();
    for pass in 0..2 {
        for file in tree.files.iter().filter(|file| (pass == 0) == settings(file)) {
            let Some(text) = tree.text(file).filter(|text| text.contains("ROOT_URLCONF")) else { continue };
            for line in text.lines() {
                if let Some(value) = line.trim_start().strip_prefix("ROOT_URLCONF").and_then(|rest| rest.trim_start().strip_prefix('=')).and_then(|value| literal(value, Syntax::Python)) {
                    modules.insert(value);
                }
            }
        }
        if !modules.is_empty() {
            break;
        }
    }
    let mut roots: Vec<String> = modules
        .iter()
        .filter_map(|module| py_module_file(tree, &Module { parts: module.split('.').map(str::to_string).collect(), anchored: false }, ""))
        .collect();
    if roots.is_empty() {
        let urls: Vec<&String> = tree.files.iter().filter(|file| file.ends_with("urls.py") && (*file == "urls.py" || file.ends_with("/urls.py"))).collect();
        roots = urls
            .iter()
            .filter(|file| {
                let directory = Path::new(file.as_str()).parent().unwrap_or(Path::new(""));
                ["settings.py", "wsgi.py", "asgi.py"].iter().any(|beside| tree.root.join(directory).join(beside).is_file())
            })
            .map(|file| file.to_string())
            .collect();
        if roots.is_empty() && urls.len() == 1 {
            roots.push(urls[0].clone());
        }
    }
    roots.sort();
    roots.dedup();
    roots
}

/// The routes (with whether the pattern gives extra keyword arguments) the url confs from the
/// project's root give `target`.
fn django_routes(tree: &Tree, target: &Target) -> Vec<(String, bool)> {
    let mut found = Vec::new();
    let mut visited = HashSet::new();
    for urlconf in root_urlconfs(tree) {
        let Some(text) = tree.text(&urlconf) else { continue };
        let imports = py_imports(&urlconf, &text);
        visited.insert((urlconf.clone(), String::new()));
        django_patterns(tree, &urlconf, &text, &imports, "", 0, target, &mut found, &mut visited);
    }
    found
}

/// What a route is looked for: in the file that defines it, a view, or an object whose `urls`
/// a pattern includes (a Django Ninja API).
struct Target<'v> {
    file: &'v str,
    wanted: Wanted<'v>,
}

enum Wanted<'v> {
    View(&'v PyView),
    Urls(&'v str),
}

/// The file whose module makes the REST framework router `router` named in `file`: `file`
/// itself, or the module it imports the router from.
fn router_file(tree: &Tree, file: &str, imports: &[Import], router: &str) -> Option<String> {
    if !router.bytes().all(is_ident) {
        return None;
    }
    if tree.text(file).is_some_and(|text| py_constructed(&text, router).is_some()) {
        return Some(file.to_string());
    }
    let import = imports.iter().find(|import| import.local == router && import.member.is_some())?;
    py_module_file(tree, &import.module, file)
}

/// Records, in `found`, the routes of `text`'s url patterns (under `prefix`) that reach the
/// target view, following includes and REST framework routers; each with whether the pattern
/// gives the view extra keyword arguments.
#[allow(clippy::too_many_arguments)]
fn django_patterns(
    tree: &Tree,
    file: &str,
    text: &str,
    imports: &[Import],
    prefix: &str,
    depth: usize,
    target: &Target,
    found: &mut Vec<(String, bool)>,
    visited: &mut HashSet<(String, String)>,
) {
    if depth > MAX_NESTING {
        return;
    }
    // True when `object.urls` is the urls of the object looked for.
    let urls_of = |object: &str| match target.wanted {
        Wanted::Urls(name) => py_refers(object, imports, file, target.file, name),
        Wanted::View(_) => false,
    };
    // `urlpatterns += router.urls` (outside any `include`): the router's routes at this prefix.
    for (at, _) in text.match_indices(".urls") {
        let router: String = text[..at].chars().rev().take_while(|c| c.is_alphanumeric() || *c == '_').collect::<Vec<_>>().into_iter().rev().collect();
        let before = text[..at - router.len()].trim_end();
        if router.is_empty() || before.ends_with('(') || before.ends_with('.') || !(before.ends_with('=') || before.ends_with('+')) {
            continue;
        }
        let Wanted::View(view) = target.wanted else { continue };
        if let Some(made_in) = router_file(tree, file, imports, &router) {
            if visited.insert((format!("{made_in}#{router}"), prefix.to_string())) {
                router_routes(tree, &made_in, &router, prefix, view, target.file, found);
            }
        }
    }
    for call in calls(text, &["path", "re_path", "url"], Syntax::Python) {
        if !call.receiver.is_empty() {
            continue;
        }
        let args = split_top(call.args, ",", Syntax::Python);
        if args.len() < 2 {
            continue;
        }
        let Some(written) = literal(args[0], Syntax::Python) else { continue };
        let Some(segment) = (if call.name == "path" { Some(written) } else { regex_route(&written) }) else { continue };
        let route = format!("{prefix}{segment}");
        let view = args[1];
        if let Some(inner) = view.strip_prefix("include").map(str::trim_start).filter(|inner| inner.starts_with('(')) {
            let Some(close) = closing(inner, 0, Syntax::Python) else { continue };
            let included = split_top(&inner[1..close], ",", Syntax::Python);
            let Some(first) = included.first().copied() else { continue };
            if first.starts_with('[') {
                // An inline list of patterns.
                django_patterns(tree, file, first, imports, &route, depth + 1, target, found, visited);
                continue;
            }
            // `include('app.urls')`, `include(('app.urls', 'app'))`, `include(app_urls)`.
            let first = match first.strip_prefix('(').and_then(|tuple| tuple.strip_suffix(')')) {
                Some(tuple) => split_top(tuple, ",", Syntax::Python).first().copied().unwrap_or(""),
                None => first,
            };
            // `include(api.urls)`: the object looked for.
            if first.strip_suffix(".urls").is_some_and(urls_of) {
                found.push((format!("/{}", route.trim_start_matches('/')), false));
                continue;
            }
            // `include(router.urls)`: a REST framework router's view sets.
            if let Some(made_in) = first.strip_suffix(".urls").and_then(|router| router_file(tree, file, imports, router)) {
                let router = first.trim_end_matches(".urls");
                if let Wanted::View(view) = target.wanted {
                    if visited.insert((format!("{made_in}#{router}"), route.clone())) {
                        router_routes(tree, &made_in, router, &route, view, target.file, found);
                    }
                }
                continue;
            }
            let module = match literal(first, Syntax::Python) {
                Some(dotted) => Some(Module { parts: dotted.split('.').map(str::to_string).collect(), anchored: false }),
                None => py_module_of(first, imports),
            };
            let Some(included_file) = module.and_then(|module| py_module_file(tree, &module, file)) else { continue };
            if !visited.insert((included_file.clone(), route.clone())) {
                continue;
            }
            let Some(included_text) = tree.text(&included_file) else { continue };
            let included_imports = py_imports(&included_file, &included_text);
            django_patterns(tree, &included_file, &included_text, &included_imports, &route, depth + 1, target, found, visited);
            continue;
        }
        let extra = args.get(2).is_some_and(|third| third.starts_with('{'));
        let wanted = match target.wanted {
            Wanted::View(wanted) => wanted,
            Wanted::Urls(_) => {
                // `path("api/", api.urls)`: a Django Ninja API's patterns under the route.
                if view.strip_suffix(".urls").is_some_and(urls_of) {
                    found.push((format!("/{}", route.trim_start_matches('/')), false));
                }
                continue;
            }
        };
        if let Some(dotted) = literal(view, Syntax::Python) {
            // A view named by its dotted path (Django before 2.0).
            if let Some((module, name)) = dotted.rsplit_once('.') {
                let module = Module { parts: module.split('.').map(str::to_string).collect(), anchored: false };
                if name == wanted.name && names_file(&module, target.file) {
                    found.push((format!("/{}", route.trim_start_matches('/')), extra));
                }
            }
            continue;
        }
        // `views.fn`, `ItemView.as_view()`, `login_required(views.fn)`: any name in it. A view
        // set's `as_view({'get': 'list'})` maps methods itself: only to the one named.
        if view.contains("as_view({") && wanted.member.as_ref().is_some_and(|member| !view.contains(&format!("'{member}'")) && !view.contains(&format!("\"{member}\""))) {
            continue;
        }
        let cleaned = view.replace(".as_view", "");
        let names = cleaned.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.')).filter(|name| !name.is_empty());
        if names.into_iter().any(|name| py_refers(name, imports, file, target.file, &wanted.name)) {
            found.push((format!("/{}", route.trim_start_matches('/')), extra));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Django Ninja: an API's routers (`add_router`), and the url conf that includes the API.

#[derive(Clone, Copy, PartialEq)]
enum Ninja {
    Api,
    Router,
}

/// The Django Ninja object `name` stands for in `file`: made there (`api = NinjaAPI()`,
/// `router = Router()` with ninja imported) or imported from the module that makes it. The file
/// that makes it, its name there, and what it is.
fn ninja_object(tree: &Tree, file: &str, name: &str) -> Option<(String, String, Ninja)> {
    let text = tree.text(file)?;
    let (made_in, name, text) = match py_constructed(&text, name) {
        Some(_) => (file.to_string(), name.to_string(), text),
        None => {
            let import = py_imports(file, &text).into_iter().find(|import| import.local == name && import.member.is_some())?;
            let made_in = py_module_file(tree, &import.module, file)?;
            let text = tree.text(&made_in)?;
            (made_in, import.member?, text)
        }
    };
    let (constructor, _) = py_constructed(&text, &name)?;
    let kind = if constructor.ends_with("NinjaAPI") || constructor == "NinjaExtraAPI" {
        Ninja::Api
    } else if constructor == "Router" && text.contains("ninja") {
        Ninja::Router
    } else {
        return None;
    };
    Some((made_in, name, kind))
}

/// Django Ninja's path normalization: doubled slashes collapsed.
fn ninja_normalize(path: &str) -> String {
    let mut path = path.to_string();
    while path.contains("//") {
        path = path.replace("//", "/");
    }
    path
}

/// The routes Django Ninja serves the operation `path` of `receiver` (a `NinjaAPI` or a Ninja
/// `Router`, made in `file` or imported into it) at, with Ninja's `{param}` as Django's
/// `<param>`: `None` when the receiver is no Ninja object, `Some(None)` when it is one but no
/// route is certain (a router no API adds, an API no url conf includes, a prefix that is not
/// a constant).
pub fn ninja(root: &Path, file: &str, receiver: &str, path: &str) -> Option<Option<Vec<String>>> {
    let text = std::fs::read_to_string(root.join(file)).ok()?;
    // Made here by something else: no Ninja object (and no program walk).
    if py_constructed(&text, receiver).is_some_and(|(constructor, _)| !constructor.ends_with("NinjaAPI") && constructor != "NinjaExtraAPI" && constructor != "Router") {
        return None;
    }
    let base = nearest(root, file, holds_any(&["manage.py"])).or_else(|| nearest(root, file, holds_any(PYTHON_MANIFESTS))).unwrap_or_default();
    let tree = Tree::walk(root, &base, &["py"], Syntax::Python);
    let (made_in, name, kind) = ninja_object(&tree, file, receiver)?;
    let mut visited = HashSet::new();
    let Ok(mounts) = ninja_mounts(&tree, &made_in, &name, kind, 0, &mut visited) else { return Some(None) };
    let routes: Vec<String> = mounts
        .into_iter()
        .map(|(django, prefix)| {
            let parts: Vec<&str> = [prefix.as_str(), path].into_iter().filter(|part| !part.is_empty()).collect();
            let route = ninja_normalize(&parts.join("/")).trim_start_matches('/').replace('{', "<").replace('}', ">");
            format!("{django}{route}")
        })
        .collect();
    Some((!routes.is_empty()).then_some(routes))
}

/// Where the Ninja object `name` of `file` is served: (the url conf route that includes its API's
/// `urls`, the Ninja prefix of its operations below it).
fn ninja_mounts(tree: &Tree, file: &str, name: &str, kind: Ninja, depth: usize, visited: &mut HashSet<(String, String)>) -> Result<Vec<(String, String)>, ()> {
    // (Visited only along the current chain: a cycle has no route.)
    let key = (file.to_string(), name.to_string());
    if depth > MAX_NESTING || !visited.insert(key.clone()) {
        return Err(());
    }
    let mounts = ninja_mounts_of(tree, file, name, kind, depth, visited);
    visited.remove(&key);
    mounts
}

fn ninja_mounts_of(tree: &Tree, file: &str, name: &str, kind: Ninja, depth: usize, visited: &mut HashSet<(String, String)>) -> Result<Vec<(String, String)>, ()> {
    if kind == Ninja::Api {
        let included = django_routes(tree, &Target { file, wanted: Wanted::Urls(name) });
        if included.is_empty() {
            return Err(());
        }
        return Ok(included.into_iter().map(|(route, _)| (route, String::new())).collect());
    }
    // A router: the prefix of every `add_router` of it, on an API or on another router.
    let mut mounts = Vec::new();
    for (other, other_text) in tree.containing("add_router", Some(file)) {
        let imports = py_imports(&other, &other_text);
        for call in calls(&other_text, &["add_router"], Syntax::Python) {
            let args = split_top(call.args, ",", Syntax::Python);
            let Some(router) = py_argument(&args, 1, "router") else { continue };
            // The router itself, or its dotted path (`"events.api.router"`).
            let added = match literal(router, Syntax::Python) {
                Some(dotted) => dotted.rsplit_once('.').is_some_and(|(module, last)| {
                    last == name && names_file(&Module { parts: module.split('.').map(str::to_string).collect(), anchored: false }, file)
                }),
                None => py_refers(router, &imports, &other, file, name),
            };
            if !added {
                continue;
            }
            let (parent_file, parent, parent_kind) = ninja_object(tree, &other, call.receiver).ok_or(())?;
            let prefix = py_value(tree, py_argument(&args, 0, "prefix").ok_or(())?)?;
            for (django, above) in ninja_mounts(tree, &parent_file, &parent, parent_kind, depth + 1, visited)? {
                let prefix = match parent_kind {
                    Ninja::Api => prefix.clone(),
                    Ninja::Router => ninja_normalize(&format!("{above}/{prefix}")).trim_start_matches('/').to_string(),
                };
                mounts.push((django, prefix));
            }
        }
    }
    if mounts.is_empty() {
        return Err(());
    }
    Ok(mounts)
}

// ---------------------------------------------------------------------------------------------
// Express and Koa: routers mounted with `use`.

/// What a name in another file is bound to in the router's file: its default export (or the
/// whole CommonJS module), one named export, or the module's namespace.
#[derive(Clone, Debug, PartialEq)]
enum Binding {
    Default,
    Named(String),
    Namespace,
}

const SCRIPT_EXTENSIONS: &[&str] = &["js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx"];

fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// The file a module specifier names, from `importer` (relative specifiers, and the `@/`/`~/`
/// aliases for the program's `src`).
fn script_resolve(root: &Path, base: &str, importer: &str, specifier: &str) -> Option<String> {
    let joined = if specifier.starts_with("./") || specifier.starts_with("../") || specifier == "." || specifier == ".." {
        let directory = importer.rsplit_once('/').map_or("", |(directory, _)| directory);
        normalize(&format!("{directory}/{specifier}"))
    } else {
        let rest = specifier.strip_prefix("@/").or(specifier.strip_prefix("~/"))?;
        normalize(&format!("{base}/src/{rest}"))
    };
    let stem = ["js", "mjs", "cjs", "jsx"].iter().find_map(|extension| joined.strip_suffix(&format!(".{extension}"))).unwrap_or(&joined);
    let mut candidates = vec![joined.clone()];
    candidates.extend(SCRIPT_EXTENSIONS.iter().map(|extension| format!("{stem}.{extension}")));
    candidates.extend(SCRIPT_EXTENSIONS.iter().map(|extension| format!("{joined}/index.{extension}")));
    candidates.into_iter().find(|candidate| root.join(candidate).is_file())
}

/// The names `text` (in `importer`) binds to `target`'s exports: `const x = require('./t')`,
/// `const { a, b: c } = require('./t')`, `require('./t').x`, `import x, { a as b } from './t'`,
/// `import * as ns from './t'`.
fn script_bindings(root: &Path, base: &str, importer: &str, text: &str, target: &str) -> Vec<(String, Binding)> {
    let mut bindings = Vec::new();
    let bytes = text.as_bytes();
    let resolves = |specifier: &str| script_resolve(root, base, importer, specifier).as_deref() == Some(target);
    let mut at = 0;
    while let Some(found) = text[at..].find("require(") {
        let start = at + found;
        at = start + 8;
        if start > 0 && is_ident(bytes[start - 1]) {
            continue;
        }
        let Some(close) = closing(text, start + 7, Syntax::Script) else { continue };
        if !literal(&text[start + 8..close], Syntax::Script).is_some_and(|specifier| resolves(&specifier)) {
            continue;
        }
        let after = text[close + 1..].trim_start();
        let member = after.strip_prefix('.').map(|rest| rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$').collect::<String>());
        let statement = text[..start].rsplit(['\n', ';']).next().unwrap_or("").trim_end();
        let Some(left) = statement.strip_suffix('=') else { continue };
        let left = left.trim();
        let left = ["const ", "let ", "var ", "import "].iter().find_map(|keyword| left.rsplit_once(keyword).map(|(_, rest)| rest)).unwrap_or(left).trim();
        if let Some(inner) = left.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) {
            for item in inner.split(',') {
                let (exported, local) = item.split_once(':').map_or((item.trim(), item.trim()), |(exported, local)| (exported.trim(), local.trim()));
                if !exported.is_empty() {
                    bindings.push((local.to_string(), Binding::Named(exported.to_string())));
                }
            }
        } else if !left.is_empty() && left.bytes().all(is_ident) {
            let binding = match member.as_deref() {
                None | Some("default") => Binding::Default,
                Some(name) => Binding::Named(name.to_string()),
            };
            bindings.push((left.to_string(), binding));
        }
    }
    let mut at = 0;
    while let Some(found) = text[at..].find("import") {
        let start = at + found;
        at = start + 6;
        if start > 0 && is_ident(bytes[start - 1]) || bytes.get(start + 6).is_some_and(|byte| is_ident(*byte)) {
            continue;
        }
        let line_before = text[..start].rsplit('\n').next().unwrap_or("").trim();
        if !(line_before.is_empty() || line_before.ends_with(';')) {
            continue;
        }
        // The clause runs to `from '<specifier>'`.
        let rest = &text[start + 6..];
        let Some(from) = keyword_from(rest) else { continue };
        let clause = rest[..from].trim();
        if clause.contains([';', '\'', '"', '`']) || clause.starts_with("type ") {
            continue;
        }
        let after = rest[from + 4..].trim_start();
        let end = literal_end(after.as_bytes(), 0, Syntax::Script).unwrap_or(0);
        if !literal(&after[..end], Syntax::Script).is_some_and(|specifier| resolves(&specifier)) {
            continue;
        }
        let (default, named) = match clause.find('{') {
            Some(open) => (clause[..open].trim().trim_end_matches(',').trim(), Some(clause[open..].trim())),
            None => (clause, None),
        };
        for part in default.split(',').map(str::trim).filter(|part| !part.is_empty()) {
            if let Some(namespace) = part.strip_prefix("* as ") {
                bindings.push((namespace.trim().to_string(), Binding::Namespace));
            } else if part.bytes().all(is_ident) {
                bindings.push((part.to_string(), Binding::Default));
            }
        }
        if let Some(named) = named.and_then(|named| named.strip_prefix('{')).and_then(|named| named.split('}').next()) {
            for item in named.split(',').map(str::trim).filter(|item| !item.is_empty()) {
                let (exported, local) = item.split_once(" as ").map_or((item, item), |(exported, local)| (exported.trim(), local.trim()));
                bindings.push((local.to_string(), if exported == "default" { Binding::Default } else { Binding::Named(exported.to_string()) }));
            }
        }
    }
    bindings
}

/// Where the `from` keyword of an import clause starts in `rest` (the text after `import`).
fn keyword_from(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    let mut search = 0;
    while let Some(found) = rest[search..].find("from") {
        let at = search + found;
        search = at + 4;
        if rest[..at].contains(';') || at > 4000 {
            return None;
        }
        let before = at == 0 || bytes[at - 1].is_ascii_whitespace() || bytes[at - 1] == b'}';
        if before && rest[at + 4..].trim_start().starts_with(['\'', '"']) {
            return Some(at);
        }
    }
    None
}

/// The identifier a file exports as its default (`module.exports = x`, `export default x`):
/// `Some("")` when it exports something else, `None` when it has no default export.
fn default_export(text: &str) -> Option<String> {
    let common = text
        .match_indices("module.exports")
        .find_map(|(at, _)| text[at + "module.exports".len()..].trim_start().strip_prefix('=').filter(|rest| !rest.starts_with('=')));
    let after = common.or_else(|| text.find("export default ").map(|at| &text[at + "export default ".len()..]))?;
    let after = after.trim_start();
    let value: String = after.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$').collect();
    let rest = after[value.len()..].trim_start();
    let plain = !value.is_empty() && !["function", "class", "async", "new"].contains(&value.as_str()) && (rest.is_empty() || rest.starts_with([';', '\n', '\r']));
    Some(if plain { value } else { String::new() })
}

/// True when `name`, exported by the router's file, is the router `receiver`.
fn exports_as(text: &str, name: &str, receiver: &str) -> bool {
    name == receiver
        || text.contains(&format!("exports.{name} = {receiver}"))
        || text.contains(&format!("{receiver} as {name}"))
        || text.contains(&format!("{name}: {receiver}"))
}

/// The prefixes the router `receiver` of `file`, registering a route on line `line` (0-based),
/// is served under: the paths every `use` that mounts it adds (in this file, or in another that
/// requires or imports it, nested routers followed up to the application), and a Koa router's
/// own prefix; a Hono application's `route` mounts and base paths; a Fastify plugin's
/// registrations.
pub fn script_prefixes(root: &Path, file: &str, receiver: &str, line: usize) -> Mounted {
    let base = nearest(root, file, holds_any(&["package.json"])).unwrap_or_default();
    let tree = Tree::walk(root, &base, SCRIPT_EXTENSIONS, Syntax::Script);
    let at = tree.text(file).map_or(0, |text| text.split_inclusive('\n').take(line).map(str::len).sum());
    script_mounted(&tree, &base, file, receiver, at)
}

/// `script_prefixes` for the registration at offset `at` of `file`, in a tree already walked.
fn script_mounted(tree: &Tree, base: &str, file: &str, receiver: &str, at: usize) -> Mounted {
    match fastify_prefixes(tree, base, file, receiver, at, 0) {
        Some(Ok(prefixes)) => return Mounted::At(prefixes),
        Some(Err(())) => return Mounted::Unresolvable,
        None => {}
    }
    let mut visited = HashSet::new();
    match script_prefixes_in(tree, base, file, receiver, 0, &mut visited) {
        Ok(Some(prefixes)) => Mounted::At(prefixes),
        Ok(None) => Mounted::Unknown,
        Err(()) => Mounted::Unresolvable,
    }
}

/// The verbs a registration is made with (`router.post(path, …handlers)`).
const SCRIPT_VERBS: &[&str] = &["get", "post", "put", "patch", "delete", "all"];

/// The route of the script function that holds line `line` (0-based) of `file` when the function
/// is a handler registered by its name, not written inline in the registration: exported and
/// registered by a module that imports it (`router.post('/ping', auth, appHandler.ping)`, where
/// `appHandler = require('../core/appHandler')` and that module has `module.exports.ping =
/// function (req, res) {…}`, `exports.ping =`, `export function ping`, `export const ping =`, a
/// controller object `module.exports = { ping }` or `{ ping: function … }`), or registered by the
/// same file after it is declared (`app.post('/ping', ping)`). The registration's path goes under
/// the prefixes its router is served at (`script_prefixes`, router factories included).
/// `None` when no registration names an enclosing function; `Some(None)` when one does but
/// where its router is served is not certain.
pub fn script_handler_route(root: &Path, file: &str, line: usize) -> Option<Option<(String, String)>> {
    let base = nearest(root, file, holds_any(&["package.json"])).unwrap_or_default();
    let tree = Tree::walk(root, &base, SCRIPT_EXTENSIONS, Syntax::Script);
    let text = tree.text(file)?;
    let start: usize = text.split_inclusive('\n').take(line).map(str::len).sum();
    let at = start + text.get(start..)?.lines().next().map_or(0, |row| row.len() - row.trim_start().len());
    let stem = Path::new(file).file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default();
    let module = if stem == "index" { Path::new(file).parent().and_then(Path::file_name).map(|name| name.to_string_lossy().into_owned()).unwrap_or_default() } else { stem };
    let exported = Some(default_export(&text).unwrap_or_default());
    // The enclosing functions, innermost first: a callback in the handler has no name to be
    // registered by, the handler around it does.
    for function in enclosing_functions(&text, at) {
        let Some((name, default)) = handler_identity(&text, &function) else { continue };
        let sought = Sought { file, text: &text, name: name.as_deref().unwrap_or(DEFAULT_EXPORT), default, exported: exported.clone() };
        // The files that can name it: by its name, or by the module's for a default export.
        let needle = name.as_deref().unwrap_or(&module);
        if needle.is_empty() {
            continue;
        }
        let mut routes = Vec::new();
        let mut registered = false;
        for (other, other_text) in tree.containing(needle, Some(file)) {
            let same = other == file;
            if !same && !other_text.contains(&module) {
                continue;
            }
            let bindings = if same { Vec::new() } else { script_bindings(tree.root, &base, &other, &other_text, file) };
            if !same && bindings.is_empty() && !other_text.contains("require(") && !other_text.contains("import(") {
                continue;
            }
            for call in nested_calls(&other_text, SCRIPT_VERBS, Syntax::Script) {
                let args = split_top(call.args, ",", Syntax::Script);
                if args.len() < 2 || !args[1..].iter().any(|argument| refers_to(&tree, &base, &other, &bindings, &sought, argument)) {
                    continue;
                }
                let Ok(path) = script_value(&tree, &other_text, args[0], 0) else { continue };
                if !path.starts_with('/') {
                    continue;
                }
                let receiver = if call.receiver.is_empty() {
                    match other_text.as_bytes().get(call.at.wrapping_sub(1)) {
                        Some(b'.') => chain_owner(&other_text, call.at),
                        _ => None,
                    }
                } else {
                    Some(call.receiver.to_string())
                };
                let Some(receiver) = receiver else { continue };
                registered = true;
                let method = if call.name == "all" { "GET" } else { method_of(call.name).unwrap_or("GET") };
                match script_mounted(&tree, &base, &other, &receiver, call.at) {
                    Mounted::At(prefixes) if prefixes.iter().any(|prefix| !prefix.is_empty() && prefix != "/") => {
                        routes.extend(prefixes.iter().map(|prefix| (method.to_string(), join_route(prefix, &path))));
                    }
                    Mounted::Unresolvable => {}
                    _ => routes.push((method.to_string(), path.clone())),
                }
            }
        }
        if registered {
            return Some(most_specific(routes));
        }
    }
    None
}

/// How a registration names `function`: its name (declared, assigned, exported, or the key of
/// the object property it is), with whether it is its module's default export; `None` for an
/// anonymous function no registration can name.
fn handler_identity(text: &str, function: &ScriptFunction) -> Option<(Option<String>, bool)> {
    let identity = function_identity(text, function);
    if identity.name.is_some() || identity.default {
        return Some((identity.name, identity.default));
    }
    let before = text[..function.start].trim_end();
    let trailing = |text: &str| -> Option<String> {
        let text = text.trim_end().trim_end_matches(['\'', '"']);
        let name = &text[text.len() - text.bytes().rev().take_while(|byte| is_ident(*byte)).count()..];
        (!name.is_empty() && !name.as_bytes()[0].is_ascii_digit()).then(|| name.to_string())
    };
    // A property of an object (`ping: function (req, res) {`, `'ping': async (req, res) => {`).
    if let Some(key) = before.strip_suffix(':') {
        return trailing(key).map(|name| (Some(name), false));
    }
    // A class field (`ping = async (req, res) => {`, `ping: Handler = (req, res) => {`).
    let left = before.strip_suffix('=').filter(|left| !left.ends_with(['=', '!', '<', '>']))?;
    let statement = left.rsplit(['\n', ';', '{', '}']).next().unwrap_or(left).trim();
    // Past modifiers (`public`, `static readonly`) and before a type.
    let field = statement.split(':').next().unwrap_or(statement).split_whitespace().last().unwrap_or_default();
    let field = field.strip_prefix("this.").unwrap_or(field);
    (!field.is_empty() && field.bytes().all(is_ident)).then(|| (Some(field.to_string()), false))
}

/// The function of `text` that returns the module-level router `receiver` (`module.exports =
/// function () { router.get(…); return router }`): a factory, when the module does not also
/// export the router itself.
fn returning_function(text: &str, receiver: &str) -> Option<ScriptFunction> {
    let exported = default_export(text).as_deref() == Some(receiver)
        || text.lines().any(|line| {
            let line = line.trim().trim_end_matches(';');
            (line.contains("exports.") || line.starts_with("export ")) && (line.ends_with(&format!("= {receiver}")) || line.contains(&format!("{{ {receiver}")))
        });
    if exported {
        return None;
    }
    text.match_indices("return").find_map(|(at, _)| {
        let rest = text[at + 6..].trim_start();
        let named = rest.strip_prefix(receiver).is_some_and(|after| !after.starts_with(|c: char| c.is_alphanumeric() || c == '_' || c == '$'));
        if !named || (at > 0 && is_ident(text.as_bytes()[at - 1])) {
            return None;
        }
        enclosing_functions(text, at).into_iter().next()
    })
}

/// The object a chained registration on line `line` (0-based) of `file` belongs to: `app` for
/// `.post(…)` after `app.get(…)`, `users` after `const users = new Hono()` (`chain_owner`).
pub fn chain_receiver(root: &Path, file: &str, line: usize) -> Option<String> {
    let path = root.join(file);
    if std::fs::metadata(&path).ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    let text = blank_comments(&std::fs::read_to_string(path).ok()?, Syntax::Script);
    let start: usize = text.split_inclusive('\n').take(line).map(str::len).sum();
    let row = text.get(start..)?.lines().next()?;
    let dot = start + row.len() - row.trim_start().len();
    if text.as_bytes().get(dot) != Some(&b'.') {
        return None;
    }
    chain_owner(&text, dot + 1)
}

/// The receiver that stands for a module's anonymous default export
/// (`export default Router().use(…)`); no identifier can be spelled so.
const DEFAULT_EXPORT: &str = "export default";

/// The router a chained call (`.use` after a `)`) belongs to: `api` in
/// `const api = Router()\n  .use(a)\n  .use(b)`, the default export in
/// `export default Router().use('/api', api)`.
fn chain_owner(text: &str, at: usize) -> Option<String> {
    let bytes = text.as_bytes();
    let mut dot = at.checked_sub(1).filter(|dot| bytes[*dot] == b'.')?;
    for _ in 0..64 {
        // The end of the previous link of the chain: `…)`.
        let end = bytes[..dot].iter().rposition(|byte| !byte.is_ascii_whitespace())?;
        if bytes[end] != b')' {
            return None;
        }
        let mut depth = 0usize;
        let open = (0..=end).rev().find(|index| {
            match bytes[*index] {
                b')' => depth += 1,
                b'(' => depth -= 1,
                _ => {}
            }
            depth == 0
        })?;
        let start = open - bytes[..open].iter().rev().take_while(|byte| is_ident(**byte) || **byte == b'.').count();
        if bytes[start] == b'.' {
            dot = start;
            continue;
        }
        // The chain's head: a call on a named object (`app.get(…)`) belongs to the object; a
        // constructor's (`Router()`, `express.Router()`, `new Hono()`) to what it is assigned to.
        if let Some((object, rest)) = text[start..open].split_once('.') {
            let constructor = rest.rsplit('.').next().is_some_and(|last| last.starts_with(|c: char| c.is_ascii_uppercase()));
            if !constructor {
                return (!object.is_empty() && object != "this").then(|| object.to_string());
            }
        }
        let before = text[..start].trim_end();
        let before = match before.strip_suffix("new") {
            Some(rest) if !rest.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '$') => rest.trim_end(),
            _ => before,
        };
        if before.ends_with(DEFAULT_EXPORT) || before.ends_with("module.exports =") {
            return Some(DEFAULT_EXPORT.to_string());
        }
        let left = before.strip_suffix('=').filter(|left| !left.ends_with(['=', '!', '<', '>']))?.trim_end();
        let name = &left[left.len() - left.bytes().rev().take_while(|byte| is_ident(*byte)).count()..];
        return (!name.is_empty()).then(|| name.to_string());
    }
    None
}

/// The right side of `const|let|var name (: Type)? = …`, up to the end of its statement.
fn script_assignment<'t>(text: &'t str, name: &str) -> Option<&'t str> {
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(found) = text[at..].find(name) {
        let start = at + found;
        at = start + name.len();
        let before = text[..start].trim_end();
        let declared = ["const", "let", "var"].iter().any(|keyword| before.ends_with(keyword) && !before[..before.len() - keyword.len()].ends_with(|c: char| c.is_alphanumeric() || c == '_'));
        if !declared || bytes.get(at).is_some_and(|byte| is_ident(*byte)) {
            continue;
        }
        let rest = &text[at..];
        let rest = match rest.trim_start().strip_prefix(':') {
            Some(typed) => &typed[typed.find('=')?..],
            None => rest.trim_start(),
        };
        let value = rest.strip_prefix('=')?.trim_start();
        let offset = offset_in(text, value);
        let mut end = offset;
        // To the end of the statement: a `;`, or a line break no chained `.call` follows.
        let continued = |at: usize| bytes[at] == b'\n' && text[at..].trim_start().starts_with('.') && !text[at..].trim_start().starts_with("...");
        while end < bytes.len() && (!matches!(bytes[end], b';' | b'\n') || continued(end)) {
            if let Some(after) = literal_end(bytes, end, Syntax::Script) {
                end = after;
                continue;
            }
            if matches!(bytes[end], b'(' | b'[' | b'{') {
                end = closing(text, end, Syntax::Script).unwrap_or(bytes.len() - 1);
            }
            end += 1;
        }
        return Some(&text[offset..end.min(bytes.len())]);
    }
    None
}

/// The value of an expression naming a mount path: a literal, a template or concatenation of
/// constants, a constant (`const API = '/api'`, `process.env.X || '/api'`), first of an array.
fn script_value(tree: &Tree, text: &str, expression: &str, depth: usize) -> Result<String, ()> {
    let expression = expression.trim();
    if depth > 4 {
        return Err(());
    }
    if let Some(value) = literal(expression, Syntax::Script) {
        return Ok(value);
    }
    if let Some(inner) = expression.strip_prefix('`').and_then(|rest| rest.strip_suffix('`')) {
        let mut value = String::new();
        let mut rest = inner;
        while let Some((before, after)) = rest.split_once("${") {
            value.push_str(before);
            let (name, after) = after.split_once('}').ok_or(())?;
            value.push_str(&script_value(tree, text, name, depth + 1)?);
            rest = after;
        }
        value.push_str(rest);
        return Ok(value);
    }
    if let Some(inner) = expression.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        return script_value(tree, text, split_top(inner, ",", Syntax::Script).first().ok_or(())?, depth + 1);
    }
    for operator in ["||", "??"] {
        let alternatives = split_top(expression, operator, Syntax::Script);
        if alternatives.len() == 2 && alternatives[0].starts_with("process.env.") {
            return script_value(tree, text, alternatives[1], depth + 1);
        }
    }
    let parts = split_top(expression, "+", Syntax::Script);
    if parts.len() > 1 {
        return parts.iter().map(|part| script_value(tree, text, part, depth + 1)).collect();
    }
    let name = expression.rsplit('.').next().unwrap_or_default();
    if name.is_empty() || !name.bytes().all(is_ident) {
        return Err(());
    }
    if let Some(value) = script_assignment(text, name) {
        return script_value(tree, text, value, depth + 1);
    }
    // A constant of another file (a config module): one literal value for the name anywhere.
    let mut values = BTreeSet::new();
    for (_, other) in tree.containing(name, None) {
        for line in other.lines() {
            let Some(position) = line.find(name) else { continue };
            if position > 0 && is_ident(line.as_bytes()[position - 1]) {
                continue;
            }
            let rest = line[position + name.len()..].trim_start();
            let rest = rest.strip_prefix([':', '=']).filter(|rest| !rest.starts_with('=')).unwrap_or("");
            let rest = rest.trim().trim_end_matches([',', ';']);
            if let Some(value) = literal(rest, Syntax::Script) {
                values.insert(value);
            }
        }
    }
    if values.len() == 1 {
        Ok(values.into_iter().next().unwrap_or_default())
    } else {
        Err(())
    }
}

/// What a mount (or a registration) of another file is looked for: `name` of `file` (a router,
/// a factory, a plugin; `DEFAULT_EXPORT` for an anonymous default export), with whether it is
/// known to be the module's default export.
struct Sought<'t> {
    file: &'t str,
    text: &'t str,
    name: &'t str,
    default: bool,
    /// What the module exports as its default (`default_export`).
    exported: Option<String>,
}

/// True when `argument`, written in `other` (whose `bindings` name `sought.file`'s exports), is
/// what is sought: `name` (same file), `require('./x')`, `require('./x').member`,
/// `import('./x')`, an imported `name`, `name.member`.
fn refers_to(tree: &Tree, base: &str, other: &str, bindings: &[(String, Binding)], sought: &Sought, argument: &str) -> bool {
    let argument = argument.trim();
    let receiver = sought.name;
    if other == sought.file {
        return argument == receiver;
    }
    let loader = ["require(", "import("].into_iter().find(|loader| argument.starts_with(loader));
    let (head, member) = match loader {
        Some(loader) => match closing(argument, loader.len() - 1, Syntax::Script) {
            Some(close) => (&argument[..=close], argument[close + 1..].strip_prefix('.')),
            None => return false,
        },
        None => match argument.split_once('.') {
            Some((head, member)) => (head, Some(member)),
            None => (argument, None),
        },
    };
    // The module's default export is the one sought (or the file says nothing else).
    let default = || sought.default || receiver == DEFAULT_EXPORT || sought.exported.as_deref().is_none_or(|name| name == receiver);
    if let Some(inner) = loader.and_then(|loader| head.strip_prefix(loader)).and_then(|rest| rest.strip_suffix(')')) {
        if !literal(inner, Syntax::Script).is_some_and(|specifier| script_resolve(tree.root, base, other, &specifier).as_deref() == Some(sought.file)) {
            return false;
        }
        return match member {
            None | Some("default") => default(),
            Some(member) => exports_as(sought.text, member, receiver),
        };
    }
    bindings.iter().filter(|(local, _)| local == head).any(|(_, binding)| match (binding, member) {
        (Binding::Default, None) | (Binding::Default | Binding::Namespace, Some("default")) => default(),
        (Binding::Default | Binding::Namespace, Some(member)) => exports_as(sought.text, member, receiver),
        (Binding::Named(name), None) => exports_as(sought.text, name, receiver),
        _ => false,
    })
}

/// The function a call expression calls (`createApiRouter` in `createApiRouter()`,
/// `require('./api')` in `require('./api')(deps)`); `None` when the text is no call.
fn callee(expression: &str) -> Option<&str> {
    let expression = expression.trim();
    let bytes = expression.as_bytes();
    if bytes.last() != Some(&b')') {
        return None;
    }
    let mut depth = 0usize;
    let open = (0..bytes.len()).rev().find(|index| {
        match bytes[*index] {
            b')' => depth += 1,
            b'(' => depth -= 1,
            _ => {}
        }
        depth == 0
    })?;
    let callee = expression[..open].trim_end();
    let plain = !callee.is_empty() && callee.bytes().all(|byte| is_ident(byte) || byte == b'.');
    let loaded = ["require(", "import("].iter().any(|loader| callee.starts_with(loader)) && callee.ends_with(')');
    (plain || loaded).then_some(callee)
}

/// A function of a script.
struct ScriptFunction {
    /// Where its expression starts (`async`, `function`, its parameters).
    start: usize,
    /// Its parameters as written, without the parentheses.
    params: String,
    /// The braces of its body.
    open: usize,
    close: usize,
    /// The name it is declared with (`function name(`, a method).
    name: Option<String>,
}

impl ScriptFunction {
    /// The name of its first parameter (`fastify` in `(fastify: FastifyInstance, opts)`).
    fn first_param(&self) -> Option<&str> {
        let first = split_top(&self.params, ",", Syntax::Script).into_iter().next()?;
        let name = &first[..first.bytes().take_while(|byte| is_ident(*byte)).count()];
        (!name.is_empty()).then_some(name)
    }
}

/// The functions whose bodies hold the offset `at` of `text` (comments blanked), innermost first.
fn enclosing_functions(text: &str, at: usize) -> Vec<ScriptFunction> {
    let bytes = text.as_bytes();
    let mut open = Vec::new();
    let mut parentheses = HashMap::new();
    let mut index = 0;
    while index < at.min(bytes.len()) {
        if let Some(end) = literal_end(bytes, index, Syntax::Script) {
            index = end;
            continue;
        }
        match bytes[index] {
            b'(' | b'[' | b'{' => open.push(index),
            b')' | b']' | b'}' => {
                if let Some(start) = open.pop() {
                    if bytes[index] == b')' {
                        parentheses.insert(index, start);
                    }
                }
            }
            _ => {}
        }
        index += 1;
    }
    open.iter().rev().filter(|brace| bytes[**brace] == b'{').filter_map(|brace| function_at(text, *brace, &parentheses)).collect()
}

/// The function whose body is the brace at `brace`, when it is one: `function name(…) {`,
/// `(…) => {`, `async x => {`, `name(…) {` (a method), with a TypeScript return type or not.
fn function_at(text: &str, brace: usize, parentheses: &HashMap<usize, usize>) -> Option<ScriptFunction> {
    let before = text[..brace].trim_end();
    let (head, arrow) = match before.strip_suffix("=>") {
        Some(rest) => (rest.trim_end(), true),
        None => (before, false),
    };
    let trailing = head.len() - head.bytes().rev().take_while(|byte| is_ident(*byte)).count();
    if arrow && trailing < head.len() && !head[..trailing].trim_end().ends_with(':') {
        // `x => {`, `async x => {`.
        let lead = head[..trailing].trim_end();
        let start = if lead.ends_with("async") { lead.len() - 5 } else { trailing };
        return Some(ScriptFunction { start, params: head[trailing..].to_string(), open: brace, close: closing(text, brace, Syntax::Script).unwrap_or(text.len()), name: None });
    }
    // The parameters' closing parenthesis, past a return type (`): Promise<Router> {`).
    let close = if head.ends_with(')') {
        head.len() - 1
    } else {
        let close = head.rfind(')')?;
        let between = head[close + 1..].trim_start();
        if !between.starts_with(':') || between.contains([';', '{', '}', '=']) {
            return None;
        }
        close
    };
    let open = *parentheses.get(&close)?;
    let params = text[open + 1..close].to_string();
    let lead = text[..open].trim_end();
    let word_start = lead.len() - lead.bytes().rev().take_while(|byte| is_ident(*byte)).count();
    let word = &lead[word_start..];
    let async_before = |at: usize| {
        let before = text[..at].trim_end();
        if before.ends_with("async") && !before[..before.len() - 5].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '$') {
            before.len() - 5
        } else {
            at
        }
    };
    let body_close = closing(text, brace, Syntax::Script).unwrap_or(text.len());
    if arrow {
        let start = if word == "async" { word_start } else { open };
        return Some(ScriptFunction { start, params, open: brace, close: body_close, name: None });
    }
    match word {
        "" | "if" | "for" | "while" | "switch" | "catch" | "with" | "return" => None,
        "function" => Some(ScriptFunction { start: async_before(word_start), params, open: brace, close: body_close, name: None }),
        name => {
            let before = lead[..word_start].trim_end();
            let declared = before.strip_suffix('*').unwrap_or(before).trim_end();
            let start = if declared.ends_with("function") { async_before(declared.len() - "function".len()) } else { async_before(word_start) };
            Some(ScriptFunction { start, params, open: brace, close: body_close, name: Some(name.to_string()) })
        }
    }
}

/// How other code names a function: its name (declared, or the variable or export it is
/// assigned to), and whether it is its module's default export.
struct Identity {
    name: Option<String>,
    default: bool,
}

fn function_identity(text: &str, function: &ScriptFunction) -> Identity {
    let before = text[..function.start].trim_end();
    let compact: String = before.chars().rev().take(40).filter(|c| !c.is_whitespace()).collect::<Vec<_>>().into_iter().rev().collect();
    let default = compact.ends_with("exportdefault") || compact.ends_with("module.exports=");
    if function.name.is_some() || default {
        return Identity { name: function.name.clone(), default };
    }
    // Assigned: `const name = …`, `exports.name = …`, `module.exports.name = …`.
    let Some(left) = before.strip_suffix('=').filter(|left| !left.ends_with(['=', '!', '<', '>'])) else {
        return Identity { name: None, default: false };
    };
    let statement = left.rsplit(['\n', ';', '{', '}']).next().unwrap_or(left).trim();
    let declared = ["const ", "let ", "var "].iter().find_map(|keyword| statement.split_once(keyword).map(|(_, rest)| rest));
    let name = match declared {
        Some(rest) => rest.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$')).next().unwrap_or_default(),
        None => statement.strip_prefix("module.exports.").or(statement.strip_prefix("exports.")).unwrap_or_default().trim(),
    };
    let name = (!name.is_empty() && name.bytes().all(is_ident)).then(|| name.to_string());
    Identity { name, default: false }
}

/// True when `body` returns the variable `name` (`return router;`).
fn returns(body: &str, name: &str) -> bool {
    body.match_indices("return").any(|(at, _)| {
        let rest = body[at + 6..].trim_start();
        rest.strip_prefix(name).is_some_and(|after| !after.starts_with(|c: char| c.is_alphanumeric() || c == '_' || c == '$'))
            && (at == 0 || !is_ident(body.as_bytes()[at - 1]))
    })
}

fn script_prefixes_in(tree: &Tree, base: &str, file: &str, receiver: &str, depth: usize, visited: &mut HashSet<(String, String)>) -> Result<Option<Vec<String>>, ()> {
    if depth > MAX_NESTING || !visited.insert((file.to_string(), receiver.to_string())) {
        return Ok(None);
    }
    let Some(text) = tree.text(file) else { return Ok(None) };
    let made = if receiver == DEFAULT_EXPORT {
        // The anonymous default export's expression, its start at most.
        let rest = text.find("export default ").map(|at| &text[at + DEFAULT_EXPORT.len() + 1..]).or_else(|| text.find("module.exports =").map(|at| &text[at + 16..]));
        rest.map(|rest| rest.char_indices().nth(400).map_or(rest, |(at, _)| &rest[..at]))
    } else {
        script_assignment(&text, receiver)
    };
    let Some(made) = made else { return Ok(None) };
    let compact: String = made.chars().filter(|c| !c.is_whitespace()).collect();
    let application = ["express()", "newKoa(", "Koa()", "require('express')()", "require(\"express\")()"].iter().any(|start| compact.starts_with(start));
    if application {
        return Ok(Some(vec![String::new()]));
    }
    // Hono: an application (`new Hono()`, with its own `basePath`), mounted on another with
    // `route(path, app)`; or one another derives with `basePath` (`const api =
    // app.basePath('/api')`), whose routes that other one serves.
    let hono = compact.starts_with("newHono(") || compact.starts_with("newHono<");
    let base_paths = || -> Result<String, ()> {
        calls(made, &["basePath"], Syntax::Script).iter().try_fold(String::new(), |path, call| Ok(join_route(&path, &script_value(tree, &text, call.args, 0)?)))
    };
    if let Some(parent) = compact.split_once(".basePath(").map(|(head, _)| head).filter(|head| !hono && !head.is_empty() && head.bytes().all(is_ident)) {
        let own = base_paths()?;
        let parents = script_prefixes_in(tree, base, file, parent, depth + 1, visited)?.unwrap_or_else(|| vec![String::new()]);
        return Ok(Some(parents.iter().map(|parent| join_route(parent, &own)).collect()));
    }
    if !hono && !compact.contains("Router(") && !compact.contains("Router<") {
        return Ok(None);
    }
    let own = if hono {
        base_paths()?
    } else {
        // A Koa router's own prefix: `new Router({ prefix: '/x' })` or `router.prefix('/x')`.
        made.split("prefix")
            .nth(1)
            .and_then(|rest| rest.trim_start().strip_prefix(':'))
            .map(|rest| rest.split([',', '}']).next().unwrap_or(""))
            .map(|expression| script_value(tree, &text, expression, 0))
            .or_else(|| calls(&text, &["prefix"], Syntax::Script).into_iter().find(|call| call.receiver == receiver).map(|call| script_value(tree, &text, call.args, 0)))
            .transpose()?
            .unwrap_or_default()
    };
    // A router a function makes and returns (a factory, `createApiRouter()`), or a router made at
    // the module's level that a function returns (`module.exports = function () { … return router
    // }`): it is mounted where that function is called.
    let enclosing = enclosing_functions(&text, offset_in(&text, made)).into_iter().next();
    let factory = match enclosing {
        Some(function) => Some(function).filter(|function| returns(&text[function.open..=function.close.min(text.len() - 1)], receiver)),
        None => returning_function(&text, receiver),
    }
    .map(|function| function_identity(&text, &function));
    let sought = match &factory {
        Some(identity) => Sought { file, text: &text, name: identity.name.as_deref().unwrap_or(DEFAULT_EXPORT), default: identity.default, exported: default_export(&text) },
        None => Sought { file, text: &text, name: receiver, default: false, exported: default_export(&text) },
    };
    if factory.as_ref().is_some_and(|identity| identity.name.is_none() && !identity.default) {
        return Err(());
    }
    let stem = Path::new(file).file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default();
    let named = if stem == "index" { Path::new(file).parent().and_then(Path::file_name).map(|name| name.to_string_lossy().into_owned()).unwrap_or_default() } else { stem };
    let mut prefixes = Vec::new();
    // Express and Koa mount with `use([path,] router…)`, Hono with `route(path, app)`.
    let (needle, mount) = if hono { (".route(", "route") } else { (".use(", "use") };
    for (other, other_text) in tree.containing(needle, Some(file)) {
        let same = other == file;
        if !same && !other_text.contains(&named) {
            continue;
        }
        let bindings = if same { Vec::new() } else { script_bindings(tree.root, base, &other, &other_text, file) };
        // True when an argument of `use` is the router (or a call of its factory).
        let mounts = |argument: &str| -> bool {
            let argument = argument.trim();
            let argument = [".routes()", ".middleware()", ".allowedMethods()"].iter().find_map(|call| argument.strip_suffix(call)).unwrap_or(argument);
            if same && argument == receiver {
                return true;
            }
            let argument = if factory.is_some() {
                // `createApiRouter(deps)`, or a variable assigned one (`const api = createApiRouter()`).
                let assigned = || {
                    let value = script_assignment(&other_text, argument).filter(|_| argument.bytes().all(is_ident))?.trim();
                    callee(value.strip_prefix("await ").unwrap_or(value))
                };
                match callee(argument).or_else(assigned) {
                    Some(callee) => callee,
                    None => return false,
                }
            } else {
                argument
            };
            refers_to(tree, base, &other, &bindings, &sought, argument)
        };
        for call in calls(&other_text, &[mount], Syntax::Script) {
            // `app.use(…)`, or a link of a chain (`Router().use(a).use(b)`) whose owner is named.
            let owner = if call.receiver.is_empty() { chain_owner(&other_text, call.at) } else { Some(call.receiver.to_string()) };
            let Some(owner) = owner else { continue };
            let args = split_top(call.args, ",", Syntax::Script);
            let Some(first) = args.first() else { continue };
            if hono && args.len() != 2 {
                continue;
            }
            let pathlike = hono
                || first.starts_with(['\'', '"', '`', '['])
                || args.len() > 1
                    && first.bytes().all(|byte| is_ident(byte) || byte == b'.')
                    && !mounts(first)
                    && (first.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c == '.')
                        || ["prefix", "path", "base", "url", "route", "mount"].iter().any(|word| first.to_ascii_lowercase().contains(word)));
            let mounted = if pathlike { &args[1..] } else { &args[..] };
            if !mounted.iter().any(|argument| mounts(argument)) {
                continue;
            }
            let path = if pathlike { script_value(tree, &other_text, first, 0)? } else { String::new() };
            let parents = script_prefixes_in(tree, base, &other, &owner, depth + 1, visited)?.unwrap_or_else(|| vec![String::new()]);
            for parent in parents {
                prefixes.push(join_route(&join_route(&parent, &path), &own));
            }
        }
    }
    if prefixes.is_empty() {
        // A factory's router is served where its result is mounted: when no mount is found,
        // where is not known.
        if factory.is_some() {
            return Err(());
        }
        prefixes.push(own);
    }
    Ok(Some(prefixes))
}

// ---------------------------------------------------------------------------------------------
// Fastify: plugins registered with a prefix.

/// How a Fastify application is made.
const FASTIFY_ROOTS: &[&str] = &["Fastify(", "fastify(", "Fastify.default(", "fastify.default(", "Fastify.fastify(", "require('fastify')(", "require(\"fastify\")("];

/// A registration of a plugin: the file and offset of the `register` call, the instance it is
/// made on, and the prefix it gives the plugin's routes.
struct Registration {
    file: String,
    at: usize,
    receiver: String,
    prefix: String,
}

/// True when the program around `base` depends on Fastify.
fn fastify_program(tree: &Tree, base: &str) -> bool {
    std::fs::read_to_string(tree.root.join(base).join("package.json")).is_ok_and(|manifest| manifest.contains("\"fastify\""))
}

/// True when a package script starts `file` (or what it is built to: `app.ts` → `dist/app.js`)
/// as the application plugin with fastify-cli (`fastify start -l info dist/app.js`).
fn fastify_cli_root(tree: &Tree, base: &str, file: &str) -> bool {
    let Ok(manifest) = std::fs::read_to_string(tree.root.join(base).join("package.json")) else { return false };
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&manifest) else { return false };
    let stem = Path::new(file).file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default();
    manifest.get("scripts").and_then(serde_json::Value::as_object).is_some_and(|scripts| {
        scripts.values().filter_map(serde_json::Value::as_str).any(|script| {
            script.split("&&").any(|command| {
                let words: Vec<&str> = command.split_whitespace().collect();
                let started = words.windows(2).any(|pair| pair[0].ends_with("fastify") && pair[1] == "start");
                started && words.iter().filter(|word| !word.starts_with('-')).any(|word| Path::new(word).file_stem().is_some_and(|found| found.to_string_lossy() == stem) && word.contains('.'))
            })
        })
    })
}

/// The prefixes the Fastify instance `receiver`, used at offset `at` of `file`, serves routes
/// under: the application (`Fastify()`) at the root; a plugin's instance (its function's first
/// parameter) under the prefix of every registration of the plugin (`register(plugin, { prefix
/// })`, or `@fastify/autoload`'s directories), the instance it is registered on followed up to
/// the application. `None` when `receiver` is neither (or a parameter in a program without
/// Fastify); `Some(Err)` when where it is served is not certain.
fn fastify_prefixes(tree: &Tree, base: &str, file: &str, receiver: &str, at: usize, depth: usize) -> Option<Result<Vec<String>, ()>> {
    if depth > MAX_NESTING {
        return Some(Err(()));
    }
    let text = tree.text(file)?;
    let Some(plugin) = enclosing_functions(&text, at).into_iter().find(|function| function.first_param() == Some(receiver)) else {
        let made = script_assignment(&text, receiver)?;
        let compact: String = made.chars().filter(|c| !c.is_whitespace()).collect();
        let compact = compact.strip_prefix("await").unwrap_or(&compact);
        return FASTIFY_ROOTS.iter().any(|root| compact.starts_with(root)).then(|| Ok(vec![String::new()]));
    };
    let registrations = match fastify_registrations(tree, base, file, &text, &plugin) {
        Ok(found) if found.is_empty() => match fastify_autoloaded(tree, base, file) {
            Some(found) => found,
            // The application plugin `fastify start <file>` (fastify-cli) loads.
            None if fastify_cli_root(tree, base, file) => return Some(Ok(vec![String::new()])),
            None if fastify_program(tree, base) => return Some(Err(())),
            None => return None,
        },
        found => found,
    };
    let Ok(registrations) = registrations else { return Some(Err(())) };
    let mut prefixes = Vec::new();
    for registration in registrations {
        let parents = match fastify_prefixes(tree, base, &registration.file, &registration.receiver, registration.at, depth + 1) {
            Some(Ok(parents)) => parents,
            _ => return Some(Err(())),
        };
        prefixes.extend(parents.iter().map(|parent| join_route(parent, &registration.prefix)));
    }
    Some(Ok(prefixes))
}

/// The prefix a registration's options give (`{ prefix: '/api' }`, a variable holding them).
fn fastify_prefix(tree: &Tree, text: &str, options: Option<&str>, depth: usize) -> Result<String, ()> {
    let Some(options) = options.map(str::trim) else { return Ok(String::new()) };
    if let Some(inner) = options.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) {
        let parts = split_top(inner, ",", Syntax::Script);
        if parts.iter().any(|part| part.starts_with("...")) {
            return Err(());
        }
        if parts.contains(&"prefix") {
            return script_value(tree, text, "prefix", 0);
        }
        return keyword(&parts, "prefix", ':').map_or(Ok(String::new()), |value| script_value(tree, text, value, 0));
    }
    if depth < 2 && !options.is_empty() && options.bytes().all(is_ident) {
        return fastify_prefix(tree, text, Some(script_assignment(text, options).ok_or(())?), depth + 1);
    }
    Err(())
}

/// The registrations of the plugin function `plugin` of `file`: inline (`register(async (app)
/// => {…}, opts)`), or by its name or its module's export, here or in a file that imports it. A
/// plugin wrapped with fastify-plugin (`fp(…)`) is not encapsulated: a registration's prefix does
/// not apply to it.
fn fastify_registrations(tree: &Tree, base: &str, file: &str, text: &str, plugin: &ScriptFunction) -> Result<Vec<Registration>, ()> {
    // The plugin's value: the function, or the `fp(…)` call around it.
    let mut start = plugin.start;
    let mut wrapped = false;
    let mut name = plugin.name.clone();
    loop {
        let before = text[..start].trim_end();
        let Some(open) = before.strip_suffix('(').map(str::len) else { break };
        let callee_start = open - text[..open].bytes().rev().take_while(|byte| is_ident(*byte) || *byte == b'.').count();
        let callee = &text[callee_start..open];
        let options = || closing(text, open, Syntax::Script).map(|close| split_top(&text[open + 1..close], ",", Syntax::Script).get(1).map(|options| options.to_string()));
        if let Some(receiver) = callee.strip_suffix(".register") {
            // Registered where it is written.
            let options = options().ok_or(())?;
            let prefix = if wrapped { String::new() } else { fastify_prefix(tree, text, options.as_deref(), 0)? };
            return Ok(vec![Registration { file: file.to_string(), at: callee_start, receiver: receiver.to_string(), prefix }]);
        }
        let plugin_wrapper = ["fp", "fastifyPlugin"].contains(&callee)
            || !callee.is_empty() && callee.bytes().all(is_ident) && text.lines().any(|line| line.contains("fastify-plugin") && line.contains(callee));
        if !plugin_wrapper {
            break;
        }
        wrapped = true;
        name = None;
        start = callee_start;
    }
    let identity = function_identity(text, &ScriptFunction { start, params: String::new(), open: plugin.open, close: plugin.close, name });
    if identity.name.is_none() && !identity.default {
        return Ok(Vec::new());
    }
    let sought = Sought { file, text, name: identity.name.as_deref().unwrap_or(DEFAULT_EXPORT), default: identity.default, exported: default_export(text) };
    let stem = Path::new(file).file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default();
    let named = if stem == "index" { Path::new(file).parent().and_then(Path::file_name).map(|name| name.to_string_lossy().into_owned()).unwrap_or_default() } else { stem };
    let mut registrations = Vec::new();
    for (other, other_text) in tree.containing(".register(", Some(file)) {
        if other != file && !other_text.contains(&named) {
            continue;
        }
        let bindings = if other == file { Vec::new() } else { script_bindings(tree.root, base, &other, &other_text, file) };
        for call in nested_calls(&other_text, &["register"], Syntax::Script) {
            let args = split_top(call.args, ",", Syntax::Script);
            let Some(first) = args.first() else { continue };
            if !refers_to(tree, base, &other, &bindings, &sought, first) {
                continue;
            }
            let receiver = if call.receiver.is_empty() { chain_owner(&other_text, call.at).ok_or(())? } else { call.receiver.to_string() };
            let prefix = if wrapped { String::new() } else { fastify_prefix(tree, &other_text, args.get(1).copied(), 0)? };
            registrations.push(Registration { file: other.clone(), at: call.at, receiver, prefix });
        }
    }
    Ok(registrations)
}

/// The registrations `@fastify/autoload` makes of `file`: a plugin in a directory it loads, with
/// the prefix of the subdirectories it is in (`routes/users/index.ts` → `/users`) after the one
/// of the autoload's own `options`. `None` when no autoload loads it.
fn fastify_autoloaded(tree: &Tree, base: &str, file: &str) -> Option<Result<Vec<Registration>, ()>> {
    let mut registrations = Vec::new();
    for (other, other_text) in tree.containing("autoload", None) {
        // The name the autoload plugin is imported as.
        let locals: Vec<String> = other_text
            .lines()
            .filter(|line| line.contains("@fastify/autoload") || line.contains("fastify-autoload"))
            .filter_map(|line| {
                let line = line.trim();
                let left = match line.strip_prefix("import ") {
                    Some(rest) => rest.split(" from ").next()?,
                    None => line.split('=').next()?.trim().rsplit(' ').next()?,
                };
                let left = left.trim().split(',').next()?.trim();
                (!left.is_empty() && left.bytes().all(is_ident)).then(|| left.to_string())
            })
            .collect();
        for call in nested_calls(&other_text, &["register"], Syntax::Script) {
            let args = split_top(call.args, ",", Syntax::Script);
            let Some(first) = args.first() else { continue };
            if !locals.iter().any(|local| first.trim() == local || first.trim() == format!("{local}.default")) {
                continue;
            }
            let Some(options) = args.get(1).and_then(|options| options.trim().strip_prefix('{')).and_then(|rest| rest.strip_suffix('}')) else {
                return Some(Err(()));
            };
            let parts = split_top(options, ",", Syntax::Script);
            let Some(dir) = keyword(&parts, "dir", ':') else { return Some(Err(())) };
            // The directory: the literals of its expression (`path.join(__dirname, 'routes')`),
            // from the file's directory (or the program's, for `process.cwd()`).
            let mut literals = Vec::new();
            let bytes = dir.as_bytes();
            let mut index = 0;
            while index < bytes.len() {
                match literal_end(bytes, index, Syntax::Script) {
                    Some(end) => {
                        if let Some(value) = literal(&dir[index..end], Syntax::Script) {
                            literals.push(value);
                        }
                        index = end;
                    }
                    None => index += 1,
                }
            }
            if literals.is_empty() {
                return Some(Err(()));
            }
            let from = if dir.contains("process.cwd()") { base.to_string() } else { other.rsplit_once('/').map_or(String::new(), |(directory, _)| directory.to_string()) };
            let directory = normalize(&format!("{from}/{}", literals.join("/")));
            let Some(below) = file.strip_prefix(&format!("{directory}/")) else { continue };
            // Only a directory's index is loaded when it has one; a plugin that names its own
            // prefix, or options that change how the directories prefix it, are not read here.
            let (folders, name) = below.rsplit_once('/').map_or(("", below), |(folders, name)| (folders, name));
            let holder = Path::new(file).parent().map(Path::to_path_buf).unwrap_or_default();
            let indexed = SCRIPT_EXTENSIONS.iter().any(|extension| tree.root.join(&holder).join(format!("index.{extension}")).is_file());
            let plugin_text = tree.text(file).unwrap_or_default();
            if indexed && !name.starts_with("index.")
                || plugin_text.contains("autoPrefix")
                || plugin_text.contains("prefixOverride")
                || keyword(&parts, "dirNameRoutePrefix", ':').is_some_and(|value| value != "true" && value != "false")
            {
                return Some(Err(()));
            }
            let route_params = keyword(&parts, "routeParams", ':') == Some("true");
            let segments: Vec<String> = if keyword(&parts, "dirNameRoutePrefix", ':') == Some("false") {
                Vec::new()
            } else {
                folders
                    .split('/')
                    .filter(|folder| !folder.is_empty())
                    .map(|folder| match folder.strip_prefix('_').filter(|_| route_params) {
                        Some(parameter) => format!(":{parameter}"),
                        None => folder.to_string(),
                    })
                    .collect()
            };
            let own = match keyword(&parts, "options", ':') {
                Some(options) => match fastify_prefix(tree, &other_text, Some(options), 0) {
                    Ok(prefix) => prefix,
                    Err(()) => return Some(Err(())),
                },
                None => String::new(),
            };
            let receiver = if call.receiver.is_empty() { chain_owner(&other_text, call.at) } else { Some(call.receiver.to_string()) };
            let Some(receiver) = receiver else { return Some(Err(())) };
            registrations.push(Registration { file: other.clone(), at: call.at, receiver, prefix: join_route(&own, &segments.join("/")) });
        }
    }
    (!registrations.is_empty()).then_some(Ok(registrations))
}

/// A Fastify route declared as an object (`fastify.route({ method: 'POST', url: '/x', handler
/// })`) by the call that starts on line `call_line` (0-based) of `file`, when the call holds line
/// `target_line`: (method, url, the instance it is declared on).
pub fn route_object(root: &Path, file: &str, call_line: usize, target_line: usize) -> Option<(&'static str, String, String)> {
    let path = root.join(file);
    if std::fs::metadata(&path).ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    let text = blank_comments(&std::fs::read_to_string(path).ok()?, Syntax::Script);
    let start: usize = text.split_inclusive('\n').take(call_line).map(str::len).sum();
    let end = start + text.get(start..)?.find('\n').unwrap_or(text.len() - start);
    let call = nested_calls(&text, &["route"], Syntax::Script).into_iter().find(|call| call.at >= start && call.at < end)?;
    let last = offset_in(&text, call.args) + call.args.len();
    if text[..last].matches('\n').count() < target_line {
        return None;
    }
    let object = call.args.trim().strip_prefix('{')?.strip_suffix('}')?;
    let parts = split_top(object, ",", Syntax::Script);
    let method = keyword(&parts, "method", ':')?;
    let method = literal(method, Syntax::Script).or_else(|| method.strip_prefix('[').and_then(|list| literal(split_top(list.trim_end_matches(']'), ",", Syntax::Script).first()?, Syntax::Script)))?;
    let url = literal(keyword(&parts, "url", ':')?, Syntax::Script)?;
    let receiver = if call.receiver.is_empty() { chain_owner(&text, call.at)? } else { call.receiver.to_string() };
    Some((method_of(&method)?, url, receiver))
}

// ---------------------------------------------------------------------------------------------
// NestJS: controllers, the application's global prefix and versioning, RouterModule paths.

/// The method decorators of a NestJS handler and the HTTP method each serves (`@All` any).
const NEST_METHODS: &[(&str, &str)] = &[("Get", "GET"), ("Post", "POST"), ("Put", "PUT"), ("Patch", "PATCH"), ("Delete", "DELETE"), ("All", "GET")];

/// The decorator at `at` of `text` (`@Name(…)` or `@Name`): its name, its arguments, and the
/// offset after it.
fn decorator_at(text: &str, at: usize) -> Option<(&str, &str, usize)> {
    let rest = text.get(at..)?.strip_prefix('@')?;
    let name = &rest[..rest.bytes().take_while(|byte| is_ident(*byte) || *byte == b'.').count()];
    if name.is_empty() {
        return None;
    }
    let after = at + 1 + name.len();
    let open = after + text[after..].bytes().take_while(|byte| *byte == b' ' || *byte == b'\t').count();
    if text.as_bytes().get(open) == Some(&b'(') {
        let close = closing(text, open, Syntax::Script)?;
        return Some((name, &text[open + 1..close], close + 1));
    }
    Some((name, "", after))
}

/// From `at`, past whitespace, decorators and `export`/`default`/`abstract`: the class declared
/// there (its name and the braces of its body).
fn class_after(text: &str, mut at: usize) -> Option<(String, usize, usize)> {
    loop {
        at += text.get(at..)?.len() - text[at..].trim_start().len();
        if let Some((_, _, end)) = text[at..].starts_with('@').then(|| decorator_at(text, at)).flatten() {
            at = end;
            continue;
        }
        let keyword = ["export ", "default ", "abstract "].iter().find(|keyword| text[at..].starts_with(**keyword));
        match keyword {
            Some(keyword) => at += keyword.len(),
            None => break,
        }
    }
    let rest = text[at..].strip_prefix("class ")?.trim_start();
    let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$').collect();
    let open = offset_in(text, rest) + rest.find('{')?;
    Some((name, open, closing(text, open, Syntax::Script)?))
}

/// A handler of a NestJS controller.
struct NestHandler<'t> {
    /// Its method decorators: (HTTP method, arguments).
    methods: Vec<(&'static str, &'t str)>,
    /// The arguments of its `@Version`.
    version: Option<&'t str>,
    /// From its first decorator to the end of its body.
    start: usize,
    end: usize,
}

/// The handlers in the class body between the braces `open` and `close`.
fn nest_handlers(text: &str, open: usize, close: usize) -> Vec<NestHandler<'_>> {
    let bytes = text.as_bytes();
    let mut handlers = Vec::new();
    let mut decorators: Vec<(&str, &str, usize)> = Vec::new();
    let mut cursor = open + 1;
    while cursor < close {
        if let Some(end) = literal_end(bytes, cursor, Syntax::Script) {
            cursor = end;
            continue;
        }
        match bytes[cursor] {
            b'@' => {
                if let Some((name, args, end)) = decorator_at(text, cursor) {
                    decorators.push((name, args, cursor));
                    cursor = end;
                    continue;
                }
            }
            // Parameters (with their own decorators) and lists are not members.
            b'(' | b'[' => {
                cursor = closing(text, cursor, Syntax::Script).unwrap_or(close) + 1;
                continue;
            }
            b'{' => {
                // A member's body: the handler the decorators before it make.
                let end = closing(text, cursor, Syntax::Script).unwrap_or(close);
                let methods: Vec<(&'static str, &str)> =
                    decorators.iter().filter_map(|(name, args, _)| NEST_METHODS.iter().find(|(decorator, _)| decorator == name).map(|(_, method)| (*method, *args))).collect();
                if !methods.is_empty() {
                    let version = decorators.iter().find(|(name, _, _)| *name == "Version").map(|(_, args, _)| *args);
                    handlers.push(NestHandler { methods, version, start: decorators[0].2, end });
                }
                decorators.clear();
                cursor = end + 1;
                continue;
            }
            b';' => decorators.clear(),
            _ => {}
        }
        cursor += 1;
    }
    handlers
}

/// The paths a NestJS decorator's argument gives: none (`''`), a string, a list of strings, a
/// constant; with an object (`{ path, version, host }`), its `path` and its `version`.
fn nest_paths(tree: &Tree, text: &str, args: &str) -> Result<(Vec<String>, Option<String>), ()> {
    let args = args.trim();
    if args.is_empty() {
        return Ok((vec![String::new()], None));
    }
    if let Some(inner) = args.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) {
        let parts = split_top(inner, ",", Syntax::Script);
        // A controller served on a host is reached with its Host header only.
        if parts.iter().any(|part| part.starts_with("host") || part.starts_with("...")) {
            return Err(());
        }
        let paths = match keyword(&parts, "path", ':') {
            Some(path) => nest_paths(tree, text, path)?.0,
            None => vec![String::new()],
        };
        return Ok((paths, keyword(&parts, "version", ':').map(str::to_string)));
    }
    if let Some(inner) = args.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        let paths = split_top(inner, ",", Syntax::Script).into_iter().map(|item| script_value(tree, text, item, 0)).collect::<Result<Vec<_>, _>>()?;
        return if paths.is_empty() { Err(()) } else { Ok((paths, None)) };
    }
    Ok((vec![script_value(tree, text, args, 0)?], None))
}

/// The versions an expression names: `'1'`, `['1', '2']`, `VERSION_NEUTRAL` (`None`), a constant.
fn nest_versions(tree: &Tree, text: &str, expression: &str) -> Result<Vec<Option<String>>, ()> {
    let expression = expression.trim();
    let one = |item: &str| -> Result<Option<String>, ()> {
        if item.trim().ends_with("VERSION_NEUTRAL") {
            Ok(None)
        } else {
            script_value(tree, text, item, 0).map(Some)
        }
    };
    match expression.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        Some(inner) => split_top(inner, ",", Syntax::Script).into_iter().map(one).collect(),
        None => Ok(vec![one(expression)?]),
    }
}

/// How a NestJS application serves its controllers, by its bootstrap (`NestFactory.create`).
#[derive(Clone, PartialEq, Default)]
struct NestApp {
    /// `setGlobalPrefix`'s prefix and the routes its `exclude` leaves out of it (path, method).
    prefix: String,
    exclude: Vec<(String, Option<&'static str>)>,
    /// `enableVersioning`: whether the version is in the URI (and its prefix), and the default.
    versioning: Option<(bool, String, Vec<Option<String>>)>,
}

/// The bootstrap of the application that serves `file`: the one nearest it (several equally
/// near must agree). `Err` when none is found or one is not read.
fn nest_app(tree: &Tree, file: &str) -> Result<NestApp, ()> {
    let bootstraps: Vec<(String, std::rc::Rc<str>)> =
        tree.containing("NestFactory.create", None).into_iter().filter(|(_, text)| text.contains("NestFactory.create(") || text.contains("NestFactory.create<")).collect();
    let nearest = bootstraps.iter().map(|(bootstrap, _)| common_directories(bootstrap, file)).max().ok_or(())?;
    let mut apps = Vec::new();
    for (_, text) in bootstraps.iter().filter(|(bootstrap, _)| common_directories(bootstrap, file) == nearest) {
        let mut app = NestApp::default();
        let prefixes = calls(text, &["setGlobalPrefix"], Syntax::Script);
        if prefixes.len() > 1 {
            return Err(());
        }
        if let Some(call) = prefixes.first() {
            let args = split_top(call.args, ",", Syntax::Script);
            app.prefix = script_value(tree, text, args.first().ok_or(())?, 0)?;
            if let Some(options) = args.get(1) {
                let inner = options.trim().strip_prefix('{').and_then(|rest| rest.strip_suffix('}')).ok_or(())?;
                let parts = split_top(inner, ",", Syntax::Script);
                if let Some(exclude) = keyword(&parts, "exclude", ':') {
                    let items = exclude.trim().strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).ok_or(())?;
                    for item in split_top(items, ",", Syntax::Script) {
                        match item.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) {
                            Some(route) => {
                                let fields = split_top(route, ",", Syntax::Script);
                                let path = script_value(tree, text, keyword(&fields, "path", ':').ok_or(())?, 0)?;
                                let method = keyword(&fields, "method", ':').ok_or(())?;
                                let method = if method.ends_with(".ALL") { None } else { Some(method_of(method.rsplit('.').next().unwrap_or_default()).ok_or(())?) };
                                app.exclude.push((path, method));
                            }
                            None => app.exclude.push((script_value(tree, text, item, 0)?, None)),
                        }
                    }
                }
            }
        }
        let versioning = calls(text, &["enableVersioning"], Syntax::Script);
        if let Some(call) = versioning.first() {
            let parts = match call.args.trim().strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) {
                Some(inner) => split_top(inner, ",", Syntax::Script),
                None if call.args.trim().is_empty() => Vec::new(),
                None => return Err(()),
            };
            let uri = keyword(&parts, "type", ':').is_none_or(|kind| kind.ends_with("URI"));
            let prefix = match keyword(&parts, "prefix", ':') {
                Some("false") => String::new(),
                Some(prefix) => script_value(tree, text, prefix, 0)?,
                None => "v".to_string(),
            };
            let default = match keyword(&parts, "defaultVersion", ':') {
                Some(versions) => nest_versions(tree, text, versions)?,
                None => Vec::new(),
            };
            app.versioning = Some((uri, prefix, default));
        }
        apps.push(app);
    }
    let first = apps.first().cloned().ok_or(())?;
    if apps.iter().any(|app| *app != first) {
        return Err(());
    }
    Ok(first)
}

/// True when the route `path` (without the global prefix) matches an `exclude` path: segment by
/// segment, a `:param` matching any one, a final `*`/`(.*)`/`{*name}` the rest.
fn nest_excluded(exclude: &str, path: &str) -> bool {
    let excluded: Vec<&str> = exclude.split('/').filter(|segment| !segment.is_empty()).collect();
    let segments: Vec<&str> = path.split('/').filter(|segment| !segment.is_empty()).collect();
    for (index, pattern) in excluded.iter().enumerate() {
        if *pattern == "*" || *pattern == "(.*)" || pattern.starts_with("{*") || pattern.starts_with('*') {
            return true;
        }
        match segments.get(index) {
            Some(segment) if pattern.starts_with(':') || pattern == segment => {}
            _ => return false,
        }
    }
    excluded.len() == segments.len()
}

/// The paths `RouterModule.register` (or `forRoutes`) gives the module `module`: `Ok(empty)` when
/// no such routes name it.
fn nest_module_paths(tree: &Tree, module: &str) -> Result<Vec<String>, ()> {
    fn walk(tree: &Tree, text: &str, expression: &str, parent: &str, module: &str, depth: usize, found: &mut Vec<String>) -> Result<(), ()> {
        let expression = expression.trim();
        if depth > MAX_NESTING {
            return Err(());
        }
        if !expression.is_empty() && expression.bytes().all(is_ident) {
            // A module listed as a child (served at the parent's path), or the routes' variable.
            if expression == module {
                found.push(parent.to_string());
                return Ok(());
            }
            return match script_assignment(text, expression) {
                Some(value) if value.trim_start().starts_with('[') => walk(tree, text, value, parent, module, depth + 1, found),
                _ => Ok(()),
            };
        }
        let items = expression.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).ok_or(())?;
        for item in split_top(items, ",", Syntax::Script) {
            if item.starts_with("...") {
                return Err(());
            }
            let Some(inner) = item.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) else {
                walk(tree, text, item, parent, module, depth + 1, found)?;
                continue;
            };
            let parts = split_top(inner, ",", Syntax::Script);
            let path = match keyword(&parts, "path", ':') {
                Some(path) => join_route(parent, &script_value(tree, text, path, 0)?),
                None => parent.to_string(),
            };
            if keyword(&parts, "module", ':').is_some_and(|named| named.trim() == module) {
                found.push(path.clone());
            }
            if let Some(children) = keyword(&parts, "children", ':') {
                walk(tree, text, children, &path, module, depth + 1, found)?;
            }
        }
        Ok(())
    }
    let mut found = Vec::new();
    for (_, text) in tree.containing("RouterModule", None) {
        for call in calls(&text, &["register", "forRoutes"], Syntax::Script) {
            if call.receiver.ends_with("RouterModule") {
                walk(tree, &text, call.args, "", module, 0, &mut found)?;
            }
        }
    }
    Ok(found)
}

/// The modules whose `@Module({ controllers: [...] })` lists the controller `name`.
fn nest_controller_modules(tree: &Tree, name: &str) -> Vec<String> {
    let mut modules = Vec::new();
    for (_, text) in tree.containing("@Module", None) {
        for (at, _) in text.match_indices("@Module") {
            let Some(("Module", args, end)) = decorator_at(&text, at) else { continue };
            let Some(inner) = args.trim().strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) else { continue };
            let parts = split_top(inner, ",", Syntax::Script);
            let Some(listed) = keyword(&parts, "controllers", ':').and_then(|list| list.trim().strip_prefix('[')?.strip_suffix(']')) else { continue };
            if split_top(listed, ",", Syntax::Script).contains(&name) {
                if let Some((module, _, _)) = class_after(&text, end) {
                    modules.push(module);
                }
            }
        }
    }
    modules
}

/// The route of the NestJS handler that holds line `index` of `file` (a controller's method
/// decorated `@Get(':id')`, `@Post()`, …): the application's global prefix (unless its `exclude`
/// names the route), the URI version, the `RouterModule` path of the controller's module, the
/// controller's path, the handler's. `None` when the line is in no NestJS controller;
/// `Some(None)` when it is but the route is not certain.
pub fn nest(root: &Path, file: &str, index: usize) -> Option<Option<(String, String)>> {
    let raw = std::fs::read_to_string(root.join(file)).ok()?;
    if !raw.contains("@nestjs/") || !raw.contains("@Controller") {
        return None;
    }
    let base = nearest(root, file, holds_any(&["package.json"])).unwrap_or_default();
    let tree = Tree::walk(root, &base, SCRIPT_EXTENSIONS, Syntax::Script);
    let text = tree.text(file)?;
    let at: usize = text.split_inclusive('\n').take(index).map(str::len).sum::<usize>() + text.split('\n').nth(index).map_or(0, |line| line.len() - line.trim_start().len());
    // The controller around the line.
    let (controller, name, open, close) = text.match_indices("@Controller").find_map(|(start, _)| {
        let ("Controller", args, end) = decorator_at(&text, start)? else { return None };
        let (name, open, close) = class_after(&text, end)?;
        (open < at && at < close).then_some((args, name, open, close))
    })?;
    Some(nest_route(&tree, file, &text, controller, &name, open, close, at))
}

#[allow(clippy::too_many_arguments)]
fn nest_route(tree: &Tree, file: &str, text: &str, controller: &str, name: &str, open: usize, close: usize, at: usize) -> Option<(String, String)> {
    let handler = nest_handlers(text, open, close).into_iter().find(|handler| handler.start <= at && at <= handler.end)?;
    let (controller_paths, controller_version) = nest_paths(tree, text, controller).ok()?;
    let app = nest_app(tree, file).ok()?;
    // The controller's module's paths, when the program routes modules.
    let module_paths = if tree.containing("RouterModule", None).is_empty() {
        vec![String::new()]
    } else {
        let modules = nest_controller_modules(tree, name);
        if modules.is_empty() {
            return None;
        }
        let mut paths = Vec::new();
        for module in modules {
            paths.extend(nest_module_paths(tree, &module).ok()?);
        }
        if paths.is_empty() {
            vec![String::new()]
        } else {
            paths
        }
    };
    // The versions: the handler's, else the controller's, else the application's default.
    let versions = match (handler.version, controller_version.as_deref()) {
        (Some(version), _) | (None, Some(version)) => nest_versions(tree, text, version).ok()?,
        (None, None) => app.versioning.as_ref().map(|(_, _, default)| default.clone()).unwrap_or_default(),
    };
    let version_segments: Vec<String> = match &app.versioning {
        Some((true, prefix, _)) if !versions.is_empty() => versions.iter().map(|version| version.as_ref().map_or(String::new(), |version| format!("{prefix}{version}"))).collect(),
        // A version read from a header or a media type: the request needs it, which is not built.
        Some((false, _, _)) if versions.iter().any(Option::is_some) => return None,
        _ => vec![String::new()],
    };
    let mut routes = Vec::new();
    for (method, args) in &handler.methods {
        let (paths, _) = nest_paths(tree, text, args).ok()?;
        for module in &module_paths {
            for controller in &controller_paths {
                for path in &paths {
                    let route = join_route(&join_route(module, controller), path);
                    let excluded = app.exclude.iter().any(|(exclude, only)| only.is_none_or(|only| only == *method) && nest_excluded(exclude, &route));
                    let prefix = if excluded { "" } else { app.prefix.as_str() };
                    for version in &version_segments {
                        routes.push((method.to_string(), join_route(&join_route(prefix, version), &route)));
                    }
                }
            }
        }
    }
    most_specific(routes)
}

// ---------------------------------------------------------------------------------------------
// Rails: config/routes.rb.

struct RailsRoute {
    method: String,
    path: String,
    controller: String,
    action: String,
}

/// The route of the controller action that holds `index` of `file`
/// (`app/controllers/<namespace>/<name>_controller.rb`), from `config/routes.rb`.
pub fn rails(root: &Path, file: &str, lines: &[&str], index: usize) -> Option<(String, String)> {
    let at = file.match_indices("app/controllers/").map(|(at, _)| at).find(|at| *at == 0 || file.as_bytes()[at - 1] == b'/')?;
    let controller = file[at + "app/controllers/".len()..].strip_suffix("_controller.rb")?;
    let action = ruby_action(lines, index)?;
    let mut parser = RailsParser {
        root,
        app: &file[..at],
        frames: vec![Frame::default()],
        routes: Vec::new(),
        drawn: 0,
        concerns: HashMap::new(),
        recording: None,
        replaying: 0,
    };
    parser.parse("config/routes.rb");
    most_specific(parser.routes.into_iter().filter(|route| route.controller == controller && route.action == action).map(|route| (route.method, route.path)).collect())
}

/// The public instance method that holds the line.
fn ruby_action(lines: &[&str], index: usize) -> Option<String> {
    let own = indentation(lines[index]);
    let definition = |line: &str| -> Option<(bool, String)> {
        let trimmed = line.trim_start();
        let (hidden, rest) = match trimmed.strip_prefix("private def ").or(trimmed.strip_prefix("protected def ")) {
            Some(rest) => (true, rest),
            None => (false, trimmed.strip_prefix("def ")?),
        };
        let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '?' | '!')).collect();
        Some((hidden, name))
    };
    let at = (0..=index).rev().find(|at| definition(lines[*at]).is_some() && (indentation(lines[*at]) < own || *at == index))?;
    let (hidden, name) = definition(lines[at])?;
    if hidden || name.contains('.') || name.is_empty() {
        return None;
    }
    let depth = indentation(lines[at]);
    for line in lines[..at].iter().rev() {
        let trimmed = line.trim();
        if indentation(line) < depth && (trimmed.starts_with("class ") || trimmed.starts_with("module ")) {
            break;
        }
        if indentation(line) == depth && (trimmed == "private" || trimmed == "protected") {
            return None;
        }
    }
    Some(name)
}

#[derive(Clone, Default)]
struct Resource {
    controller: String,
    member: String,
    collection: String,
    /// The member path is not certain (a shallow path a nested scope changes).
    member_uncertain: bool,
}

#[derive(Clone, Default)]
struct Frame {
    /// Prefix of the paths declared in the block.
    path: String,
    /// Prefix of the controllers (`api/v1/`).
    module: String,
    /// The controller of routes that name only an action.
    controller: Option<String>,
    resource: Option<Resource>,
    /// Inside a `concern` block: declared, not routed.
    skip: bool,
    /// Inside `shallow do` (or a resource declared `shallow: true`): the member routes of
    /// nested resources are not nested.
    shallow: bool,
    /// The prefix of shallow member paths: the namespaces' paths and the scopes' (or their
    /// `shallow_path`), without the resources the routes are nested in.
    shallow_path: String,
    /// A scope inside a resource changed the path where Rails' shallow path is not known.
    shallow_uncertain: bool,
    /// The routes declared here have no certain path: none is recorded.
    uncertain: bool,
}

struct RailsParser<'r> {
    root: &'r Path,
    app: &'r str,
    frames: Vec<Frame>,
    routes: Vec<RailsRoute>,
    drawn: usize,
    /// The statements of each `concern :name do … end`, replayed where a resource uses it.
    concerns: HashMap<String, Vec<String>>,
    /// The concern being read: its name, the depth of its frame, its statements so far.
    recording: Option<(String, usize, Vec<String>)>,
    /// How many concerns deep the replay is (a concern may use another).
    replaying: usize,
}

fn closes_block(line: &str) -> bool {
    line == "end" || line == "}" || ["end ", "end.", "end)", "end;", "} "].iter().any(|start| line.starts_with(start))
}

fn ruby_value(text: &str) -> Option<String> {
    let text = text.trim();
    if let Some(symbol) = text.strip_prefix(':') {
        let symbol = literal(symbol, Syntax::Ruby).unwrap_or_else(|| symbol.to_string());
        return (!symbol.is_empty() && symbol.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '/' | '?' | '!'))).then_some(symbol);
    }
    literal(text, Syntax::Ruby)
}

fn ruby_list(text: &str) -> Vec<String> {
    let text = text.trim();
    if let Some(inner) = ["%i[", "%w[", "%i(", "%w("].iter().find_map(|open| text.strip_prefix(open)) {
        return inner.trim_end_matches([']', ')']).split_whitespace().map(str::to_string).collect();
    }
    if let Some(inner) = text.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        return split_top(inner, ",", Syntax::Ruby).into_iter().filter_map(ruby_value).collect();
    }
    ruby_value(text).into_iter().collect()
}

/// A routing method's arguments: positional ones, and options (`key: v`, `:key => v`; the
/// `'path' => 'c#a'` form gives the path and a `to` option).
fn ruby_args(text: &str) -> (Vec<String>, Vec<(String, String)>) {
    let text = text.trim();
    let text = match text.strip_prefix('(').filter(|_| closing(text, 0, Syntax::Ruby) == Some(text.len() - 1)) {
        Some(inner) => &inner[..inner.len() - 1],
        None => text,
    };
    let mut positional = Vec::new();
    let mut options = Vec::new();
    for (index, piece) in split_top(text, ",", Syntax::Ruby).into_iter().enumerate() {
        let rocket = split_top(piece, "=>", Syntax::Ruby);
        if rocket.len() == 2 {
            match rocket[0].strip_prefix(':').filter(|_| index > 0) {
                Some(key) => options.push((key.to_string(), rocket[1].to_string())),
                None => {
                    positional.push(rocket[0].to_string());
                    options.push(("to".to_string(), rocket[1].to_string()));
                }
            }
            continue;
        }
        let key: String = piece.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        match piece[key.len()..].strip_prefix(':').filter(|rest| !key.is_empty() && !rest.starts_with(':')) {
            Some(value) => options.push((key, value.trim().to_string())),
            None => positional.push(piece.to_string()),
        }
    }
    (positional, options)
}

fn option<'o>(options: &'o [(String, String)], key: &str) -> Option<&'o str> {
    options.iter().find(|(name, _)| name == key).map(|(_, value)| value.as_str())
}

/// A path without its optional groups (`(.:format)`, `(/:page)`).
fn required_part(path: &str) -> String {
    let mut out = String::new();
    let mut depth = 0;
    for c in path.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            c if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

fn singular(word: &str) -> String {
    if let Some(stem) = word.strip_suffix("ies") {
        format!("{stem}y")
    } else if ["sses", "xes", "ches", "shes", "zes"].iter().any(|ending| word.ends_with(ending)) {
        word[..word.len() - 2].to_string()
    } else if word.ends_with('s') && !word.ends_with("ss") {
        word[..word.len() - 1].to_string()
    } else {
        word.to_string()
    }
}

fn plural(word: &str) -> String {
    if word.ends_with('y') && !["ay", "ey", "oy", "uy"].iter().any(|ending| word.ends_with(ending)) {
        format!("{}ies", &word[..word.len() - 1])
    } else if ["s", "x", "ch", "sh", "z"].iter().any(|ending| word.ends_with(ending)) {
        format!("{word}es")
    } else {
        format!("{word}s")
    }
}

fn opens_block(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    let first = words.first().copied().unwrap_or("");
    if ["if", "unless", "case", "begin", "while", "until", "for", "def", "class", "module"].contains(&first) {
        return !line.ends_with(" end");
    }
    let before_bars = line.trim_end().strip_suffix('|').and_then(|rest| rest.rsplit_once('|')).map_or(line.trim_end(), |(before, _)| before.trim_end());
    (before_bars.ends_with(" do") || before_bars == "do" || before_bars.ends_with('{')) && !line.ends_with(" end")
}

impl RailsParser<'_> {
    fn parse(&mut self, routes_file: &str) {
        let path = self.root.join(self.app).join(routes_file);
        let Some(text) = std::fs::metadata(&path).ok().filter(|metadata| metadata.len() <= MAX_FILE_BYTES).and_then(|_| std::fs::read_to_string(&path).ok()) else {
            return;
        };
        let text = blank_comments(&text, Syntax::Ruby);
        let mut statement = String::new();
        for line in text.lines() {
            statement.push_str(line.trim());
            statement.push(' ');
            let open = statement.matches(['(', '[', '{']).count() > statement.matches([')', ']', '}']).count();
            let trimmed = statement.trim_end();
            // A statement continues on the next line while a bracket is open or it ends with a
            // comma (an argument list over several lines); one that never closes is dropped.
            if open && !trimmed.ends_with('{') || trimmed.ends_with(',') || trimmed.ends_with('\\') {
                if statement.len() > 4000 {
                    statement.clear();
                }
                continue;
            }
            let complete = std::mem::take(&mut statement);
            self.statement(complete.trim());
        }
    }

    fn statement(&mut self, line: &str) {
        if line.is_empty() {
            return;
        }
        let closes = closes_block(line);
        let frames = self.frames.len();
        if let Some((_, depth, body)) = self.recording.as_mut() {
            if closes && frames == *depth + 1 {
                // The end of the concern being read.
                if let Some((name, _, body)) = self.recording.take() {
                    self.concerns.insert(name, body);
                }
                self.frames.pop();
                return;
            }
            if body.len() < 400 {
                body.push(line.to_string());
            }
        }
        if closes {
            if self.frames.len() > 1 {
                self.frames.pop();
            }
            return;
        }
        let opens = opens_block(line);
        let body = if opens {
            let line = line.trim_end();
            let line = line.strip_suffix('|').and_then(|rest| rest.rsplit_once('|')).map_or(line, |(before, _)| before.trim_end());
            line.strip_suffix(" do").or(line.strip_suffix('{')).unwrap_or(line)
        } else {
            line
        };
        let word: String = body.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        let rest = &body[word.len()..];
        let top = self.frames.last().cloned().unwrap_or_default();
        let mut next = top.clone();
        if !top.skip {
            let (positional, options) = ruby_args(rest);
            let shallow_option = option(&options, "shallow").is_some_and(|value| value.trim() == "true");
            match word.as_str() {
                "namespace" => {
                    if let Some(name) = positional.first().and_then(|value| ruby_value(value)) {
                        let path = option(&options, "path").and_then(ruby_value).unwrap_or_else(|| name.clone());
                        let module = option(&options, "module").and_then(ruby_value).unwrap_or_else(|| name.clone());
                        // A namespace's path is also the shallow path of what it holds.
                        next = Frame {
                            path: join_route(&top.path, &path),
                            module: format!("{}{module}/", top.module),
                            shallow: top.shallow || shallow_option,
                            shallow_path: join_route(&top.shallow_path, &path),
                            shallow_uncertain: top.shallow_uncertain || top.resource.is_some(),
                            uncertain: top.uncertain,
                            ..Frame::default()
                        };
                    }
                }
                "scope" => {
                    let path = positional.first().and_then(|value| ruby_value(value)).or_else(|| option(&options, "path").and_then(ruby_value));
                    if let Some(path) = &path {
                        next.path = join_route(&top.path, &required_part(path));
                    }
                    // A scope's path is the shallow path's too, unless it names its own; inside a
                    // resource, Rails' rule is not followed here.
                    match option(&options, "shallow_path").and_then(ruby_value) {
                        Some(shallow_path) => next.shallow_path = join_route(&top.shallow_path, &shallow_path),
                        None if top.resource.is_some() && path.is_some() => next.shallow_uncertain = true,
                        None => {
                            if let Some(path) = &path {
                                next.shallow_path = join_route(&top.shallow_path, &required_part(path));
                            }
                        }
                    }
                    next.shallow |= shallow_option;
                    if let Some(module) = option(&options, "module").and_then(ruby_value) {
                        next.module = format!("{}{module}/", top.module);
                    }
                    if let Some(controller) = option(&options, "controller").and_then(ruby_value) {
                        next.controller = Some(format!("{}{controller}", next.module));
                    }
                }
                "shallow" => next.shallow = true,
                "controller" => {
                    if let Some(controller) = positional.first().and_then(|value| ruby_value(value)) {
                        next.controller = Some(format!("{}{controller}", top.module));
                    }
                }
                "resources" | "resource" => {
                    let used: Vec<String> = option(&options, "concerns").map(ruby_list).unwrap_or_default();
                    for name in positional.iter().filter_map(|value| ruby_value(value)) {
                        let mut scope = top.clone();
                        scope.shallow |= shallow_option;
                        let (resource, nested, uncertain) = self.resources(&scope, &name, &options, word == "resource");
                        next = scope;
                        next.path = nested;
                        next.uncertain |= uncertain;
                        next.controller = Some(resource.controller.clone());
                        next.resource = Some(resource);
                        // The concerns it uses route as if written in its block.
                        if !used.is_empty() {
                            self.replay(&used, next.clone());
                        }
                    }
                }
                "concerns" => {
                    let used: Vec<String> = positional.iter().flat_map(|value| ruby_list(value)).collect();
                    self.replay(&used, top.clone());
                }
                "member" | "collection" => {
                    if let Some(resource) = &top.resource {
                        next.path = if word == "member" { resource.member.clone() } else { resource.collection.clone() };
                        next.uncertain |= word == "member" && resource.member_uncertain;
                    }
                }
                "get" | "post" | "put" | "patch" | "delete" | "match" | "root" => self.verb(&top, &word, &positional, &options),
                "draw" => {
                    if let Some(name) = positional.first().and_then(|value| ruby_value(value)) {
                        if self.drawn < 16 && name.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '/')) {
                            self.drawn += 1;
                            self.parse(&format!("config/routes/{name}.rb"));
                        }
                    }
                }
                "concern" => {
                    // Declared, not routed: its statements are kept for the resources using it.
                    next.skip = true;
                    if let (true, None, Some(name)) = (opens, &self.recording, positional.first().and_then(|value| ruby_value(value))) {
                        self.recording = Some((name, self.frames.len(), Vec::new()));
                    }
                }
                _ => {}
            }
        }
        if opens {
            self.frames.push(next);
        }
    }

    /// Routes the statements of the concerns `names` in `frame`, as if written there.
    fn replay(&mut self, names: &[String], frame: Frame) {
        if self.replaying >= 4 {
            return;
        }
        self.replaying += 1;
        let depth = self.frames.len();
        for name in names {
            let Some(body) = self.concerns.get(name).cloned() else { continue };
            self.frames.push(frame.clone());
            for statement in &body {
                self.statement(statement);
            }
            self.frames.truncate(depth);
        }
        self.replaying -= 1;
    }

    /// The routes of `resources :name` (or `resource :name`); the resource, the path of the
    /// routes nested in its block, and whether that path is uncertain. Under `shallow`, a
    /// plural resource's member routes (show, edit, update, destroy, `member`) and what is
    /// nested in it are not under the resources it is nested in: `/comments/:id`, not
    /// `/posts/:post_id/comments/:id` (only the shallow path, a namespace's, prefixes them).
    fn resources(&mut self, top: &Frame, name: &str, options: &[(String, String)], singular_resource: bool) -> (Resource, String, bool) {
        let segment = option(options, "path").and_then(ruby_value).unwrap_or_else(|| name.to_string());
        let module = match option(options, "module").and_then(ruby_value) {
            Some(module) => format!("{}{module}/", top.module),
            None => top.module.clone(),
        };
        let controller = option(options, "controller").and_then(ruby_value).unwrap_or_else(|| if singular_resource { plural(name) } else { name.to_string() });
        let controller = format!("{module}{controller}");
        let base = join_route(&top.path, &segment);
        let shallow = top.shallow && !singular_resource;
        let own = if shallow { join_route(&top.shallow_path, &segment) } else { base.clone() };
        let shallow_uncertain = top.uncertain || shallow && top.shallow_uncertain;
        let param = option(options, "param").and_then(ruby_value).unwrap_or_else(|| "id".to_string());
        let only = option(options, "only").map(ruby_list);
        let except = option(options, "except").map(ruby_list).unwrap_or_default();
        let member = if singular_resource { base.clone() } else { format!("{own}/:{param}") };
        let actions: &[(&str, &str, &str)] = if singular_resource {
            &[("show", "GET", ""), ("create", "POST", ""), ("new", "GET", "/new"), ("edit", "GET", "/edit"), ("update", "PATCH", ""), ("update", "PUT", ""), ("destroy", "DELETE", "")]
        } else {
            &[("index", "GET", ""), ("create", "POST", ""), ("new", "GET", "/new"), ("show", "GET", "#"), ("edit", "GET", "#/edit"), ("update", "PATCH", "#"), ("update", "PUT", "#"), ("destroy", "DELETE", "#")]
        };
        if !top.skip {
            for (action, method, suffix) in actions {
                if only.as_ref().is_some_and(|only| !only.iter().any(|kept| kept == action)) || except.iter().any(|left| left == action) {
                    continue;
                }
                let path = match suffix.strip_prefix('#') {
                    Some(_) if shallow_uncertain => continue,
                    Some(rest) => format!("{member}{rest}"),
                    None if top.uncertain => continue,
                    None => format!("{base}{suffix}"),
                };
                self.routes.push(RailsRoute { method: method.to_string(), path, controller: controller.clone(), action: action.to_string() });
            }
        }
        let nested = if singular_resource { base.clone() } else { format!("{own}/:{}_{param}", singular(name)) };
        (Resource { controller, member, collection: base, member_uncertain: shallow_uncertain }, nested, shallow_uncertain)
    }

    fn verb(&mut self, top: &Frame, word: &str, positional: &[String], options: &[(String, String)]) {
        let methods: Vec<String> = match word {
            "root" => vec!["GET".to_string()],
            "match" => {
                let via = option(options, "via").map(ruby_list).unwrap_or_default();
                let via: Vec<String> = via.iter().filter_map(|verb| method_of(verb).map(str::to_string)).collect();
                if via.is_empty() {
                    vec!["GET".to_string()]
                } else {
                    via
                }
            }
            verb => vec![verb.to_ascii_uppercase()],
        };
        let to = option(options, "to").and_then(ruby_value).or_else(|| (word == "root").then(|| positional.first().and_then(|value| ruby_value(value))).flatten());
        let written = if word == "root" { None } else { positional.first().and_then(|value| ruby_value(value)) };
        let qualify = |controller: &str| match controller.strip_prefix('/') {
            Some(absolute) => absolute.to_string(),
            None => format!("{}{controller}", top.module),
        };
        let target = if let Some((controller, action)) = to.as_deref().and_then(|to| to.split_once('#')) {
            Some((qualify(controller), action.to_string()))
        } else if let (Some(controller), Some(action)) = (option(options, "controller").and_then(ruby_value), option(options, "action").and_then(ruby_value)) {
            Some((qualify(&controller), action))
        } else if let Some(controller) = &top.controller {
            option(options, "action").and_then(ruby_value).or_else(|| written.clone().filter(|path| !path.contains(['/', ':', '*', '(']))).map(|action| (controller.clone(), action))
        } else {
            // `get 'photos/search'`: the controller and the action the path names.
            written.as_deref().map(|path| path.trim_matches('/').split('/').collect::<Vec<_>>()).filter(|segments| segments.len() == 2 && segments.iter().all(|segment| !segment.is_empty() && !segment.contains([':', '*', '(']))).map(|segments| (qualify(segments[0]), segments[1].to_string()))
        };
        let Some((controller, action)) = target else { return };
        let on = option(options, "on").and_then(ruby_value);
        if top.uncertain || on.as_deref() == Some("member") && top.resource.as_ref().is_some_and(|resource| resource.member_uncertain) {
            return;
        }
        let base = match (on.as_deref(), &top.resource) {
            (Some("member"), Some(resource)) => resource.member.clone(),
            (Some("collection"), Some(resource)) => resource.collection.clone(),
            _ => top.path.clone(),
        };
        let path = match &written {
            Some(written) => join_route(&base, &required_part(written)),
            None => join_route(&base, ""),
        };
        for method in methods {
            self.routes.push(RailsRoute { method, path: path.clone(), controller: controller.clone(), action: action.clone() });
        }
    }
}

// ---------------------------------------------------------------------------------------------
// ASP.NET: the [Route] of a controller declared elsewhere.

/// The `[Route]` template of controller `class` (declared in `file`) when another declaration of
/// the partial class carries it, or a base class does (attribute routes are inherited):
/// `Ok(None)` when none does, `Err` when declarations disagree.
pub fn aspnet_class_route(root: &Path, file: &str, class: &str, namespace: Option<&str>, partial: bool, base_type: Option<&str>) -> Result<Option<String>, ()> {
    let framework = |name: &str| ["Controller", "ControllerBase"].contains(&name);
    if !partial && base_type.is_none_or(framework) {
        return Ok(None);
    }
    let base = nearest(root, file, holds_extension("sln")).unwrap_or_default();
    let tree = Tree::walk(root, &base, &["cs"], Syntax::CSharp);
    let mut templates = BTreeSet::new();
    if partial {
        templates.extend(cs_declared_routes(&tree, class, namespace, true));
    }
    let mut base_type = base_type.map(str::to_string);
    let mut depth = 0;
    while templates.is_empty() && depth < 4 {
        let Some(parent) = base_type.take().filter(|parent| !framework(parent)) else { break };
        templates.extend(cs_declared_routes(&tree, &parent, None, false));
        base_type = cs_declarations(&tree, &parent).into_iter().find_map(|(_, line)| cs_base_type(&line));
        depth += 1;
    }
    match templates.len() {
        0 => Ok(None),
        1 => Ok(templates.into_iter().next()),
        _ => Err(()),
    }
}

/// The first base type a class declaration names (`class A : B<T>, IC` → `B`).
pub fn cs_base_type(line: &str) -> Option<String> {
    let after = line.split(" class ").nth(1).or_else(|| line.trim_start().strip_prefix("class "))?;
    let bases = after.split_once(':')?.1;
    let first: String = bases.trim_start().chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.').collect();
    let first = first.rsplit('.').next().unwrap_or_default().to_string();
    (!first.is_empty()).then_some(first)
}

/// The declarations of class `name` in the program: (file, declaration line).
fn cs_declarations(tree: &Tree, name: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (file, text) in tree.containing(&format!("class {name}"), None) {
        for line in text.lines() {
            if cs_declares(line, name) {
                found.push((file.clone(), line.to_string()));
            }
        }
    }
    found
}

fn cs_declares(line: &str, name: &str) -> bool {
    let Some(rest) = line.split("class ").nth(1).filter(|_| line.trim_start().starts_with("class ") || line.contains(" class ")) else { return false };
    rest.strip_prefix(name).is_some_and(|after| !after.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
}

/// The namespace declared before line `at`.
pub fn cs_namespace(lines: &[&str], at: usize) -> Option<String> {
    lines[..at].iter().rev().find_map(|line| {
        let rest = line.trim_start().strip_prefix("namespace ")?;
        Some(rest.trim().trim_end_matches(['{', ';']).trim().to_string())
    })
}

/// The `[Route]` templates on the declarations of class `name` (only `partial` ones, in the
/// same namespace, when asked).
fn cs_declared_routes(tree: &Tree, name: &str, namespace: Option<&str>, partial: bool) -> Vec<String> {
    let mut templates = Vec::new();
    for (_, text) in tree.containing(&format!("class {name}"), None) {
        let lines: Vec<&str> = text.lines().collect();
        for (at, line) in lines.iter().enumerate() {
            if !cs_declares(line, name) || partial && !line.split_whitespace().any(|word| word == "partial") {
                continue;
            }
            if namespace.is_some() && cs_namespace(&lines, at).is_some() && cs_namespace(&lines, at).as_deref() != namespace {
                continue;
            }
            // The attributes right above the declaration, each read whole.
            for (_, attribute) in crate::conventions::annotations_above(&lines, at, '[') {
                let Some((_, after)) = attribute.split_once("Route") else { continue };
                if !after.trim_start().starts_with('(') {
                    continue;
                }
                let arguments = crate::conventions::annotation_arguments(after);
                if let Ok(Some(template)) = crate::conventions::annotation_path(arguments, &["template"]) {
                    templates.push(template);
                }
            }
        }
    }
    templates
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, file: &str, text: &str) {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn line_of(root: &Path, file: &str, needle: &str) -> usize {
        std::fs::read_to_string(root.join(file)).unwrap().lines().position(|line| line.contains(needle)).unwrap() + 1
    }

    fn route_at(root: &Path, file: &str, needle: &str) -> Option<(String, String)> {
        crate::conventions::route(root, file, line_of(root, file, needle))
    }

    fn pair(method: &str, route: &str) -> Option<(String, String)> {
        Some((method.to_string(), route.to_string()))
    }

    #[test]
    fn scanning_skips_strings_and_comments() {
        let text = blank_comments("x = 1 # path('a/', v)\npath('b/', v) # c\n", Syntax::Python);
        let found = calls(&text, &["path"], Syntax::Python);
        assert_eq!(found.len(), 1);
        assert_eq!(split_top(found[0].args, ",", Syntax::Python), vec!["'b/'", "v"]);
        let script = blank_comments("const re = /'/g; // app.use('/x', r)\napp.use('/api', files);\n", Syntax::Script);
        let found = calls(&script, &["use"], Syntax::Script);
        assert_eq!((found.len(), found[0].receiver), (1, "app"));
        assert_eq!(literal("r'^a/$'", Syntax::Python).as_deref(), Some("^a/$"));
        assert_eq!(literal("`/a/${b}`", Syntax::Script), None);
        assert_eq!(regex_route(r"^items/(?P<pk>[0-9]+)/$").as_deref(), Some("items/<pk>/"));
        assert_eq!(regex_route(r"^api/v1/"), Some("api/v1/".to_string()));
        assert_eq!(regex_route(r"^files/(.*)$"), None);
    }

    #[test]
    fn django_views_are_routed_through_their_url_confs() {
        let root = crate::util::temp_dir("spector-django").unwrap();
        write(&root, "manage.py", "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'mysite.settings')\n");
        write(&root, "mysite/settings.py", "ROOT_URLCONF = 'mysite.urls'\n");
        write(
            &root,
            "mysite/urls.py",
            "from django.urls import include, path, re_path\nfrom shop import views as shop_views\n\nurlpatterns = [\n    path('admin/', admin.site.urls),\n    path('api/', include('shop.urls')),\n    re_path(r'^legacy/(?P<slug>[-\\w]+)/$', shop_views.legacy),\n    path('nested/', include([\n        path('inline/<str:name>/', shop_views.inline),\n    ])),\n]\n",
        );
        write(
            &root,
            "shop/urls.py",
            "from django.urls import path\nfrom . import views\nfrom .views import ItemView\n\napp_name = 'shop'\nurlpatterns = [\n    path('items/<int:pk>/', views.item_detail, name='detail'),\n    path('items/', views.item_detail),\n    path('things/<slug:slug>/', ItemView.as_view(), name='thing'),\n    path('files/', include('shop.file_urls')),\n]\n",
        );
        write(&root, "shop/file_urls.py", "from django.urls import path\nfrom shop.views import download\n\nurlpatterns = [path('<path:name>', download)]\n");
        write(
            &root,
            "shop/views.py",
            "from django.http import HttpResponse\nfrom django.views import View\nfrom django.views.decorators.http import require_POST\n\n\ndef item_detail(request, pk):\n    q = request.GET.get('q')\n    return HttpResponse(open(q).read())\n\n\nclass ItemView(View):\n    def get(self, request, slug):\n        return HttpResponse(slug)\n\n    def post(self, request, slug):\n        data = request.POST['data']\n        return HttpResponse(open(data).read())\n\n\n@require_POST\ndef download(request, name):\n    return HttpResponse(open(name).read())\n\n\ndef legacy(request, slug):\n    return HttpResponse(open(slug).read())\n\n\ndef inline(request, name):\n    return HttpResponse(open(name).read())\n\n\ndef unrouted(request):\n    return HttpResponse(open(request.GET['f']).read())\n",
        );
        // The pattern without `pk` cannot call a view that requires it.
        assert_eq!(route_at(&root, "shop/views.py", "open(q)"), pair("GET", "/api/items/<int:pk>/"));
        // A class view's method gives the HTTP method.
        assert_eq!(route_at(&root, "shop/views.py", "open(data)"), pair("POST", "/api/things/<slug:slug>/"));
        let download = crate::conventions::route(&root, "shop/views.py", line_of(&root, "shop/views.py", "def download") + 1);
        assert_eq!(download, pair("POST", "/api/files/<path:name>"));
        assert_eq!(route_at(&root, "shop/views.py", "open(slug)"), pair("GET", "/legacy/<slug>/"));
        let inline = crate::conventions::route(&root, "shop/views.py", line_of(&root, "shop/views.py", "def inline") + 1);
        assert_eq!(inline, pair("GET", "/nested/inline/<str:name>/"));
        // A view no pattern names has no route.
        assert_eq!(route_at(&root, "shop/views.py", "request.GET['f']"), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_function_views_decorators_are_read_over_their_lines() {
        let text = "@csrf_exempt\n@api_view(\n    [\"POST\"],\n)\ndef run(request):\n    os.system(request.query_params[\"cmd\"])\n";
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(py_view(&lines, 5).map(|view| view.method), Some("POST"));
    }

    #[test]
    fn django_views_that_read_the_raw_body_are_posted_to() {
        let root = crate::util::temp_dir("spector-django-body").unwrap();
        write(&root, "manage.py", "\n");
        write(&root, "pygoat/settings.py", "ROOT_URLCONF = 'pygoat.urls'\n");
        write(&root, "pygoat/urls.py", "from django.urls import path, include\nurlpatterns = [path('', include('introduction.urls'))]\n");
        write(
            &root,
            "introduction/urls.py",
            "from django.urls import path\nfrom . import views\nurlpatterns = [\n    path('xxe_parse', views.xxe_parse, name='xxe_parse'),\n    path('api/import', views.import_json),\n    path('upload', views.upload),\n    path('search', views.search),\n]\n",
        );
        write(
            &root,
            "introduction/views.py",
            "@csrf_exempt\ndef xxe_parse(request):\n    parser = make_parser()\n    doc = parseString(request.body.decode('utf-8'), parser=parser)\n    return HttpResponse(doc)\n\n\ndef import_json(request):\n    data = json.loads(request.body)\n    return HttpResponse(open(data['path']).read())\n\n\ndef upload(request):\n    content = request.read()\n    return HttpResponse(yaml.load(content))\n\n\ndef search(request):\n    return HttpResponse(open(request.GET['q']).read())\n",
        );
        assert_eq!(route_at(&root, "introduction/views.py", "parseString"), pair("POST", "/xxe_parse"));
        assert_eq!(route_at(&root, "introduction/views.py", "open(data"), pair("POST", "/api/import"));
        assert_eq!(route_at(&root, "introduction/views.py", "yaml.load"), pair("POST", "/upload"));
        // A view that reads only the query string is still a GET.
        assert_eq!(route_at(&root, "introduction/views.py", "request.GET"), pair("GET", "/search"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn django_without_a_settings_module_uses_the_project_url_conf() {
        let root = crate::util::temp_dir("spector-django-plain").unwrap();
        write(&root, "proj/wsgi.py", "application = None\n");
        write(&root, "proj/urls.py", "from django.urls import path, include\nurlpatterns = [path('v1/', include('notes.urls'))]\n");
        write(&root, "notes/urls.py", "from django.urls import path\nfrom notes.views import NoteDetail\nurlpatterns = [path('notes/<int:id>/', NoteDetail.as_view())]\n");
        write(&root, "notes/views.py", "class NoteDetail(APIView):\n    def delete(self, request, id):\n        os.remove(request.data['path'])\n");
        assert_eq!(route_at(&root, "notes/views.py", "os.remove"), pair("DELETE", "/v1/notes/<int:id>/"));
        // Another app's view of the same name is not this one.
        write(&root, "other/views.py", "class NoteDetail(APIView):\n    def delete(self, request, id):\n        os.remove(request.data['path'])\n");
        assert_eq!(route_at(&root, "other/views.py", "os.remove"), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn rest_framework_view_sets_are_routed_through_their_router() {
        let root = crate::util::temp_dir("spector-drf").unwrap();
        write(&root, "manage.py", "\n");
        write(&root, "config/settings/base.py", "ROOT_URLCONF = \"config.urls\"\n");
        write(&root, "config/urls.py", "from django.urls import include, path\n\nurlpatterns = [\n    path(\"api/\", include(\"config.api_router\")),\n    path(\"v2/\", include(\"notes.urls\")),\n]\n");
        write(
            &root,
            "config/api_router.py",
            "from rest_framework.routers import DefaultRouter\nfrom docs.views import DocumentViewSet\n\nrouter = DefaultRouter()\nrouter.register(r\"documents\", DocumentViewSet, basename=\"document\")\n\nurlpatterns = router.urls\n",
        );
        write(&root, "notes/urls.py", "from django.urls import include, path\nfrom rest_framework import routers\nfrom . import views\n\nrouter = routers.SimpleRouter(trailing_slash=False)\nrouter.register('notes', views.NoteViewSet)\nurlpatterns = [path('', include(router.urls))]\n");
        write(
            &root,
            "docs/views.py",
            "class DocumentViewSet(viewsets.ModelViewSet):\n    lookup_field = \"slug\"\n\n    def retrieve(self, request, slug=None):\n        return Response(open(request.query_params['f']).read())\n\n    def list(self, request):\n        return Response(os.listdir(request.query_params['d']))\n\n    @action(\n        detail=True,\n        methods=[\"post\"],\n        url_path=\"render\",\n    )\n    def render_page(self, request, slug=None):\n        return Response(eval(request.data['code']))\n",
        );
        write(&root, "notes/views.py", "class NoteViewSet(viewsets.ViewSet):\n    def destroy(self, request, pk=None):\n        os.remove(request.data['path'])\n");
        assert_eq!(route_at(&root, "docs/views.py", "open(request"), pair("GET", "/api/documents/<slug>/"));
        assert_eq!(route_at(&root, "docs/views.py", "os.listdir"), pair("GET", "/api/documents/"));
        assert_eq!(route_at(&root, "docs/views.py", "eval("), pair("POST", "/api/documents/<slug>/render/"));
        assert_eq!(route_at(&root, "notes/views.py", "os.remove"), pair("DELETE", "/v2/notes/<pk>"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn django_ninja_operations_are_routed_through_routers_and_url_confs() {
        let root = crate::util::temp_dir("spector-ninja").unwrap();
        write(&root, "manage.py", "\n");
        write(&root, "mysite/settings.py", "ROOT_URLCONF = 'mysite.urls'\n");
        write(
            &root,
            "mysite/urls.py",
            "from django.urls import path\nfrom ninja import NinjaAPI\nfrom events.api import router as events_router\nfrom core.api import api as core_api\n\napi = NinjaAPI()\napi.add_router(\"/events/\", events_router)\napi.add_router(\"/reports\", \"reports.api.router\")\n\n\n@api.get(\"/add\")\ndef add(request, a: str):\n    return eval(a)\n\n\nurlpatterns = [\n    path(\"admin/\", admin.site.urls),\n    path(\"api/\", api.urls),\n    path(\"v2/\", core_api.urls),\n]\n",
        );
        write(
            &root,
            "events/api.py",
            "from ninja import Router\nfrom .tools import router as tools_router\n\nrouter = Router()\nrouter.add_router(\"/tools/\", tools_router)\n\n\n@router.get(\"/{int:event_id}\")\ndef event(request, event_id: int, path: str):\n    return open(path).read()\n\n\n@router.post(\"/\")\ndef create(request, url: str):\n    return requests.get(url).text\n",
        );
        write(&root, "events/tools.py", "from ninja import Router\n\nrouter = Router()\n\n\n@router.get(\"/run\")\ndef run(request, cmd: str):\n    return os.system(cmd)\n");
        write(&root, "reports/api.py", "from ninja import Router\n\nrouter = Router()\n\n\n@router.get(\"/{name}\")\ndef report(request, name: str):\n    return open(name).read()\n");
        // An API made in one module, its operations declared in another.
        write(&root, "core/api.py", "from ninja import NinjaAPI\n\napi = NinjaAPI(version=\"2.0.0\", urls_namespace=\"v2\")\n");
        write(&root, "core/views.py", "from core.api import api\n\n\n@api.post(\"/ping\")\ndef ping(request, host: str):\n    os.system(host)\n");
        write(&root, "orphan/api.py", "from ninja import Router\n\nrouter = Router()\n\n\n@router.get(\"/x\")\ndef x(request, f: str):\n    return open(f).read()\n");
        assert_eq!(route_at(&root, "mysite/urls.py", "eval(a)"), pair("GET", "/api/add"));
        assert_eq!(route_at(&root, "events/api.py", "open(path)"), pair("GET", "/api/events/<int:event_id>"));
        // Ninja keeps an operation's trailing slash.
        assert_eq!(route_at(&root, "events/api.py", "requests.get"), pair("POST", "/api/events/"));
        assert_eq!(route_at(&root, "events/tools.py", "os.system"), pair("GET", "/api/events/tools/run"));
        assert_eq!(route_at(&root, "reports/api.py", "open(name)"), pair("GET", "/api/reports/<name>"));
        assert_eq!(route_at(&root, "core/views.py", "os.system"), pair("POST", "/v2/ping"));
        // A router no API adds is not served: no route.
        assert_eq!(route_at(&root, "orphan/api.py", "open(f)"), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn fastapi_routers_included_elsewhere_get_their_prefixes() {
        let root = crate::util::temp_dir("spector-fastapi").unwrap();
        write(&root, "backend/pyproject.toml", "[project]\nname='x'\n");
        write(&root, "backend/app/core/config.py", "class Settings:\n    API_V1_STR: str = \"/api/v1\"\n");
        write(&root, "backend/app/main.py", "from fastapi import FastAPI\nfrom app.api.main import api_router\nfrom app.core.config import settings\n\napp = FastAPI()\napp.include_router(api_router, prefix=settings.API_V1_STR)\n");
        write(&root, "backend/app/api/main.py", "from fastapi import APIRouter\nfrom app.api.routes import items, users as people\n\napi_router = APIRouter()\napi_router.include_router(items.router)\napi_router.include_router(people.router, prefix=\"/users\", tags=[\"users\"])\n");
        write(&root, "backend/app/api/routes/items.py", "from fastapi import APIRouter\n\nrouter = APIRouter(prefix=\"/items\", tags=[\"items\"])\n\n@router.get(\"/{name}\")\ndef read(name: str):\n    return open(name).read()\n");
        write(&root, "backend/app/api/routes/users.py", "from fastapi import APIRouter\n\nrouter = APIRouter()\n\n@router.post(\"/avatar\")\ndef avatar(url: str):\n    return requests.get(url).text\n");
        assert_eq!(route_at(&root, "backend/app/api/routes/items.py", "open(name)"), pair("GET", "/api/v1/items/{name}"));
        assert_eq!(route_at(&root, "backend/app/api/routes/users.py", "requests.get"), pair("POST", "/api/v1/users/avatar"));
        // A prefix that is not a known constant: no route is certain.
        write(&root, "backend/app/main.py", "from fastapi import FastAPI\nfrom app.api.main import api_router\n\napp = FastAPI()\napp.include_router(api_router, prefix=compute())\n");
        assert_eq!(route_at(&root, "backend/app/api/routes/items.py", "open(name)"), None);
        // Flask: a blueprint registered under another prefix than its own.
        write(&root, "svc/requirements.txt", "flask\n");
        write(&root, "svc/app.py", "from flask import Flask\nfrom views.files import bp as files_bp\napp = Flask(__name__)\napp.register_blueprint(files_bp, url_prefix='/files')\n");
        write(&root, "svc/views/files.py", "from flask import Blueprint, request\nbp = Blueprint('files', __name__, url_prefix='/f')\n\n@bp.route('/read')\ndef read():\n    return open(request.args['name']).read()\n");
        assert_eq!(route_at(&root, "svc/views/files.py", "open(request"), pair("GET", "/files/read"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn fastapi_sub_applications_are_served_under_their_mount() {
        let root = crate::util::temp_dir("spector-fastapi-mount").unwrap();
        write(&root, "requirements.txt", "fastapi\n");
        // The docs' layout: the sub-application declared first, mounted on the served one.
        write(
            &root,
            "main.py",
            "from fastapi import FastAPI\nfrom admin.app import admin_app\n\nsubapi = FastAPI()\n\n@subapi.get(\"/files/{name}\")\ndef read(name: str):\n    return open(name).read()\n\napp = FastAPI()\n\n@app.get(\"/ping\")\ndef ping(host: str):\n    return os.system(host)\n\napp.mount(\"/subapi\", subapi)\napp.mount(path=\"/admin\", app=admin_app)\napp.mount(\"/static\", StaticFiles(directory=\"static\"))\n",
        );
        // A sub-application in another module, with its own router.
        write(&root, "admin/app.py", "from fastapi import FastAPI\nfrom admin.tools import router\n\nadmin_app = FastAPI()\nadmin_app.include_router(router, prefix=\"/tools\")\n");
        write(&root, "admin/tools.py", "from fastapi import APIRouter\n\nrouter = APIRouter()\n\n@router.post(\"/run\")\ndef run(cmd: str):\n    return os.system(cmd)\n");
        assert_eq!(route_at(&root, "main.py", "open(name)"), pair("GET", "/subapi/files/{name}"));
        assert_eq!(route_at(&root, "main.py", "os.system(host)"), pair("GET", "/ping"));
        assert_eq!(route_at(&root, "admin/tools.py", "os.system(cmd)"), pair("POST", "/admin/tools/run"));
        // The plan starts the served application, not the mounted one declared before it.
        let plan = crate::conventions::plan(&root, crate::language::Language::Python, &["main.py".to_string()]).unwrap();
        assert!(plan.start.contains("uvicorn main:app "), "{}", plan.start);
        // Mounted through a Starlette `Mount` in a list of routes: not certain.
        write(&root, "main.py", "from fastapi import FastAPI\nfrom starlette.routing import Mount\n\nsubapi = FastAPI()\n\n@subapi.get(\"/files/{name}\")\ndef read(name: str):\n    return open(name).read()\n\napp = FastAPI(routes=[Mount(\"/subapi\", app=subapi)])\n");
        assert_eq!(route_at(&root, "main.py", "open(name)"), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn express_and_koa_mounts_add_their_prefixes() {
        let root = crate::util::temp_dir("spector-express").unwrap();
        write(&root, "package.json", "{}");
        write(
            &root,
            "app.js",
            "const express = require('express');\nconst app = express();\nconst api = require('./routes');\nconst files = require('./routes/files');\napp.use('/api', api);\napp.use('/api/files', auth, files);\nmodule.exports = app;\n",
        );
        write(&root, "routes/index.js", "const { Router } = require('express');\nconst router = Router();\nrouter.use('/users', require('./users'));\nmodule.exports = router;\n");
        write(&root, "routes/users.js", "const express = require('express');\nconst router = express.Router();\nrouter.get('/:id/avatar', (req, res) => {\n  res.send(fs.readFileSync(req.query.path));\n});\nmodule.exports = router;\n");
        write(&root, "routes/files.js", "const router = require('express').Router();\nrouter.post('/upload', (req, res) => {\n  fs.writeFileSync(req.body.name, 'x');\n});\nmodule.exports = router;\n");
        assert_eq!(route_at(&root, "routes/users.js", "readFileSync"), pair("GET", "/api/users/:id/avatar"));
        assert_eq!(route_at(&root, "routes/files.js", "writeFileSync"), pair("POST", "/api/files/upload"));
        // The application's own routes are unchanged.
        write(&root, "server.js", "const app = express();\napp.get('/ping', (req, res) => {\n  exec(req.query.host);\n});\n");
        assert_eq!(route_at(&root, "server.js", "exec("), pair("GET", "/ping"));
        // A router mounted inline (`require` in the `use`), and one mounted in its own file.
        write(&root, "main.js", "const app = require('express')();\napp.use('/admin', require('./admin/tools'));\n");
        write(&root, "admin/tools.js", "const router = require('express').Router();\nrouter.get('/run', (req, res) => {\n  exec(req.query.cmd);\n});\nmodule.exports = router;\n");
        assert_eq!(route_at(&root, "admin/tools.js", "exec("), pair("GET", "/admin/run"));
        write(&root, "local.js", "const app = express();\nconst api = express.Router();\napi.delete('/files/:name', (req, res) => {\n  fs.unlinkSync(req.params.name);\n});\napp.use('/v1', api);\n");
        assert_eq!(route_at(&root, "local.js", "unlinkSync"), pair("DELETE", "/v1/files/:name"));
        // A call before the router is middleware (`cors()`): the router is at the root.
        write(&root, "main.js", "const app = require('express')();\napp.use(cors(), require('./admin/tools'));\n");
        assert_eq!(route_at(&root, "admin/tools.js", "exec("), pair("GET", "/run"));
        // A mount path no file assigns: no route is certain.
        write(&root, "main.js", "const app = require('express')();\napp.use(ADMIN_PREFIX, require('./admin/tools'));\n");
        assert_eq!(route_at(&root, "admin/tools.js", "exec("), None);

        // ES modules, a TypeScript source imported as `.js`, a prefix constant.
        let es = crate::util::temp_dir("spector-express-es").unwrap();
        write(&es, "package.json", "{}");
        write(&es, "src/server.ts", "import express from 'express';\nimport docs from './routes/docs.js';\nimport { config } from './config.js';\nconst app = express();\napp.use(`${config.API_PREFIX}/docs`, docs);\n");
        write(&es, "src/config.ts", "export const config = {\n  API_PREFIX: '/v2',\n};\n");
        write(&es, "src/routes/docs.ts", "import { Router } from 'express';\nconst router: Router = Router();\nrouter.get('/read', (req, res) => {\n  res.send(readFileSync(String(req.query.file)));\n});\nexport default router;\n");
        assert_eq!(route_at(&es, "src/routes/docs.ts", "readFileSync"), pair("GET", "/v2/docs/read"));
        // Chained routers: `Router().use(a).use(b)`, an anonymous default export mounting them, and
        // a registration whose path is on the next line.
        write(&es, "src/main.ts", "import express from 'express';\nimport routes from './app/routes';\nconst app = express();\napp.use(cors());\napp.use(routes);\n");
        write(&es, "src/app/routes.ts", "import { Router } from 'express';\nimport tags from './tag/tag.controller';\nimport files from './file/file.controller';\n\nconst api = Router()\n  .use(tags)\n  .use(files);\n\nexport default Router().use('/api', api);\n");
        write(&es, "src/app/tag/tag.controller.ts", "import { Router } from 'express';\nconst router = Router();\nrouter.get('/tags', (req, res) => {\n  res.send(exec(req.query.q));\n});\nexport default router;\n");
        write(&es, "src/app/file/file.controller.ts", "import { Router } from 'express';\nconst router = Router();\nrouter.get('/files', (req, res) => res.send('x'));\nrouter.get(\n  '/files/:name',\n  async (req, res) => {\n    res.send(readFileSync(req.params.name));\n  },\n);\nexport default router;\n");
        assert_eq!(route_at(&es, "src/app/tag/tag.controller.ts", "exec("), pair("GET", "/api/tags"));
        assert_eq!(route_at(&es, "src/app/file/file.controller.ts", "readFileSync"), pair("GET", "/api/files/:name"));
        // Koa: a router with its own prefix, nested in another.
        let koa = crate::util::temp_dir("spector-koa").unwrap();
        write(&koa, "package.json", "{}");
        write(&koa, "index.js", "const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\nconst api = new Router();\nconst notes = require('./notes');\napi.use('/api', notes.routes(), notes.allowedMethods());\napp.use(api.routes());\n");
        write(&koa, "notes.js", "const Router = require('@koa/router');\nconst router = new Router({ prefix: '/notes' });\nrouter.get('/:id', async (ctx) => {\n  ctx.body = fs.readFileSync(ctx.query.path);\n});\nmodule.exports = router;\n");
        assert_eq!(route_at(&koa, "notes.js", "readFileSync"), pair("GET", "/api/notes/:id"));
        for directory in [root, es, koa] {
            let _ = std::fs::remove_dir_all(directory);
        }
    }

    #[test]
    fn nestjs_handlers_are_routed_by_controller_prefix_and_version() {
        let root = crate::util::temp_dir("spector-nest").unwrap();
        write(&root, "package.json", "{\"dependencies\": {\"@nestjs/core\": \"10\"}}");
        write(
            &root,
            "src/main.ts",
            "import { NestFactory } from '@nestjs/core';\nimport { RequestMethod, VersioningType } from '@nestjs/common';\nimport { AppModule } from './app.module';\n\nasync function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n  app.setGlobalPrefix('api', {\n    exclude: ['health', { path: 'files/:name', method: RequestMethod.DELETE }],\n  });\n  app.enableVersioning({ type: VersioningType.URI });\n  await app.listen(3000);\n}\nbootstrap();\n",
        );
        write(
            &root,
            "src/cats/cats.controller.ts",
            "import { Body, Controller, Get, HttpCode, Param, Post, Query, Version } from '@nestjs/common';\n\n@Controller('cats')\nexport class CatsController {\n  constructor(private readonly cats: CatsService) {}\n\n  @Get(':id')\n  findOne(@Param('id') id: string, @Query('file') file: string): string {\n    return readFileSync(file).toString();\n  }\n\n  @Post()\n  @HttpCode(204)\n  async create(@Body() dto: CreateCatDto): Promise<void> {\n    exec(dto.cmd);\n  }\n\n  @Version('2')\n  @Get(['v2/:id', 'second/:id'])\n  findV2(@Query('url') url: string) {\n    return fetch(url);\n  }\n\n  private helper(x: string) {\n    return readFileSync(x);\n  }\n}\n",
        );
        write(&root, "src/health.controller.ts", "import { Controller, Get, Query } from '@nestjs/common';\n\n@Controller()\nexport class HealthController {\n  @Get('health')\n  check(@Query('host') host: string) {\n    return execSync('ping ' + host);\n  }\n}\n");
        write(
            &root,
            "src/files.controller.ts",
            "import { Controller, Delete, Get, Param } from '@nestjs/common';\n\n@Controller({ path: 'files', version: '1' })\nexport class FilesController {\n  @Delete(':name')\n  remove(@Param('name') name: string) {\n    rmSync(name);\n  }\n\n  @Get(':name')\n  read(@Param('name') name: string) {\n    return readFileSync(name);\n  }\n}\n",
        );
        let cats = "src/cats/cats.controller.ts";
        assert_eq!(route_at(&root, cats, "readFileSync(file)"), pair("GET", "/api/cats/:id"));
        // A parameter's line is the handler's too.
        assert_eq!(route_at(&root, cats, "@Query('file')"), pair("GET", "/api/cats/:id"));
        assert_eq!(route_at(&root, cats, "exec(dto.cmd)"), pair("POST", "/api/cats"));
        // URI versioning, and the most specific of a handler's paths.
        assert_eq!(route_at(&root, cats, "fetch(url)"), pair("GET", "/api/v2/cats/second/:id"));
        // A method no route decorates is no handler.
        assert_eq!(route_at(&root, cats, "readFileSync(x)"), None);
        // Excluded from the global prefix: by path, and by path and method.
        assert_eq!(route_at(&root, "src/health.controller.ts", "execSync"), pair("GET", "/health"));
        assert_eq!(route_at(&root, "src/files.controller.ts", "rmSync"), pair("DELETE", "/v1/files/:name"));
        assert_eq!(route_at(&root, "src/files.controller.ts", "readFileSync"), pair("GET", "/api/v1/files/:name"));
        // A version read from a header: the request is not built.
        write(&root, "src/main.ts", "import { NestFactory } from '@nestjs/core';\nasync function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n  app.enableVersioning({ type: VersioningType.HEADER, header: 'X-Version' });\n  await app.listen(3000);\n}\n");
        assert_eq!(route_at(&root, cats, "fetch(url)"), None);
        assert_eq!(route_at(&root, cats, "exec(dto.cmd)"), pair("POST", "/cats"));

        // RouterModule: a module's path (and its children's) before its controllers'.
        let modules = crate::util::temp_dir("spector-nest-modules").unwrap();
        write(&modules, "package.json", "{}");
        write(&modules, "src/main.ts", "import { NestFactory } from '@nestjs/core';\nasync function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n  await app.listen(3000);\n}\n");
        write(
            &modules,
            "src/app.module.ts",
            "import { Module } from '@nestjs/common';\nimport { RouterModule, Routes } from '@nestjs/core';\n\nconst routes: Routes = [\n  {\n    path: 'admin',\n    module: AdminModule,\n    children: [{ path: 'reports', module: ReportsModule }],\n  },\n];\n\n@Module({\n  imports: [AdminModule, ReportsModule, RouterModule.register(routes)],\n})\nexport class AppModule {}\n",
        );
        write(&modules, "src/admin/admin.module.ts", "import { Module } from '@nestjs/common';\n@Module({ controllers: [UsersController] })\nexport class AdminModule {}\n");
        write(&modules, "src/admin/users.controller.ts", "import { Controller, Get, Query } from '@nestjs/common';\n@Controller('users')\nexport class UsersController {\n  @Get(':id')\n  find(@Query('f') f: string) {\n    return readFileSync(f);\n  }\n}\n");
        write(&modules, "src/reports/reports.module.ts", "import { Module } from '@nestjs/common';\n@Module({\n  controllers: [ReportsController],\n  providers: [ReportsService],\n})\nexport class ReportsModule {}\n");
        write(&modules, "src/reports/reports.controller.ts", "import { Body, Controller, Post } from '@nestjs/common';\n@Controller()\nexport class ReportsController {\n  @Post('run')\n  run(@Body('cmd') cmd: string) {\n    exec(cmd);\n  }\n}\n");
        // A controller no module lists: where it is served is not known.
        write(&modules, "src/stray.controller.ts", "import { Controller, Get, Query } from '@nestjs/common';\n@Controller('stray')\nexport class StrayController {\n  @Get()\n  get(@Query('f') f: string) {\n    return readFileSync(f);\n  }\n}\n");
        assert_eq!(route_at(&modules, "src/admin/users.controller.ts", "readFileSync"), pair("GET", "/admin/users/:id"));
        assert_eq!(route_at(&modules, "src/reports/reports.controller.ts", "exec("), pair("POST", "/admin/reports/run"));
        assert_eq!(route_at(&modules, "src/stray.controller.ts", "readFileSync"), None);
        for directory in [root, modules] {
            let _ = std::fs::remove_dir_all(directory);
        }
    }

    #[test]
    fn fastify_plugins_are_served_under_their_registration_prefix() {
        let root = crate::util::temp_dir("spector-fastify").unwrap();
        write(&root, "package.json", "{\"dependencies\": {\"fastify\": \"4\"}}");
        write(
            &root,
            "src/server.ts",
            "import Fastify from 'fastify';\nimport users from './routes/users';\nimport { adminRoutes } from './routes/admin';\nconst app = Fastify({ logger: true });\napp.register(users, { prefix: '/api/users' });\napp.register(async (instance) => {\n  instance.register(adminRoutes, { prefix: '/admin' });\n  instance.get('/health', async (request) => {\n    return exec(request.query.cmd);\n  });\n}, { prefix: '/v1' });\napp.register(import('./routes/files.js'), { prefix: '/files' });\napp.get('/ping', async (request) => {\n  return execSync(request.query.host);\n});\napp.listen({ port: 3000 });\n",
        );
        // A typed plugin assigned to a constant, its default export registered with a prefix.
        write(&root, "src/routes/users.ts", "import { FastifyPluginAsync } from 'fastify';\nconst users: FastifyPluginAsync = async (fastify, opts) => {\n  fastify.get('/:id/avatar', async (request, reply) => {\n    return readFileSync(request.query.path);\n  });\n};\nexport default users;\n");
        // A named plugin registered inside an inline one; a route declared as an object.
        write(
            &root,
            "src/routes/admin.ts",
            "export async function adminRoutes(fastify: FastifyInstance): Promise<void> {\n  fastify.route({\n    method: 'POST',\n    url: '/run',\n    handler: async (request, reply) => {\n      return exec(request.body.cmd);\n    },\n  });\n}\n",
        );
        // An anonymous default export loaded with a dynamic import.
        write(&root, "src/routes/files.ts", "export default async function (app, opts) {\n  app.delete('/:name', async (req) => {\n    rmSync(req.params.name);\n  });\n}\n");
        // A plugin wrapped with fastify-plugin is not encapsulated: the prefix does not apply.
        write(&root, "src/routes/shared.ts", "import fp from 'fastify-plugin';\nexport default fp(async (fastify) => {\n  fastify.get('/shared', async (request) => readFileSync(request.query.f));\n});\n");
        write(&root, "src/extra.ts", "import shared from './routes/shared';\nexport async function extra(server) {\n  server.register(shared, { prefix: '/ignored' });\n}\n");
        write(&root, "src/main.ts", "import Fastify from 'fastify';\nimport { extra } from './extra';\nconst server = Fastify();\nserver.register(extra, { prefix: '/x' });\n");
        // A plugin no file registers: where it is served is not known.
        write(&root, "src/routes/orphan.ts", "export default async function (fastify) {\n  fastify.get('/orphan', async (request) => readFileSync(request.query.f));\n}\n");
        assert_eq!(route_at(&root, "src/routes/users.ts", "readFileSync"), pair("GET", "/api/users/:id/avatar"));
        assert_eq!(route_at(&root, "src/routes/admin.ts", "exec("), pair("POST", "/v1/admin/run"));
        assert_eq!(route_at(&root, "src/server.ts", "exec("), pair("GET", "/v1/health"));
        assert_eq!(route_at(&root, "src/server.ts", "execSync("), pair("GET", "/ping"));
        assert_eq!(route_at(&root, "src/routes/files.ts", "rmSync"), pair("DELETE", "/files/:name"));
        assert_eq!(route_at(&root, "src/routes/shared.ts", "readFileSync"), pair("GET", "/x/shared"));
        assert_eq!(route_at(&root, "src/routes/orphan.ts", "readFileSync"), None);

        // fastify-cli's layout: the application plugin `fastify start` loads, its routes autoloaded.
        let cli = crate::util::temp_dir("spector-fastify-cli").unwrap();
        write(&cli, "package.json", "{\"scripts\": {\"start\": \"npm run build:ts && fastify start -l info dist/app.js\"}, \"dependencies\": {\"fastify\": \"4\", \"@fastify/autoload\": \"5\"}}");
        write(
            &cli,
            "src/app.ts",
            "import AutoLoad from '@fastify/autoload';\nimport { join } from 'node:path';\nconst app: FastifyPluginAsync = async (fastify, opts): Promise<void> => {\n  void fastify.register(AutoLoad, {\n    dir: join(__dirname, 'routes'),\n    options: { prefix: '/api' },\n  });\n  fastify.get('/status', async (request) => execSync(request.query.cmd));\n};\nexport default app;\n",
        );
        write(&cli, "src/routes/root.ts", "const root: FastifyPluginAsync = async (fastify, opts): Promise<void> => {\n  fastify.post('/ping', async (request) => exec(request.body.host));\n};\nexport default root;\n");
        write(&cli, "src/routes/users/index.ts", "export default async function (fastify) {\n  fastify.get('/:id', async (request) => readFileSync(request.query.f));\n}\n");
        assert_eq!(route_at(&cli, "src/app.ts", "execSync"), pair("GET", "/status"));
        assert_eq!(route_at(&cli, "src/routes/root.ts", "exec("), pair("POST", "/api/ping"));
        assert_eq!(route_at(&cli, "src/routes/users/index.ts", "readFileSync"), pair("GET", "/api/users/:id"));
        for directory in [root, cli] {
            let _ = std::fs::remove_dir_all(directory);
        }
    }

    #[test]
    fn hono_sub_applications_are_served_under_their_route_and_base_path() {
        let root = crate::util::temp_dir("spector-hono").unwrap();
        write(&root, "package.json", "{\"dependencies\": {\"hono\": \"4\"}}");
        write(
            &root,
            "src/index.ts",
            "import { Hono } from 'hono';\nimport users from './routes/users';\nimport { files } from './routes/files';\nimport { createAdmin } from './routes/admin';\n\nconst app = new Hono().basePath('/api');\napp.route('/users', users);\napp.route('/files', files);\napp.route('/admin', createAdmin());\napp.get('/ping', (c) => {\n  exec(c.req.query('host'));\n  return c.text('ok');\n});\nexport default app;\n",
        );
        write(&root, "src/routes/users.ts", "import { Hono } from 'hono';\nconst users = new Hono();\nusers.get('/:id/avatar', async (c) => {\n  return c.body(readFileSync(c.req.query('path')));\n});\nexport default users;\n");
        // A chain of registrations on a sub-application with its own base path.
        write(
            &root,
            "src/routes/files.ts",
            "import { Hono } from 'hono';\nexport const files = new Hono()\n  .basePath('/v2')\n  .get('/list', (c) => c.json([]))\n  .post('/:name', async (c) => {\n    writeFileSync(c.req.param('name'), 'x');\n    return c.text('ok');\n  });\n",
        );
        // A sub-application a function makes.
        write(&root, "src/routes/admin.ts", "import { Hono } from 'hono';\nexport function createAdmin() {\n  const admin = new Hono();\n  admin.delete('/cache/:key', (c) => {\n    rmSync(c.req.param('key'));\n    return c.text('ok');\n  });\n  return admin;\n}\n");
        // One derived from another with `basePath`: the other serves its routes.
        write(&root, "src/legacy.ts", "import { Hono } from 'hono';\nconst root = new Hono();\nconst v1 = root.basePath('/v1');\nv1.post('/run', (c) => {\n  exec(c.req.query('cmd'));\n});\nexport default root;\n");
        assert_eq!(route_at(&root, "src/index.ts", "exec("), pair("GET", "/api/ping"));
        assert_eq!(route_at(&root, "src/routes/users.ts", "readFileSync"), pair("GET", "/api/users/:id/avatar"));
        assert_eq!(route_at(&root, "src/routes/files.ts", "writeFileSync"), pair("POST", "/api/files/v2/:name"));
        assert_eq!(route_at(&root, "src/routes/admin.ts", "rmSync"), pair("DELETE", "/api/admin/cache/:key"));
        assert_eq!(route_at(&root, "src/legacy.ts", "exec("), pair("POST", "/v1/run"));
        // A mount path that is no known constant: no route is certain.
        write(&root, "src/index.ts", "import { Hono } from 'hono';\nimport users from './routes/users';\nconst app = new Hono();\napp.route(USERS_PREFIX, users);\n");
        assert_eq!(route_at(&root, "src/routes/users.ts", "readFileSync"), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn routers_made_by_a_factory_are_served_where_its_result_is_mounted() {
        let root = crate::util::temp_dir("spector-express-factory").unwrap();
        write(&root, "package.json", "{}");
        // A named factory imported and called in the mount.
        write(
            &root,
            "src/server/index.ts",
            "import express from 'express';\nimport { createApiRouter } from './api';\nimport makeUsers from './users';\nconst app = express();\napp.use(express.json());\napp.use('/api', createApiRouter());\nconst users = makeUsers(db);\napp.use('/users', users);\napp.use('/v1', require('./legacy')({ db }));\n",
        );
        write(
            &root,
            "src/server/api.ts",
            "import { Router } from 'express';\n\nexport function createApiRouter(): Router {\n  const router = Router();\n  router.post('/settings/test-alert', async (req, res) => {\n    await fetch(req.body.url);\n  });\n  return router;\n}\n",
        );
        // A default-exported factory whose result is held in a variable, then mounted.
        write(&root, "src/server/users.ts", "import express from 'express';\n\nexport default function makeUsers(db) {\n  const router = express.Router();\n  router.get('/:id/avatar', (req, res) => {\n    res.send(fs.readFileSync(req.query.path));\n  });\n  return router;\n}\n");
        // A CommonJS factory called where it is required.
        write(&root, "src/server/legacy.js", "const express = require('express');\nmodule.exports = (deps) => {\n  const router = express.Router();\n  router.get('/run', (req, res) => {\n    exec(req.query.cmd);\n  });\n  return router;\n};\n");
        // A factory no file mounts: where it is served is not known.
        write(&root, "src/server/orphan.ts", "import { Router } from 'express';\nexport function makeOrphan() {\n  const router = Router();\n  router.get('/x', (req, res) => res.send(readFileSync(req.query.f)));\n  return router;\n}\n");
        assert_eq!(route_at(&root, "src/server/api.ts", "fetch(req.body.url)"), pair("POST", "/api/settings/test-alert"));
        assert_eq!(route_at(&root, "src/server/users.ts", "readFileSync"), pair("GET", "/users/:id/avatar"));
        assert_eq!(route_at(&root, "src/server/legacy.js", "exec("), pair("GET", "/v1/run"));
        assert_eq!(route_at(&root, "src/server/orphan.ts", "readFileSync"), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn handlers_registered_by_name_are_routed_where_they_are_registered() {
        // dvna's layout: handlers exported by one module, registered by a router another module's
        // factory returns, the factory's router mounted by the application.
        let root = crate::util::temp_dir("spector-express-handlers").unwrap();
        write(&root, "package.json", "{\"scripts\": {\"start\": \"node server.js\"}}");
        write(
            &root,
            "server.js",
            "var express = require('express')\nvar passport = require('passport')\nvar app = express()\napp.use(express.static('public'))\napp.use('/app', require('./routes/app.js')())\napp.use('/', require('./routes/main.js')(passport))\napp.listen(9090)\n",
        );
        write(
            &root,
            "routes/app.js",
            "var router = require('express').Router()\nvar appHandler = require('../core/appHandler')\nvar authHandler = require('../core/authHandler')\n\nmodule.exports = function () {\n    router.get('/usersearch', authHandler.isAuthenticated, function (req, res) {\n        res.render('app/usersearch', { output: req.query.q })\n    })\n\n    router.post('/usersearch', authHandler.isAuthenticated, appHandler.userSearch)\n    router.post('/ping', authHandler.isAuthenticated, appHandler.ping)\n    return router\n}\n",
        );
        write(&root, "routes/main.js", "var router = require('express').Router()\nmodule.exports = function (passport) {\n    router.get('/login', function (req, res) {\n        res.redirect(req.query.next)\n    })\n    return router\n}\n");
        write(&root, "core/authHandler.js", "module.exports.isAuthenticated = function (req, res, next) {\n    next()\n}\n");
        write(
            &root,
            "core/appHandler.js",
            "var db = require('../models')\nconst exec = require('child_process').exec;\n\nmodule.exports.userSearch = function (req, res) {\n\tvar query = \"SELECT name FROM Users WHERE login='\" + req.body.login + \"'\";\n\tdb.sequelize.query(query)\n}\n\nmodule.exports.ping = function (req, res) {\n\texec('ping -c 2 ' + req.body.address, function (err, stdout, stderr) {\n\t\tres.render('app/ping', { output: stdout + stderr })\n\t})\n}\n\nmodule.exports.unrouted = function (req, res) {\n\texec(req.body.cmd)\n}\n",
        );
        assert_eq!(route_at(&root, "core/appHandler.js", "req.body.address"), pair("POST", "/app/ping"));
        assert_eq!(route_at(&root, "core/appHandler.js", "req.body.login"), pair("POST", "/app/usersearch"));
        // An inline handler of a router a factory returns: under the factory's mount.
        assert_eq!(route_at(&root, "routes/app.js", "req.query.q"), pair("GET", "/app/usersearch"));
        assert_eq!(route_at(&root, "routes/main.js", "req.query.next"), pair("GET", "/login"));
        // A handler no registration names has no route.
        assert_eq!(route_at(&root, "core/appHandler.js", "req.body.cmd"), None);
        // A named handler registered in its own file, below another route's registration.
        write(&root, "local.js", "const app = express();\napp.get('/health', (req, res) => res.send('ok'));\nfunction ping(req, res) {\n  exec(req.query.host);\n}\napp.post('/ping', ping);\n");
        assert_eq!(route_at(&root, "local.js", "exec(req.query.host)"), pair("POST", "/ping"));

        // ES modules: a named export imported by name, a controller object's members.
        let es = crate::util::temp_dir("spector-express-handlers-es").unwrap();
        write(&es, "package.json", "{}");
        write(&es, "src/server.ts", "import express from 'express';\nimport routes from './routes';\nconst app = express();\napp.use('/api', routes);\n");
        write(
            &es,
            "src/routes.ts",
            "import { Router } from 'express';\nimport { readFile } from './controllers/files';\nconst tools = require('./controllers/tools');\nconst router = Router();\nrouter.get('/files', readFile);\nrouter.post('/ping', tools.ping);\nrouter.post('/run', tools.run);\nrouter.get('/lookup', tools.lookup);\nconst echo = require('./handlers/echo');\nrouter.get('/echo', echo);\nexport default router;\n",
        );
        write(&es, "src/controllers/files.ts", "export async function readFile(req: Request, res: Response) {\n  res.send(fs.readFileSync(req.query.name));\n}\n");
        write(
            &es,
            "src/controllers/tools.js",
            "function ping(req, res) {\n  exec(req.body.host);\n}\nconst lookup = (req, res) => {\n  dns.lookup(req.query.h);\n};\nmodule.exports = {\n  ping,\n  lookup: lookup,\n  run: function (req, res) {\n    exec(req.body.cmd);\n  },\n};\n",
        );
        assert_eq!(route_at(&es, "src/controllers/files.ts", "readFileSync"), pair("GET", "/api/files"));
        assert_eq!(route_at(&es, "src/controllers/tools.js", "req.body.host"), pair("POST", "/api/ping"));
        assert_eq!(route_at(&es, "src/controllers/tools.js", "req.body.cmd"), pair("POST", "/api/run"));
        assert_eq!(route_at(&es, "src/controllers/tools.js", "req.query.h"), pair("GET", "/api/lookup"));
        // A module whose default export is the handler.
        write(&es, "src/handlers/echo.js", "module.exports = function (req, res) {\n  exec(req.query.text);\n};\n");
        assert_eq!(route_at(&es, "src/handlers/echo.js", "exec("), pair("GET", "/api/echo"));

        // Fastify: a handler a plugin registers by name, under the plugin's prefix.
        let fastify = crate::util::temp_dir("spector-fastify-handlers").unwrap();
        write(&fastify, "package.json", "{\"dependencies\": {\"fastify\": \"4\"}}");
        write(&fastify, "src/server.ts", "import Fastify from 'fastify';\nimport routes from './routes';\nconst app = Fastify();\napp.register(routes, { prefix: '/v1' });\n");
        write(&fastify, "src/routes.ts", "import * as handlers from './handlers';\nexport default async function (fastify) {\n  fastify.post('/ping', { schema: {} }, handlers.ping);\n}\n");
        write(&fastify, "src/handlers.ts", "export async function ping(request, reply) {\n  return exec(request.body.host);\n}\n");
        assert_eq!(route_at(&fastify, "src/handlers.ts", "exec("), pair("POST", "/v1/ping"));
        for directory in [root, es, fastify] {
            let _ = std::fs::remove_dir_all(directory);
        }
    }

    #[test]
    fn rails_actions_are_routed_through_config_routes() {
        let root = crate::util::temp_dir("spector-rails").unwrap();
        write(
            &root,
            "config/routes.rb",
            "Rails.application.routes.draw do\n  root 'home#index'\n  get 'search', to: 'search#run'\n  post '/ping' => 'tools#ping'\n  resources :documents, only: [:index, :show] do\n    member do\n      get :download\n    end\n    collection do\n      post :import\n    end\n    resources :comments, except: %i[destroy]\n  end\n  resource :profile, only: [:show, :update]\n  namespace :api do\n    scope '/v1', module: 'v1' do\n      resources :files, param: :name\n      get 'export(.:format)', to: 'exports#create'\n    end\n  end\n  # get 'commented', to: 'tools#commented'\nend\n",
        );
        write(&root, "app/controllers/documents_controller.rb", "class DocumentsController < ApplicationController\n  def show\n    send_file params[:id]\n  end\n\n  def download\n    send_file params[:path]\n  end\n\n  def import\n    open(params[:url])\n  end\n\n  private\n\n  def helper\n    File.read(params[:x])\n  end\nend\n");
        write(&root, "app/controllers/comments_controller.rb", "class CommentsController < ApplicationController\n  def create\n    system(params[:cmd])\n  end\nend\n");
        write(&root, "app/controllers/profiles_controller.rb", "class ProfilesController < ApplicationController\n  def update\n    eval(params[:code])\n  end\nend\n");
        write(&root, "app/controllers/tools_controller.rb", "class ToolsController < ApplicationController\n  def ping\n    `ping #{params[:host]}`\n  end\nend\n");
        write(&root, "app/controllers/search_controller.rb", "class SearchController < ApplicationController\n  def run\n    User.where(\"name = '#{params[:q]}'\")\n  end\nend\n");
        write(&root, "app/controllers/api/v1/files_controller.rb", "module Api\n  module V1\n    class FilesController < ApplicationController\n      def show\n        send_file params[:name]\n      end\n    end\n  end\nend\n");
        write(&root, "app/controllers/api/v1/exports_controller.rb", "module Api\n  module V1\n    class ExportsController < ApplicationController\n      def create\n        system(params[:cmd])\n      end\n    end\n  end\nend\n");
        let at = |file: &str, needle: &str| route_at(&root, file, needle);
        assert_eq!(at("app/controllers/documents_controller.rb", "params[:id]"), pair("GET", "/documents/:id"));
        assert_eq!(at("app/controllers/documents_controller.rb", "params[:path]"), pair("GET", "/documents/:id/download"));
        assert_eq!(at("app/controllers/documents_controller.rb", "params[:url]"), pair("POST", "/documents/import"));
        // A private method is no action.
        assert_eq!(at("app/controllers/documents_controller.rb", "params[:x]"), None);
        assert_eq!(at("app/controllers/comments_controller.rb", "params[:cmd]"), pair("POST", "/documents/:document_id/comments"));
        assert_eq!(at("app/controllers/profiles_controller.rb", "params[:code]"), pair("PATCH", "/profile"));
        assert_eq!(at("app/controllers/tools_controller.rb", "params[:host]"), pair("POST", "/ping"));
        assert_eq!(at("app/controllers/search_controller.rb", "params[:q]"), pair("GET", "/search"));
        assert_eq!(at("app/controllers/api/v1/files_controller.rb", "params[:name]"), pair("GET", "/api/v1/files/:name"));
        assert_eq!(at("app/controllers/api/v1/exports_controller.rb", "params[:cmd]"), pair("GET", "/api/v1/export"));
        // Routes drawn from another file, and a route declared over several lines.
        write(&root, "config/routes.rb", "Rails.application.routes.draw do\n  draw :admin\nend\n");
        write(&root, "config/routes/admin.rb", "namespace :admin do\n  match 'reports/:id',\n        to: 'reports#show',\n        via: [:post]\nend\n");
        write(&root, "app/controllers/admin/reports_controller.rb", "class Admin::ReportsController < ApplicationController\n  def show\n    send_file params[:id]\n  end\nend\n");
        assert_eq!(at("app/controllers/admin/reports_controller.rb", "params[:id]"), pair("POST", "/admin/reports/:id"));
        // An action no route names has none.
        assert_eq!(at("app/controllers/documents_controller.rb", "params[:id]"), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn rails_concerns_and_shallow_nesting_are_routed() {
        let root = crate::util::temp_dir("spector-rails-shallow").unwrap();
        write(
            &root,
            "config/routes.rb",
            "Rails.application.routes.draw do\n  concern :commentable do\n    resources :comments, only: [:create]\n  end\n  concern :attachable do |options|\n    resources :attachments, only: [:show]\n  end\n  resources :posts, concerns: :commentable\n  resources :photos do\n    concerns :attachable\n  end\n  resources :articles, shallow: true do\n    resources :notes\n  end\n  namespace :admin do\n    shallow do\n      resources :boards do\n        resources :cards do\n          member do\n            post :archive\n          end\n        end\n      end\n    end\n  end\n  resources :teams, shallow: true do\n    resources :projects do\n      resources :tasks, only: [:index, :destroy]\n    end\n  end\n  scope '/v1' do\n    resources :galleries, shallow: true do\n      resources :images, only: [:show]\n    end\n  end\n  resources :forums do\n    scope 'x' do\n      resources :topics, shallow: true\n    end\n  end\nend\n",
        );
        let controller = |name: &str, actions: &[&str]| {
            let body: String = actions.iter().map(|action| format!("  def {action}\n    system(params[:{action}])\n  end\n\n")).collect();
            write(&root, &format!("app/controllers/{name}_controller.rb"), &format!("class Controller < ApplicationController\n{body}end\n"));
        };
        controller("comments", &["create"]);
        controller("attachments", &["show"]);
        controller("notes", &["index", "show", "create"]);
        controller("admin/cards", &["archive", "update", "index"]);
        controller("tasks", &["index", "destroy"]);
        controller("images", &["show"]);
        controller("topics", &["index", "show"]);
        let at = |name: &str, action: &str| route_at(&root, &format!("app/controllers/{name}_controller.rb"), &format!("params[:{action}]"));
        // A concern's routes, where a resource uses it (`concerns:` or `concerns` in its block).
        assert_eq!(at("comments", "create"), pair("POST", "/posts/:post_id/comments"));
        assert_eq!(at("attachments", "show"), pair("GET", "/photos/:photo_id/attachments/:id"));
        // Shallow: the collection stays nested, the members do not.
        assert_eq!(at("notes", "index"), pair("GET", "/articles/:article_id/notes"));
        assert_eq!(at("notes", "create"), pair("POST", "/articles/:article_id/notes"));
        assert_eq!(at("notes", "show"), pair("GET", "/notes/:id"));
        // A `shallow` block in a namespace: the namespace's path stays.
        assert_eq!(at("admin/cards", "archive"), pair("POST", "/admin/cards/:id/archive"));
        assert_eq!(at("admin/cards", "update"), pair("PATCH", "/admin/cards/:id"));
        assert_eq!(at("admin/cards", "index"), pair("GET", "/admin/boards/:board_id/cards"));
        // Deeper nesting: a collection is nested only under its own parent.
        assert_eq!(at("tasks", "index"), pair("GET", "/projects/:project_id/tasks"));
        assert_eq!(at("tasks", "destroy"), pair("DELETE", "/tasks/:id"));
        // A scope's path is the shallow path too.
        assert_eq!(at("images", "show"), pair("GET", "/v1/images/:id"));
        // A scope inside a resource: the shallow members' path is not certain.
        assert_eq!(at("topics", "index"), pair("GET", "/forums/:forum_id/x/topics"));
        assert_eq!(at("topics", "show"), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn aspnet_routes_come_from_another_part_of_the_controller() {
        let root = crate::util::temp_dir("spector-aspnet").unwrap();
        write(&root, "Web/Web.csproj", "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>");
        write(&root, "Web/Controllers/FilesController.cs", "namespace Web.Controllers;\n\n[ApiController]\n[Route(\"api/[controller]\")]\npublic partial class FilesController : ControllerBase\n{\n}\n");
        write(&root, "Web/Controllers/FilesController.Read.cs", "namespace Web.Controllers;\n\npublic partial class FilesController\n{\n    [HttpGet(\"read\")]\n    public IActionResult Read([FromQuery] string path)\n    {\n        return Ok(System.IO.File.ReadAllText(path));\n    }\n}\n");
        assert_eq!(route_at(&root, "Web/Controllers/FilesController.Read.cs", "ReadAllText"), pair("GET", "/api/Files/read"));
        // An inherited route template.
        write(&root, "Web/Controllers/ApiBase.cs", "namespace Web.Controllers;\n\n[Route(\"api/v2/[controller]\")]\npublic abstract class ApiBase : ControllerBase\n{\n}\n");
        write(&root, "Web/Controllers/DocsController.cs", "namespace Web.Controllers;\n\npublic class DocsController : ApiBase\n{\n    [HttpPost(\"run\")]\n    public IActionResult Run(string cmd)\n    {\n        Process.Start(cmd);\n        return Ok();\n    }\n}\n");
        assert_eq!(route_at(&root, "Web/Controllers/DocsController.cs", "Process.Start"), pair("POST", "/api/v2/Docs/run"));
        // Parts that disagree: no route is certain.
        write(&root, "Web/Controllers/FilesController.Other.cs", "namespace Web.Controllers;\n\n[Route(\"other\")]\npublic partial class FilesController\n{\n}\n");
        assert_eq!(route_at(&root, "Web/Controllers/FilesController.Read.cs", "ReadAllText"), None);
        let _ = std::fs::remove_dir_all(root);
    }
}

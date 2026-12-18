//! Recover HTTP entry points (routes, handlers and extractor parameters) from the source of
//! Rust web applications.
//!
//! A static analyzer reports "attacker data enters at file:line:col", a handler parameter.
//! [`Project::site_at`] maps that position to the enclosing handler and parameter, and
//! [`Project::routes_to`] maps the handler to the HTTP routes that reach it, so that a request
//! can be sent there.
//!
//! Sources are parsed with `syn`. Nothing is type-checked or macro-expanded: recognition is
//! purely syntactic and covers the usual axum, actix-web and Rocket ways of declaring routes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use proc_macro2::{Ident, Span};
use quote::ToTokens;
use syn::ext::IdentExt;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Block, Expr, ExprCall, ExprMethodCall, FnArg, GenericArgument, ItemStruct};
use syn::{Lit, LitStr, Meta, Pat, PathArguments, PathSegment, Signature, Stmt, Type};

/// Web framework a route declaration belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framework {
    /// `.route("/p", get(handler))` method routers.
    Axum,
    /// `web::get().to(handler)` call routes, or attribute routes in a file mentioning actix-web.
    Actix,
    /// Attribute routes with `<param>` segments or `data = ..`, or in a file mentioning rocket.
    Rocket,
    /// An attribute route whose file names neither framework.
    Unknown,
}

/// The code that serves a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handler {
    /// `line` is the 1-based line of the `fn` keyword.
    Function {
        file: String,
        name: String,
        line: usize,
    },
    /// 1-based line, 1-based column, of the closure's first and last character.
    Closure {
        file: String,
        start: (usize, usize),
        end: (usize, usize),
    },
    /// A handler expression that names neither a known function nor a closure.
    Unresolved { expr: String },
}

/// One HTTP entry point.
#[derive(Debug, Clone)]
pub struct Route {
    pub framework: Framework,
    /// Upper-case verb, or "ANY".
    pub method: String,
    /// Full path template with every enclosing prefix applied, placeholders as written:
    /// "/api/run", "/download/{name}", "/static/{name:.*}", "/files/:id", "/users/<id>".
    pub path: String,
    /// Rocket only: names declared after `?` in the route literal (`?<q>&<page>` -> ["q","page"]).
    pub query_params: Vec<String>,
    /// Rocket only: the name in `data = "<body>"`.
    pub body_param: Option<String>,
    /// File (relative to the project root, forward slashes) and 1-based line of the declaration.
    pub file: String,
    pub line: usize,
    pub handler: Handler,
}

/// The request input a handler parameter is extracted from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Extractor {
    Query,
    Path,
    Json,
    Form,
    Body,
    Header,
    Cookie,
    State,
    Request,
    Multipart,
    /// Any other type, by its last path segment (empty for an untyped closure parameter).
    Other(String),
}

/// A field of a deserialized request type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Wire name: the field identifier after `#[serde(rename = "...")]` / container `rename_all`.
    pub name: String,
    /// The type as written, whitespace-free where practical ("String", "Option<u8>",
    /// "Vec<String>").
    pub ty: String,
    /// `Option<..>` type, or `#[serde(default)]` on the field or container.
    pub optional: bool,
}

/// A handler parameter and the request input it stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamInfo {
    /// 0-based position among the handler's parameters (a `self` receiver is not counted).
    pub index: usize,
    /// Identifiers the parameter's pattern binds, in source order.
    pub bindings: Vec<String>,
    pub extractor: Extractor,
    /// `T` of `Query<T>` etc., as written. Empty when there is no type argument.
    pub inner_type: String,
    /// Fields of `T` when it names a struct declared anywhere in the project.
    pub fields: Vec<Field>,
    /// `Some(n)` when `T` is a tuple type of n elements.
    pub tuple_arity: Option<usize>,
}

/// What a source position belongs to.
#[derive(Debug, Clone)]
pub struct SourceSite {
    /// The innermost function or closure whose span contains the position.
    pub handler: Handler,
    /// The parameter containing the position, when the position lies inside the parameter list.
    pub param: Option<ParamInfo>,
    /// Every parameter of that function/closure, in order (useful for sibling inputs).
    pub params: Vec<ParamInfo>,
}

/// The routes, functions and closures recovered from a set of Rust source files.
pub struct Project {
    files: Vec<String>,
    unparsed: Vec<String>,
    fns: Vec<FnEntry>,
    routes: Vec<Route>,
    mcp_endpoint: Option<String>,
}

/// An MCP tool whose function contains a position.
#[derive(Debug, Clone)]
pub struct McpTool {
    /// The name a `tools/call` request gives.
    pub name: String,
    /// The path the server answers MCP requests at over streamable HTTP; `None` when it serves
    /// over another transport (standard input).
    pub endpoint: Option<String>,
    pub params: Vec<ParamInfo>,
}

impl Project {
    /// Parse every `.rs` file under `root`. Directories named `target`, `.git`, `node_modules`
    /// or `vendor`, and any directory whose name starts with '.', are skipped. A file that does
    /// not parse is skipped and listed in [`Project::unparsed`]; files and directories that
    /// cannot be read are skipped silently.
    pub fn load(root: &Path) -> Project {
        let mut paths = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                // Links to directories are not followed, so the walk terminates.
                let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
                if is_dir && !name.starts_with('.') && !SKIPPED_DIRS.contains(&name.as_str()) {
                    pending.push(path);
                } else if name.ends_with(".rs") && path.is_file() {
                    // Regular files only: a link to a device or a pipe would never end.
                    paths.push(path);
                }
            }
        }
        paths.sort();
        let mut index = Index::default();
        let sources: Vec<(std::path::PathBuf, String)> =
            paths.into_iter().filter_map(|path| std::fs::read_to_string(&path).ok().map(|source| (path, source))).collect();
        for (_, source) in &sources {
            index.add_consts(source);
        }
        for (path, source) in sources {
            let relative = path.strip_prefix(root).unwrap_or(&path);
            let parts: Vec<_> = relative.iter().map(|part| part.to_string_lossy()).collect();
            index.add_source(&parts.join("/"), &source);
        }
        index.finish()
    }

    /// Same as [`Project::load`], from in-memory `(relative_path, source_text)` pairs.
    #[allow(dead_code)] // the adapter loads from disk; the unit tests load from memory
    pub fn from_sources(files: Vec<(String, String)>) -> Project {
        let mut index = Index::default();
        for (_, source) in &files {
            index.add_consts(source);
        }
        for (name, source) in &files {
            index.add_source(name, source);
        }
        index.finish()
    }

    /// The MCP tool whose function contains the position, when it is one (`#[tool]`).
    pub fn mcp_tool_at(&self, file: &str, line: usize, col: usize) -> Option<McpTool> {
        let name = normalize_path(file);
        let file = self.files.iter().position(|known| *known == name)?;
        let inside = |start: Pos, end: Pos| start <= (line, col) && (line, col) <= end;
        let entry = self.fns.iter().filter(|entry| entry.file == file && inside(entry.start, entry.end)).max_by_key(|entry| entry.start)?;
        Some(McpTool {
            name: entry.tool.clone()?,
            endpoint: self.mcp_endpoint.clone(),
            params: entry.params.iter().map(|param| param.info.clone()).collect(),
        })
    }

    /// Files that could not be parsed as Rust, in load order.
    pub fn unparsed(&self) -> &[String] {
        &self.unparsed
    }

    /// Every recovered route, prefixes applied, ordered by file and then line.
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// The function or closure at a 1-based line and 1-based column (counted in characters) of
    /// `file`, which is relative to the project root with forward slashes.
    pub fn site_at(&self, file: &str, line: usize, col: usize) -> Option<SourceSite> {
        let name = normalize_path(file);
        let file = self.files.iter().position(|known| *known == name)?;
        let inside = |start: Pos, end: Pos| start <= (line, col) && (line, col) <= end;
        let in_file = self.fns.iter().filter(|entry| entry.file == file);
        let containing = in_file.filter(|entry| inside(entry.start, entry.end));
        let entry = containing.max_by_key(|entry| entry.start)?;
        let param = entry.params.iter().find(|p| inside(p.start, p.end));
        Some(SourceSite {
            handler: entry.handler.clone(),
            param: param.map(|p| p.info.clone()),
            params: entry.params.iter().map(|p| p.info.clone()).collect(),
        })
    }

    /// The parameters of a handler, with the fields of their request types.
    pub fn params_of(&self, handler: &Handler) -> Vec<ParamInfo> {
        self.fns
            .iter()
            .find(|entry| identity(&entry.handler) == identity(handler))
            .map(|entry| entry.params.iter().map(|param| param.info.clone()).collect())
            .unwrap_or_default()
    }

    /// Routes whose handler is this function (same file and name) or closure (same file and start).
    pub fn routes_to(&self, handler: &Handler) -> Vec<Route> {
        let reaches = |route: &&Route| identity(&route.handler) == identity(handler);
        self.routes.iter().filter(reaches).cloned().collect()
    }
}

/// What identifies a handler: file and function name, or file and closure start.
fn identity(handler: &Handler) -> (&str, &str, Pos) {
    match handler {
        Handler::Function { file, name, .. } => (file, name, (0, 0)),
        Handler::Closure { file, start, .. } => (file, "", *start),
        Handler::Unresolved { expr } => ("", expr, (0, 0)),
    }
}

// ---- Index: what a pass over every file collects, and how it becomes routes ----

/// 1-based (line, column).
type Pos = (usize, usize);
/// Where a function is used: the enclosing function, if any, and the prefix in effect there.
type Site<'a> = (Option<usize>, &'a str);
/// A use of a function: how, which, the referring file, and the [`Site`] (with an owned prefix).
type Edge = (Use, FnRef, usize, Option<usize>, String);
type Args<T> = Punctuated<T, syn::Token![,]>;

const VERBS: [&str; 9] = [
    "get", "post", "put", "delete", "patch", "head", "options", "trace", "connect",
];
/// Directories never searched, besides those whose name starts with a dot.
const SKIPPED_DIRS: [&str; 3] = ["target", "node_modules", "vendor"];
/// Longest chain of enclosing functions followed when composing prefixes.
const MAX_PREFIX_DEPTH: usize = 32;
/// Most prefixes kept for one function.
const MAX_PREFIXES: usize = 64;
/// Longest chain of local bindings followed from one use.
const MAX_INLINE_DEPTH: usize = 128;
/// Most times the initializer of one local binding is analyzed (keeps the walk linear).
const MAX_USES: usize = 16;

/// A function or closure with its span and parameters.
struct FnEntry {
    file: usize,
    handler: Handler,
    start: Pos,
    end: Pos,
    /// Names a path may use to qualify this function: directories, file stem, inline modules
    /// and the `impl` or `trait` name, outermost first.
    quals: Vec<String>,
    params: Vec<Param>,
    /// The MCP tool a `#[tool]` function serves, by the name a `tools/call` request gives.
    tool: Option<String>,
}

struct Param {
    info: ParamInfo,
    start: Pos,
    end: Pos,
    /// Last path segment of the extractor's inner type, looked up among the project's structs.
    struct_name: String,
}

/// A path that should name a function: its last segment and the segment before it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FnRef {
    qualifier: Option<String>,
    name: String,
}

impl FnRef {
    fn new(path: &syn::Path) -> FnRef {
        let segments = path.segments.iter().rev();
        let mut names = segments.map(|segment| segment.ident.unraw().to_string());
        let name = names.next().unwrap_or_default();
        let relative = ["self", "Self", "crate", "super"];
        let qualifier = names.next().filter(|q| !relative.contains(&q.as_str()));
        FnRef { qualifier, name }
    }
}

/// How a function is used where routes are assembled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Use {
    /// `f(..)`: the routes in the body of `f` get the prefix of the call. A qualified path must
    /// match its qualifier, which keeps `Router::new()` from naming some other `new`.
    Call,
    /// `.configure(f)`: the same, with `f` resolved like a handler.
    Configure,
    /// `.service(f)`, `routes![f]`: the attribute routes of `f` get the prefix.
    Register,
}

/// Where the prefixes of a route come from.
enum Scope {
    /// An attribute route: wherever its function is registered.
    Attr(usize),
    /// A call route: the prefix at the call, under those of the enclosing function.
    Local(Option<usize>, String),
}

/// A route declaration whose prefixes and handler path are not resolved yet.
struct Draft {
    /// Identity of the declaration: file, position of the path literal or attribute,
    /// position of the handler expression, ordinal among the methods of one attribute.
    key: (usize, Pos, Pos, usize),
    /// The route as declared: no prefix, and the handler as far as its file alone tells.
    route: Route,
    /// A handler path to look up among the functions of every file.
    target: Option<FnRef>,
    scope: Scope,
}

#[derive(Default)]
struct Index {
    files: Vec<String>,
    unparsed: Vec<String>,
    fns: Vec<FnEntry>,
    /// Function name -> functions of that name.
    by_name: HashMap<String, Vec<usize>>,
    /// Struct name -> (declaring file, fields) of each declaration.
    structs: HashMap<String, Vec<(usize, Vec<Field>)>>,
    drafts: Vec<Draft>,
    edges: BTreeSet<Edge>,
    /// String constants of the whole project by name (`const API: &str = "/api/v1"`), for
    /// prefixes written as a constant; `None` for a name two constants with different values
    /// share. Collected before any file is walked.
    consts: HashMap<String, Option<String>>,
    /// Where an MCP server serves over streamable HTTP: the paths it is mounted at
    /// (`nest_service("/mcp", service)`), and whether any file builds one.
    mcp_mounts: Vec<String>,
    mcp_http: bool,
}

/// The string constants a file declares: `const`/`static` items (module level, in modules
/// and in `impl` blocks) whose value is a string literal.
fn string_consts(source: &str) -> Vec<(String, String)> {
    #[derive(Default)]
    struct Consts(Vec<(String, String)>);
    impl<'ast> Visit<'ast> for Consts {
        fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
            if let Some(text) = str_lit(&item.expr) {
                self.0.push((item.ident.to_string(), text.value()));
            }
        }
        fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
            if let Some(text) = str_lit(&item.expr) {
                self.0.push((item.ident.to_string(), text.value()));
            }
        }
        fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
            if let Some(text) = str_lit(&item.expr) {
                self.0.push((item.ident.to_string(), text.value()));
            }
        }
    }
    let Ok(ast) = syn::parse_file(source) else { return Vec::new() };
    let mut found = Consts::default();
    found.visit_file(&ast);
    found.0
}

impl Index {
    /// Records the string constants of a file (the pre-pass of [`Project::load`]).
    fn add_consts(&mut self, source: &str) {
        for (name, value) in string_consts(source) {
            match self.consts.get(&name) {
                None => {
                    self.consts.insert(name, Some(value));
                }
                Some(Some(known)) if *known != value => {
                    self.consts.insert(name, None);
                }
                _ => {}
            }
        }
    }

    fn add_source(&mut self, name: &str, source: &str) {
        let name = normalize_path(name);
        let Ok(ast) = syn::parse_file(source) else {
            return self.unparsed.push(name);
        };
        if source.contains("StreamableHttpService") {
            self.mcp_http = true;
            for mount in mcp_mounts(source) {
                if !self.mcp_mounts.contains(&mount) {
                    self.mcp_mounts.push(mount);
                }
            }
        }
        let first_draft = self.drafts.len();
        let mut walker = Walker {
            file: self.files.len(),
            name: name.clone(),
            quals: file_modules(&name),
            index: std::mem::take(self),
            ..Default::default()
        };
        walker.index.files.push(name);
        walker.visit_file(&ast);
        // An attribute route that does not show its framework takes it from the file.
        let actix = source.contains("actix_web") || source.contains("actix-web");
        let framework = match (walker.rocket, actix) {
            (true, _) => Framework::Rocket,
            (false, true) => Framework::Actix,
            (false, false) => Framework::Unknown,
        };
        *self = walker.index;
        for draft in self.drafts.iter_mut().skip(first_draft) {
            if draft.route.framework == Framework::Unknown {
                draft.route.framework = framework;
            }
        }
    }

    /// The function a path names: preferably one whose innermost module, file or `impl` type
    /// is the path's qualifier, then one below a module of that name; among those, one of the
    /// referring file's crate (a workspace's crates each have their `routes::router`), then
    /// one in the referring file, then the first by (file, position). With `strict`, a
    /// qualifier that matches nothing resolves to nothing.
    fn resolve(&self, target: &FnRef, from: usize, strict: bool) -> Option<usize> {
        let candidates = self.by_name.get(&target.name)?.iter();
        let home = self.files.get(from).map(|file| crate_root(file));
        let ranked = candidates.filter_map(|&id| {
            let entry = self.fns.get(id)?;
            let rank = match &target.qualifier {
                Some(qualifier) if entry.quals.last() == Some(qualifier) => 0,
                Some(qualifier) if entry.quals.contains(qualifier) => 1,
                Some(_) if strict => return None,
                _ => 2,
            };
            let file = self.files.get(entry.file)?;
            let elsewhere = home != Some(crate_root(file));
            Some(((rank, elsewhere, entry.file != from, file, entry.start), id))
        });
        ranked.min().map(|(_, id)| id)
    }

    fn finish(mut self) -> Project {
        // A struct may be declared after, or in another file than, the handler extracting it.
        for entry in &mut self.fns {
            for param in &mut entry.params {
                let decls = self.structs.get(&param.struct_name);
                let decls = decls.map(Vec::as_slice).unwrap_or_default();
                let local = decls.iter().find(|(file, _)| *file == entry.file);
                if let Some((_, fields)) = local.or(decls.first()) {
                    param.info.fields = fields.clone();
                }
            }
        }

        let mut prefixes = Prefixes::default();
        for (kind, target, file, owner, prefix) in &self.edges {
            if let Some(id) = self.resolve(target, *file, *kind == Use::Call) {
                let users = prefixes.users.entry((*kind == Use::Register, id));
                users.or_default().push((*owner, prefix));
            }
        }
        // A declaration reached under several prefixes yields one route per prefix; its bare
        // path is kept only when no prefix applies.
        let mut groups: BTreeMap<_, (&Draft, BTreeSet<String>)> = BTreeMap::new();
        for draft in &self.drafts {
            let found = match &draft.scope {
                Scope::Attr(id) => prefixes.of(true, *id, 0),
                Scope::Local(owner, prefix) => prefixes.through(&[(*owner, prefix)], 0),
            };
            let group = groups.entry(draft.key).or_insert((draft, BTreeSet::new()));
            group.1.extend(found);
        }
        let mut routes = Vec::new();
        for (draft, mut found) in groups.into_values() {
            if found.is_empty() {
                found.insert(String::new());
            }
            let target = draft.target.as_ref();
            let resolved = target.and_then(|target| self.resolve(target, draft.key.0, false));
            let known = resolved.and_then(|id| self.fns.get(id));
            for prefix in found {
                let mut route = draft.route.clone();
                route.path = full_path(&prefix, &route.path, route.framework);
                if let Some(entry) = known {
                    route.handler = entry.handler.clone();
                }
                routes.push(route);
            }
        }
        routes.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
        let mcp_endpoint = self.mcp_http.then(|| self.mcp_mounts.first().cloned().unwrap_or_else(|| "/mcp".to_string()));
        Project {
            files: self.files,
            unparsed: self.unparsed,
            fns: self.fns,
            routes,
            mcp_endpoint,
        }
    }
}

/// The MCP tool name a function's `#[tool]` attribute (rmcp's) gives it: its `name = ".."`, or
/// the function's own name.
fn mcp_tool_name(attrs: &[Attribute], sig: &Signature) -> Option<String> {
    let attr = attrs.iter().find(|attr| last_ident(attr.path()) == "tool")?;
    let mut name = None;
    if let Meta::List(list) = &attr.meta {
        let _ = list.parse_nested_meta(|meta| {
            if meta.path.is_ident("name") {
                if let Ok(value) = meta.value().and_then(|value| value.parse::<LitStr>()) {
                    name = Some(value.value());
                }
            } else if meta.input.peek(syn::Token![=]) {
                // Every other `key = value` is read and left.
                let _ = meta.value().and_then(|value| value.parse::<Expr>());
            }
            Ok(())
        });
    }
    Some(name.unwrap_or_else(|| sig.ident.unraw().to_string()))
}

/// The paths a file mounts an MCP service at: the literal of each `nest_service("..", ..)` or
/// `route_service("..", ..)` call.
fn mcp_mounts(source: &str) -> Vec<String> {
    let mut mounts = Vec::new();
    for call in ["nest_service(", "route_service("] {
        for rest in source.split(call).skip(1) {
            let rest = rest.trim_start();
            let Some(literal) = rest.strip_prefix('"').and_then(|rest| rest.split('"').next()) else { continue };
            if literal.starts_with('/') && literal.len() <= 100 && !literal.contains(char::is_whitespace) {
                mounts.push(literal.to_string());
            }
        }
    }
    mounts
}

/// Computes the prefixes under which the routes of a function are mounted, from its uses.
#[derive(Default)]
struct Prefixes<'a> {
    /// (attribute routes?, function) -> the sites that register it, or that call it.
    users: HashMap<(bool, usize), Vec<Site<'a>>>,
    memo: HashMap<(bool, usize), Vec<String>>,
    /// Functions being computed: meeting one again is a cycle, which contributes nothing.
    active: HashSet<(bool, usize)>,
}

impl Prefixes<'_> {
    /// Non-empty prefixes of the routes declared in the body of function `id` or, with
    /// `attr`, of its attribute routes.
    fn of(&mut self, attr: bool, id: usize, depth: usize) -> Vec<String> {
        let key = (attr, id);
        if let Some(known) = self.memo.get(&key) {
            return known.clone();
        }
        if depth >= MAX_PREFIX_DEPTH || !self.active.insert(key) {
            return Vec::new();
        }
        let sites = self.users.get(&key).cloned().unwrap_or_default();
        let found = self.through(&sites, depth + 1);
        self.active.remove(&key);
        self.memo.insert(key, found.clone());
        found
    }

    /// Non-empty prefixes that `sites` contribute, each under those of its enclosing function.
    fn through(&mut self, sites: &[Site], depth: usize) -> Vec<String> {
        let mut found = BTreeSet::new();
        for &(owner, local) in sites {
            let outer = owner.map(|id| self.of(false, id, depth));
            let outer = outer.filter(|outer| !outer.is_empty());
            let outer = outer.unwrap_or_else(|| vec![String::new()]);
            found.extend(outer.iter().map(|prefix| join_prefix(prefix, local)));
        }
        found.remove("");
        found.into_iter().take(MAX_PREFIXES).collect()
    }
}

// ---- Walker: one pass over a file ----

/// A `let name = init;` (or `name = init;`) whose initializer is analyzed where the name is
/// used, so that `let api = ..; app.nest("/api", api)` gives the routes of `api` the prefix.
struct Binding<'ast> {
    name: &'ast Ident,
    init: &'ast Expr,
    /// The binding visible just before this one (lexical scoping, shadowing).
    parent: Option<usize>,
    used: bool,
}

/// `web::scope("/p")` or `web::resource("/p")` at the root of a method chain.
enum Mount<'ast> {
    Scope(&'ast LitStr),
    Resource(&'ast LitStr),
}

#[derive(Default)]
struct Walker<'ast> {
    index: Index,
    /// Number and name of the file being walked.
    file: usize,
    name: String,
    /// Module path of the file, then enclosing inline modules and `impl`/`trait` names.
    quals: Vec<String>,
    /// Innermost enclosing named function.
    owner: Option<usize>,
    /// Prefix in effect at the current point of the owner's body.
    prefix: String,
    /// Every binding met so far, the names they bind, and the most recent visible binding.
    env: Vec<Binding<'ast>>,
    names: HashSet<&'ast Ident>,
    head: Option<usize>,
    /// Nesting of `inline`, and how often each binding (by position) went through it.
    depth: usize,
    uses: HashMap<Pos, usize>,
    /// Start of every function and closure already indexed (code can be walked repeatedly).
    seen: HashSet<Pos>,
    rocket: bool,
}

impl<'ast> Walker<'ast> {
    /// Index a function (`sig` given) or closure once; `None` when it already was.
    fn add_fn(&mut self, sig: Option<&Signature>, span: Span, params: Vec<Param>) -> Option<usize> {
        let (start, end) = range(span);
        if !self.seen.insert(start) {
            return None;
        }
        let id = self.index.fns.len();
        let file = self.name.clone();
        let handler = match sig {
            Some(sig) => {
                let name = sig.ident.unraw().to_string();
                let line = sig.fn_token.span.start().line;
                self.index.by_name.entry(name.clone()).or_default().push(id);
                Handler::Function { file, name, line }
            }
            None => Handler::Closure { file, start, end },
        };
        self.index.fns.push(FnEntry {
            file: self.file,
            handler,
            start,
            end,
            quals: sig.map(|_| self.quals.clone()).unwrap_or_default(),
            params,
            tool: None,
        });
        Some(id)
    }

    fn enter_fn(&mut self, span: Span, attrs: &[Attribute], sig: &Signature, body: &'ast Block) {
        let mut params = Vec::new();
        for arg in &sig.inputs {
            // A `self` receiver is not counted.
            if let FnArg::Typed(arg) = arg {
                params.push(param(params.len(), &arg.pat, Some(&arg.ty), arg.span()));
            }
        }
        // A function reached again through a binding was analyzed the first time.
        let Some(id) = self.add_fn(Some(sig), span, params) else {
            return;
        };
        self.attribute_routes(id, attrs);
        self.index.fns[id].tool = mcp_tool_name(attrs, sig);
        // Its body starts from scratch: no prefix, none of the outer bindings.
        let (owner, head) = (self.owner.replace(id), self.head.take());
        let prefix = std::mem::take(&mut self.prefix);
        self.visit_block(body);
        (self.owner, self.head, self.prefix) = (owner, head, prefix);
    }

    /// `#[get("/p")]`, `#[post("/p", data = "<body>")]`, `#[route("/p", method = "GET")]`.
    fn attribute_routes(&mut self, id: usize, attrs: &[Attribute]) {
        let Some(handler) = self.index.fns.get(id).map(|entry| entry.handler.clone()) else {
            return;
        };
        for attr in attrs {
            self.rocket |= render(attr.path()).contains("rocket");
            let Some((methods, literal, body_param)) = route_attribute(attr) else {
                continue;
            };
            // Rocket puts query parameters in the literal. Braces mark an actix pattern, whose
            // regular expressions may contain `?`.
            let (path, query) = match literal.split_once('?') {
                Some(parts) if !literal.contains('{') => parts,
                _ => (literal.as_str(), ""),
            };
            let placeholder = literal.contains('<') && literal.contains('>');
            let (at, _) = range(attr.span());
            for (ordinal, method) in methods.into_iter().enumerate() {
                let mut draft = self.draft(at, method, path, handler.clone());
                draft.key.3 = ordinal;
                draft.scope = Scope::Attr(id);
                draft.route.query_params = query_names(query);
                draft.route.body_param = body_param.clone();
                if placeholder || body_param.is_some() {
                    draft.route.framework = Framework::Rocket;
                }
                self.index.drafts.push(draft);
            }
        }
    }

    /// A route declared at `at`, here and under the current prefix, for the caller to complete.
    fn draft(&self, at: Pos, method: String, path: &str, handler: Handler) -> Draft {
        let route = Route {
            framework: Framework::Unknown,
            method,
            path: path.to_string(),
            query_params: Vec::new(),
            body_param: None,
            file: self.name.clone(),
            line: at.0,
            handler,
        };
        Draft {
            key: (self.file, at, (0, 0), 0),
            route,
            target: None,
            scope: Scope::Local(self.owner, self.prefix.clone()),
        }
    }

    /// A call route: `.route("/p", get(handler))`, `web::resource("/p").to(handler)`, ..
    fn emit(&mut self, framework: Framework, path: &LitStr, method: &str, handler: &'ast Expr) {
        let (file, expr) = (self.name.clone(), render(handler));
        // A handler may be held in a local: `let h = |..| async {..}; get(h)`.
        let (declared, target) = match self.held(handler).unwrap_or(handler) {
            Expr::Closure(closure) => {
                let (start, end) = range(closure.span());
                (Handler::Closure { file, start, end }, None)
            }
            Expr::Path(path) => (Handler::Unresolved { expr }, Some(FnRef::new(&path.path))),
            _ => (Handler::Unresolved { expr }, None),
        };
        let (at, _) = range(path.span());
        let mut draft = self.draft(at, method.to_uppercase(), &path.value(), declared);
        draft.key.2 = range(handler.span()).0;
        draft.route.framework = framework;
        draft.target = target;
        self.index.drafts.push(draft);
    }

    /// `.route("/p", <method router>)`: one route per (method, handler) of the router, which
    /// may start from a local (`let both = get(a).post(b);`, then `both` or `both.clone()`).
    fn call_routes(&mut self, path: &LitStr, router: &'ast Expr) {
        let root = match router {
            Expr::MethodCall(call) => split_chain(call).0,
            other => other,
        };
        for router in self.held(root).into_iter().chain([router]) {
            if let Some((framework, found)) = method_router(router) {
                for (method, handler) in found {
                    self.emit(framework, path, &method, handler);
                }
            }
        }
    }

    /// The visible binding that a plain identifier refers to.
    fn bound(&self, path: &syn::Path) -> Option<usize> {
        // Most paths name no local at all, whatever the number of bindings in scope.
        let name = path.get_ident().filter(|name| self.names.contains(name))?;
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let binding = self.env.get(idx)?;
            if binding.name == name {
                return Some(idx);
            }
            cursor = binding.parent;
        }
        None
    }

    /// The initializer of the local binding that `expr` names, if it names one.
    fn held(&self, expr: &Expr) -> Option<&'ast Expr> {
        let Expr::Path(path) = expr else { return None };
        let binding = self.bound(&path.path).and_then(|idx| self.env.get(idx));
        binding.map(|binding| binding.init)
    }

    /// Analyze a binding's initializer as if it were written at the current position, unless
    /// that binding has been through this `MAX_USES` times already.
    fn inline(&mut self, idx: usize) {
        let Some(binding) = self.env.get_mut(idx) else {
            return;
        };
        let uses = self.uses.entry(range(binding.name.span()).0).or_default();
        if *uses >= MAX_USES {
            return;
        }
        *uses += 1;
        binding.used = true;
        let (init, parent) = (binding.init, binding.parent);
        let saved = std::mem::replace(&mut self.head, parent);
        self.depth += 1;
        self.visit_expr(init);
        self.depth -= 1;
        self.head = saved;
    }

    /// `let x = init;`, or `x = init;` for a known `x`: the name and what it now stands for.
    fn rebinding(&self, stmt: &'ast Stmt) -> Option<(&'ast Ident, &'ast Expr)> {
        match stmt {
            Stmt::Local(local) => {
                let init = local.init.as_ref().filter(|init| init.diverge.is_none())?;
                Some((binding_ident(&local.pat)?, &*init.expr))
            }
            Stmt::Expr(Expr::Assign(assign), _) => match &*assign.left {
                Expr::Path(target) if self.bound(&target.path).is_some() => {
                    Some((target.path.get_ident()?, &*assign.right))
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn with_prefix(&mut self, part: &str, run: impl FnOnce(&mut Self)) {
        let inner = join_prefix(&self.prefix, part);
        let outer = std::mem::replace(&mut self.prefix, inner);
        run(self);
        self.prefix = outer;
    }

    /// One `.method(args)` of a chain; `resource` is the path of a `web::resource(..)` root.
    fn link(&mut self, link: &'ast ExprMethodCall, resource: Option<&LitStr>) {
        let method = link.method.to_string();
        let args: Vec<&'ast Expr> = link.args.iter().collect();
        let literal = args.first().and_then(|arg| str_lit(arg));
        match (method.as_str(), args.as_slice(), literal, resource) {
            ("route", [_, router], Some(path), _) => self.call_routes(path, router),
            ("route", [router], _, Some(path)) => self.call_routes(path, router),
            ("to", [handler], _, Some(path)) => self.emit(Framework::Actix, path, "any", handler),
            (verb, [handler], _, Some(path)) if VERBS.contains(&verb) => {
                self.emit(Framework::Actix, path, verb, handler);
            }
            ("nest" | "nest_service" | "mount", [_, inner], Some(path), _) => {
                return self.with_prefix(&path.value(), |walker| walker.visit_expr(inner));
            }
            ("nest" | "nest_service" | "mount", [prefix, inner], None, _) => {
                // A prefix written as a constant is the constant's value; one that cannot be
                // read is not guessed: routes without it would be answered 404 or 405.
                let value = match prefix {
                    Expr::Path(path) => self.index.consts.get(&last_ident(&path.path)).cloned().flatten(),
                    _ => None,
                };
                if let Some(value) = value {
                    return self.with_prefix(&value, |walker| walker.visit_expr(inner));
                }
                return;
            }
            ("service", [service], ..) => self.register(service),
            ("configure", [Expr::Path(config)], ..) => self.edge(Use::Configure, &config.path),
            _ => {}
        }
        for arg in args {
            self.visit_expr(arg);
        }
    }

    /// Functions handed to `.service(..)`, alone or in a tuple: their attribute routes get the
    /// current prefix.
    fn register(&mut self, services: &Expr) {
        match services {
            Expr::Path(path) => self.edge(Use::Register, &path.path),
            Expr::Tuple(tuple) => tuple.elems.iter().for_each(|item| self.register(item)),
            _ => {}
        }
    }

    /// Record that `path` is used here, unless it names a local binding.
    fn edge(&mut self, kind: Use, path: &syn::Path) {
        if self.bound(path).is_none() {
            let target = FnRef::new(path);
            let edge = (kind, target, self.file, self.owner, self.prefix.clone());
            self.index.edges.insert(edge);
        }
    }
}

impl<'ast> Visit<'ast> for Walker<'ast> {
    fn visit_ident(&mut self, ident: &'ast Ident) {
        self.rocket |= ident == "rocket";
    }

    fn visit_item(&mut self, node: &'ast syn::Item) {
        // A module, trait or `impl` type qualifies the functions declared inside it.
        let name = match node {
            syn::Item::Mod(item) => Some(item.ident.unraw().to_string()),
            syn::Item::Trait(item) => Some(item.ident.unraw().to_string()),
            syn::Item::Impl(item) => last_segment(&item.self_ty).map(|s| s.ident.to_string()),
            _ => None,
        };
        let depth = self.quals.len();
        self.quals.extend(name);
        visit::visit_item(self, node);
        self.quals.truncate(depth);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        let fields = (self.file, struct_fields(node));
        let name = node.ident.unraw().to_string();
        self.index.structs.entry(name).or_default().push(fields);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.enter_fn(node.span(), &node.attrs, &node.sig, &node.block);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.enter_fn(node.span(), &node.attrs, &node.sig, &node.block);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if let Some(body) = &node.default {
            self.enter_fn(node.span(), &node.attrs, &node.sig, body);
        }
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let mut params = Vec::new();
        for pat in &node.inputs {
            let ty = match pat {
                Pat::Type(typed) => Some(&*typed.ty),
                _ => None,
            };
            params.push(param(params.len(), pat, ty, pat.span()));
        }
        self.add_fn(None, node.span(), params);
        self.visit_expr(&node.body);
    }

    fn visit_block(&mut self, node: &'ast Block) {
        let outer = self.head;
        let mut own = Vec::new();
        for stmt in &node.stmts {
            match self.rebinding(stmt) {
                // Analyzed where the name is used.
                Some((name, init)) => {
                    own.push(self.env.len());
                    self.names.insert(name);
                    let (parent, used) = (self.head.replace(self.env.len()), false);
                    self.env.push(Binding {
                        name,
                        init,
                        parent,
                        used,
                    });
                }
                None => self.visit_stmt(stmt),
            }
        }
        // What was never used is analyzed here, so that nothing in the block is lost.
        for idx in own.into_iter().rev() {
            if self.env.get(idx).is_some_and(|binding| !binding.used) {
                self.inline(idx);
            }
        }
        self.head = outer;
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        match self.bound(&node.path) {
            Some(idx) if self.depth < MAX_INLINE_DEPTH => self.inline(idx),
            Some(_) => {}
            None => visit::visit_expr_path(self, node),
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Rocket's `routes![a, b::c]` and actix-web's `services![a, b]` register functions.
        if ["routes", "services"].contains(&last_ident(&node.path).as_str()) {
            let paths = node.parse_body_with(Args::<syn::Path>::parse_terminated);
            for path in paths.iter().flatten() {
                self.edge(Use::Register, path);
            }
        }
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        // Routes declared in the body of a called function inherit the prefix of the call.
        // A method router (`get(handler)`, `routing::post(handler)`) is the framework's, not a
        // call of the program's function of that name (a handler `post`, a store's `get`).
        if let Expr::Path(func) = &*node.func {
            if !is_method_router(&func.path) {
                self.edge(Use::Call, &func.path);
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let (root, links) = split_chain(node);
        match mount(root) {
            Some(Mount::Scope(path)) => self.with_prefix(&path.value(), |walker| {
                links.iter().for_each(|link| walker.link(link, None));
            }),
            Some(Mount::Resource(path)) => {
                links.iter().for_each(|link| self.link(link, Some(path)));
            }
            None => {
                self.visit_expr(root);
                links.iter().for_each(|link| self.link(link, None));
            }
        }
    }
}

// ---- Syntax helpers ----

/// Split `root.a(..).b(..)` into the root expression and its method calls in source order.
fn split_chain(call: &ExprMethodCall) -> (&Expr, Vec<&ExprMethodCall>) {
    let mut links = vec![call];
    let mut root = &*call.receiver;
    while let Expr::MethodCall(inner) = root {
        links.push(inner);
        root = &inner.receiver;
    }
    links.reverse();
    (root, links)
}

/// A call of a path such as `web::scope("/p")`: the last path segment, and the call.
fn path_call(expr: &Expr) -> Option<(String, &ExprCall)> {
    let Expr::Call(call) = expr else { return None };
    match &*call.func {
        Expr::Path(func) => Some((last_ident(&func.path), call)),
        _ => None,
    }
}

fn mount(root: &Expr) -> Option<Mount<'_>> {
    let (name, call) = path_call(root)?;
    let path = str_lit(call.args.first()?)?;
    match name.as_str() {
        "scope" => Some(Mount::Scope(path)),
        "resource" => Some(Mount::Resource(path)),
        _ => None,
    }
}

/// The (method, handler) pairs of a method router: axum's `get(h).post(h2)` and
/// `on(filter, h)`, or actix's `web::get().to(h)`. They differ by where the handler is passed.
fn method_router(router: &Expr) -> Option<(Framework, Vec<(String, &Expr)>)> {
    let (root, links) = match router {
        Expr::MethodCall(call) => split_chain(call),
        other => (other, Vec::new()),
    };
    let (name, root_handler) = match path_call(root) {
        Some((name, call)) => (name, call.args.last()),
        None => (String::new(), None),
    };
    let to = links.iter().find(|link| link.method == "to");
    if let Some(handler) = to.and_then(|link| link.args.first()) {
        let method = match name.as_str() {
            "route" | "method" => "ANY".to_string(),
            verb if VERBS.contains(&verb) => verb.to_uppercase(),
            _ => return None,
        };
        return Some((Framework::Actix, vec![(method, handler)]));
    }
    let chained = links.iter().map(|l| (l.method.to_string(), l.args.last()));
    let calls = std::iter::once((name, root_handler)).chain(chained);
    let routed = calls.filter_map(|(name, handler)| Some((axum_method(&name)?, handler?)));
    let found: Vec<_> = routed.collect();
    (!found.is_empty()).then_some((Framework::Axum, found))
}

/// Whether a called path is a framework's method router: `get`, `post` .. `any`, `on`, bare or
/// under `routing`, `method_routing`, `axum` or `web`.
fn is_method_router(path: &syn::Path) -> bool {
    let mut segments = path.segments.iter().rev().map(|segment| segment.ident.unraw().to_string());
    let name = segments.next().unwrap_or_default();
    let qualifier = segments.next();
    axum_method(&name).is_some() && qualifier.as_deref().is_none_or(|qualifier| ["routing", "method_routing", "axum", "web"].contains(&qualifier))
}

fn axum_method(name: &str) -> Option<String> {
    match name {
        "any" | "on" => Some("ANY".to_string()),
        verb => VERBS.contains(&verb).then(|| verb.to_uppercase()),
    }
}

/// Methods, path literal and Rocket `data` parameter of a route attribute.
fn route_attribute(attr: &Attribute) -> Option<(Vec<String>, String, Option<String>)> {
    let name = last_ident(attr.path());
    if name != "route" && !VERBS.contains(&name.as_str()) {
        return None;
    }
    let args = attr.parse_args_with(Args::<Expr>::parse_terminated).ok()?;
    let literal = str_lit(args.first()?)?.value();
    let mut methods = Vec::new();
    let mut data = None;
    for arg in args.iter().skip(1) {
        let Expr::Assign(assign) = arg else { continue };
        let value = str_lit(&assign.right).map(LitStr::value);
        match (render(&assign.left).as_str(), value) {
            ("method", Some(method)) => methods.push(method.to_uppercase()),
            ("data", Some(name)) => data = Some(name.trim_matches(['<', '>']).to_string()),
            _ => {}
        }
    }
    if name != "route" {
        methods = vec![name.to_uppercase()];
    } else if methods.is_empty() {
        methods.push("ANY".to_string());
    }
    Some((methods, literal, data))
}

/// The names in a Rocket query: `<q>&<page>&<rest..>` -> ["q", "page", "rest"].
fn query_names(query: &str) -> Vec<String> {
    let mut names = Vec::new();
    for part in query.split('&') {
        let name = part.strip_prefix('<').and_then(|p| p.strip_suffix('>'));
        names.extend(name.map(|name| name.trim_end_matches("..").to_string()));
    }
    names
}

fn str_lit(expr: &Expr) -> Option<&LitStr> {
    let Expr::Lit(lit) = expr else { return None };
    match &lit.lit {
        Lit::Str(text) => Some(text),
        _ => None,
    }
}

fn last_ident(path: &syn::Path) -> String {
    let ident = path.segments.last().map(|segment| segment.ident.unraw());
    ident.map(|ident| ident.to_string()).unwrap_or_default()
}

/// The name bound by `let name = ..` / `let mut name: T = ..`.
fn binding_ident(pat: &Pat) -> Option<&Ident> {
    match pat {
        Pat::Ident(ident) if ident.subpat.is_none() => Some(&ident.ident),
        Pat::Type(typed) => binding_ident(&typed.pat),
        _ => None,
    }
}

/// The last path segment of a type, looking through references and parentheses.
fn last_segment(ty: &Type) -> Option<&PathSegment> {
    match ty {
        Type::Path(path) => path.path.segments.last(),
        Type::Reference(reference) => last_segment(&reference.elem),
        Type::Paren(paren) => last_segment(&paren.elem),
        Type::Group(group) => last_segment(&group.elem),
        _ => None,
    }
}

/// Collects the identifiers a pattern binds.
#[derive(Default)]
struct Bindings(Vec<String>);

impl<'ast> Visit<'ast> for Bindings {
    fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
        let name = node.ident.unraw().to_string();
        if !self.0.contains(&name) {
            self.0.push(name);
        }
        visit::visit_pat_ident(self, node);
    }

    fn visit_expr(&mut self, _: &'ast Expr) {}

    fn visit_type(&mut self, _: &'ast Type) {}
}

fn param(index: usize, pat: &Pat, ty: Option<&Type>, span: Span) -> Param {
    let mut bindings = Bindings::default();
    bindings.visit_pat(pat);
    let (extractor, inner) = match ty {
        Some(ty) => classify(ty),
        None => (Extractor::Other(String::new()), None),
    };
    let tuple_arity = match inner {
        Some(Type::Tuple(tuple)) => Some(tuple.elems.len()),
        _ => None,
    };
    let info = ParamInfo {
        index,
        bindings: bindings.0,
        extractor,
        inner_type: inner.map(render).unwrap_or_default(),
        fields: Vec::new(),
        tuple_arity,
    };
    let named = inner.and_then(last_segment);
    let (start, end) = range(span);
    Param {
        info,
        start,
        end,
        struct_name: named.map(|s| s.ident.to_string()).unwrap_or_default(),
    }
}

/// The extractor a parameter type stands for, and its first type argument.
fn classify(ty: &Type) -> (Extractor, Option<&Type>) {
    let Some(segment) = last_segment(ty) else {
        return (Extractor::Other(render(ty)), None);
    };
    let inner = match &segment.arguments {
        PathArguments::AngleBracketed(generics) => generics.args.iter().find_map(|arg| match arg {
            GenericArgument::Type(ty) => Some(ty),
            _ => None,
        }),
        _ => None,
    };
    let name = segment.ident.to_string();
    // A validating wrapper around an extractor (`Valid<Json<T>>`, `WithRejection<Json<T>, E>`)
    // reads what the extractor reads.
    if matches!(name.as_str(), "Valid" | "Validated" | "WithRejection" | "Garde" | "Strict") {
        if let Some(wrapped) = inner {
            let (extractor, wrapped_inner) = classify(wrapped);
            if !matches!(extractor, Extractor::Other(_)) {
                return (extractor, wrapped_inner);
            }
        }
    }
    // A project's own extractor named after the one it wraps (`ApiJson<T>`, `AppJson<T>`,
    // `ValidatedForm<T>`, `QsQuery<T>`), which it does for its own rejection answer.
    let wraps = |kind: &str| {
        inner.is_some() && name != kind && (name.ends_with(kind) || (kind == "Json" && name.starts_with(kind))) && name.len() <= kind.len() + 12
    };
    let extractor = match name.as_str() {
        "Query" => Extractor::Query,
        "Path" => Extractor::Path,
        "Json" => Extractor::Json,
        "Form" => Extractor::Form,
        _ if wraps("Json") => Extractor::Json,
        _ if wraps("Form") && !name.contains("Multipart") => Extractor::Form,
        _ if wraps("Query") => Extractor::Query,
        _ if name.ends_with("Path") && inner.is_some() && name != "Path" => Extractor::Path,
        "String" | "Bytes" | "Body" | "str" | "Payload" => Extractor::Body,
        "Vec" if inner.is_some_and(|item| render(item) == "u8") => Extractor::Body,
        "HeaderMap" | "TypedHeader" | "HeaderValue" => Extractor::Header,
        "CookieJar" | "Cookies" | "Cookie" => Extractor::Cookie,
        "State" | "Data" | "Extension" => Extractor::State,
        "HttpRequest" | "Request" | "Parts" => Extractor::Request,
        "Multipart" => Extractor::Multipart,
        _ => Extractor::Other(name),
    };
    (extractor, inner)
}

/// Named fields of a struct under their serde wire names.
fn struct_fields(item: &ItemStruct) -> Vec<Field> {
    let container = serde_args(&item.attrs);
    let rename_all = container.get("rename_all").map(String::as_str);
    let mut fields = Vec::new();
    for field in &item.fields {
        let args = serde_args(&field.attrs);
        let Some(ident) = &field.ident else { continue };
        if args.contains_key("skip") || args.contains_key("skip_deserializing") {
            continue;
        }
        let name = match args.get("rename").filter(|name| !name.is_empty()) {
            Some(name) => name.clone(),
            None => rename_field(&ident.unraw().to_string(), rename_all),
        };
        let option = last_segment(&field.ty).is_some_and(|segment| segment.ident == "Option");
        let default = args.contains_key("default") || container.contains_key("default");
        let (ty, optional) = (render(&field.ty), option || default);
        fields.push(Field { name, ty, optional });
    }
    fields
}

/// The arguments of `#[serde(key, key = "value")]` attributes, with "" for a missing value.
fn serde_args(attrs: &[Attribute]) -> HashMap<String, String> {
    let mut args = HashMap::new();
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("serde")) {
        let metas = attr.parse_args_with(Args::<Meta>::parse_terminated);
        for meta in metas.into_iter().flatten() {
            let value = match &meta {
                Meta::NameValue(pair) => str_lit(&pair.value).map(LitStr::value),
                _ => None,
            };
            args.insert(last_ident(meta.path()), value.unwrap_or_default());
        }
    }
    args
}

/// serde's `rename_all` applied to a (snake_case) field name.
fn rename_field(field: &str, rule: Option<&str>) -> String {
    let mut pascal = String::new();
    let mut upper = true;
    for ch in field.chars() {
        if ch != '_' {
            pascal.push(if upper { ch.to_ascii_uppercase() } else { ch });
        }
        upper = ch == '_';
    }
    match rule {
        Some("PascalCase") => pascal,
        Some("camelCase") => {
            let mut rest = pascal.chars();
            let first = rest.next().map(|first| first.to_ascii_lowercase());
            first.into_iter().chain(rest).collect()
        }
        Some("UPPERCASE" | "SCREAMING_SNAKE_CASE") => field.to_ascii_uppercase(),
        Some("kebab-case") => field.replace('_', "-"),
        Some("SCREAMING-KEBAB-CASE") => field.to_ascii_uppercase().replace('_', "-"),
        _ => field.to_string(),
    }
}

// ---- Text, positions and paths ----

/// Text of a syntax node, keeping a space only where two words would otherwise fuse
/// ("Option<u8>", "&'a mut T", "(u32,String)").
fn render<T: ToTokens + ?Sized>(node: &T) -> String {
    let spaced = node.to_token_stream().to_string();
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let mut out = String::new();
    let mut chars = spaced.chars().peekable();
    while let Some(c) = chars.next() {
        if !c.is_whitespace() || (word(out.chars().last()) && word(chars.peek().copied())) {
            out.push(c);
        }
    }
    out
}

/// 1-based (line, column) of the first and of the last character of a span.
fn range(span: Span) -> (Pos, Pos) {
    let (start, end) = (span.start(), span.end());
    // Columns are 0-based and the end is exclusive, which is the last character 1-based.
    ((start.line, start.column + 1), (end.line, end.column))
}

fn normalize_path(name: &str) -> String {
    let name = name.replace('\\', "/");
    name.strip_prefix("./").unwrap_or(&name).to_string()
}

/// Module names a file's path stands for: "src/api/users.rs" -> ["src", "api", "users"].
/// The directory of the crate a source file belongs to: what precedes its last `src/`
/// (`crates/offsave/` for `crates/offsave/src/routes.rs`, empty for `src/main.rs`).
fn crate_root(file: &str) -> &str {
    if file.starts_with("src/") {
        return "";
    }
    file.rfind("/src/").map_or("", |at| &file[..at + 1])
}

fn file_modules(name: &str) -> Vec<String> {
    let parts = name.strip_suffix(".rs").unwrap_or(name).split('/');
    let named = parts.filter(|part| !["mod", "main", "lib"].contains(part));
    named.map(str::to_string).collect()
}

/// Compose two prefixes with exactly one `/` before each non-empty part ("" when both are empty).
fn join_prefix(outer: &str, inner: &str) -> String {
    let mut out = String::new();
    for part in [outer, inner] {
        let part = part.trim_matches('/');
        if !part.is_empty() {
            out.push('/');
            out.push_str(part);
        }
    }
    out
}

/// Apply a prefix built by [`join_prefix`] to a route path as written.
fn full_path(prefix: &str, path: &str, framework: Framework) -> String {
    let rest = path.trim_start_matches('/');
    match (prefix.is_empty(), rest.is_empty()) {
        (true, _) if path.starts_with('/') => path.to_string(),
        (true, _) => format!("/{path}"),
        (false, false) => format!("{prefix}/{rest}"),
        // A "/" route below a prefix: actix-web serves "/prefix/", axum and Rocket "/prefix".
        (false, true) if framework == Framework::Actix && !path.is_empty() => format!("{prefix}/"),
        (false, true) => prefix.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AXUM_APP: &str = r#"//! Deliberately vulnerable axum service used as a RustSpector fixture.
//!
//! Every `/…` route below carries one vulnerability class. The `/safe/…` routes are the
//! correct counterparts, and `/guarded/…` is a flow a static analyzer reports but that an
//! attacker cannot use, so the verifier must answer `not-reproduced` for it.
//!
//! Never deploy this program.

use std::path::{Path as FsPath, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::Connection;
use serde::Deserialize;

type Db = Arc<Mutex<Connection>>;

#[derive(Deserialize)]
struct FileParams {
    name: String,
}

#[derive(Deserialize)]
struct PingParams {
    host: String,
    count: Option<u8>,
}

#[derive(Deserialize)]
struct UserParams {
    name: String,
}

#[derive(Deserialize)]
struct FetchParams {
    url: String,
}

#[derive(Deserialize)]
struct GreetParams {
    name: String,
}

#[derive(Deserialize)]
struct Note {
    title: String,
    body: String,
}

async fn health() -> &'static str {
    "ok"
}

/// CWE-22 (read): the name is joined to the served directory unchecked.
async fn read_file(Query(params): Query<FileParams>) -> Result<String, StatusCode> {
    let path = FsPath::new("public").join(&params.name);
    std::fs::read_to_string(path).map_err(|_| StatusCode::NOT_FOUND)
}

/// CWE-22 (read) through a path segment: axum percent-decodes the segment.
async fn download(Path(name): Path<String>) -> Result<Vec<u8>, StatusCode> {
    let path = PathBuf::from("public").join(name);
    std::fs::read(path).map_err(|_| StatusCode::NOT_FOUND)
}

/// The correct version: resolve, then require the served directory as a prefix.
async fn safe_read_file(Query(params): Query<FileParams>) -> Result<String, StatusCode> {
    let root = std::fs::canonicalize("public").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let path = std::fs::canonicalize(root.join(&params.name)).map_err(|_| StatusCode::NOT_FOUND)?;
    if !path.starts_with(&root) {
        return Err(StatusCode::FORBIDDEN);
    }
    std::fs::read_to_string(path).map_err(|_| StatusCode::NOT_FOUND)
}

fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        && !name.starts_with('.')
}

/// A flow that is reported statically but cannot be exploited: the character allow-list
/// admits no separator, so no payload leaves the served directory.
async fn guarded_read_file(Query(params): Query<FileParams>) -> Result<String, StatusCode> {
    let name = params.name;
    if !is_plain_name(&name) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let path = FsPath::new("public").join(name);
    std::fs::read_to_string(path).map_err(|_| StatusCode::NOT_FOUND)
}

/// CWE-22 / CWE-73 (write): the title chooses the file that is written.
async fn save_note(Json(note): Json<Note>) -> Result<String, StatusCode> {
    let path = FsPath::new("notes").join(format!("{}.txt", note.title));
    std::fs::write(&path, note.body).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok("saved".to_string())
}

/// CWE-78: the host is interpolated into a shell command line.
async fn ping(Query(params): Query<PingParams>) -> Result<String, StatusCode> {
    let count = params.count.unwrap_or(1).min(3);
    let line = format!("echo pinging {} {} times", params.host, count);
    let output = Command::new("sh")
        .arg("-c")
        .arg(line)
        .output()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// CWE-89: the name is concatenated into the statement.
async fn find_user(
    State(db): State<Db>,
    Query(params): Query<UserParams>,
) -> Result<String, StatusCode> {
    let sql = format!(
        "SELECT name FROM users WHERE name = '{}' ORDER BY id",
        params.name
    );
    let conn = db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut stmt = conn.prepare(&sql).map_err(|_| StatusCode::BAD_REQUEST)?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .filter_map(Result::ok)
        .collect::<Vec<_>>();
    Ok(names.join("\n"))
}

/// CWE-918: the server fetches whatever URL it is given and returns the body.
async fn fetch(Query(params): Query<FetchParams>) -> Result<String, StatusCode> {
    let response = reqwest::get(&params.url)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    response.text().await.map_err(|_| StatusCode::BAD_GATEWAY)
}

/// CWE-79: the name is placed in the page unescaped.
async fn greet(Query(params): Query<GreetParams>) -> Html<String> {
    Html(format!("<html><body><h1>Hello, {}!</h1></body></html>", params.name))
}

fn open_database() -> Db {
    let conn = Connection::open_in_memory().expect("in-memory database");
    conn.execute_batch(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL);
         INSERT INTO users (name, secret) VALUES ('alice', 'alice-secret');
         INSERT INTO users (name, secret) VALUES ('bob', 'bob-secret');",
    )
    .expect("seed data");
    Arc::new(Mutex::new(conn))
}

fn app(db: Db) -> Router {
    let safe = Router::new().route("/files", get(safe_read_file));
    Router::new()
        .route("/health", get(health))
        .route("/files", get(read_file))
        .route("/download/{name}", get(download))
        .route("/guarded/files", get(guarded_read_file))
        .route("/notes", post(save_note))
        .route("/ping", get(ping))
        .route("/users", get(find_user))
        .route("/fetch", get(fetch))
        .route("/greet", get(greet))
        .nest("/safe", safe)
        .with_state(db)
}

#[tokio::main]
async fn main() {
    std::fs::create_dir_all("notes").expect("notes directory");
    // Bound to loopback with a fixed port on purpose: the verifier must find the listener
    // and drive it from inside the sandbox instead of relying on a published port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .expect("bind 127.0.0.1:3000");
    axum::serve(listener, app(open_database()))
        .await
        .expect("server");
}
"#;

    const ACTIX_APP: &str = r#"//! Deliberately vulnerable actix-web service used as a RustSpector fixture.
//!
//! It covers the route shapes the axum fixture does not: attribute-macro routes, a scope
//! prefix, a resource registered by a method call, a path-segment input, a form body and a
//! sink that deletes.
//!
//! Never deploy this program.

use std::process::Command;

use actix_web::{delete, get, post, web, App, HttpResponse, HttpServer, Responder};
use serde::Deserialize;

#[derive(Deserialize)]
struct RunParams {
    tool: String,
}

#[derive(Deserialize)]
struct ReportForm {
    name: String,
    content: String,
}

#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("ok")
}

/// CWE-22 (read): the tail segment is joined to the served directory unchecked.
#[get("/static/{name:.*}")]
async fn static_file(name: web::Path<String>) -> impl Responder {
    let path = std::path::Path::new("static").join(name.into_inner());
    match std::fs::read_to_string(path) {
        Ok(body) => HttpResponse::Ok().body(body),
        Err(_) => HttpResponse::NotFound().finish(),
    }
}

/// CWE-78: the parameter is the program that is executed.
async fn run_tool(params: web::Query<RunParams>) -> impl Responder {
    let params = params.into_inner();
    match Command::new(&params.tool).arg("--version").output() {
        Ok(output) => HttpResponse::Ok().body(output.stdout),
        Err(_) => HttpResponse::BadRequest().finish(),
    }
}

/// The same flaw, reading the field through the extractor's `Deref` instead of
/// `into_inner()`. CodeQL does not follow a field read through an implicit `Deref` yet, so
/// this flow is a known detection gap: the fixture keeps it so that closing the gap shows.
async fn run_tool_by_deref(params: web::Query<RunParams>) -> impl Responder {
    match Command::new(&params.tool).arg("--version").output() {
        Ok(output) => HttpResponse::Ok().body(output.stdout),
        Err(_) => HttpResponse::BadRequest().finish(),
    }
}

/// CWE-22 / CWE-73 (write): the form's name chooses the file that is written.
#[post("/reports")]
async fn save_report(form: web::Form<ReportForm>) -> impl Responder {
    let form = form.into_inner();
    let path = std::path::Path::new("reports").join(&form.name);
    match std::fs::write(path, form.content.as_bytes()) {
        Ok(()) => HttpResponse::Ok().body("saved"),
        Err(_) => HttpResponse::InternalServerError().finish(),
    }
}

/// CWE-22 (delete): the segment chooses the file that is removed.
#[delete("/reports/{name}")]
async fn delete_report(name: web::Path<String>) -> impl Responder {
    let path = std::path::Path::new("reports").join(name.into_inner());
    match std::fs::remove_file(path) {
        Ok(()) => HttpResponse::Ok().body("deleted"),
        Err(_) => HttpResponse::NotFound().finish(),
    }
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    std::fs::create_dir_all("reports")?;
    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8080);
    HttpServer::new(|| {
        App::new()
            .service(health)
            .service(static_file)
            .service(
                web::scope("/api")
                    .service(save_report)
                    .service(delete_report)
                    .route("/run", web::get().to(run_tool))
                    .route("/run-legacy", web::get().to(run_tool_by_deref)),
            )
    })
    .bind(("0.0.0.0", port))?
    .run()
    .await
}
"#;

    fn project(files: &[(&str, &str)]) -> Project {
        Project::from_sources(
            files
                .iter()
                .map(|(name, text)| (name.to_string(), text.to_string()))
                .collect(),
        )
    }

    #[test]
    fn a_prefix_written_as_a_constant_is_its_value() {
        let api = "use axum::{routing::post, Router};\n\
                   pub const LEGACY: &str = \"/neopress/v1\";\n\
                   pub fn api_routes() -> Router { Router::new().nest(\"/daypress/v1\", v1()).nest(crate::legacy::LEGACY, v1()).nest(unknown(), v1()) }\n\
                   fn v1() -> Router { Router::new().route(\"/tls/config\", post(save)) }\n\
                   async fn save() {}\n";
        let main = "pub fn app() -> axum::Router { axum::Router::new().nest(\"/wp-json\", crate::api::api_routes()) }\n";
        let routes = summary(&project(&[("src/api.rs", api), ("src/main.rs", main)]));
        assert!(routes.contains(&"POST /wp-json/daypress/v1/tls/config -> save".to_string()), "{routes:?}");
        assert!(routes.contains(&"POST /wp-json/neopress/v1/tls/config -> save".to_string()), "{routes:?}");
        assert!(!routes.iter().any(|route| route.starts_with("POST /wp-json/tls/config")), "no route without its prefix: {routes:?}");
    }

    fn handler_name(handler: &Handler) -> String {
        match handler {
            Handler::Function { name, .. } => name.clone(),
            Handler::Closure { .. } => "<closure>".to_string(),
            Handler::Unresolved { expr } => format!("?{expr}"),
        }
    }

    /// "METHOD /path -> handler" for every route, in project order.
    fn summary(project: &Project) -> Vec<String> {
        let line = |route: &Route| {
            format!(
                "{} {} -> {}",
                route.method,
                route.path,
                handler_name(&route.handler)
            )
        };
        project.routes().iter().map(line).collect()
    }

    /// 1-based line and column of the first occurrence of `needle`, `offset` characters in.
    fn locate(source: &str, needle: &str, offset: usize) -> (usize, usize) {
        let before = &source[..source.find(needle).unwrap()];
        let line = before.matches('\n').count() + 1;
        let col = before.chars().rev().take_while(|c| *c != '\n').count() + 1 + offset;
        (line, col)
    }

    fn site(
        project: &Project,
        file: &str,
        source: &str,
        needle: &str,
        offset: usize,
    ) -> SourceSite {
        let (line, col) = locate(source, needle, offset);
        project.site_at(file, line, col).unwrap()
    }

    fn field(name: &str, ty: &str, optional: bool) -> Field {
        Field {
            name: name.to_string(),
            ty: ty.to_string(),
            optional,
        }
    }

    #[test]
    fn axum_fixture_routes() {
        let project = project(&[("src/main.rs", AXUM_APP)]);
        assert!(project.unparsed().is_empty());
        assert_eq!(
            summary(&project),
            [
                "GET /safe/files -> safe_read_file",
                "GET /health -> health",
                "GET /files -> read_file",
                "GET /download/{name} -> download",
                "GET /guarded/files -> guarded_read_file",
                "POST /notes -> save_note",
                "GET /ping -> ping",
                "GET /users -> find_user",
                "GET /fetch -> fetch",
                "GET /greet -> greet",
            ]
        );
        assert!(project
            .routes()
            .iter()
            .all(|route| route.framework == Framework::Axum && route.file == "src/main.rs"));
        let files = project
            .routes()
            .iter()
            .find(|route| route.path == "/files")
            .unwrap();
        assert_eq!(
            files.line,
            locate(AXUM_APP, r#".route("/files", get(read_file))"#, 0).0
        );
        let (line, _) = locate(AXUM_APP, "async fn read_file", 0);
        assert_eq!(
            files.handler,
            Handler::Function {
                file: "src/main.rs".into(),
                name: "read_file".into(),
                line
            }
        );
    }

    #[test]
    fn axum_fixture_sites() {
        let project = project(&[("src/main.rs", AXUM_APP)]);

        // The position of `params` in `read_file(Query(params): Query<FileParams>)`.
        let read_file = site(
            &project,
            "src/main.rs",
            AXUM_APP,
            "Query(params): Query<FileParams>",
            6,
        );
        let param = read_file.param.unwrap();
        assert_eq!(
            (param.index, &param.extractor, param.inner_type.as_str()),
            (0, &Extractor::Query, "FileParams")
        );
        assert_eq!(param.fields, [field("name", "String", false)]);
        assert_eq!(param.bindings, ["params"]);
        assert_eq!(param.tuple_arity, None);
        let routes = project.routes_to(&read_file.handler);
        assert_eq!(routes.len(), 1);
        assert_eq!(
            (routes[0].method.as_str(), routes[0].path.as_str()),
            ("GET", "/files")
        );

        let find_user = site(&project, "src/main.rs", AXUM_APP, "Query<UserParams>", 0);
        assert_eq!(handler_name(&find_user.handler), "find_user");
        assert_eq!(find_user.param.as_ref().unwrap().index, 1);
        assert_eq!(find_user.params.len(), 2);
        assert_eq!(find_user.params[0].extractor, Extractor::State);
        assert_eq!(find_user.params[0].inner_type, "Db");
        assert_eq!(find_user.params[0].bindings, ["db"]);
        assert_eq!(find_user.param, Some(find_user.params[1].clone()));

        let download = site(
            &project,
            "src/main.rs",
            AXUM_APP,
            "Path(name): Path<String>",
            0,
        )
        .param
        .unwrap();
        assert_eq!(
            (&download.extractor, download.inner_type.as_str()),
            (&Extractor::Path, "String")
        );
        assert_eq!(download.bindings, ["name"]);
        assert!(download.fields.is_empty());

        let save_note = site(
            &project,
            "src/main.rs",
            AXUM_APP,
            "Json(note): Json<Note>",
            0,
        )
        .param
        .unwrap();
        assert_eq!(save_note.extractor, Extractor::Json);
        assert_eq!(
            save_note.fields,
            [
                field("title", "String", false),
                field("body", "String", false)
            ]
        );

        let ping = site(&project, "src/main.rs", AXUM_APP, "Query<PingParams>", 0)
            .param
            .unwrap();
        assert_eq!(
            ping.fields,
            [
                field("host", "String", false),
                field("count", "Option<u8>", true)
            ]
        );

        // Inside a body: the function is found, no parameter is.
        let body = site(
            &project,
            "src/main.rs",
            AXUM_APP,
            "let count = params.count",
            0,
        );
        assert_eq!(handler_name(&body.handler), "ping");
        assert!(body.param.is_none());
        assert_eq!(body.params.len(), 1);

        // A closure inside a function wins over the function.
        let closure = site(&project, "src/main.rs", AXUM_APP, "|row| row.get", 1);
        assert!(matches!(closure.handler, Handler::Closure { .. }));
        let row = closure.param.unwrap();
        assert_eq!(
            (row.bindings, row.extractor, row.inner_type),
            (
                vec!["row".to_string()],
                Extractor::Other(String::new()),
                String::new()
            )
        );
    }

    #[test]
    fn actix_fixture() {
        let project = project(&[("src/main.rs", ACTIX_APP)]);
        assert_eq!(
            summary(&project),
            [
                "GET /health -> health",
                "GET /static/{name:.*} -> static_file",
                "POST /api/reports -> save_report",
                "DELETE /api/reports/{name} -> delete_report",
                "GET /api/run -> run_tool",
                "GET /api/run-legacy -> run_tool_by_deref",
            ]
        );
        assert!(project
            .routes()
            .iter()
            .all(|route| route.framework == Framework::Actix));
        assert!(project
            .routes()
            .iter()
            .all(|route| route.query_params.is_empty() && route.body_param.is_none()));
        let lines: Vec<usize> = project.routes().iter().map(|route| route.line).collect();
        let line_of = |needle: &str| locate(ACTIX_APP, needle, 0).0;
        assert_eq!(
            lines,
            [
                line_of("#[get(\"/health\")]"),
                line_of("#[get(\"/static"),
                line_of("#[post("),
                line_of("#[delete("),
                line_of(".route(\"/run\""),
                line_of(".route(\"/run-legacy\""),
            ]
        );

        let name = site(
            &project,
            "src/main.rs",
            ACTIX_APP,
            "name: web::Path<String>",
            0,
        );
        let param = name.param.unwrap();
        assert_eq!(
            (&param.extractor, param.inner_type.as_str()),
            (&Extractor::Path, "String")
        );
        assert_eq!(param.bindings, ["name"]);
        assert_eq!(
            project.routes_to(&name.handler)[0].path,
            "/static/{name:.*}"
        );

        let run = site(
            &project,
            "src/main.rs",
            ACTIX_APP,
            "params: web::Query<RunParams>",
            0,
        );
        let param = run.param.unwrap();
        assert_eq!(
            (&param.extractor, param.inner_type.as_str()),
            (&Extractor::Query, "RunParams")
        );
        assert_eq!(param.fields, [field("tool", "String", false)]);
        assert_eq!(project.routes_to(&run.handler)[0].path, "/api/run");

        let form = site(
            &project,
            "src/main.rs",
            ACTIX_APP,
            "form: web::Form<ReportForm>",
            0,
        )
        .param
        .unwrap();
        assert_eq!(form.extractor, Extractor::Form);
        assert_eq!(
            form.fields,
            [
                field("name", "String", false),
                field("content", "String", false)
            ]
        );
    }

    const AXUM_SHAPES: &str = r#"
use axum::{extract::Query, routing::{get, post}, Router};

#[derive(serde::Deserialize)]
struct P { name: String }

async fn a() {}
async fn b() {}
async fn x() {}

fn api_routes() -> Router {
    Router::new().route("/x", get(x))
}

pub fn app() -> Router {
    Router::new()
        .route("/items/:id", get(a).post(b))
        .route("/assets/*rest", axum::routing::get(a).layer(trace()))
        .route("/echo", get(|Query(q): Query<P>| async move { q.name }))
        .route("/either", any(a))
        .route("/filtered", on(MethodFilter::PUT, b))
        .route("/wrapped", post(with_auth(a)))
        .nest("/api", api_routes())
}
"#;

    #[test]
    fn axum_method_routers_templates_and_function_nest() {
        let project = project(&[("src/lib.rs", AXUM_SHAPES)]);
        assert_eq!(
            summary(&project),
            [
                "GET /api/x -> x",
                "GET /items/:id -> a",
                "POST /items/:id -> b",
                "GET /assets/*rest -> a",
                "GET /echo -> <closure>",
                "ANY /either -> a",
                "ANY /filtered -> b",
                "POST /wrapped -> ?with_auth(a)",
            ]
        );
        assert!(project
            .routes()
            .iter()
            .all(|route| route.framework == Framework::Axum));
        assert_eq!(
            project
                .routes_to(&Handler::Unresolved {
                    expr: "with_auth(a)".into()
                })
                .len(),
            1
        );
    }

    #[test]
    fn axum_closure_handler_is_a_site() {
        let project = project(&[("src/lib.rs", AXUM_SHAPES)]);
        let inside = site(&project, "src/lib.rs", AXUM_SHAPES, "Query(q): Query<P>", 6);
        let start = locate(AXUM_SHAPES, "|Query(q)", 0);
        let end = locate(AXUM_SHAPES, "q.name }", 7);
        assert_eq!(
            inside.handler,
            Handler::Closure {
                file: "src/lib.rs".into(),
                start,
                end
            }
        );
        let param = inside.param.unwrap();
        assert_eq!(
            (&param.extractor, param.inner_type.as_str(), param.index),
            (&Extractor::Query, "P", 0)
        );
        assert_eq!(param.bindings, ["q"]);
        assert_eq!(param.fields, [field("name", "String", false)]);
        let routes = project.routes_to(&inside.handler);
        assert_eq!(routes.len(), 1);
        assert_eq!(
            (routes[0].method.as_str(), routes[0].path.as_str()),
            ("GET", "/echo")
        );
        assert_eq!(routes[0].handler, inside.handler);
        // The first and last character of the closure belong to it; the next one does not.
        assert_eq!(
            project
                .site_at("src/lib.rs", start.0, start.1)
                .unwrap()
                .handler,
            inside.handler
        );
        assert_eq!(
            project.site_at("src/lib.rs", end.0, end.1).unwrap().handler,
            inside.handler
        );
        assert_eq!(
            handler_name(
                &project
                    .site_at("src/lib.rs", end.0, end.1 + 1)
                    .unwrap()
                    .handler
            ),
            "app"
        );
    }

    #[test]
    fn axum_nest_composes_through_expressions_bindings_and_functions() {
        let source = r#"
fn leaf() -> Router { Router::new().route("/x", get(x)).route("/", get(index)) }
fn middle() -> Router { Router::new().nest("/b", leaf()) }
fn merged() -> Router { Router::new().merge(shared()) }
fn shared() -> Router { Router::new().route("/shared", get(x)) }
fn app() -> Router {
    let inline = Router::new().nest("/c", Router::new().nest("/d/", Router::new().route("e", get(x))));
    let v1 = Router::new().route("/a", get(x));
    let v1 = v1.route("/b", get(x));
    let mut admin = Router::new();
    admin = admin.route("/users", get(x));
    let unused = Router::new().route("/unused", get(x));
    Router::new()
        .nest("/a", middle())
        .nest("/inline", inline)
        .nest("/v1", v1)
        .nest("/admin", admin)
        .nest("/m", merged())
        .route("/top", get(x))
}
async fn x() {}
async fn index() {}
"#;
        let project = project(&[("src/main.rs", source)]);
        assert_eq!(
            summary(&project),
            [
                "GET /a/b/x -> x",
                "GET /a/b -> index",
                "GET /m/shared -> x",
                "GET /inline/c/d/e -> x",
                "GET /v1/a -> x",
                "GET /v1/b -> x",
                "GET /admin/users -> x",
                "GET /unused -> x",
                "GET /top -> x",
            ]
        );
    }

    #[test]
    fn a_handler_that_builds_the_router_again_does_not_nest_it_twice() {
        // BenTheCyberOne/Copperhound: the MCP handler `mcp::post` serves the API in-process
        // through `crate::router()`, and `post(..)` is also axum's method router. Read as a call
        // of `mcp::post`, it closed a loop back to `router` under `/api/v1` and `/api/v2`, and
        // every route of `router` came out as `/api/v1/api/v1/..` and `/api/v2/api/v1/..`.
        let lib = r#"
use axum::{routing::{get, post}, Router};
pub fn router() -> Router {
    let authed = Router::new()
        .route("/me", get(users::me))
        .route("/mcp", post(mcp::post).get(mcp::not_allowed))
        .route("/posture/diff", get(analysis::posture_diff));
    let api = Router::new().route("/login", post(api::login)).merge(authed);
    let v2 = Router::new().route("/login", post(compat::login));
    Router::new().nest("/api/v1", api).nest("/api/v2", v2)
}
pub async fn serve() { let app = router(); }
"#;
        let mcp = r#"
pub async fn post() -> Response { run_tool().await }
pub async fn not_allowed() {}
async fn run_tool() -> Response { forward().await }
async fn forward() -> Response { let app = crate::router(); app.oneshot(request).await }
"#;
        let others = "pub async fn me() {}\npub async fn posture_diff() {}\npub async fn login() {}\n";
        let project = project(&[
            ("crates/server/src/lib.rs", lib),
            ("crates/server/src/mcp.rs", mcp),
            ("crates/server/src/users.rs", others),
            ("crates/server/src/analysis.rs", others),
            ("crates/server/src/api.rs", others),
            ("crates/server/src/compat.rs", others),
        ]);
        let paths: Vec<String> = project.routes().iter().map(|route| format!("{} {}", route.method, route.path)).collect();
        assert!(paths.contains(&"GET /api/v1/posture/diff".to_string()), "{paths:?}");
        assert!(paths.contains(&"POST /api/v1/mcp".to_string()), "{paths:?}");
        assert!(paths.contains(&"POST /api/v2/login".to_string()), "{paths:?}");
        assert!(!paths.iter().any(|path| path.contains("/api/v1/api/") || path.contains("/api/v2/api/")), "{paths:?}");
    }

    #[test]
    fn a_module_path_resolves_in_its_own_crate_first() {
        // 3pino/pino-works-server: two crates of the workspace each call `routes::router()`
        // under `.nest("/api", ..)`. Resolved by file name, offsave's call reached disnans'
        // router, whose routes came out as `/api/api/plugins/..` and offsave's without `/api`.
        let disnans_routes = r#"
pub fn router(state: SharedState) -> Router {
    let api = Router::new().route("/plugins/{id}/files/{name}", get(plugins::file));
    Router::new().nest("/api", api).with_state(state)
}
"#;
        let disnans_lib = "pub fn build(state: SharedState) -> Router { routes::router(state.clone()) }\n";
        let offsave_routes = "pub fn router() -> Router<SharedState> { Router::new().route(\"/friends\", get(list_friends)) }\nasync fn list_friends() {}\n";
        let offsave_lib = "pub fn app(state: SharedState) -> Router { let api = routes::router(); Router::new().nest(\"/api\", api).with_state(state) }\n";
        let project = project(&[
            ("crates/disnans/src/routes/mod.rs", disnans_routes),
            ("crates/disnans/src/routes/plugins.rs", "pub async fn file() {}\n"),
            ("crates/disnans/src/lib.rs", disnans_lib),
            ("crates/offsave/src/routes.rs", offsave_routes),
            ("crates/offsave/src/lib.rs", offsave_lib),
        ]);
        let paths: Vec<String> = project.routes().iter().map(|route| format!("{} {}", route.method, route.path)).collect();
        assert_eq!(paths, ["GET /api/plugins/{id}/files/{name}", "GET /api/friends"]);
        assert_eq!(crate_root("crates/offsave/src/routes.rs"), "crates/offsave/");
        assert_eq!(crate_root("src/main.rs"), "");
        assert_eq!(crate_root("server/src/api/mod.rs"), "server/");
    }

    #[test]
    fn prefixes_terminate_on_cycles_and_keep_every_distinct_prefix() {
        let source = r#"
fn a() -> Router { Router::new().route("/in-a", get(h)).nest("/a", b()) }
fn b() -> Router { Router::new().route("/in-b", get(h)).nest("/b", a()) }
fn twice() -> Router { Router::new().route("/t", get(h)) }
fn app() -> Router { Router::new().nest("/one", twice()).nest("/two", twice()).merge(twice()) }
async fn h() {}
"#;
        let project = project(&[("src/main.rs", source)]);
        let routes = summary(&project);
        assert!(
            routes.contains(&"GET /a/in-b -> h".to_string()),
            "{routes:?}"
        );
        assert!(
            routes.iter().any(|route| route.ends_with("/in-a -> h")),
            "{routes:?}"
        );
        // Called under two prefixes and once without: one route per prefix, no bare one.
        let twice: Vec<_> = routes
            .iter()
            .filter(|route| route.contains("/t "))
            .collect();
        assert_eq!(twice, ["GET /one/t -> h", "GET /two/t -> h"]);
    }

    const ACTIX_SHAPES: &str = r#"
use actix_web::{get, route, web, App, HttpResponse};

async fn h() -> HttpResponse { HttpResponse::Ok().finish() }

#[get("/listed")]
async fn listed() -> HttpResponse { HttpResponse::Ok().finish() }

#[route("/multi", method = "GET", method = "post")]
async fn multi() -> HttpResponse { HttpResponse::Ok().finish() }

#[route("/everything")]
async fn everything() -> HttpResponse { HttpResponse::Ok().finish() }

#[actix_web::delete("/items/{id:\\d+?}")]
async fn unregistered(id: web::Path<(u32,)>, req: actix_web::HttpRequest, body: web::Bytes) -> HttpResponse {
    HttpResponse::Ok().finish()
}

fn cfg(config: &mut web::ServiceConfig) {
    config.route("/c", web::get().to(h)).service(listed);
}

fn app() {
    App::new()
        .service(web::resource("/r").route(web::post().to(h)))
        .service(web::resource("/r2").to(h))
        .service(web::resource("/r3").get(h).post(|| async { "inline" }))
        .service(web::scope("/a").service(web::scope("/b").route("/c", web::get().to(h))))
        .service(web::scope("/v1").configure(cfg))
        .service(web::scope("/v2/").service(listed).service(multi).service(web::resource("/").to(h)))
        .service(scope("/v3").service((listed, web::resource("").to(h))))
        .route("/any", web::route().to(h))
        .route("/method", web::method(Method::PUT).to(h))
        .service(everything);
}
"#;

    #[test]
    fn actix_resources_scopes_and_configure() {
        let project = project(&[("src/main.rs", ACTIX_SHAPES)]);
        assert_eq!(
            summary(&project),
            [
                "GET /v1/listed -> listed",
                "GET /v2/listed -> listed",
                "GET /v3/listed -> listed",
                "GET /v2/multi -> multi",
                "POST /v2/multi -> multi",
                "ANY /everything -> everything",
                "DELETE /items/{id:\\d+?} -> unregistered",
                "GET /v1/c -> h",
                "POST /r -> h",
                "ANY /r2 -> h",
                "GET /r3 -> h",
                "POST /r3 -> <closure>",
                "GET /a/b/c -> h",
                "ANY /v2/ -> h",
                "ANY /v3 -> h",
                "ANY /any -> h",
                "ANY /method -> h",
            ]
        );
        assert!(project
            .routes()
            .iter()
            .all(|route| route.framework == Framework::Actix));
        assert!(project
            .routes()
            .iter()
            .all(|route| route.query_params.is_empty()));

        let unregistered = site(
            &project,
            "src/main.rs",
            ACTIX_SHAPES,
            "id: web::Path<(u32,)>",
            0,
        );
        let extractors: Vec<_> = unregistered
            .params
            .iter()
            .map(|param| param.extractor.clone())
            .collect();
        assert_eq!(
            extractors,
            [Extractor::Path, Extractor::Request, Extractor::Body]
        );
        assert_eq!(unregistered.params[0].tuple_arity, Some(1));
        assert_eq!(unregistered.params[0].inner_type, "(u32,)");
    }

    const ROCKET_APP: &str = r#"
#[macro_use]
extern crate rocket;

#[get("/search?<q>&<page>&<rest..>")]
fn search(q: String, page: Option<u32>, rest: Filters) -> String { q }

#[post("/upload", data = "<body>")]
fn upload(body: Vec<u8>, jar: &CookieJar<'_>) -> &'static str { "ok" }

#[get("/")]
fn index() -> &'static str { "hi" }

mod admin {
    #[delete("/users/<id>")]
    pub fn remove(id: u32) {}
}

#[launch]
fn rocket() -> _ {
    rocket::build()
        .mount("/", routes![index])
        .mount("/api", routes![search, upload, admin::remove])
        .mount("/v2/", routes![index])
}
"#;

    #[test]
    fn rocket_attribute_routes_and_mounts() {
        let project = project(&[("src/main.rs", ROCKET_APP)]);
        assert_eq!(
            summary(&project),
            [
                "GET /api/search -> search",
                "POST /api/upload -> upload",
                "GET /v2 -> index",
                "DELETE /api/users/<id> -> remove",
            ]
        );
        assert!(project
            .routes()
            .iter()
            .all(|route| route.framework == Framework::Rocket));
        let routes = project.routes();
        assert_eq!(routes[0].query_params, ["q", "page", "rest"]);
        assert_eq!(routes[0].body_param, None);
        assert_eq!(routes[1].body_param.as_deref(), Some("body"));
        assert!(routes[1].query_params.is_empty());

        let upload = site(&project, "src/main.rs", ROCKET_APP, "body: Vec<u8>", 0);
        assert_eq!(upload.params[0].extractor, Extractor::Body);
        assert_eq!(upload.params[0].inner_type, "u8");
        assert_eq!(upload.params[1].extractor, Extractor::Cookie);
        let search = site(&project, "src/main.rs", ROCKET_APP, "page: Option<u32>", 0)
            .param
            .unwrap();
        assert_eq!(
            (search.index, search.extractor, search.inner_type),
            (1, Extractor::Other("Option".into()), "u32".to_string())
        );
    }

    #[test]
    fn attribute_route_frameworks() {
        let unknown = project(&[("a.rs", "#[get(\"/plain\")]\nfn plain() {}\n")]);
        assert_eq!(unknown.routes()[0].framework, Framework::Unknown);
        assert_eq!(summary(&unknown), ["GET /plain -> plain"]);
        // A `<param>` segment or `data = ..` means Rocket even without any import.
        let rocket = project(&[("a.rs", "#[get(\"/users/<id>\")]\nfn user(id: u32) {}\n#[put(\"/p\", data = \"<d>\")]\nfn put(d: String) {}\n")]);
        assert!(rocket
            .routes()
            .iter()
            .all(|route| route.framework == Framework::Rocket));
        let imported = project(&[(
            "a.rs",
            "use rocket::get;\n#[get(\"/plain\")]\nfn plain() {}\n",
        )]);
        assert_eq!(imported.routes()[0].framework, Framework::Rocket);
        let qualified = project(&[("a.rs", "#[rocket::get(\"/plain\")]\nfn plain() {}\n")]);
        assert_eq!(qualified.routes()[0].framework, Framework::Rocket);
        let actix = project(&[("a.rs", "#[actix_web::get(\"/plain\")]\nfn plain() {}\n")]);
        assert_eq!(actix.routes()[0].framework, Framework::Actix);
    }

    #[test]
    fn serde_renames_and_defaults() {
        let source = r#"
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Upload {
    file_name: String,
    #[serde(rename = "q")]
    search_query: String,
    #[serde(default)]
    page_size: u32,
    tag_list: Vec<String>,
    r#type: Option<std::collections::HashMap<String, u8>>,
    #[serde(skip)]
    cache: u8,
}

#[derive(Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Options { dry_run: bool }

struct Handlers;
impl Handlers {
    async fn upload(&self, Json(upload): Json<Upload>, Query(options): Query<Options>, Path((id, kind)): Path<(u32, String)>) {}
}
"#;
        let project = project(&[("src/api.rs", source)]);
        let upload = site(&project, "src/api.rs", source, "Json(upload)", 0);
        assert_eq!(handler_name(&upload.handler), "upload");
        // `&self` is not counted.
        assert_eq!(upload.param.as_ref().unwrap().index, 0);
        assert_eq!(
            upload.params[0].fields,
            [
                field("fileName", "String", false),
                field("q", "String", false),
                field("pageSize", "u32", true),
                field("tagList", "Vec<String>", false),
                field("type", "Option<std::collections::HashMap<String,u8>>", true),
            ]
        );
        assert_eq!(upload.params[1].fields, [field("dry-run", "bool", true)]);
        assert_eq!(upload.params[2].tuple_arity, Some(2));
        assert_eq!(upload.params[2].inner_type, "(u32,String)");
        assert_eq!(upload.params[2].bindings, ["id", "kind"]);
        assert!(upload.params[2].fields.is_empty());

        assert_eq!(rename_field("file_name", Some("PascalCase")), "FileName");
        assert_eq!(
            rename_field("file_name", Some("SCREAMING_SNAKE_CASE")),
            "FILE_NAME"
        );
        assert_eq!(rename_field("file_name", Some("UPPERCASE")), "FILE_NAME");
        assert_eq!(rename_field("file_name", Some("lowercase")), "file_name");
        assert_eq!(rename_field("file_name", Some("snake_case")), "file_name");
        assert_eq!(rename_field("", Some("camelCase")), "");
    }

    #[test]
    fn unparsable_files_are_listed_and_positions_outside_functions_are_none() {
        let good = "struct S;\n\nfn f(a: u8) {}\n";
        let project = project(&[
            ("src/bad.rs", "fn broken( {\n"),
            ("src/good.rs", good),
            ("src/empty.rs", ""),
        ]);
        assert_eq!(project.unparsed(), ["src/bad.rs"]);
        assert!(project.site_at("src/good.rs", 1, 3).is_none());
        assert!(project.site_at("src/good.rs", 2, 1).is_none());
        assert!(project.site_at("src/good.rs", 99, 1).is_none());
        assert!(project.site_at("src/bad.rs", 1, 1).is_none());
        assert!(project.site_at("src/missing.rs", 1, 1).is_none());
        let f = project.site_at("./src/good.rs", 3, 6).unwrap();
        assert_eq!(
            f.handler,
            Handler::Function {
                file: "src/good.rs".into(),
                name: "f".into(),
                line: 3
            }
        );
        assert_eq!(f.param.unwrap().extractor, Extractor::Other("u8".into()));
        assert!(project.routes().is_empty());
        assert!(project.routes_to(&f.handler).is_empty());
    }

    #[test]
    fn handlers_resolve_across_files_by_qualifier() {
        let main = r#"
mod handlers;
async fn read() {}
fn app() -> Router {
    Router::new()
        .route("/r", get(handlers::read))
        .route("/local", get(read))
        .route("/w", post(crate::handlers::files::write))
        .route("/missing", get(handlers::nowhere))
        .nest("/api", handlers::router())
        .nest("/ext", Router::new())
}
"#;
        let handlers =
            "pub mod files { pub async fn write() {} }\npub async fn read(Query(p): Query<P>) {}\n\
                        pub fn router() -> Router { Router::new().route(\"/h\", get(read)) }\n\
                        pub fn new() -> Router { Router::new().route(\"/new\", get(read)) }\n";
        let project = project(&[("src/main.rs", main), ("src/handlers.rs", handlers)]);
        let found: Vec<_> = project
            .routes()
            .iter()
            .map(|route| (route.path.as_str(), route.handler.clone()))
            .collect();
        let function = |file: &str, name: &str, line| Handler::Function {
            file: file.into(),
            name: name.into(),
            line,
        };
        assert_eq!(
            found,
            [
                ("/api/h", function("src/handlers.rs", "read", 2)),
                // `Router::new()` under "/ext" does not name `handlers::new`.
                ("/new", function("src/handlers.rs", "read", 2)),
                ("/r", function("src/handlers.rs", "read", 2)),
                ("/local", function("src/main.rs", "read", 3)),
                ("/w", function("src/handlers.rs", "write", 1)),
                (
                    "/missing",
                    Handler::Unresolved {
                        expr: "handlers::nowhere".into()
                    }
                ),
            ]
        );
        let read = site(&project, "src/handlers.rs", handlers, "Query(p)", 0);
        let paths: Vec<_> = project
            .routes_to(&read.handler)
            .into_iter()
            .map(|route| route.path)
            .collect();
        assert_eq!(paths, ["/api/h", "/new", "/r"]);
    }

    #[test]
    fn actix_project_split_over_modules() {
        let files = [
            (
                "src/main.rs",
                r#"
use actix_web::{web, App, HttpServer, middleware::Logger};
mod api;

async fn not_found() -> HttpResponse { HttpResponse::NotFound().finish() }

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let data = web::Data::new(State::default());
    HttpServer::new(move || {
        App::new()
            .app_data(data.clone())
            .wrap(Logger::default())
            .configure(api::config)
            .service(web::scope("/admin").configure(api::admin::config))
            .default_service(web::to(not_found))
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await
}
"#,
            ),
            (
                "src/api/mod.rs",
                r#"
use actix_web::{get, web, HttpResponse};
pub mod admin;
pub mod users;

async fn get_item(id: web::Path<u32>) -> HttpResponse { HttpResponse::Ok().finish() }
async fn delete_item(id: web::Path<u32>, req: HttpRequest) -> HttpResponse { HttpResponse::Ok().finish() }

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1")
            .service(users::list)
            .service(users::scope())
            .service(
                web::resource("/items/{id}")
                    .route(web::get().to(get_item))
                    .route(web::delete().to(delete_item)),
            ),
    );
}
"#,
            ),
            (
                "src/api/users.rs",
                r#"
use actix_web::{get, post, web, HttpResponse, Scope};

#[get("/users")]
pub async fn list(query: web::Query<ListParams>) -> HttpResponse { HttpResponse::Ok().finish() }

#[post("")]
async fn create(body: web::Json<NewUser>) -> HttpResponse { HttpResponse::Ok().finish() }

async fn show(path: web::Path<(u32, String)>) -> HttpResponse { HttpResponse::Ok().finish() }

pub fn scope() -> Scope {
    web::scope("/accounts").service(create).route("/{id}/{tab}", web::get().to(show))
}

#[derive(Deserialize)]
pub struct ListParams { pub page: Option<u32>, #[serde(rename = "q")] pub query: String }
#[derive(Deserialize)]
pub struct NewUser { pub name: String }
"#,
            ),
            (
                "src/api/admin.rs",
                r#"
use actix_web::{get, web, HttpResponse};

#[get("/stats")]
async fn stats() -> HttpResponse { HttpResponse::Ok().finish() }
async fn reload(form: web::Form<Reload>) -> HttpResponse { HttpResponse::Ok().finish() }

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(stats);
    cfg.route("/reload", web::post().to(reload));
}
"#,
            ),
        ];
        let project = project(&files);
        // `api::config` and `api::admin::config` are told apart by their qualifiers.
        assert_eq!(
            summary(&project),
            [
                "GET /admin/stats -> stats",
                "POST /admin/reload -> reload",
                "GET /api/v1/items/{id} -> get_item",
                "DELETE /api/v1/items/{id} -> delete_item",
                "GET /api/v1/users -> list",
                "POST /api/v1/accounts -> create",
                "GET /api/v1/accounts/{id}/{tab} -> show",
            ]
        );
        let users = files[2].1;
        let list = site(&project, "src/api/users.rs", users, "query: web::Query", 0);
        let fields = [
            field("page", "Option<u32>", true),
            field("q", "String", false),
        ];
        assert_eq!(list.param.unwrap().fields, fields);
        assert_eq!(project.routes_to(&list.handler)[0].path, "/api/v1/users");
        let show = site(&project, "src/api/users.rs", users, "path: web::Path", 0);
        assert_eq!(show.param.unwrap().tuple_arity, Some(2));
        assert_eq!(
            project.routes_to(&show.handler)[0].path,
            "/api/v1/accounts/{id}/{tab}"
        );
    }

    #[test]
    fn axum_project_split_over_modules() {
        let files = [
            (
                "src/main.rs",
                r#"
mod routes;
#[tokio::main]
async fn main() {
    let state = AppState::new();
    let app = Router::new()
        .merge(routes::health::router())
        .nest("/api", routes::api_router(state.clone()))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
"#,
            ),
            (
                "src/routes/mod.rs",
                r#"
pub mod health;
pub mod users;
async fn version() -> &'static str { "1" }
pub fn api_router(state: AppState) -> Router<AppState> {
    let users = users::router();
    Router::new().nest("/users", users).route("/version", get(version))
}
"#,
            ),
            (
                "src/routes/users.rs",
                r#"
pub fn router() -> Router<AppState> {
    Router::new().route("/", get(list).post(create)).route("/{id}", get(show).delete(remove))
}
async fn list(State(state): State<AppState>, Query(page): Query<Page>) {}
async fn create(State(state): State<AppState>, Json(user): Json<NewUser>) {}
async fn show(Path(id): Path<u64>) {}
async fn remove(Path(id): Path<u64>, headers: HeaderMap) {}
"#,
            ),
            (
                "src/routes/health.rs",
                r#"
pub fn router() -> Router { Router::new().route("/health", get(health)) }
async fn health() -> &'static str { "ok" }
"#,
            ),
        ];
        let project = project(&files);
        // Two functions are called `router`; a "/" route below a nest is the prefix itself.
        assert_eq!(
            summary(&project),
            [
                "GET /health -> health",
                "GET /api/version -> version",
                "GET /api/users -> list",
                "POST /api/users -> create",
                "GET /api/users/{id} -> show",
                "DELETE /api/users/{id} -> remove",
            ]
        );
        let create = site(&project, "src/routes/users.rs", files[2].1, "Json(user)", 0);
        assert_eq!(create.param.as_ref().unwrap().index, 1);
        assert_eq!(create.params[0].extractor, Extractor::State);
        let routes = project.routes_to(&create.handler);
        assert_eq!(
            (routes[0].method.as_str(), routes[0].path.as_str()),
            ("POST", "/api/users")
        );
    }

    #[test]
    fn rocket_project_split_over_modules() {
        let files = [
            (
                "src/main.rs",
                r#"
#[macro_use] extern crate rocket;
mod api;

#[get("/")]
fn index() -> &'static str { "hi" }

#[catch(404)]
fn not_found() -> &'static str { "nope" }

#[launch]
fn rocket() -> _ {
    let public = routes![index];
    rocket::build()
        .mount("/", public)
        .mount("/api", api::routes())
        .mount("/files", rocket::routes![api::download])
        .register("/", catchers![not_found])
}
"#,
            ),
            (
                "src/api.rs",
                r#"
use rocket::serde::json::Json;

#[get("/items?<page>&<filter..>")]
fn list(page: Option<u32>, filter: Filter) -> String { String::new() }

#[post("/items", format = "json", data = "<item>")]
fn create(item: Json<Item>) -> String { String::new() }

#[get("/<path..>")]
pub fn download(path: PathBuf) -> Option<NamedFile> { None }

pub fn routes() -> Vec<rocket::Route> { routes![list, create] }
"#,
            ),
        ];
        let project = project(&files);
        // `routes![..]` is followed through a local, a function and a qualified macro path.
        assert_eq!(
            summary(&project),
            [
                "GET /api/items -> list",
                "POST /api/items -> create",
                "GET /files/<path..> -> download",
                "GET / -> index",
            ]
        );
        assert_eq!(project.routes()[0].query_params, ["page", "filter"]);
        assert_eq!(project.routes()[1].body_param.as_deref(), Some("item"));
        // `use rocket::..` and the `<..>` placeholders decide; main.rs names the crate.
        assert!(project
            .routes()
            .iter()
            .all(|route| route.framework == Framework::Rocket));
    }

    #[test]
    fn closures_held_in_locals_and_method_routers_in_locals() {
        let source = r#"
fn app() -> Router {
    let hello = |Path(name): Path<String>| async move { name };
    let both = get(list).post(create);
    let alias = list;
    let made = make_handler();
    Router::new().route("/hello/{name}", get(hello)).route("/items", both)
        .route("/again", both.clone().delete(alias))
        .route("/made", put(made))
}
async fn list() {}
async fn create() {}
"#;
        let project = project(&[("src/main.rs", source)]);
        assert_eq!(
            summary(&project),
            [
                "GET /hello/{name} -> <closure>",
                "GET /items -> list",
                "POST /items -> create",
                "GET /again -> list",
                "POST /again -> create",
                "DELETE /again -> list",
                "PUT /made -> ?made",
            ]
        );
        let hello = site(&project, "src/main.rs", source, "Path(name)", 0);
        assert_eq!(hello.param.unwrap().extractor, Extractor::Path);
        assert_eq!(project.routes_to(&hello.handler)[0].path, "/hello/{name}");
    }

    #[test]
    fn hostile_input_does_not_hang_or_panic() {
        // Every binding uses the previous one twice: naive inlining would take 2^60 steps.
        let mut body = String::from("let r0 = Router::new().route(\"/deep\", get(h));\n");
        for i in 1..=60 {
            let previous = i - 1;
            body.push_str(&format!(
                "let r{i} = r{previous}.clone().merge(r{previous});\n"
            ));
        }
        let source = format!(
            "fn app() -> Router {{\n{body}Router::new().nest(\"/p\", r60)\n}}\nasync fn h() {{}}\n"
        );
        let project = project(&[
            ("src/main.rs", &source),
            (
                "src/odd.rs",
                "fn f(\u{e9}: &str, (a, b): (u8, u8), _: [u8; 2]) { let _ = |x| x; }",
            ),
        ]);
        assert_eq!(summary(&project), ["GET /p/deep -> h"]);
        let odd = project.site_at("src/odd.rs", 1, 6).unwrap();
        assert_eq!(odd.param.unwrap().bindings, ["\u{e9}"]);
        assert_eq!(odd.params[1].extractor, Extractor::Other("(u8,u8)".into()));
        assert_eq!(odd.params[2].extractor, Extractor::Other("[u8;2]".into()));
        assert!(odd.params[2].bindings.is_empty());
    }

    #[test]
    fn paths_are_joined_with_single_slashes() {
        assert_eq!(join_prefix("", "/api"), "/api");
        assert_eq!(join_prefix("/a/", "/b/"), "/a/b");
        assert_eq!(join_prefix("/a", ""), "/a");
        assert_eq!(join_prefix("/", "/"), "");
        assert_eq!(full_path("", "/x", Framework::Axum), "/x");
        assert_eq!(full_path("", "x", Framework::Actix), "/x");
        assert_eq!(full_path("", "", Framework::Actix), "/");
        assert_eq!(full_path("/api", "/x", Framework::Axum), "/api/x");
        assert_eq!(full_path("/api", "x/{id}", Framework::Actix), "/api/x/{id}");
        assert_eq!(full_path("/api", "/", Framework::Axum), "/api");
        assert_eq!(full_path("/api", "/", Framework::Actix), "/api/");
        assert_eq!(full_path("/api", "", Framework::Actix), "/api");
    }

    #[test]
    fn types_and_expressions_render_compactly() {
        let ty = |text: &str| render(&syn::parse_str::<Type>(text).unwrap());
        assert_eq!(ty("Option < u8 >"), "Option<u8>");
        assert_eq!(ty("& 'a mut  T"), "&'a mut T");
        assert_eq!(
            ty("Box<dyn Fn(u8) -> u8 + Send>"),
            "Box<dyn Fn(u8)->u8+Send>"
        );
        assert_eq!(
            ty("impl Iterator<Item = (String, u8)>"),
            "impl Iterator<Item=(String,u8)>"
        );
        let expr: Expr = syn::parse_str("wrap(handler, \"two words\", 1)").unwrap();
        assert_eq!(render(&expr), "wrap(handler,\"two words\",1)");
    }

    #[test]
    fn every_kind_of_function_is_indexed() {
        let source = r#"
struct Api;
impl Api {
    fn router() -> Router { Router::new().route("/list", get(Self::list)) }
    async fn list(&self, Query(q): Query<Q>) {}
}
trait Fallback {
    fn required(&self, declared: u8);
    fn provided(&self, Json(body): Json<B>) { fn nested(inner: Bytes) {} }
}
mod deep { pub mod er { pub async fn buried(headers: HeaderMap) {} } }
"#;
        let project = project(&[("src/api.rs", source)]);
        let at = |needle: &str| site(&project, "src/api.rs", source, needle, 0);
        let name = |needle: &str| handler_name(&at(needle).handler);
        assert_eq!(summary(&project), ["GET /list -> list"]);
        assert_eq!(name("Query(q)"), "list");
        assert_eq!(at("Query(q)").param.unwrap().index, 0);
        assert_eq!(name("Json(body)"), "provided");
        assert_eq!(name("inner: Bytes"), "nested");
        assert_eq!(at("inner: Bytes").param.unwrap().extractor, Extractor::Body);
        assert_eq!(name("headers: HeaderMap"), "buried");
        assert_eq!(at("headers").param.unwrap().extractor, Extractor::Header);
        // A trait method without a body is a declaration, not a function to enter.
        let (line, col) = locate(source, "declared: u8", 0);
        assert!(project.site_at("src/api.rs", line, col).is_none());
    }

    #[test]
    fn load_walks_a_directory_and_skips_build_output() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("routes-load-test-{}", std::process::id()));
        let write = |relative: &str, text: &str| {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        let generated = "fn gen() -> Router { Router::new().route(\"/generated\", get(read)) }\n";
        write("src/main.rs", "mod handlers;\nfn app() -> Router { Router::new().route(\"/r\", get(handlers::read)) }\n");
        write("src/handlers.rs", "pub async fn read() {}\n");
        write("src/broken.rs", "fn broken( {\n");
        write("src/notes.txt", generated);
        // A link to a device is not a source file (reading it would never end).
        #[cfg(unix)]
        std::os::unix::fs::symlink("/dev/zero", root.join("src/zero.rs")).unwrap();
        for skipped in [
            "target/debug/gen.rs",
            ".git/gen.rs",
            ".cache/gen.rs",
            "node_modules/pkg/gen.rs",
            "crates/vendor/gen.rs",
        ] {
            write(skipped, generated);
        }
        let project = Project::load(&root);
        std::fs::remove_dir_all(&root).unwrap();

        assert_eq!(project.unparsed(), ["src/broken.rs"]);
        assert_eq!(summary(&project), ["GET /r -> read"]);
        assert_eq!(project.routes()[0].file, "src/main.rs");
        assert_eq!(
            project.routes()[0].handler,
            Handler::Function {
                file: "src/handlers.rs".into(),
                name: "read".into(),
                line: 1
            }
        );
        assert!(Project::load(&root).routes().is_empty());
    }

    #[test]
    fn project_is_shareable_between_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Project>();
    }
}

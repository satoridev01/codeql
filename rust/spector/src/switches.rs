//! Configuration switches: environment variables the program's source compares to a literal
//! (`env::var("MODE").as_deref() == Ok("debug")`, a `match` on one, `matches!`). A route a
//! switch turns on refuses every request until it is set, so an attack that was not
//! reproduced is tried once more with the switches set to the literals the source names.
//! A finding proven that way says so: it holds only where the program runs with them.

use std::path::Path;

use syn::visit::{self, Visit};
use syn::{BinOp, Expr, ExprLit, Lit, Pat};

/// The most switches set at once.
const MAX_SWITCHES: usize = 8;
const MAX_FILES: usize = 3000;
const MAX_FILE_BYTES: u64 = 1_000_000;
/// Directories that hold no code of the program that runs.
const SKIPPED: &[&str] = &["target", "tests", "benches", "examples", "fuzz", "vendor", "node_modules", "docs"];
/// When the source names several values for one variable, the first of these it names is
/// chosen: the ones that turn something on.
const PREFERRED: &[&str] = &[
    "1", "true", "yes", "on", "enabled", "enable", "dev", "development", "debug", "local", "test", "insecure",
    "unsafe", "vulnerable",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch {
    pub name: String,
    /// The literals the source compares the variable to, in the order they appear.
    pub values: Vec<String>,
}

impl Switch {
    /// The value the switch is set to.
    pub fn value(&self) -> &str {
        PREFERRED
            .iter()
            .find_map(|preferred| self.values.iter().find(|value| value.eq_ignore_ascii_case(preferred)))
            .unwrap_or(&self.values[0])
    }
}

/// The switches in the `.rs` files under `root/directory` (the workspace of the program).
pub fn find(root: &Path, directory: &str) -> Vec<Switch> {
    let base = if directory.is_empty() { root.to_path_buf() } else { root.join(directory) };
    let mut files = Vec::new();
    collect(&base, &mut files);
    let mut found = Finder::default();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else { continue };
        if let Ok(parsed) = syn::parse_file(&text) {
            found.visit_file(&parsed);
        }
    }
    found.switches.truncate(MAX_SWITCHES);
    found.switches
}

fn collect(directory: &Path, files: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else { return };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if files.len() >= MAX_FILES {
            return;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_dir() {
            if !name.starts_with('.') && !SKIPPED.contains(&name.as_str()) {
                collect(&entry.path(), files);
            }
        } else if kind.is_file() && name.ends_with(".rs") && entry.metadata().is_ok_and(|meta| meta.len() <= MAX_FILE_BYTES) {
            files.push(entry.path());
        }
    }
}

#[derive(Default)]
struct Finder {
    switches: Vec<Switch>,
    /// Every variable the code reads with `env::var`/`var_os`.
    variables: std::collections::BTreeSet<String>,
}

/// The environment variables the program's workspace reads (`env::var("NAME")`, `var_os`).
pub fn variables(root: &Path, directory: &str) -> Vec<String> {
    let base = if directory.is_empty() { root.to_path_buf() } else { root.join(directory) };
    let mut files = Vec::new();
    collect(&base, &mut files);
    let mut found = Finder::default();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else { continue };
        if let Ok(parsed) = syn::parse_file(&text) {
            found.visit_file(&parsed);
        }
    }
    found.variables.into_iter().collect()
}

impl Finder {
    fn add(&mut self, name: String, value: String) {
        if !plausible_value(&value) {
            return;
        }
        match self.switches.iter_mut().find(|switch| switch.name == name) {
            Some(switch) => {
                if !switch.values.contains(&value) {
                    switch.values.push(value);
                }
            }
            None => self.switches.push(Switch { name, values: vec![value] }),
        }
    }
}

fn plausible_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.chars().all(|character| character.is_ascii_graphic())
}

/// The variable an expression reads, when it is `env::var("NAME")` (or `var_os`) possibly
/// followed by method calls (`.as_deref()`, `.unwrap_or_default()`, `.as_str()`, …).
fn variable(expr: &Expr) -> Option<String> {
    match expr {
        Expr::MethodCall(call) => variable(&call.receiver),
        Expr::Paren(inner) => variable(&inner.expr),
        Expr::Reference(inner) => variable(&inner.expr),
        Expr::Unary(inner) => variable(&inner.expr),
        Expr::Try(inner) => variable(&inner.expr),
        Expr::Call(call) => {
            let Expr::Path(function) = call.func.as_ref() else { return None };
            let last = function.path.segments.last()?.ident.to_string();
            if !matches!(last.as_str(), "var" | "var_os") || call.args.len() != 1 {
                return None;
            }
            let name = string_literal(call.args.first()?)?;
            let valid = name.len() >= 2
                && name.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
                && name.bytes().any(|byte| byte.is_ascii_uppercase());
            valid.then_some(name)
        }
        _ => None,
    }
}

fn string_literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit { lit: Lit::Str(text), .. }) => Some(text.value()),
        Expr::Reference(inner) => string_literal(&inner.expr),
        Expr::Paren(inner) => string_literal(&inner.expr),
        _ => None,
    }
}

/// `"x"`, `Ok("x")`, `Some("x")`, as an expression.
fn compared_value(expr: &Expr) -> Option<String> {
    if let Some(text) = string_literal(expr) {
        return Some(text);
    }
    let Expr::Call(call) = expr else { return None };
    let Expr::Path(function) = call.func.as_ref() else { return None };
    let last = function.path.segments.last()?.ident.to_string();
    (matches!(last.as_str(), "Ok" | "Some") && call.args.len() == 1).then(|| string_literal(call.args.first()?)).flatten()
}

/// The literals of a pattern: `"x"`, `Ok("x")`, `Some("x")`, and alternatives of those.
fn pattern_values(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Lit(ExprLit { lit: Lit::Str(text), .. }) => out.push(text.value()),
        Pat::TupleStruct(tuple) => {
            let wrapper = tuple.path.segments.last().map(|segment| segment.ident.to_string());
            if matches!(wrapper.as_deref(), Some("Ok" | "Some")) && tuple.elems.len() == 1 {
                if let Some(inner) = tuple.elems.first() {
                    pattern_values(inner, out);
                }
            }
        }
        Pat::Or(alternatives) => alternatives.cases.iter().for_each(|case| pattern_values(case, out)),
        Pat::Paren(inner) => pattern_values(&inner.pat, out),
        _ => {}
    }
}

impl<'ast> Visit<'ast> for Finder {
    /// A command-line option read from the environment as well: `#[arg(long, env = "NAME")]`.
    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if node.path().is_ident("arg") || node.path().is_ident("clap") || node.path().is_ident("structopt") {
            let text = quote::ToTokens::to_token_stream(&node.meta).to_string();
            for rest in text.split("env = \"").skip(1) {
                if let Some(name) = rest.split('"').next().filter(|name| !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')) {
                    self.variables.insert(name.to_string());
                }
            }
        }
        visit::visit_attribute(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Some(name) = variable(&Expr::Call(node.clone())) {
            self.variables.insert(name);
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_)) {
            for (read, compared) in [(&node.left, &node.right), (&node.right, &node.left)] {
                if let (Some(name), Some(value)) = (variable(read), compared_value(compared)) {
                    self.add(name, value);
                }
            }
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        if let Some(name) = variable(&node.expr) {
            let mut values = Vec::new();
            for arm in &node.arms {
                pattern_values(&arm.pat, &mut values);
            }
            for value in values {
                self.add(name.clone(), value);
            }
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if matches!(method.as_str(), "eq" | "eq_ignore_ascii_case") && node.args.len() == 1 {
            if let (Some(name), Some(value)) = (variable(&node.receiver), node.args.first().and_then(compared_value)) {
                self.add(name, value);
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // `matches!(env::var("MODE").as_deref(), Ok("debug") | Ok("dev"))`
        if node.path.segments.last().is_some_and(|segment| segment.ident == "matches") {
            let parser = |input: syn::parse::ParseStream| {
                let expr: Expr = input.parse()?;
                input.parse::<syn::Token![,]>()?;
                let pat = Pat::parse_multi_with_leading_vert(input)?;
                let _ = input.parse::<proc_macro2::TokenStream>();
                Ok((expr, pat))
            };
            if let Ok((expr, pat)) = syn::parse::Parser::parse2(parser, node.tokens.clone()) {
                if let Some(name) = variable(&expr) {
                    let mut values = Vec::new();
                    pattern_values(&pat, &mut values);
                    for value in values {
                        self.add(name.clone(), value);
                    }
                }
            }
        }
        visit::visit_macro(self, node);
    }
}

/// The text a finding proven with switches carries: what has to be set for it to hold.
/// The most request switches set at once.
const MAX_REQUEST_SWITCHES: usize = 4;

/// Whether a line starts a function or method (the next handler of a controller).
fn starts_definition(line: &str) -> bool {
    let trimmed = line.trim_start();
    ["def ", "async def ", "function ", "async function ", "func ", "fn ", "pub fn ", "async fn ", "pub async fn "].iter().any(|start| trimmed.starts_with(start))
        || (["public ", "private ", "protected ", "internal "].iter().any(|start| trimmed.starts_with(start)) && trimmed.contains('(') && !trimmed.contains('='))
}

/// The fields of `key`'s read after a request collection (`[:benefits][:backup]`,
/// `["q"]`, `.get('q')`, `.q`), written as a form names them (`benefits[backup]`).
fn field_after(rest: &str) -> Option<String> {
    let mut keys: Vec<String> = Vec::new();
    let mut rest = rest;
    loop {
        let word = |text: &str| text.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<String>();
        let key = if let Some(after) = rest.strip_prefix("[:") {
            word(after)
        } else if let Some(after) = rest.strip_prefix("[\"").or_else(|| rest.strip_prefix("['")) {
            word(after)
        } else if let Some(after) = rest.strip_prefix(".get(\"").or_else(|| rest.strip_prefix(".get('")) {
            word(after)
        } else if let Some(after) = rest.strip_prefix('.').filter(|_| keys.is_empty()) {
            word(after)
        } else {
            break;
        };
        if key.is_empty() || ["get", "require", "permit", "fetch", "to_s", "to_i", "present", "nil", "each", "keys"].contains(&key.as_str()) {
            break;
        }
        // Past the key and its closing quote and bracket or parenthesis.
        let at = rest.find(key.as_str()).unwrap_or(0) + key.len();
        rest = rest[at..].trim_start_matches(['"', '\'']).trim_start_matches([']', ')']);
        keys.push(key);
        if keys.len() == 3 {
            break;
        }
    }
    let first = keys.first()?.clone();
    Some(keys[1..].iter().fold(first, |name, key| format!("{name}[{key}]")))
}

/// Request switches: the other fields of the request the handler around `line` of `text` reads
/// (`params[:benefits][:backup]`, `request.form.get("backup")`, `req.body.backup`), `input`
/// left out. A field compared to a literal on the way to the sink (railsgoat's
/// `backup == "true"` before it runs `cp` with the uploaded file's name) keeps the sink from
/// running until it is set: an attack that did not reach the sink is tried once more with them
/// set to `true`.
pub fn request_fields(text: &str, line: usize, input: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    if line == 0 || line > lines.len() {
        return Vec::new();
    }
    let at = line - 1;
    let start = (at.saturating_sub(30)..=at).rev().find(|&index| starts_definition(lines[index])).unwrap_or(at);
    let end = (start + 1..lines.len().min(start + 60)).find(|&index| starts_definition(lines[index])).unwrap_or(lines.len().min(start + 60));
    let window = lines[start..end].join("\n");
    let mut fields: Vec<String> = Vec::new();
    for collection in ["params", "request.form", "request.args", "request.values", "request.POST", "request.GET", "req.body", "req.query"] {
        for (position, _) in window.match_indices(collection) {
            let before = window[..position].chars().next_back();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
                continue;
            }
            let Some(field) = field_after(&window[position + collection.len()..]) else { continue };
            if field != input && !input.starts_with(&format!("{field}[")) && !fields.contains(&field) {
                fields.push(field);
            }
        }
    }
    fields.truncate(MAX_REQUEST_SWITCHES);
    fields
}

pub fn precondition(switches: &[Switch]) -> String {
    let settings: Vec<String> = switches.iter().map(|switch| format!("`{}={}`", switch.name, switch.value())).collect();
    format!(
        "reproduced only with the configuration switch{} {} set, the value{} the source compares {} to; without {} the attack was not reproduced",
        if settings.len() == 1 { "" } else { "es" },
        settings.join(", "),
        if settings.len() == 1 { "" } else { "s" },
        if settings.len() == 1 { "the variable" } else { "these variables" },
        if settings.len() == 1 { "it" } else { "them" },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_other_fields_a_handler_reads_are_its_request_switches() {
        // railsgoat's upload: `backup` decides whether the file's name reaches `system`.
        let rails = "class BenefitFormsController < ApplicationController\n  def index\n    @benefits = Benefits.new\n  end\n\n  def upload\n    file = params[:benefits][:upload]\n    if file.nil?\n      return\n    end\n    Benefits.save(file, params[:benefits][:backup])\n    redirect_to user_benefit_forms_path(user_id: current_user.id)\n  end\n\n  def download\n    path = params[:name]\n  end\nend\n";
        assert_eq!(request_fields(rails, 7, "benefits[upload]"), ["benefits[backup]"], "not the next handler's `name`");
        let flask = "@app.route('/run', methods=['POST'])\ndef run():\n    cmd = request.form.get('cmd')\n    if request.form.get(\"confirm\") == \"yes\":\n        os.system(cmd)\n";
        assert_eq!(request_fields(flask, 3, "cmd"), ["confirm"]);
        let express = "app.post('/x', function (req, res) {\n  const name = req.body.name;\n  if (req.query.debug) exec(name);\n});\n";
        assert_eq!(request_fields(express, 2, "name"), ["debug"]);
        assert!(request_fields(rails, 0, "x").is_empty());
    }

    fn switches(source: &str) -> Vec<Switch> {
        let mut found = Finder::default();
        found.visit_file(&syn::parse_file(source).unwrap());
        found.switches
    }

    #[test]
    fn a_command_line_option_read_from_the_environment_is_a_setting() {
        let source = r#"
            #[derive(clap::Parser)]
            struct Serve {
                #[arg(long, env = "CUEMESH_TOKEN", hide_env_values = true)]
                token: Option<String>,
                #[clap(long, env = "CUEMESH_BIND", default_value = "127.0.0.1:7700")]
                bind: String,
                #[serde(rename = "env")]
                other: String,
            }
        "#;
        let mut found = Finder::default();
        found.visit_file(&syn::parse_file(source).unwrap());
        let mut names: Vec<String> = found.variables.into_iter().collect();
        names.sort();
        assert_eq!(names, vec!["CUEMESH_BIND".to_string(), "CUEMESH_TOKEN".to_string()]);
    }

    #[test]
    fn finds_variables_compared_to_literals() {
        let source = r#"
            fn gate() -> bool {
                env::var("LAB_MODE").as_deref() == Ok("vulnerable")
                    && std::env::var("ACK_INSECURE").as_deref() == Ok("I_UNDERSTAND")
            }
            fn mode() {
                match env::var("APP_ENV").as_deref() {
                    Ok("production") => {}
                    Ok("dev") | Ok("local") => {}
                    _ => {}
                }
                if std::env::var("FEATURE_X").unwrap_or_default() != "off" {}
                if matches!(env::var("DEBUG_ROUTES").as_deref(), Ok("1") | Ok("true")) {}
                if env::var("PLAIN").map(|v| v == "x").unwrap_or(false) {}
                let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string());
            }
        "#;
        let found = switches(source);
        let pairs: Vec<(&str, &str)> = found.iter().map(|switch| (switch.name.as_str(), switch.value())).collect();
        assert_eq!(
            pairs,
            vec![
                ("LAB_MODE", "vulnerable"),
                ("ACK_INSECURE", "I_UNDERSTAND"),
                ("APP_ENV", "dev"),
                ("FEATURE_X", "off"),
                ("DEBUG_ROUTES", "1"),
            ]
        );
        assert_eq!(found[2].values, vec!["production", "dev", "local"]);
    }

    #[test]
    fn the_precondition_names_every_switch() {
        let switches = vec![
            Switch { name: "LAB_MODE".to_string(), values: vec!["vulnerable".to_string()] },
            Switch { name: "ACK".to_string(), values: vec!["yes".to_string()] },
        ];
        let text = precondition(&switches);
        assert!(text.contains("`LAB_MODE=vulnerable`, `ACK=yes`"), "{text}");
        assert!(text.contains("switches"));
    }
}

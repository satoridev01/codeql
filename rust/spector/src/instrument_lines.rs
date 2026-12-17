//! Sink markers for Python, JavaScript, TypeScript, Ruby, Java and C#, placed by rules: a lexer
//! pass sets strings and comments aside and tells block braces from expression braces (an
//! object literal, an initializer); a sink's statement starts where no bracket opened since
//! the enclosing block is still open and the line before does not run on into it. One line,
//! in the file's own language and standard library, goes right before that statement, with the
//! statement's indentation; it appends the sink's identifier to `SPECTOR_SINK_LOG` and ignores
//! every error. A sink whose statement cannot be found for sure (in an `elif` or `else`
//! line, a braceless `if` body, a class or object body, at module level, before `super(`) is
//! left with the reason, for the model instrumenter or for no marker at all: a marker that
//! changed what the program does would decide nothing.

use crate::instrument::{Instrumented, SinkSite, SINK_LOG_ENV};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Python,
    JavaScript,
    TypeScript,
    Ruby,
    Java,
    CSharp,
}

impl Lang {
    pub fn of_path(path: &str) -> Option<Lang> {
        Some(match path.rsplit('.').next()?.to_ascii_lowercase().as_str() {
            "py" => Lang::Python,
            "js" | "mjs" | "cjs" | "jsx" => Lang::JavaScript,
            "ts" | "mts" | "cts" | "tsx" => Lang::TypeScript,
            "rb" => Lang::Ruby,
            "java" => Lang::Java,
            "cs" => Lang::CSharp,
            _ => return None,
        })
    }

    fn c_like(self) -> bool {
        matches!(self, Lang::JavaScript | Lang::TypeScript | Lang::Java | Lang::CSharp)
    }

    fn hash_comments(self) -> bool {
        matches!(self, Lang::Python | Lang::Ruby)
    }
}

/// The statement that records one execution of sink `id`.
pub fn marker(lang: Lang, id: &str) -> String {
    let id: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).collect();
    match lang {
        Lang::Python => format!("__import__('builtins').open(__import__('os').environ.get('{SINK_LOG_ENV}') or '/dev/null', 'a').write('{id}\\n')"),
        Lang::JavaScript => format!(
            "try {{ (globalThis.process.getBuiltinModule ? globalThis.process.getBuiltinModule('fs') : require('fs')).appendFileSync(globalThis.process.env.{SINK_LOG_ENV} || '/dev/null', '{id}\\n'); }} catch {{ }} // eslint-disable-line"
        ),
        Lang::TypeScript => format!(
            "try {{ const __spectorP: any = (globalThis as any).process; (__spectorP.getBuiltinModule ? __spectorP.getBuiltinModule('fs') : (globalThis as any).require('fs')).appendFileSync(__spectorP.env.{SINK_LOG_ENV} || '/dev/null', '{id}\\n'); }} catch {{ }} // eslint-disable-line"
        ),
        Lang::Ruby => format!("begin; File.open(ENV['{SINK_LOG_ENV}'] || '/dev/null', 'a') {{ |spector_f| spector_f.puts('{id}') }}; rescue StandardError; end"),
        Lang::Java => format!(
            "try {{ String spectorLog = System.getenv(\"{SINK_LOG_ENV}\"); if (spectorLog != null) java.nio.file.Files.write(java.nio.file.Paths.get(spectorLog), \"{id}\\n\".getBytes(), java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND); }} catch (Exception spectorIgnored) {{ }}"
        ),
        Lang::CSharp => format!(
            "try {{ System.IO.File.AppendAllText(System.Environment.GetEnvironmentVariable(\"{SINK_LOG_ENV}\") ?? \"/dev/null\", \"{id}\\n\"); }} catch {{ }}"
        ),
    }
}

/// What the lexer knows about each line.
#[derive(Debug, Clone, Default)]
struct Line {
    /// The line with strings and comments blanked out.
    code: String,
    /// Brackets open at the start of the line since the innermost open block brace (for
    /// Python and Ruby, since the start of the file): above zero, the line continues a
    /// statement.
    open: i32,
    /// Block braces open at the start of the line, and the line of the innermost one.
    blocks: Vec<usize>,
    /// The line starts inside a string that spans lines.
    in_string: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Code,
    Str { quote: char, triple: bool, verbatim: bool },
    Block,
}

/// Whether a `{` after `before` (the code before it on its line, trimmed) opens a block rather
/// than an expression (an object literal, an initializer, a set).
fn opens_block(lang: Lang, before: &str, previous_code: &str) -> bool {
    let before = before.trim_end();
    if before.is_empty() {
        // A brace alone on its line belongs to the header before it (Allman style).
        let previous = previous_code.trim_end();
        return previous.is_empty() || !ends_expression(lang, previous);
    }
    !ends_expression(lang, before)
}

/// Whether code ending this way is followed by an expression (so a `{` there is a literal).
fn ends_expression(lang: Lang, code: &str) -> bool {
    if code.ends_with("=>") || code.ends_with("->") {
        return false;
    }
    if ["(", "[", ",", "=", ":", "?", "??", "||", "&&", "return", "yield", "+", "await"].iter().any(|end| code.ends_with(end)) {
        return true;
    }
    if lang == Lang::CSharp {
        // An object or collection initializer: `new Foo {`, `new Foo() {`, `new() {`, `new[] {`.
        let last = code.rsplit(|c: char| c.is_whitespace()).next().unwrap_or_default();
        return code.contains("new ") && !code.contains(" class ") && (code.ends_with(')') || code.ends_with(']') || last.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '<' | '>')));
    }
    false
}

fn lex(source: &str, lang: Lang) -> Vec<Line> {
    let mut lines = Vec::new();
    let mut state = State::Code;
    // Brackets open since the innermost block, kept per open block; block brace lines.
    let mut open_stack: Vec<i32> = vec![0];
    let mut blocks: Vec<usize> = Vec::new();
    let mut previous_code = String::new();
    let mut previous_index = 0usize;
    for (number, raw) in source.lines().enumerate() {
        let mut line = Line {
            open: *open_stack.last().unwrap_or(&0),
            blocks: blocks.clone(),
            in_string: matches!(state, State::Str { .. }),
            ..Line::default()
        };
        let chars: Vec<char> = raw.chars().collect();
        let mut code = String::with_capacity(raw.len());
        let mut index = 0;
        while index < chars.len() {
            let c = chars[index];
            let next = chars.get(index + 1).copied().unwrap_or('\0');
            match state {
                State::Block => {
                    if c == '*' && next == '/' {
                        state = State::Code;
                        code.push_str("  ");
                        index += 2;
                        continue;
                    }
                    code.push(' ');
                }
                State::Str { quote, triple, verbatim } => {
                    if c == '\\' && !verbatim {
                        code.push_str("  ");
                        index += 2;
                        continue;
                    }
                    if c == quote {
                        if triple {
                            if chars.get(index + 1) == Some(&quote) && chars.get(index + 2) == Some(&quote) {
                                state = State::Code;
                                code.push_str("   ");
                                index += 3;
                                continue;
                            }
                        } else if verbatim && next == quote {
                            code.push_str("  ");
                            index += 2;
                            continue;
                        } else {
                            state = State::Code;
                        }
                    }
                    code.push(' ');
                }
                State::Code => {
                    if lang.hash_comments() && c == '#' && !(lang == Lang::Ruby && next == '{') {
                        break;
                    }
                    if lang.c_like() && c == '/' && next == '/' {
                        break;
                    }
                    if lang.c_like() && c == '/' && next == '*' {
                        state = State::Block;
                        code.push_str("  ");
                        index += 2;
                        continue;
                    }
                    let quote_chars: &[char] = match lang {
                        Lang::JavaScript | Lang::TypeScript => &['"', '\'', '`'],
                        Lang::Java => &['"', '\''],
                        _ => &['"', '\''],
                    };
                    if quote_chars.contains(&c) {
                        let triple = (matches!(lang, Lang::Python | Lang::Java | Lang::CSharp) && c == '"' || lang == Lang::Python && c == '\'')
                            && chars.get(index + 1) == Some(&c)
                            && chars.get(index + 2) == Some(&c);
                        let verbatim = lang == Lang::CSharp && index > 0 && chars[index - 1] == '@';
                        state = State::Str { quote: c, triple, verbatim };
                        if triple {
                            code.push_str("   ");
                            index += 3;
                            continue;
                        }
                        code.push(' ');
                        index += 1;
                        continue;
                    }
                    match c {
                        '(' | '[' => *open_stack.last_mut().unwrap() += 1,
                        ')' | ']' => *open_stack.last_mut().unwrap() -= 1,
                        '{' => {
                            let before: String = code.clone();
                            if lang.c_like() && *open_stack.last().unwrap() >= 0 && opens_block(lang, &before, &previous_code) {
                                // A brace alone on its line (Allman style) opens the header's block.
                                blocks.push(if before.trim().is_empty() { previous_index } else { number });
                                open_stack.push(0);
                            } else {
                                *open_stack.last_mut().unwrap() += 1;
                            }
                        }
                        '}' => {
                            if lang.c_like() && *open_stack.last().unwrap() == 0 && !blocks.is_empty() {
                                blocks.pop();
                                open_stack.pop();
                            } else {
                                *open_stack.last_mut().unwrap() -= 1;
                            }
                        }
                        _ => {}
                    }
                    code.push(c);
                }
            }
            index += 1;
        }
        // A string that is not triple-quoted ends with its line in Python and Ruby (an error
        // otherwise); in C-like languages only a template literal or text block spans lines.
        if let State::Str { triple: false, quote, .. } = state {
            if !(quote == '`' || lang == Lang::Ruby) {
                state = State::Code;
            }
        }
        line.code = code.trim_end().to_string();
        if !line.code.trim().is_empty() {
            previous_code = line.code.clone();
            previous_index = number;
        }
        lines.push(line);
    }
    lines
}

/// Whether the statement on `line` runs on into the next line.
fn runs_on(lang: Lang, code: &str) -> bool {
    let code = code.trim_end();
    if code.ends_with('\\') {
        return true;
    }
    match lang {
        Lang::Python => false,
        Lang::Ruby => [",", "(", "[", "+", "-", "*", "/", "&&", "||", ".", "=", "?", "&.", "||=", "+="].iter().any(|end| code.ends_with(end)) && !code.ends_with("=>"),
        _ => [",", "(", "[", "+", "-", "*", "/", "%", "&&", "||", ".", "=", "?", "??", "=>", "->", "+=", "&", "|"].iter().any(|end| code.ends_with(end)),
    }
}

/// Whether a line continues the statement before it by how it starts.
fn continues(lang: Lang, code: &str) -> bool {
    let code = code.trim_start();
    match lang {
        Lang::Python => false,
        // An expression brace alone (an initializer under its `new`) continues the line above;
        // a block brace is never where a sink's statement starts.
        _ => [".", "?.", "&&", "||", "?", ":", "+", "&.", "??", "{"].iter().any(|start| code.starts_with(start)) && !code.starts_with("::"),
    }
}

fn indentation(text: &str) -> String {
    text.chars().take_while(|c| c.is_whitespace()).collect()
}

/// Where the marker for a sink on line `index` goes, or why it cannot go anywhere.
fn statement_start(lang: Lang, raw: &[&str], lines: &[Line], mut index: usize) -> Result<usize, &'static str> {
    // Back to the start of the statement.
    loop {
        if lines[index].in_string {
            if index == 0 {
                return Err("the sink is inside a string literal");
            }
            index -= 1;
            continue;
        }
        let previous = (0..index).rev().find(|candidate| !lines[*candidate].code.trim().is_empty());
        let open = lines[index].open > 0;
        let joined = previous.is_some_and(|previous| runs_on(lang, &lines[previous].code)) || continues(lang, &lines[index].code);
        match previous {
            Some(previous) if open || joined => index = previous,
            None if open => return Err("the sink's statement starts before the file does"),
            _ => break,
        }
    }
    let statement = lines[index].code.trim_start();
    let first_word = statement.split(|c: char| !c.is_alphanumeric() && c != '_').next().unwrap_or_default();
    let refuse_words: &[&str] = match lang {
        Lang::Python => &["elif", "else", "except", "finally", "case", "def", "class", "async", "lambda"],
        Lang::Ruby => &["elsif", "else", "when", "in", "rescue", "ensure", "end", "then", "def", "class", "module"],
        _ => &["case", "default", "else", "catch", "finally", "super", "this", "class", "interface", "enum", "record", "struct", "namespace", "function", "import", "export", "package", "using", "public", "private", "protected", "internal", "static"],
    };
    if refuse_words.contains(&first_word) && !(lang.c_like() && first_word == "this" && !statement.starts_with("this(")) {
        return Err("the sink's statement is a clause or a declaration a statement cannot precede");
    }
    if statement.starts_with('}') || statement.starts_with('@') || statement.starts_with(')') {
        return Err("the sink's statement starts where a statement cannot go");
    }
    let previous = (0..index).rev().find(|candidate| !lines[*candidate].code.trim().is_empty());
    match lang {
        Lang::Python | Lang::Ruby => {
            // Inside a function or a block: a less indented line above opens one.
            let own = indentation(raw[index]).len();
            let mut level = own;
            let mut inside = false;
            for candidate in (0..index).rev() {
                let code = lines[candidate].code.trim_end();
                // Inside a bracket opened above (a signature over several lines, black's
                // `) -> Dict[str, Any]:`), a line belongs to the one that opened it.
                if code.trim().is_empty() || lines[candidate].in_string || lines[candidate].open > 0 {
                    continue;
                }
                let indent = indentation(raw[candidate]).len();
                if indent >= level {
                    continue;
                }
                level = indent;
                let trimmed = code.trim_start();
                let opens = match lang {
                    Lang::Python => trimmed.starts_with("def ") || trimmed.starts_with("async def "),
                    _ => trimmed.starts_with("def ") || code.ends_with(" do") || code.contains(" do |") || code.contains("{ |") || code.contains("->") || code.contains("lambda"),
                };
                if opens {
                    inside = true;
                    break;
                }
                if indent == 0 {
                    break;
                }
            }
            if !inside {
                return Err("the sink is not inside a function body");
            }
            if lang == Lang::Python {
                if let Some(previous) = previous {
                    // A one-line suite (`if x: return f(y)`) is the statement itself; a header
                    // ending in `:` must be followed by a deeper line, which this one is.
                    let header = lines[previous].code.trim_end();
                    if header.ends_with(':') && indentation(raw[previous]).len() >= own {
                        return Err("the sink's line follows a header it is not indented under");
                    }
                }
            }
        }
        _ => {
            let Some(&opener) = lines[index].blocks.last() else {
                return Err("the sink is not inside a function body");
            };
            let opener_code = lines[opener].code.as_str();
            let class_like = ["class ", "interface ", "enum ", "record ", "struct ", "namespace ", "object "]
                .iter()
                .any(|word| opener_code.trim_start().starts_with(word) || opener_code.contains(&format!(" {word}")));
            let anonymous_class = lang == Lang::Java && opener_code.contains("new ") && opener_code.trim_end().trim_end_matches('{').trim_end().ends_with(')') && !opener_code.contains("->");
            if class_like || anonymous_class {
                return Err("the sink is in a class body, not a function body");
            }
            if let Some(previous) = previous {
                let code = lines[previous].code.trim();
                let header = ["if ", "if(", "else if", "for ", "for(", "foreach", "while ", "while(", "using (", "lock ("].iter().any(|word| code.starts_with(word));
                if (header && code.ends_with(')')) || code == "else" || code == "do" {
                    return Err("the sink is the body of a braceless `if`, loop or `else`");
                }
                let label = code.ends_with(':') && code[..code.len() - 1].chars().all(|c| c.is_alphanumeric() || c == '_') && !code.starts_with("default");
                if label {
                    return Err("the sink's statement carries a label");
                }
            }
        }
    }
    Ok(index)
}

/// Places a marker before the statement of every site the rules can place; the others are
/// listed in `failed` with the reason.
pub fn instrument(source: &str, sites: &[SinkSite], lang: Lang) -> Instrumented {
    let mut result = Instrumented { text: source.to_string(), ..Instrumented::default() };
    let raw: Vec<&str> = source.lines().collect();
    let lines = lex(source, lang);
    let mut insertions: Vec<(usize, String)> = Vec::new();
    for site in sites {
        let Some(index) = site.line.checked_sub(1).filter(|index| *index < raw.len()) else {
            result.failed.push((site.id.clone(), "the sink's line is outside the file".to_string()));
            continue;
        };
        match statement_start(lang, &raw, &lines, index) {
            Ok(start) => {
                insertions.push((start, format!("{}{}", indentation(raw[start]), marker(lang, &site.id))));
                result.placed.push(site.id.clone());
            }
            Err(reason) => result.failed.push((site.id.clone(), reason.to_string())),
        }
    }
    // From the bottom up, so earlier line numbers stay right; one marker per statement and site.
    insertions.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    insertions.dedup();
    let mut out: Vec<String> = raw.iter().map(|line| line.to_string()).collect();
    for (index, line) in insertions {
        out.insert(index, line);
    }
    result.text = out.join("\n");
    if source.ends_with('\n') {
        result.text.push('\n');
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(line: usize, id: &str) -> SinkSite {
        SinkSite { line, col: 1, id: id.to_string() }
    }

    fn placed_before(text: &str, id: &str, statement: &str) -> bool {
        let lines: Vec<&str> = text.lines().collect();
        lines.windows(2).any(|pair| pair[0].contains(id) && pair[1].contains(statement))
    }

    #[test]
    fn python_markers_go_before_the_statement_with_its_indentation() {
        let source = "import os\nfrom flask import Flask\n\napp = Flask(__name__)\n\n@app.route('/files')\ndef files():\n    name = request.args.get('name')\n    data = open(\n        os.path.join('public', name)\n    ).read()\n    if name.endswith('.txt'): return send_file(name)\n    return data\n";
        let result = instrument(source, &[site(10, "rss1-a"), site(12, "rss1-b")], Lang::Python);
        assert_eq!(result.placed, vec!["rss1-a", "rss1-b"], "{:?}", result.failed);
        assert!(placed_before(&result.text, "rss1-a", "    data = open("), "{}", result.text);
        assert!(result.text.contains("    __import__('builtins').open("), "the statement's indentation");
        assert!(placed_before(&result.text, "rss1-b", "if name.endswith"));
        let module = instrument("x = open(path).read()\n", &[site(1, "rss1-m")], Lang::Python);
        assert!(module.placed.is_empty(), "module level runs at import, not at request time");
        let elif = instrument("def f(x):\n    if x:\n        pass\n    elif open(x):\n        pass\n", &[site(4, "rss1-e")], Lang::Python);
        assert!(elif.placed.is_empty());
        let black = instrument("def read_file_slice(\n    path: str,\n    start: int = 0,\n) -> Dict[str, Any]:\n    with open(path) as handle:\n        return handle.read()\n", &[site(5, "rss1-k")], Lang::Python);
        assert!(placed_before(&black.text, "rss1-k", "    with open(path)"), "a signature over several lines: {:?}", black.failed);
        let docstring = instrument("def f(x):\n    '''Reads open(x)\n    and more'''\n    return open(x)\n", &[site(4, "rss1-d")], Lang::Python);
        assert!(placed_before(&docstring.text, "rss1-d", "return open(x)"), "{}", docstring.text);
    }

    #[test]
    fn javascript_markers_find_the_statement_of_a_call_split_over_lines() {
        let source = "const express = require('express');\nconst app = express();\napp.get('/files', (req, res) => {\n  const name = req.query.name;\n  res.json({\n    data: fs.readFileSync(\n      path.join('public', name)),\n  });\n});\napp.get('/x', (req, res) => res.sendFile(req.query.f));\n";
        let result = instrument(source, &[site(7, "rss1-j"), site(10, "rss1-k")], Lang::JavaScript);
        assert!(placed_before(&result.text, "rss1-j", "  res.json({"), "{}", result.text);
        assert_eq!(result.failed.len(), 1, "an expression-bodied handler has no statement inside it");
        let braceless = instrument("function f(x) {\n  if (x)\n    fs.unlinkSync(x);\n}\n", &[site(3, "rss1-b")], Lang::JavaScript);
        assert!(braceless.placed.is_empty(), "a braceless body: a marker there would become the body");
        let template = instrument("function f(x) {\n  const q = `select\n  ${x}`;\n  return db.query(q);\n}\n", &[site(4, "rss1-t")], Lang::JavaScript);
        assert!(placed_before(&template.text, "rss1-t", "return db.query(q);"), "{}", template.text);
        let ts = instrument("export async function GET(req: Request) {\n  return fetch(new URL(req.url).searchParams.get('u')!);\n}\n", &[site(2, "rss1-s")], Lang::TypeScript);
        assert!(ts.text.contains("(globalThis as any)"), "{}", ts.text);
    }

    /// The test apps, marked at the sinks CodeQL reports in them, written where a test of the
    /// languages' own parsers can read them (`SPECTOR_MARKED_DIR`).
    #[test]
    fn the_test_apps_are_marked_at_every_sink() {
        let apps = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/apps");
        let cases: &[(&str, &[usize], Lang)] = &[
            ("python-vulnapp/app.py", &[69, 88, 101, 121, 141, 165, 179, 209, 218, 235, 274, 293, 302, 334, 359, 367, 387, 407, 471, 487, 497, 516, 537, 556], Lang::Python),
            ("js-vulnapp/server.js", &[110, 118, 128, 129, 135, 173, 188, 205, 229, 246, 271, 292, 300, 306, 324, 331, 339, 357, 374, 377, 385, 400, 431, 432, 444, 458, 474, 488, 507, 530, 547, 562, 585, 628, 641], Lang::JavaScript),
            ("java-vulnapp/src/main/java/com/example/vulnapp/ExtraController.java", &[119, 148, 178, 212, 223, 271, 322, 343, 376, 393, 408, 432, 436, 461, 476, 500, 522, 551, 563], Lang::Java),
            ("java-vulnapp/src/main/java/com/example/vulnapp/VulnController.java", &[68, 98, 106, 125, 128, 156, 160, 179, 180], Lang::Java),
            ("csharp-vulnapp/Program.cs", &[56, 72, 79, 101, 119, 138, 197, 216, 235, 265, 275, 306, 327, 344, 370, 398, 419], Lang::CSharp),
        ];
        // Where no statement can go (a policy configured at module level, a field initializer)
        // the rules refuse, by these reasons only; every other sink is marked.
        let allowed = [
            "the sink is not inside a function body",
            "the sink is in a class body, not a function body",
            "the sink's statement is a clause or a declaration a statement cannot precede",
        ];
        for (file, lines, lang) in cases {
            let source = std::fs::read_to_string(format!("{apps}/{file}")).unwrap();
            let sites: Vec<SinkSite> = lines.iter().map(|line| site(*line, &format!("rss1-{line}"))).collect();
            let result = instrument(&source, &sites, *lang);
            let unexpected: Vec<&(String, String)> = result.failed.iter().filter(|(_, reason)| !allowed.contains(&reason.as_str())).collect();
            assert!(unexpected.is_empty(), "{file}: {unexpected:?}");
            assert!(result.placed.len() * 4 >= lines.len() * 3, "{file}: only {} of {} placed: {:?}", result.placed.len(), lines.len(), result.failed);
            if let Some(directory) = std::env::var_os("SPECTOR_MARKED_DIR") {
                let name = file.rsplit('/').next().unwrap();
                std::fs::write(std::path::Path::new(&directory).join(name), &result.text).unwrap();
            }
        }
    }

    #[test]
    fn ruby_java_and_csharp_markers_stay_inside_function_bodies() {
        let ruby = instrument("get '/files' do\n  name = params[:name]\n  File.read(\n    File.join('public', name))\nend\n", &[site(4, "rss1-r")], Lang::Ruby);
        assert!(placed_before(&ruby.text, "rss1-r", "  File.read("), "{}", ruby.text);
        let java = "@RestController\npublic class Files {\n  private final String root = \"public\";\n  @GetMapping(\"/files\")\n  public String files(@RequestParam String name) throws Exception {\n    return new String(Files.readAllBytes(\n        Paths.get(root, name)));\n  }\n}\n";
        let result = instrument(java, &[site(7, "rss1-v"), site(3, "rss1-f")], Lang::Java);
        assert!(placed_before(&result.text, "rss1-v", "    return new String("), "{}", result.text);
        assert_eq!(result.failed.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), vec!["rss1-f"], "a field initializer is in a class body");
        let csharp = "namespace App;\npublic class FilesController : Controller\n{\n    [HttpGet(\"files\")]\n    public IActionResult Get([FromQuery] string name)\n    {\n        var options = new Options\n        {\n            Path = System.IO.File.ReadAllText(name),\n        };\n        return Ok(options);\n    }\n}\n";
        let result = instrument(csharp, &[site(9, "rss1-c")], Lang::CSharp);
        assert!(placed_before(&result.text, "rss1-c", "        var options = new Options"), "{}", result.text);
        let minimal = instrument("var app = WebApplication.Create(args);\napp.MapGet(\"/f\", (string f) => File.ReadAllText(f));\n", &[site(2, "rss1-m")], Lang::CSharp);
        assert!(minimal.placed.is_empty(), "a top-level statement runs at start, not per request");
    }
}

//! Build plans by convention, for the stacks whose programs are built and started the usual way:
//! a Node program by its package scripts, a Python one by its app object (Django, FastAPI,
//! Flask), a Maven or Gradle one by its jar, a Ruby one by Rails or Rack, a .NET one by its web
//! project. They need no model, which a run without one (a Satori playbook without an AI
//! provider) relies on; the model plans only where no convention fits, or replans one that
//! did not build or start, with what it printed.

use std::path::{Path, PathBuf};

use crate::build_agent::BuildPlan;
use crate::language::Language;
use crate::route_files::{self, Mounted};

/// Directories never searched for a program's files.
const SKIPPED: &[&str] = &["node_modules", ".venv", "venv", "vendor", "target", "build", "dist", "bin", "obj", "test", "tests", ".git"];

/// The plan by convention for the program that holds `files` (the findings' files), in the
/// language the scan analyzed; `None` when no convention fits.
pub fn plan(root: &Path, language: Language, files: &[String]) -> Option<BuildPlan> {
    let manifests = manifests_of(language)?;
    let directory = program_directory(root, manifests, files);
    let base = root.join(&directory);
    let mut plan = match language {
        Language::JavaScript => node(&base)?,
        Language::Python => {
            return python(root, &base, files).map(|mut plan| {
                pin_version(&mut plan, root, &base);
                run_in_workdir(plan)
            })
        }
        Language::Java => java(&base)?,
        Language::Ruby => ruby(&base)?,
        Language::CSharp => dotnet(&base)?,
        _ => return None,
    };
    plan.workdir = if directory.is_empty() { ".".to_string() } else { directory };
    pin_version(&mut plan, root, &base);
    Some(run_in_workdir(plan))
}

/// The plan's stack pinned to the version the project asks for (`ruby-3.4` for a Gemfile's
/// `ruby "3.4.1"`), from the program's directory or the repository's root: an exact version
/// (`.ruby-version`, `.python-version`, `.nvmrc`, `^20`, `~=3.10`, `global.json`, `net8.0`) is
/// the listed version nearest it; a lower bound (`>=3.8`, a Java release) keeps the default when
/// the default meets it. The default's own version stays the plain stack.
fn pin_version(plan: &mut BuildPlan, root: &Path, base: &Path) {
    let family = plan.stack.clone();
    let Some((_, versions, _)) = crate::build_agent::VERSIONS.iter().find(|(name, _, _)| *name == family) else { return };
    let read = |name: &str| -> Option<String> { [base, root].iter().find_map(|directory| std::fs::read_to_string(directory.join(name)).ok()) };
    let json = |name: &str| read(name).and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
    let tag = |text: &str, name: &str| text.split(&format!("<{name}>")).nth(1).and_then(|rest| rest.split('<').next()).map(|value| value.trim().to_string());
    let csproj_framework = || {
        std::fs::read_dir(base).into_iter().flatten().flatten().map(|entry| entry.path()).filter(|path| path.extension().is_some_and(|ext| ext == "csproj")).find_map(|path| {
            let text = std::fs::read_to_string(path).ok()?;
            tag(&text, "TargetFramework").filter(|framework| framework.starts_with("net") && !framework.starts_with("netstandard")).map(|framework| framework[3..].to_string())
        })
    };
    // (what the project says, whether it is a lower bound)
    let wanted: Option<(String, bool)> = match family.as_str() {
        "ruby" => read(".ruby-version").map(|text| (text.trim().trim_start_matches("ruby-").to_string(), false)).or_else(|| {
            read("Gemfile").and_then(|text| {
                text.lines().find_map(|line| line.trim().strip_prefix("ruby ").filter(|rest| !rest.contains("file:")).map(|rest| {
                    let rest = rest.trim().trim_matches(|c| c == '"' || c == '\'');
                    (rest.to_string(), rest.starts_with(">"))
                }))
            })
        }),
        "python" => read(".python-version")
            .map(|text| (text.lines().next().unwrap_or_default().trim().to_string(), false))
            .or_else(|| read("runtime.txt").map(|text| (text.trim().trim_start_matches("python-").to_string(), false)))
            .or_else(|| {
                read("pyproject.toml").and_then(|text| {
                    text.lines().find_map(|line| line.trim().strip_prefix("requires-python").map(|rest| {
                        let rest = rest.trim_start_matches([' ', '=']).trim_matches(|c| c == '"' || c == '\'' || c == ' ').to_string();
                        let lower = rest.starts_with(">");
                        (rest, lower)
                    }))
                })
            }),
        "node" => read(".nvmrc").or_else(|| read(".node-version")).map(|text| (text.trim().trim_start_matches('v').to_string(), false)).or_else(|| {
            json("package.json").and_then(|value| value["engines"]["node"].as_str().map(|range| (range.to_string(), range.trim_start().starts_with('>'))))
        }),
        "dotnet" => json("global.json").and_then(|value| value["sdk"]["version"].as_str().map(|version| (version.to_string(), false))).or_else(|| csproj_framework().map(|version| (version, false))),
        "java-maven" => read("pom.xml").and_then(|text| ["java.version", "maven.compiler.release", "maven.compiler.target", "maven.compiler.source"].iter().find_map(|name| tag(&text, name)).map(|version| (version, true))),
        "java-gradle" => read("build.gradle").or_else(|| read("build.gradle.kts")).and_then(|text| {
            let after = |marker: &str| text.split(marker).nth(1).map(|rest| rest.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '_').collect::<String>());
            after("JavaLanguageVersion.of(").or_else(|| after("VERSION_")).or_else(|| after("sourceCompatibility")).filter(|found| !found.is_empty()).map(|found| (found.replace('_', "."), true))
        }),
        _ => None,
    };
    let Some((text, lower_bound)) = wanted else { return };
    // The version's number: major, or major.minor for the families listed that way.
    let digits: String = text.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let mut parts = digits.split('.').filter_map(|part| part.parse::<u32>().ok());
    let (Some(mut major), minor) = (parts.next(), parts.next()) else { return };
    if family.starts_with("java") && major == 1 {
        major = minor.unwrap_or(8);
    }
    let by_minor = versions.first().is_some_and(|version| version.contains('.'));
    let key = |major: u32, minor: u32| if by_minor { major * 1000 + minor } else { major * 1000 };
    let want = key(major, if family.starts_with("java") { 0 } else { minor.unwrap_or(0) });
    let listed: Vec<(u32, &str)> = versions
        .iter()
        .filter_map(|version| {
            let mut parts = version.split('.').filter_map(|part| part.parse::<u32>().ok());
            Some((key(parts.next()?, parts.next().unwrap_or(0)), *version))
        })
        .collect();
    let default_image = crate::build_agent::stack_image(&family);
    let default = listed.iter().find(|(_, version)| crate::build_agent::stack_image(&format!("{family}-{version}")) == default_image).map(|(at, _)| *at);
    if lower_bound && default.is_some_and(|at| at >= want) {
        return;
    }
    let chosen = listed.iter().find(|(at, _)| *at >= want).or_else(|| listed.last()).map(|(_, version)| *version);
    if let Some(version) = chosen {
        let pinned = format!("{family}-{version}");
        if crate::build_agent::stack_image(&pinned) != default_image {
            plan.stack = pinned;
        }
    }
}

/// The manifests that mark a program's directory in `language`; `None` for a language built
/// without a plan (Rust, Go).
fn manifests_of(language: Language) -> Option<&'static [&'static str]> {
    Some(match language {
        Language::JavaScript => &["package.json"],
        Language::Python => &["requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "manage.py"],
        Language::Java => &["pom.xml", "build.gradle", "build.gradle.kts"],
        Language::Ruby => &["Gemfile"],
        Language::CSharp => &[".csproj"],
        _ => return None,
    })
}

/// The directory of the program the code of `file` belongs to (`""` for the repository's root):
/// the nearest one above it that holds a manifest of `language`. `None` for a language built
/// without a plan.
pub fn program_of(root: &Path, language: Language, file: &str) -> Option<String> {
    Some(program_directory(root, manifests_of(language)?, &[file.to_string()]))
}

/// A convention's commands are written for its program's directory; a plan's fetch and build
/// run from the repository's root (each in its own subshell), so they go there first.
fn run_in_workdir(mut plan: BuildPlan) -> BuildPlan {
    if plan.workdir != "." && !plan.workdir.is_empty() {
        let into = format!("cd {} && ", crate::util::shell_quote(&plan.workdir));
        for command in plan.fetch.iter_mut().chain(plan.build.iter_mut()) {
            *command = format!("{into}{command}");
        }
    }
    plan
}

/// Directories whose code is not the deployed program: its examples, samples, tests and docs.
const NOT_THE_PROGRAM: &[&str] =
    &["examples", "example", "_examples", "samples", "sample", "demo", "demos", "test", "tests", "testdata", "__tests__", "spec", "docs", "benchmarks", "fixtures"];

/// Whether a path component names code that is not the deployed program, whatever its case
/// (`Samples`, `Tests`), and the .NET way of naming such a project (`Ocelot.AcceptanceTests`,
/// `App.Tests`, `Api.Benchmarks`, `Web.ManualTest`).
fn not_the_program(part: &str) -> bool {
    let lower = part.to_ascii_lowercase();
    if NOT_THE_PROGRAM.contains(&lower.as_str()) {
        return true;
    }
    lower.contains('.')
        && lower.rsplit('.').next().is_some_and(|last| {
            last.ends_with("tests")
                || ["test", "spec", "specs", "benchmark", "benchmarks", "sample", "samples", "example", "examples", "demo", "e2e", "manualtest"]
                    .contains(&last)
        })
}

/// The directory of the program: the nearest one above the findings' first file that holds one
/// of the stack's manifests, else the repository root. A file under an example, sample, test or
/// docs directory does not say where the program is.
fn program_directory(root: &Path, manifests: &[&str], files: &[String]) -> String {
    let holds = |directory: &Path| {
        manifests.iter().any(|name| {
            if let Some(extension) = name.strip_prefix('.') {
                std::fs::read_dir(directory).into_iter().flatten().flatten().any(|entry| entry.path().extension().is_some_and(|found| found == extension))
            } else {
                directory.join(name).is_file()
            }
        })
    };
    for file in files {
        if Path::new(file).components().any(|part| not_the_program(&part.as_os_str().to_string_lossy())) {
            continue;
        }
        let mut directory = Path::new(file).parent().map(Path::to_path_buf).unwrap_or_default();
        loop {
            if holds(&root.join(&directory)) {
                return directory.to_string_lossy().replace('\\', "/");
            }
            if !directory.pop() {
                break;
            }
        }
    }
    String::new()
}

fn plan_of(stack: &str, fetch: &[&str], build: &[&str], start: &str, env: &[(&str, &str)]) -> BuildPlan {
    BuildPlan {
        stack: stack.to_string(),
        fetch: fetch.iter().map(|command| command.to_string()).collect(),
        build: build.iter().map(|command| command.to_string()).collect(),
        start: start.to_string(),
        env: env.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect(),
        workdir: ".".to_string(),
        by_convention: true,
        learned: false,
    }
}

fn node(base: &Path) -> Option<BuildPlan> {
    let manifest: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(base.join("package.json")).ok()?).ok()?;
    let scripts = manifest.get("scripts").and_then(serde_json::Value::as_object);
    let has_script = |name: &str| scripts.is_some_and(|scripts| scripts.contains_key(name));
    let fetch = if base.join("pnpm-lock.yaml").is_file() {
        "npx --yes pnpm@9 install --frozen-lockfile"
    } else if base.join("yarn.lock").is_file() {
        "npx --yes yarn@1 install --frozen-lockfile"
    } else if base.join("package-lock.json").is_file() {
        "npm ci"
    } else {
        "npm install"
    };
    let build: Vec<&str> = if has_script("build") { vec!["npm run build"] } else { Vec::new() };
    let start = if has_script("start") {
        "npm start".to_string()
    } else {
        let main = manifest.get("main").and_then(serde_json::Value::as_str).map(str::to_string);
        let entry = main.filter(|main| base.join(main).is_file()).or_else(|| {
            ["server.js", "index.js", "app.js", "src/server.js", "src/index.js", "src/app.js", "dist/server.js", "dist/index.js", "bin/www"]
                .iter()
                .find(|name| base.join(name).is_file())
                .map(|name| name.to_string())
        })?;
        format!("node {entry}")
    };
    Some(plan_of("node", &[fetch], &build, &start, &[("PORT", "8080"), ("HOST", "0.0.0.0")]))
}

/// Python files below `base`, a few levels deep, with their text.
pub(crate) fn python_files(base: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    let mut pending = vec![(base.to_path_buf(), 0usize)];
    while let Some((directory, depth)) = pending.pop() {
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if depth < 3 && !name.starts_with('.') && !SKIPPED.contains(&name.as_str()) {
                    pending.push((path, depth + 1));
                }
            } else if name.ends_with(".py") && found.len() < 400 {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    found.push((path, text));
                }
            }
        }
    }
    found.sort_by_key(|(path, _)| path.components().count());
    found
}

/// Where the app object of `constructor` is: `pkg.app:app` for a module-level `app = <constructor>(`,
/// or `pkg.app:create_app` with `true` for one made in a module-level function that takes no
/// required argument (an application factory), which the server calls.
fn app_object(files: &[(PathBuf, String)], constructor: &str) -> Vec<(PathBuf, String, bool)> {
    let made = format!("= {constructor}(");
    files.iter().filter_map(|(path, text)| {
        let lines: Vec<&str> = text.lines().collect();
        lines.iter().enumerate().find_map(|(index, line)| {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') || !trimmed.contains(&made) {
                return None;
            }
            let variable = trimmed.split('=').next()?.trim();
            if variable.is_empty() || !variable.chars().all(|c| c.is_alphanumeric() || c == '_') {
                return None;
            }
            // A sub-application mounted on another (`app.mount("/v1", v1)`) is not the one served.
            let mounted = text.lines().any(|line| {
                line.contains(".mount(") && [format!(", {variable})"), format!(", {variable},"), format!("app={variable}")].iter().any(|form| line.contains(form.as_str()))
            });
            if mounted {
                return None;
            }
            if trimmed.len() == line.len() {
                return Some((path.clone(), variable.to_string(), false));
            }
            // Inside a function: the module-level `def` above it, when it needs no argument.
            let header = (0..index).rev().find(|at| lines[*at].starts_with("def ") || lines[*at].starts_with("async def "))?;
            let name = lines[header].trim_start_matches("async ").trim_start_matches("def ").split('(').next()?.trim();
            // The signature may span lines: up to the first `)`.
            let signature = lines[header..index].join(" ");
            let parameters = signature.split_once('(').and_then(|(_, rest)| rest.split_once(')')).map(|(inside, _)| inside).unwrap_or("");
            let required = parameters
                .split(',')
                .map(str::trim)
                .filter(|parameter| !parameter.is_empty() && !parameter.starts_with('*') && *parameter != "/")
                .any(|parameter| !parameter.contains('='));
            (!required && !name.is_empty()).then(|| (path.clone(), name.to_string(), true))
        })
    })
    .collect()
}

/// Directories and file names of a repository's scripts, tools and tests, whose app objects
/// (a converter's, an exporter's, a checker's) are not the server the findings are in.
const NOT_THE_SERVER: &[&str] = &["scripts", "script", "tools", "tool", "bin", "migrations", "examples", "example", "samples", "tests", "test", "docs", "benchmarks", "bench"];

/// The app among `found` that serves the findings: not a script's or a tool's, and the one that
/// names the findings' modules (it includes their routers) before one that merely exists.
fn choose_app(found: Vec<(PathBuf, String, bool)>, base: &Path, sources: &[(PathBuf, String)], findings: &[String]) -> Option<(PathBuf, String, bool)> {
    let stems: Vec<String> = findings
        .iter()
        .filter_map(|file| Path::new(file).file_stem().map(|stem| stem.to_string_lossy().into_owned()))
        .filter(|stem| !["__init__", "main", "app", "server", "views", "routes", "api"].contains(&stem.as_str()))
        .collect();
    let text_of = |path: &Path| sources.iter().find(|(source, _)| source == path).map(|(_, text)| text.as_str()).unwrap_or("");
    found
        .into_iter()
        .filter(|(path, _, _)| {
            let relative = path.strip_prefix(base).unwrap_or(path);
            let tool_dir = relative.components().any(|part| NOT_THE_SERVER.contains(&part.as_os_str().to_string_lossy().as_ref()));
            let stem = relative.file_stem().map(|stem| stem.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            let tool_name = ["convert", "export", "check", "migrat", "seed", "setup", "cli", "bench", "script"].iter().any(|word| stem.contains(word));
            !tool_dir && !tool_name
        })
        .enumerate()
        .max_by_key(|(order, (path, _, _))| {
            let text = text_of(path);
            let names_findings = stems.iter().any(|stem| text.contains(stem.as_str()));
            let stem = path.file_stem().map(|stem| stem.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            let usual = ["main", "app", "server", "asgi", "wsgi", "api", "application"].contains(&stem.as_str());
            // Ties go to the first found (the shallowest file).
            (names_findings as u8 * 2 + usual as u8, std::cmp::Reverse(*order))
        })
        .map(|(_, chosen)| chosen)
}

/// Where a Python module is imported from, and its name there: the first directory above `file`
/// that is not a package (no `__init__.py`), so the module's relative imports (`from ..config
/// import`) resolve, unless that is below `base` (then `base`, as the program's own directory).
fn import_root(base: &Path, file: &Path) -> (PathBuf, String) {
    let mut directory = file.parent().map(Path::to_path_buf).unwrap_or_else(|| base.to_path_buf());
    while directory.join("__init__.py").is_file() && directory.parent().is_some() {
        directory = directory.parent().map(Path::to_path_buf).unwrap_or_default();
    }
    // Below the program's directory, the module's own directory is where it starts when it
    // imports its neighbours by their bare names (`from config import settings` beside
    // `config.py`: the app is run from there), else the program's directory.
    let root = if base.starts_with(&directory) || imports_neighbours(file, &directory) { directory } else { base.to_path_buf() };
    let relative = file.strip_prefix(&root).map(Path::to_path_buf).unwrap_or_else(|_| file.to_path_buf()).with_extension("");
    let module = relative.to_string_lossy().replace(['/', '\\'], ".");
    (root, module.trim_end_matches(".__init__").to_string())
}

/// Whether the Python `file` imports, by its bare name, a module or package that sits in
/// `directory` (`from config import x` or `import init` beside `config.py` or `init/`).
fn imports_neighbours(file: &Path, directory: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(file) else { return false };
    text.lines().take(400).any(|line| {
        let line = line.trim_start();
        let named = line.strip_prefix("from ").or_else(|| line.strip_prefix("import "));
        let Some(name) = named.and_then(|rest| rest.split(|c: char| c == '.' || c == ' ' || c == ',').next()) else { return false };
        !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && (directory.join(format!("{name}.py")).is_file() || directory.join(name).is_dir())
            && file.file_stem().is_none_or(|stem| stem != name)
    })
}

/// A path from `from` to `to` (an ancestor or the same directory, or below it).
fn relative_to(from: &Path, to: &Path) -> String {
    if let Ok(below) = to.strip_prefix(from) {
        let below = below.to_string_lossy().replace('\\', "/");
        return if below.is_empty() { ".".to_string() } else { below };
    }
    let ups = from.strip_prefix(to).map(|above| above.components().count()).unwrap_or(0);
    vec![".."; ups].join("/")
}

/// The Python program in `base` (relative to the repository `root`): Django by its `manage.py`,
/// an ASGI/WSGI app object (FastAPI, Flask) started where its package is importable, else a
/// script with a `__main__`. Dependencies are installed from every requirements file between
/// the program and the directory it starts in.
fn python(root: &Path, base: &Path, findings: &[String]) -> Option<BuildPlan> {
    let env = [("PORT", "8080"), ("HOST", "0.0.0.0"), ("DEBUG", "1"), ("DJANGO_DEBUG", "1"), ("PYTHONUNBUFFERED", "1")];
    let files = python_files(base);
    let app = choose_app(app_object(&files, "FastAPI"), base, &files, findings)
        .map(|found| ("FastAPI", found))
        .or_else(|| choose_app(app_object(&files, "Flask"), base, &files, findings).map(|found| ("Flask", found)));
    let (start_dir, server) = match (&app, base.join("manage.py").is_file()) {
        (Some((kind, (file, object, factory))), false) => {
            let (start_dir, module) = import_root(base, file);
            (start_dir, Some((*kind, format!("{module}:{object}"), *factory)))
        }
        _ => (base.to_path_buf(), None),
    };
    // The requirements of the program and of each directory up to where it starts.
    let mut fetch = vec!["python3 -m venv .venv".to_string()];
    let mut directory = base.to_path_buf();
    let mut requirements = Vec::new();
    loop {
        if directory.join("requirements.txt").is_file() {
            requirements.push(format!("{}/requirements.txt", relative_to(&start_dir, &directory)).trim_start_matches("./").to_string());
        }
        if directory == start_dir || !directory.pop() || !directory.starts_with(&start_dir) {
            break;
        }
    }
    if !requirements.is_empty() {
        for file in requirements.iter().rev() {
            fetch.push(format!(".venv/bin/pip install -q -r {file}"));
        }
    } else if base.join("pyproject.toml").is_file() || base.join("setup.py").is_file() {
        fetch.push(format!(".venv/bin/pip install -q {}", relative_to(&start_dir, base)));
    } else if base.join("Pipfile").is_file() {
        fetch.push(".venv/bin/pip install -q pipenv && .venv/bin/pipenv requirements > .spector-requirements.txt && .venv/bin/pip install -q -r .spector-requirements.txt".to_string());
    }
    let fetch_refs: Vec<&str> = fetch.iter().map(String::as_str).collect();
    let workdir = relative_to(root, &start_dir);
    let mut plan = if base.join("manage.py").is_file() {
        plan_of(
            "python",
            &fetch_refs,
            &[".venv/bin/python manage.py migrate --noinput"],
            ".venv/bin/python manage.py runserver 0.0.0.0:8080 --noreload",
            &env,
        )
    } else if let Some((kind, target, factory)) = server {
        if kind == "FastAPI" {
            let mut with_server = fetch_refs.clone();
            with_server.push(".venv/bin/pip install -q uvicorn");
            let factory = if factory { " --factory" } else { "" };
            plan_of("python", &with_server, &[], &format!(".venv/bin/python -m uvicorn{factory} {target} --host 0.0.0.0 --port 8080"), &env)
        } else {
            // Flask calls a factory named with its call: `--app 'pkg.app:create_app()'`.
            let target = if factory { format!("'{target}()'") } else { target };
            plan_of("python", &fetch_refs, &[], &format!(".venv/bin/python -m flask --app {target} run --host 0.0.0.0 --port 8080"), &env)
        }
    } else {
        let script = ["app.py", "main.py", "server.py", "run.py"].iter().find(|name| {
            std::fs::read_to_string(base.join(name)).is_ok_and(|text| text.contains("__main__"))
        })?;
        plan_of("python", &fetch_refs, &[], &format!(".venv/bin/python {script}"), &env)
    };
    plan.workdir = if workdir == "." || workdir.is_empty() { ".".to_string() } else { workdir };
    Some(plan)
}

/// The project's build wrapper (`gradlew`, `mvnw`) as a command, from the program's directory
/// or a directory above it that is still part of the build (it holds a build file): the build
/// tool's version the project pins (Spring Boot 4 refuses the stack's Gradle 8.10).
fn build_wrapper(base: &Path, name: &str, build_files: &[&str]) -> Option<String> {
    let mut directory = base.to_path_buf();
    let mut up = String::new();
    for _ in 0..4 {
        if directory.join(name).is_file() {
            return Some(format!("sh {}{name}", if up.is_empty() { "./".to_string() } else { up }));
        }
        let parent = directory.parent()?.to_path_buf();
        if !build_files.iter().any(|file| parent.join(file).is_file()) {
            return None;
        }
        directory = parent;
        up.push_str("../");
    }
    None
}

fn java(base: &Path) -> Option<BuildPlan> {
    let env = [("SERVER_PORT", "8080"), ("PORT", "8080")];
    if base.join("pom.xml").is_file() {
        let mvn = build_wrapper(base, "mvnw", &["pom.xml"]).unwrap_or_else(|| "mvn".to_string());
        // Every plugin and dependency downloaded, nothing compiled, then the jar built offline.
        return Some(plan_of(
            "java-maven",
            &[
                &format!("{mvn} -B -q dependency:go-offline"),
                &format!("{mvn} -B -q -Dmaven.test.skip=true -Dmaven.main.skip=true -Dspring-boot.repackage.skip=true package"),
            ],
            &[&format!("{mvn} -B -o -q -Dmaven.test.skip=true package")],
            "java -jar $(ls target/*.jar | grep -v -e '-sources' -e '-javadoc' -e '\\.original$' | head -n 1)",
            &env,
        ));
    }
    if base.join("build.gradle").is_file() || base.join("build.gradle.kts").is_file() {
        let gradle_files = ["build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"];
        let gradle = build_wrapper(base, "gradlew", &gradle_files).unwrap_or_else(|| "gradle".to_string());
        return Some(plan_of(
            "java-gradle",
            &[&format!("{gradle} --no-daemon -q -x test assemble")],
            &[&format!("{gradle} --no-daemon --offline -q -x test assemble")],
            "java -jar $(ls build/libs/*.jar | grep -v -e '-plain' | head -n 1)",
            &env,
        ));
    }
    None
}

fn ruby(base: &Path) -> Option<BuildPlan> {
    let fetch = ["bundle install"];
    if base.join("config/application.rb").is_file() {
        let env = [("RAILS_ENV", "development"), ("SECRET_KEY_BASE", "spector0sandbox0secret0key0base0value0for0development0only00000000000000000000000000000000000000000000000000000000"), ("PORT", "8080")];
        return Some(plan_of("ruby", &fetch, &["bundle exec rails db:prepare"], "bundle exec rails server -b 0.0.0.0 -p 8080", &env));
    }
    let env = [("PORT", "8080"), ("RACK_ENV", "development")];
    if base.join("config.ru").is_file() {
        return Some(plan_of("ruby", &fetch, &[], "bundle exec rackup -o 0.0.0.0 -p 8080", &env));
    }
    let script = ["app.rb", "server.rb", "main.rb"].iter().find(|name| base.join(name).is_file())?;
    Some(plan_of("ruby", &fetch, &[], &format!("bundle exec ruby {script} -o 0.0.0.0 -p 8080"), &env))
}

fn dotnet(base: &Path) -> Option<BuildPlan> {
    // The web project: the one that uses the web SDK, else the only one that builds a program
    // (`<OutputType>Exe</OutputType>`). A library, a test or a sample project starts nothing:
    // no convention then (a model plans the program that hosts it).
    let projects: Vec<PathBuf> = std::fs::read_dir(base)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "csproj"))
        .filter(|path| !path.file_stem().is_some_and(|stem| not_the_program(&stem.to_string_lossy())))
        .collect();
    let text_of = |path: &PathBuf| std::fs::read_to_string(path).unwrap_or_default();
    let project = projects.iter().find(|path| text_of(path).contains("Microsoft.NET.Sdk.Web")).or_else(|| {
        let programs: Vec<&PathBuf> = projects.iter().filter(|path| text_of(path).replace(' ', "").to_ascii_lowercase().contains("<outputtype>exe</outputtype>")).collect();
        (programs.len() == 1).then(|| programs[0])
    })?;
    let text = std::fs::read_to_string(project).ok()?;
    let assembly = text
        .split("<AssemblyName>")
        .nth(1)
        .and_then(|rest| rest.split("</AssemblyName>").next())
        .map(str::trim)
        .map(str::to_string)
        .unwrap_or_else(|| project.file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default());
    let file = project.file_name()?.to_string_lossy().into_owned();
    // Published under bin/, which the project's own globs leave out of a rebuild.
    Some(plan_of(
        "dotnet",
        &[&format!("dotnet restore {file}")],
        &[&format!("dotnet publish {file} -c Release -o bin/spector-publish --no-restore")],
        &format!("dotnet bin/spector-publish/{assembly}.dll"),
        &[("ASPNETCORE_URLS", "http://0.0.0.0:8080"), ("ASPNETCORE_ENVIRONMENT", "Development"), ("DOTNET_ROLL_FORWARD", "Major")],
    ))
}

/// The first string literal of `text` (single, double or back quotes).
pub(crate) fn first_literal(text: &str) -> Option<String> {
    let start = text.find(['"', '\'', '`'])?;
    let quote = text[start..].chars().next()?;
    let rest = &text[start + 1..];
    Some(rest[..rest.find(quote)?].to_string())
}

/// The most lines an annotation's arguments are read over.
const MAX_ANNOTATION_LINES: usize = 30;

/// The annotation (a Python or TypeScript decorator, a Java or Kotlin annotation, a C#
/// attribute) that starts on line `start`, read up to the bracket that closes its arguments, so
/// one a formatter spread over lines (`@router.get(\n    "/x",\n    response_model=X,\n)`,
/// `@PostMapping(\n  value = "/x",\n  consumes = …)`, `[HttpPost(\n  "x")]`) is read whole: its text
/// to that bracket, and the line the bracket is on. One without arguments is its line. `None`
/// when the brackets do not close within `MAX_ANNOTATION_LINES` lines.
pub(crate) fn annotation(lines: &[&str], start: usize) -> Option<(String, usize)> {
    let mut text = String::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    for (at, line) in lines.iter().enumerate().skip(start).take(MAX_ANNOTATION_LINES) {
        if at > start {
            text.push('\n');
        }
        // Where the line's code ends: at a comment, or at the end.
        let mut cut = line.len();
        let mut chars = line.char_indices().peekable();
        while let Some((offset, c)) = chars.next() {
            if let Some(open) = quote {
                if c == '\\' {
                    chars.next();
                } else if c == open {
                    quote = None;
                }
                continue;
            }
            match c {
                '"' | '\'' | '`' => quote = Some(c),
                '#' => {
                    cut = offset;
                    break;
                }
                '/' if chars.peek().is_some_and(|(_, next)| *next == '/') => {
                    cut = offset;
                    break;
                }
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        text.push_str(&line[..offset + 1]);
                        return Some((text.trim().to_string(), at));
                    }
                }
                _ => {}
            }
        }
        // A string does not go on past its line (a template literal aside).
        if quote != Some('`') {
            quote = None;
        }
        text.push_str(line[..cut].trim_end());
        if depth == 0 {
            return Some((text.trim().to_string(), at));
        }
    }
    None
}

/// The arguments of an annotation's text (`annotation`): what its first parentheses hold, or
/// nothing when it has none.
pub(crate) fn annotation_arguments(text: &str) -> &str {
    let Some(open) = text.find('(') else { return "" };
    let inner = &text[open + 1..];
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut chars = inner.char_indices();
    while let Some((offset, c)) = chars.next() {
        if let Some(open) = quote {
            if c == '\\' {
                chars.next();
            } else if c == open {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' | '`' => quote = Some(c),
            '(' | '[' | '{' => depth += 1,
            ')' if depth == 0 => return &inner[..offset],
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    inner
}

/// The annotations right above line `at` (a function or class declaration) that start with
/// `opener` (`@`, or `[` for C#), at its indentation, nearest first: each with the line it
/// starts on and its text read whole (`annotation`).
pub(crate) fn annotations_above(lines: &[&str], at: usize, opener: char) -> Vec<(usize, String)> {
    let indent = indentation(lines[at]);
    let mut found = Vec::new();
    let mut end = at;
    while end > 0 {
        // The line above, past blank ones.
        let Some(last) = (0..end).rev().find(|line| !lines[*line].trim().is_empty()) else { break };
        // The first line of the annotation that ends on that line.
        let start = (last.saturating_sub(MAX_ANNOTATION_LINES - 1)..=last)
            .rev()
            .find(|line| lines[*line].trim_start().starts_with(opener) && indentation(lines[*line]) == indent);
        let Some(start) = start else { break };
        match annotation(lines, start) {
            Some((text, close)) if close == last => found.push((start, text)),
            _ => break,
        }
        end = start;
    }
    found
}

/// `text` split at its commas outside strings and brackets.
fn top_level_arguments(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut start = 0;
    let mut chars = text.char_indices();
    while let Some((offset, c)) = chars.next() {
        if let Some(open) = quote {
            if c == '\\' {
                chars.next();
            } else if c == open {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' | '`' => quote = Some(c),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(text[start..offset].trim());
                start = offset + 1;
            }
            _ => {}
        }
    }
    let last = text[start..].trim();
    if !last.is_empty() {
        parts.push(last);
    }
    parts
}

/// The string an argument is, when it is one: a literal (Python's `r"…"` too), or the first of
/// an array of them (`{"/a", "/b"}`, `["/a"]`).
fn literal_argument(value: &str) -> Option<String> {
    let value = value.trim();
    let listed = value.strip_prefix(['{', '[']).and_then(|inner| inner.strip_suffix(['}', ']']));
    let value = match listed {
        Some(inner) => top_level_arguments(inner).first().copied().unwrap_or_default(),
        None => value,
    };
    let unprefixed = value.strip_prefix(['r', 'R', 'u', 'U']).filter(|rest| rest.starts_with(['"', '\''])).unwrap_or(value);
    let quote = unprefixed.chars().next().filter(|c| matches!(c, '"' | '\'' | '`'))?;
    let inner = unprefixed[1..].strip_suffix(quote)?;
    (!inner.contains(quote) && !(quote == '`' && inner.contains("${"))).then(|| inner.to_string())
}

/// The path an annotation's arguments give: the first positional argument, or the argument of
/// one of `keys` (`value = "/x"`, `path="/x"`, `template: "x"`). `Ok(None)` when they give none
/// (`@PostMapping(consumes = …)`: the class's path); `Err` when the path is not a literal (a
/// constant, an expression), so the route is not certain.
pub(crate) fn annotation_path(args: &str, keys: &[&str]) -> Result<Option<String>, ()> {
    let arguments = top_level_arguments(args);
    let named = |argument: &str| -> Option<(String, String)> {
        let name: String = argument.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        let rest = argument[name.len()..].trim_start();
        let value = rest.strip_prefix('=').filter(|value| !value.starts_with('=')).or_else(|| rest.strip_prefix(':').filter(|value| !value.starts_with(':')))?;
        (!name.is_empty()).then(|| (name, value.trim().to_string()))
    };
    let written = match arguments.first() {
        Some(first) if named(first).is_none() => Some(first.to_string()),
        _ => arguments.iter().filter_map(|argument| named(argument)).find(|(name, _)| keys.contains(&name.as_str())).map(|(_, value)| value),
    };
    match written {
        None => Ok(None),
        Some(value) => literal_argument(&value).map(Some).ok_or(()),
    }
}

/// The HTTP method a registration's word names (`get`, `PostMapping`, `MapPut`, `HttpDelete`).
pub(crate) fn method_of(word: &str) -> Option<&'static str> {
    let lower = word.to_ascii_lowercase();
    ["get", "post", "put", "patch", "delete"].into_iter().find(|method| lower == *method || lower.contains(method)).map(|method| match method {
        "get" => "GET",
        "post" => "POST",
        "put" => "PUT",
        "patch" => "PATCH",
        _ => "DELETE",
    })
}

pub(crate) fn join_route(prefix: &str, path: &str) -> String {
    let joined = format!("{}/{}", prefix.trim_end_matches('/'), path.trim_start_matches('/'));
    let joined = if joined.starts_with('/') { joined } else { format!("/{joined}") };
    if joined.len() > 1 { joined.trim_end_matches('/').to_string() } else { joined }
}

/// The route of the handler that holds `line` of `file`, by its framework's own declaration:
/// (method, route). The declaration next to the handler, completed by what other files add
/// (`route_files`: the prefix a router, sub-application or plugin is included, mounted or
/// registered under, Django's url confs, Rails' routes file, a NestJS application's prefix, a
/// partial controller's `[Route]`). `None` when the declaration is not where the
/// convention puts it, or the mapping is not certain, for the model to recover.
pub fn route(root: &Path, file: &str, line: usize) -> Option<(String, String)> {
    let text = std::fs::read_to_string(root.join(file)).ok()?;
    let lines: Vec<&str> = text.lines().collect();
    let index = line.checked_sub(1).filter(|index| *index < lines.len())?;
    let extension = file.rsplit('.').next().unwrap_or_default();
    match extension {
        "py" => python_route(root, file, &lines, index).or_else(|| route_files::django(root, file, &lines, index)),
        // A NestJS controller's handler, else a registration (Express, Koa, Hono, Fastify).
        "js" | "mjs" | "cjs" | "ts" | "mts" => route_files::nest(root, file, index).unwrap_or_else(|| express_route(root, file, &lines, index)),
        "java" | "kt" => spring_route(root, &lines, index).or_else(|| jaxrs_route(root, &lines, index)),
        "rb" => sinatra_route(&lines, index).or_else(|| route_files::rails(root, file, &lines, index)),
        "cs" => aspnet_route(root, file, &lines, index),
        _ => None,
    }
}

pub(crate) fn indentation(line: &str) -> usize {
    line.chars().take_while(|c| c.is_whitespace()).count()
}

/// `path` under the most specific of the prefixes a router is served at.
fn under(method: &str, path: &str, prefixes: &[String]) -> Option<(String, String)> {
    route_files::most_specific(prefixes.iter().map(|prefix| (method.to_string(), join_route(prefix, path))).collect())
}

fn python_route(root: &Path, file: &str, lines: &[&str], index: usize) -> Option<(String, String)> {
    // The enclosing function: the nearest `def` above, less indented than the line.
    let own = indentation(lines[index]);
    let def = (0..=index).rev().find(|at| {
        let trimmed = lines[*at].trim_start();
        (trimmed.starts_with("def ") || trimmed.starts_with("async def ")) && (indentation(lines[*at]) < own || *at == index)
    })?;
    // Each decorator read whole, over the lines a formatter spread it on.
    for (_, decorator) in annotations_above(lines, def, '@') {
        // `@app.route("/x", methods=["POST"])`, `@router.get("/x")`, `@bp.post("/x")`
        let call = decorator.trim_start_matches('@');
        let Some((target, _)) = call.split_once('(') else { continue };
        let target = target.trim();
        let word = target.rsplit('.').next().unwrap_or_default();
        if !(word == "route" || method_of(word).is_some() && ["get", "post", "put", "patch", "delete"].contains(&word)) {
            continue;
        }
        let rest = annotation_arguments(call);
        let path = annotation_path(rest, &["path", "rule"]).ok().flatten()?;
        let method = if word == "route" {
            rest.split("methods").nth(1).and_then(first_literal).and_then(|method| method_of(&method)).unwrap_or("GET")
        } else {
            method_of(word)?
        };
        let receiver = target.rsplit_once('.').map_or("", |(receiver, _)| receiver);
        // A Django Ninja API or router: its routers' prefixes, under the url conf's.
        if let Some(routes) = route_files::ninja(root, file, receiver, &path) {
            return route_files::most_specific(routes?.into_iter().map(|route| (method.to_string(), route)).collect());
        }
        // The prefixes of the router or blueprint (`router = APIRouter(prefix=…)`) and of every
        // include of it, here or in another module.
        return match route_files::python_prefixes(root, file, receiver) {
            Mounted::At(prefixes) => under(method, &path, &prefixes),
            Mounted::Unresolvable => None,
            Mounted::Unknown => {
                // A prefix the same file gives its router or blueprint.
                let prefix = lines
                    .iter()
                    .find_map(|line| ["prefix=", "url_prefix="].iter().find_map(|key| line.split(key).nth(1).and_then(first_literal)))
                    .unwrap_or_default();
                Some((method.to_string(), join_route(&prefix, &path)))
            }
        };
    }
    None
}

fn express_route(root: &Path, file: &str, lines: &[&str], index: usize) -> Option<(String, String)> {
    // A handler registered by its name, here or by a module that imports it
    // (`router.post('/ping', auth, appHandler.ping)`).
    if let Some(found) = route_files::script_handler_route(root, file, index) {
        return found;
    }
    // The nearest registration above (or on) the line: `app.get('/x', …`, `router.post("/x", …`,
    // `fastify.route({ method: 'POST', url: '/x', handler })` around it.
    let (method, path, receiver, at) = (0..=index).rev().take(200).find_map(|at| {
        let line = lines[at];
        if line.contains(".route(") {
            if let Some((method, url, receiver)) = route_files::route_object(root, file, at, index) {
                return Some((method, url, receiver, at));
            }
        }
        let (head, rest) = line.split_once('(')?;
        let word = head.trim().rsplit('.').next()?;
        let method = if word == "all" { "GET" } else { method_of(word).filter(|_| ["get", "post", "put", "patch", "delete"].contains(&word))? };
        let receiver = head.trim().rsplit_once('.')?.0.trim();
        if receiver.contains(' ') {
            return None;
        }
        // The path is the first argument, on the line or (`router.get(\n  '/x',`) the next.
        let written = if rest.trim().is_empty() { lines.get(at + 1).map(|next| next.trim_start()).filter(|next| next.starts_with(['\'', '"', '`']))? } else { rest };
        let path = first_literal(written).filter(|path| path.starts_with('/'))?;
        // A link of a chain (`new Hono()\n  .get(…)\n  .post(…)`): the object the chain is on.
        let receiver = if receiver.is_empty() { route_files::chain_receiver(root, file, at)? } else { receiver.to_string() };
        Some((method, path, receiver, at))
    })?;
    // The paths the router is mounted at (`app.use('/api', router)`), here or in the files that
    // require or import it, nested routers followed to the application.
    match route_files::script_prefixes(root, file, &receiver, at) {
        Mounted::At(prefixes) if prefixes.iter().any(|prefix| !prefix.is_empty() && prefix != "/") => under(method, &path, &prefixes),
        Mounted::Unresolvable => None,
        _ => Some((method.to_string(), path)),
    }
}

fn spring_route(root: &Path, lines: &[&str], index: usize) -> Option<(String, String)> {
    // A mapping annotation starting on line `at`, read whole: its method, and its path (`Err`
    // when the path is not a literal).
    let mapping = |at: usize| -> Option<(Option<&'static str>, Result<String, ()>)> {
        let line = lines[at].trim();
        let written = line.strip_prefix('@')?;
        let name: String = written.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.').collect();
        let name = name.rsplit('.').next().unwrap_or_default();
        if !name.ends_with("Mapping") {
            return None;
        }
        let (text, _) = annotation(lines, at)?;
        let rest = annotation_arguments(&text);
        let method = if name == "RequestMapping" { rest.split("RequestMethod.").nth(1).and_then(|method| method_of(method.split(|c: char| !c.is_alphabetic()).next()?)) } else { method_of(name) };
        Some((method, annotation_path(rest, &["value", "path"]).map(Option::unwrap_or_default)))
    };
    // The method's mapping: the nearest annotation above the line.
    let (at, method, path) = (0..=index).rev().take(120).find_map(|at| mapping(at).map(|(method, path)| (at, method, path)))?;
    let path = path.ok()?;
    // The class's mapping, above the class declaration that precedes the method's.
    let class_prefix = (0..at)
        .rev()
        .find(|line| lines[*line].contains(" class ") || lines[*line].trim_start().starts_with("class "))
        .and_then(|class| annotations_above(lines, class, '@').into_iter().find_map(|(line, _)| mapping(line).map(|(_, path)| path)))
        .unwrap_or(Ok(String::new()))
        .ok()?;
    let context = ["src/main/resources/application.properties", "src/main/resources/application.yml", "src/main/resources/application.yaml"]
        .iter()
        .filter_map(|file| std::fs::read_to_string(root.join(file)).ok())
        .flat_map(|text| text.lines().map(str::to_string).collect::<Vec<_>>())
        .find_map(|line| {
            let line = line.trim();
            (line.starts_with("server.servlet.context-path") || line.starts_with("context-path:")).then(|| line.split(['=', ':']).nth(1).map(|value| value.trim().trim_matches(['"', '\'']).to_string()))?
        })
        .unwrap_or_default();
    Some((method.unwrap_or("GET").to_string(), join_route(&join_route(&context, &class_prefix), &path)))
}

/// The HTTP methods JAX-RS names as annotations of a resource method.
const JAXRS_VERBS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// A JAX-RS resource method's route (Jakarta EE and Java EE: WildFly, Payara, TomEE, Jersey,
/// RESTEasy, Quarkus): its verb annotation (`@GET`) and its `@Path` under the class's `@Path`,
/// under the application's `@ApplicationPath` (or the JAX-RS servlet's mapping in `web.xml`),
/// under the deployment's context root (`jboss-web.xml`). A template's regular expression
/// (`{id: [0-9]+}`) is left out of the placeholder.
fn jaxrs_route(root: &Path, lines: &[&str], index: usize) -> Option<(String, String)> {
    let word_at = |at: usize| -> Option<String> {
        let rest = lines[at].trim().strip_prefix('@')?;
        let word: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.').collect();
        Some(word.rsplit('.').next().unwrap_or_default().to_string())
    };
    let path_at = |at: usize| -> Option<Result<String, ()>> {
        (word_at(at)? == "Path").then_some(())?;
        let (text, _) = annotation(lines, at)?;
        Some(annotation_path(annotation_arguments(&text), &["value"]).map(Option::unwrap_or_default))
    };
    // The method's verb: the nearest above the line.
    let (verb_line, verb) = (0..=index).rev().take(120).find_map(|at| {
        let word = word_at(at)?;
        JAXRS_VERBS.iter().find(|verb| **verb == word).map(|verb| (at, *verb))
    })?;
    // Its `@Path`, among the annotations around the verb (above it, or below it before the
    // signature).
    let mut method_path = String::new();
    let mut at = verb_line;
    while at > 0 && lines[at - 1].trim_start().starts_with('@') {
        at -= 1;
    }
    for line in at..lines.len().min(verb_line + 12) {
        let trimmed = lines[line].trim_start();
        if !trimmed.starts_with('@') && !trimmed.is_empty() && line > verb_line {
            break;
        }
        if let Some(path) = path_at(line) {
            method_path = path.ok()?;
            break;
        }
    }
    // The class's `@Path`.
    let class = (0..verb_line).rev().find(|line| lines[*line].contains(" class ") || lines[*line].trim_start().starts_with("class "))?;
    let class_path = annotations_above(lines, class, '@').into_iter().find_map(|(line, _)| path_at(line)).unwrap_or(Ok(String::new())).ok()?;
    let (application, context) = jaxrs_prefixes(root);
    let route = join_route(&join_route(&join_route(&context, &application), &class_path), &method_path);
    Some((verb.to_string(), strip_template_patterns(&route)))
}

/// `{id: [0-9]+}` → `{id}`: the placeholder without the template's regular expression.
fn strip_template_patterns(route: &str) -> String {
    route
        .split('/')
        .map(|segment| match (segment.strip_prefix('{'), segment.contains(':')) {
            (Some(inner), true) if segment.ends_with('}') => format!("{{{}}}", inner.split(':').next().unwrap_or_default().trim()),
            _ => segment.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The prefixes every JAX-RS route of a repository takes: the application's path (an
/// `Application` subclass's `@ApplicationPath`, else the JAX-RS servlet's mapping in `web.xml`)
/// and the deployment's context root (`jboss-web.xml`'s `<context-root>`).
fn jaxrs_prefixes(root: &Path) -> (String, String) {
    static KNOWN: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<std::path::PathBuf, (String, String)>>> = std::sync::OnceLock::new();
    let known = KNOWN.get_or_init(Default::default);
    if let Some(found) = known.lock().ok().and_then(|known| known.get(root).cloned()) {
        return found;
    }
    let mut application = String::new();
    let mut context = String::new();
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    let mut read = 0usize;
    while let Some((directory, depth)) = pending.pop() {
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if depth < 12 && !name.starts_with('.') && !["target", "node_modules", "build", "test", "tests"].contains(&name.as_str()) {
                    pending.push((path, depth + 1));
                }
                continue;
            }
            if read > 4000 {
                break;
            }
            if name.ends_with(".java") || name.ends_with(".kt") {
                read += 1;
                if application.is_empty() {
                    let Ok(text) = std::fs::read_to_string(&path) else { continue };
                    if let Some(rest) = text.split("@ApplicationPath").nth(1) {
                        application = first_literal(rest).unwrap_or_default();
                    }
                }
            } else if name == "jboss-web.xml" && context.is_empty() {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                context = xml_value(&text, "context-root").unwrap_or_default();
            } else if name == "web.xml" && application.is_empty() {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                let jaxrs = ["javax.ws.rs.core.Application", "jakarta.ws.rs.core.Application", "jersey", "resteasy", "HttpServletDispatcher"];
                if jaxrs.iter().any(|marker| text.contains(marker)) {
                    if let Some(pattern) = xml_value(&text, "url-pattern") {
                        application = pattern.trim_end_matches("/*").to_string();
                    }
                }
            }
        }
    }
    let found = (application, context);
    if let Ok(mut known) = known.lock() {
        known.insert(root.to_path_buf(), found.clone());
    }
    found
}

/// The text of the first `<name>…</name>` element.
fn xml_value(text: &str, name: &str) -> Option<String> {
    let start = text.find(&format!("<{name}>"))? + name.len() + 2;
    let end = text[start..].find(&format!("</{name}>"))? + start;
    Some(text[start..end].trim().to_string()).filter(|value| !value.is_empty())
}

fn sinatra_route(lines: &[&str], index: usize) -> Option<(String, String)> {
    (0..=index).rev().take(200).find_map(|at| {
        let line = lines[at].trim_start();
        let (word, rest) = line.split_once([' ', '('])?;
        let method = method_of(word).filter(|_| ["get", "post", "put", "patch", "delete"].contains(&word))?;
        let path = first_literal(rest).filter(|path| path.starts_with('/'))?;
        (line.ends_with(" do") || line.contains(" do |") || line.contains('{')).then(|| (method.to_string(), path))
    })
}

fn aspnet_route(root: &Path, file: &str, lines: &[&str], index: usize) -> Option<(String, String)> {
    // A minimal API: `app.MapGet("/x", …` on or above the line.
    let minimal = (0..=index).rev().take(120).find_map(|at| {
        let line = lines[at];
        let start = line.find(".Map")?;
        let (word, rest) = line[start + 4..].split_once('(')?;
        let method = method_of(word).filter(|_| ["Get", "Post", "Put", "Patch", "Delete"].contains(&word))?;
        // The pattern is the first argument, on the line or (`app.MapPost(\n    "/x",`) the next.
        let written = if rest.trim().is_empty() { lines.get(at + 1).map(|next| next.trim_start()).filter(|next| next.starts_with('"'))? } else { rest };
        Some((method.to_string(), first_literal(written)?))
    });
    if minimal.is_some() {
        return minimal.map(|(method, path)| (method, join_route("", &path)));
    }
    // A controller: `[HttpGet("x")]` above the action, `[Route("api/[controller]")]` above the class,
    // each read whole (`[HttpPost(\n    "x",\n    Name = "y")]`).
    let (at, method, path) = (0..=index).rev().take(120).find_map(|at| {
        let line = lines[at].trim();
        let inner = line.strip_prefix("[Http")?;
        let word: String = inner.chars().take_while(|c| c.is_alphabetic()).collect();
        let (text, _) = annotation(lines, at)?;
        let args = if inner[word.len()..].trim_start().starts_with('(') { annotation_arguments(&text) } else { "" };
        Some((at, method_of(&word)?, annotation_path(args, &["template"]).map(Option::unwrap_or_default)))
    })?;
    let path = path.ok()?;
    let class = (0..at).rev().find(|line| lines[*line].contains(" class "))?;
    let name = lines[class].split(" class ").nth(1)?.split(|c: char| !c.is_alphanumeric() && c != '_').next()?;
    let controller = name.trim_end_matches("Controller").to_string();
    let declared = annotations_above(lines, class, '[').into_iter().find_map(|(_, text)| {
        let args = text.strip_prefix("[Route")?.trim_start().strip_prefix('(').map(|_| annotation_arguments(&text))?;
        annotation_path(args, &["template"]).ok().flatten()
    });
    let prefix = match declared {
        Some(prefix) => prefix,
        // Declared on another part of a partial class, or on a base class (inherited).
        None => {
            let partial = lines[class].split_whitespace().any(|word| word == "partial");
            let base = route_files::cs_base_type(lines[class]);
            let namespace = route_files::cs_namespace(lines, class);
            route_files::aspnet_class_route(root, file, name, namespace.as_deref(), partial, base.as_deref()).ok()?.unwrap_or_default()
        }
    }
    .replace("[controller]", &controller);
    if prefix.is_empty() && path.is_empty() {
        // No route on the action or its class: conventional routing, the pattern the program maps
        // (`{controller=Home}/{action=Index}/{id?}`) filled with the controller's and the action's
        // names (`HomeController.SqlInjection` is `/Home/SqlInjection`).
        let action = action_name(lines, at)?;
        let pattern = conventional_pattern(root)?;
        let mut segments: Vec<String> = Vec::new();
        for segment in pattern.split('/').filter(|segment| !segment.is_empty()) {
            let inner = segment.trim_start_matches('{').trim_end_matches('}');
            if !segment.starts_with('{') {
                segments.push(segment.to_string());
            } else if inner.starts_with("controller") {
                segments.push(controller.clone());
            } else if inner.starts_with("action") {
                segments.push(action.clone());
            } else if inner.ends_with('?') || inner.contains('=') {
                // An optional or defaulted parameter (`{id?}`): left out.
                continue;
            } else {
                // A required parameter of its own (`{area}`): not one the action names.
                return None;
            }
        }
        return Some((method.to_string(), format!("/{}", segments.join("/"))));
    }
    let full = if path.starts_with('/') { path } else { join_route(&prefix, &path) };
    Some((method.to_string(), join_route("", &full)))
}

/// The name of the action below an attribute on line `at`: `[ActionName("x")]` above it, else
/// the method's own name (`public IActionResult SqlInjection(`).
fn action_name(lines: &[&str], at: usize) -> Option<String> {
    for line in lines.iter().skip(at).take(12) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("[ActionName(") {
            return first_literal(rest);
        }
        if trimmed.starts_with("public ") && trimmed.contains('(') {
            let before = trimmed.split('(').next()?;
            let name = before.split_whitespace().last()?;
            return (!name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_')).then(|| name.to_string());
        }
    }
    None
}

/// The conventional route pattern a program maps (`app.MapControllerRoute(name: "default",
/// pattern: "{controller=Home}/{action=Index}/{id?}")`, `routes.MapRoute(...)`), or the default
/// one of `MapDefaultControllerRoute()`.
fn conventional_pattern(root: &Path) -> Option<String> {
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    let mut read = 0;
    while let Some((directory, depth)) = pending.pop() {
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if depth < 4 && !name.starts_with('.') && !SKIPPED.contains(&name.as_str()) && !not_the_program(&name) {
                    pending.push((path, depth + 1));
                }
                continue;
            }
            if !name.ends_with(".cs") || read >= 400 {
                continue;
            }
            read += 1;
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            if text.contains("MapDefaultControllerRoute") {
                return Some("{controller=Home}/{action=Index}/{id?}".to_string());
            }
            for marker in ["MapControllerRoute(", "MapRoute("] {
                let Some(at) = text.find(marker) else { continue };
                let call: String = text[at..].chars().take(400).collect();
                let call = call.split(");").next().unwrap_or_default();
                // `pattern: "..."` / `template: "..."`, else the second literal (name, pattern).
                let named = ["pattern:", "template:", "url:"].iter().find_map(|key| call.split(key).nth(1).and_then(first_literal));
                let found = named.or_else(|| {
                    let literals: Vec<String> = call.split('"').skip(1).step_by(2).map(str::to_string).collect();
                    literals.get(1).cloned()
                });
                if let Some(pattern) = found.filter(|pattern| pattern.contains("{controller")) {
                    return Some(pattern);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_jaxrs_resource_method_is_routed_under_its_class_application_and_context() {
        let root = crate::util::temp_dir("spector-jaxrs").unwrap();
        let write = |path: &str, text: &str| {
            std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
            std::fs::write(root.join(path), text).unwrap();
        };
        write("src/main/java/org/example/RestApp.java", "@ApplicationPath(\"/rs\")\npublic class RestApp extends Application {}\n");
        write("src/main/webapp/WEB-INF/jboss-web.xml", "<jboss-web>\n  <context-root>/archive</context-root>\n</jboss-web>\n");
        let resource = "package org.example;\n\n@Path(\"/studies\")\n@RequestScoped\npublic class StudyResource {\n\n    @GET\n    @Path(\"/{study: [0-9.]+}/series\")\n    @Produces(\"application/json\")\n    public Response series(@PathParam(\"study\") String study, @QueryParam(\"q\") String q) {\n        return search(study, q);\n    }\n\n    @POST\n    public Response store(InputStream body) {\n        return save(body);\n    }\n}\n";
        write("src/main/java/org/example/StudyResource.java", resource);
        let file = "src/main/java/org/example/StudyResource.java";
        assert_eq!(route(&root, file, 11), Some(("GET".to_string(), "/archive/rs/studies/{study}/series".to_string())));
        assert_eq!(route(&root, file, 16), Some(("POST".to_string(), "/archive/rs/studies".to_string())), "a method without its own @Path");
        let _ = std::fs::remove_dir_all(&root);
    }

    fn write(root: &Path, file: &str, text: &str) {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn conventional_stacks_are_planned_without_a_model() {
        let root = crate::util::temp_dir("spector-conventions").unwrap();
        write(&root, "api/package.json", "{\"scripts\": {\"start\": \"node server.js\"}}");
        write(&root, "api/package-lock.json", "{}");
        write(&root, "api/routes/files.js", "module.exports = {}");
        let node = plan(&root, Language::JavaScript, &["api/routes/files.js".to_string()]).unwrap();
        // Its commands run from the repository's root: into the program's directory first.
        assert_eq!((node.workdir.as_str(), node.fetch[0].as_str(), node.start.as_str()), ("api", "cd api && npm ci", "npm start"));

        write(&root, "svc/requirements.txt", "fastapi\n");
        write(&root, "svc/app/main.py", "from fastapi import FastAPI\napi = FastAPI(title='x')\n");
        let fastapi = plan(&root, Language::Python, &["svc/app/main.py".to_string()]).unwrap();
        assert!(fastapi.start.contains("uvicorn app.main:api --host 0.0.0.0 --port 8080"), "{}", fastapi.start);

        let flask_root = crate::util::temp_dir("spector-conventions-flask").unwrap();
        write(&flask_root, "requirements.txt", "flask\n");
        write(&flask_root, "app.py", "from flask import Flask\napp = Flask(__name__)\n");
        assert!(plan(&flask_root, Language::Python, &["app.py".to_string()]).unwrap().start.contains("flask --app app:app run"));

        // A finding in an example does not make the example the program.
        let example_root = crate::util::temp_dir("spector-conventions-example").unwrap();
        write(&example_root, "requirements.txt", "fastapi\n");
        write(&example_root, "app.py", "from fastapi import FastAPI\napp = FastAPI()\n");
        write(&example_root, "examples/demo-server/requirements.txt", "flask\n");
        write(&example_root, "examples/demo-server/server.py", "from flask import Flask\napp = Flask(__name__)\n");
        let main = plan(&example_root, Language::Python, &["examples/demo-server/server.py".to_string()]).unwrap();
        assert_eq!((main.workdir.as_str(), main.start.contains("uvicorn app:app")), (".", true), "{}", main.start);
        let _ = std::fs::remove_dir_all(example_root);

        // A module with package-relative imports starts where its outermost package is importable,
        // with the requirements of each directory on the way.
        let package_root = crate::util::temp_dir("spector-conventions-package").unwrap();
        write(&package_root, "adapters/__init__.py", "");
        write(&package_root, "adapters/requirements.txt", "httpx\n");
        write(&package_root, "adapters/serving/__init__.py", "");
        write(&package_root, "adapters/serving/requirements.txt", "fastapi\n");
        write(&package_root, "adapters/serving/config.py", "X = 1\n");
        write(&package_root, "adapters/serving/gateway/__init__.py", "");
        write(&package_root, "adapters/serving/gateway/app.py", "from fastapi import FastAPI\nfrom ..config import X\n\ndef create_app():\n    app = FastAPI()\n    return app\n");
        let packaged = plan(&package_root, Language::Python, &["adapters/serving/gateway/app.py".to_string()]).unwrap();
        assert_eq!(packaged.workdir, ".");
        assert!(packaged.start.contains("uvicorn --factory adapters.serving.gateway.app:create_app"), "{}", packaged.start);
        assert!(packaged.fetch.contains(&".venv/bin/pip install -q -r adapters/requirements.txt".to_string()), "{:?}", packaged.fetch);
        assert!(packaged.fetch.contains(&".venv/bin/pip install -q -r adapters/serving/requirements.txt".to_string()), "{:?}", packaged.fetch);
        let _ = std::fs::remove_dir_all(package_root);

        // An app in a directory below the project's whose modules import each other by their bare
        // names starts in that directory (Damn-Vulnerable-RESTaurant: pyproject.toml at the root,
        // `app/main.py` with `from config import settings`).
        let flat = crate::util::temp_dir("spector-conventions-flat").unwrap();
        write(&flat, "pyproject.toml", "[tool.poetry]\nname = \"restaurant\"\n");
        write(&flat, "app/config.py", "settings = None\n");
        write(&flat, "app/main.py", "from config import settings\nfrom fastapi import FastAPI\napp = FastAPI()\n");
        let started = plan(&flat, Language::Python, &["app/main.py".to_string()]).unwrap();
        assert_eq!(started.workdir, "app", "{started:?}");
        // A plan that starts in `app/` is the root's program (its nearest manifest), so a learned
        // plan of it is reused for the findings of that program.
        assert_eq!(program_of(&flat, Language::Python, "app/spector-start").as_deref(), Some(""));
        assert!(started.start.contains("uvicorn main:app"), "{}", started.start);
        // A package imported by its package name starts at the project's directory.
        let packaged = crate::util::temp_dir("spector-conventions-packaged").unwrap();
        write(&packaged, "pyproject.toml", "[project]\nname = \"svc\"\n");
        write(&packaged, "app/config.py", "settings = None\n");
        write(&packaged, "app/main.py", "from app.config import settings\nfrom fastapi import FastAPI\napp = FastAPI()\n");
        let rooted = plan(&packaged, Language::Python, &["app/main.py".to_string()]).unwrap();
        assert!(rooted.start.contains("uvicorn app.main:app") && rooted.workdir == ".", "{rooted:?}");
        for directory in [flat, packaged] {
            let _ = std::fs::remove_dir_all(directory);
        }

        // The app that serves the findings: not a converter's or a script's, and the one naming
        // the findings' module first.
        let apps_root = crate::util::temp_dir("spector-conventions-apps").unwrap();
        write(&apps_root, "requirements.txt", "fastapi\n");
        write(&apps_root, "converter.py", "from fastapi import FastAPI\napp = FastAPI()\n");
        write(&apps_root, "scripts/export_openapi.py", "from fastapi import FastAPI\napp = FastAPI()\n");
        write(&apps_root, "admin/server.py", "from fastapi import FastAPI\nfrom admin import mobileclaw\napp = FastAPI()\napp.include_router(mobileclaw.router)\n");
        write(&apps_root, "admin/mobileclaw.py", "router = None\n");
        let served = plan(&apps_root, Language::Python, &["admin/mobileclaw.py".to_string()]).unwrap();
        assert!(served.start.contains("uvicorn admin.server:app"), "{}", served.start);
        let _ = std::fs::remove_dir_all(apps_root);

        // An application factory: the server calls it (no module-level app to name).
        let factory_root = crate::util::temp_dir("spector-conventions-factory").unwrap();
        write(&factory_root, "requirements.txt", "fastapi\n");
        write(&factory_root, "gateway/app.py", "from fastapi import FastAPI\n\ndef create_app(\n    settings=None,\n) -> FastAPI:\n    app = FastAPI(title='g')\n    return app\n");
        let factory = plan(&factory_root, Language::Python, &["gateway/app.py".to_string()]).unwrap();
        assert!(factory.start.contains("uvicorn --factory gateway.app:create_app"), "{}", factory.start);
        assert!(factory.by_convention);
        // A factory that needs an argument is not called by convention.
        write(&factory_root, "gateway/app.py", "from fastapi import FastAPI\n\ndef create_app(settings):\n    app = FastAPI()\n    return app\n");
        assert!(plan(&factory_root, Language::Python, &["gateway/app.py".to_string()]).is_none_or(|plan| !plan.start.contains("create_app")));

        let java_root = crate::util::temp_dir("spector-conventions-java").unwrap();
        write(&java_root, "pom.xml", "<project/>");
        let maven = plan(&java_root, Language::Java, &["src/main/java/A.java".to_string()]).unwrap();
        assert_eq!(maven.stack, "java-maven");
        assert!(maven.start.starts_with("java -jar $(ls target/*.jar"));

        let cs_root = crate::util::temp_dir("spector-conventions-cs").unwrap();
        write(&cs_root, "Web.csproj", "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>");
        write(&cs_root, "Web.Tests.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>");
        let dotnet = plan(&cs_root, Language::CSharp, &["Program.cs".to_string()]).unwrap();
        assert_eq!(dotnet.start, "dotnet bin/spector-publish/Web.dll");

        // A sample plugin is not the program, whatever the case of its directory (SharpPress), and
        // a test or library project starts nothing (Ocelot.AcceptanceTests, a class library).
        let sharp = crate::util::temp_dir("spector-conventions-cs-samples").unwrap();
        write(&sharp, "Samples/SamplePlugin/SamplePlugin.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>");
        write(&sharp, "Samples/SamplePlugin/Plugin.cs", "class P {}");
        write(&sharp, "Server/SharpPress.csproj", "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>");
        write(&sharp, "Server/Api.cs", "class A {}");
        let server = plan(&sharp, Language::CSharp, &["Samples/SamplePlugin/Plugin.cs".to_string(), "Server/Api.cs".to_string()]).unwrap();
        assert_eq!((server.workdir.as_str(), server.start.as_str()), ("Server", "dotnet bin/spector-publish/SharpPress.dll"));
        let tests = crate::util::temp_dir("spector-conventions-cs-tests").unwrap();
        write(&tests, "Ocelot.AcceptanceTests/Ocelot.AcceptanceTests.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><OutputType>Exe</OutputType></PropertyGroup></Project>");
        write(&tests, "Ocelot.AcceptanceTests/Steps.cs", "class S {}");
        assert!(plan(&tests, Language::CSharp, &["Ocelot.AcceptanceTests/Steps.cs".to_string()]).is_none());
        let library = crate::util::temp_dir("spector-conventions-cs-lib").unwrap();
        write(&library, "Lib.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>");
        assert!(plan(&library, Language::CSharp, &["Lib.cs".to_string()]).is_none(), "a library starts nothing");
        write(&library, "Tool.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><OutputType>exe</OutputType></PropertyGroup></Project>");
        assert!(plan(&library, Language::CSharp, &["Lib.cs".to_string()]).unwrap().start.ends_with("Tool.dll"));
        for directory in [sharp, tests, library] {
            let _ = std::fs::remove_dir_all(directory);
        }

        // The project's wrapper pins its build tool (Spring Boot 4 refuses the stack's Gradle).
        let wrapped = crate::util::temp_dir("spector-conventions-gradlew").unwrap();
        write(&wrapped, "build.gradle", "plugins { id 'org.springframework.boot' version '4.1.1' }\n");
        write(&wrapped, "gradlew", "#!/bin/sh\n");
        let gradle = plan(&wrapped, Language::Java, &["src/main/java/App.java".to_string()]).unwrap();
        assert_eq!(gradle.fetch[0], "sh ./gradlew --no-daemon -q -x test assemble");
        let multi = crate::util::temp_dir("spector-conventions-gradlew-multi").unwrap();
        write(&multi, "settings.gradle", "include 'api'\n");
        write(&multi, "gradlew", "#!/bin/sh\n");
        write(&multi, "api/build.gradle", "plugins { id 'java' }\n");
        let api = plan(&multi, Language::Java, &["api/src/main/java/App.java".to_string()]).unwrap();
        assert_eq!((api.workdir.as_str(), api.build[0].as_str()), ("api", "cd api && sh ../gradlew --no-daemon --offline -q -x test assemble"));
        let plain = crate::util::temp_dir("spector-conventions-gradle").unwrap();
        write(&plain, "build.gradle", "plugins { id 'java' }\n");
        assert!(plan(&plain, Language::Java, &["src/main/java/App.java".to_string()]).unwrap().fetch[0].starts_with("gradle "));
        for directory in [wrapped, multi, plain] {
            let _ = std::fs::remove_dir_all(directory);
        }

        // A repository of several apps (pygoat: Django at the root, a Flask app per lab): each
        // finding belongs to the app whose manifest is nearest above it.
        let labs = crate::util::temp_dir("spector-conventions-labs").unwrap();
        write(&labs, "manage.py", "execute_from_command_line()\n");
        write(&labs, "requirements.txt", "Django\n");
        write(&labs, "introduction/views.py", "def a(request): pass\n");
        write(&labs, "dockerized_labs/yaml_lab/requirements.txt", "flask\n");
        write(&labs, "dockerized_labs/yaml_lab/app.py", "from flask import Flask\napp = Flask(__name__)\n");
        assert_eq!(program_of(&labs, Language::Python, "introduction/views.py").as_deref(), Some(""));
        assert_eq!(program_of(&labs, Language::Python, "dockerized_labs/yaml_lab/app.py").as_deref(), Some("dockerized_labs/yaml_lab"));
        let lab = plan(&labs, Language::Python, &["dockerized_labs/yaml_lab/app.py".to_string()]).unwrap();
        assert!(lab.workdir == "dockerized_labs/yaml_lab" && lab.start.contains("flask --app app"), "{lab:?}");
        assert_eq!(program_of(&labs, Language::Rust, "src/main.rs"), None);
        let _ = std::fs::remove_dir_all(labs);

        // The version a project asks for pins its stack; a lower bound the default meets does not.
        let stack_of = |files: &[(&str, &str)], language: Language, file: &str| {
            let dir = crate::util::temp_dir("spector-conventions-pin").unwrap();
            for (name, text) in files {
                write(&dir, name, text);
            }
            let stack = plan(&dir, language, &[file.to_string()]).map(|plan| plan.stack);
            let _ = std::fs::remove_dir_all(dir);
            stack.unwrap_or_default()
        };
        let rails = [("Gemfile", "source 'https://rubygems.org'\nruby \"3.4.1\"\ngem 'rails'\n"), ("config/application.rb", "module App; end\n")];
        assert_eq!(stack_of(&rails, Language::Ruby, "app/controllers/a.rb"), "ruby-3.4");
        let pinned_py = [("requirements.txt", "flask\n"), (".python-version", "3.10.13\n"), ("app.py", "from flask import Flask\napp = Flask(__name__)\n")];
        assert_eq!(stack_of(&pinned_py, Language::Python, "app.py"), "python-3.10");
        let lower_py = [("pyproject.toml", "[project]\nrequires-python = \">=3.8\"\n"), ("app.py", "from flask import Flask\napp = Flask(__name__)\n")];
        assert_eq!(stack_of(&lower_py, Language::Python, "app.py"), "python", "the default meets >=3.8");
        assert_eq!(stack_of(&[("package.json", "{\"scripts\": {\"start\": \"node s.js\"}}"), (".nvmrc", "v20.11.0\n")], Language::JavaScript, "s.js"), "node-20");
        assert_eq!(stack_of(&[("package.json", "{\"engines\": {\"node\": \"^18.0.0\"}, \"scripts\": {\"start\": \"node s.js\"}}")], Language::JavaScript, "s.js"), "node-18");
        assert_eq!(stack_of(&[("Web.csproj", "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>")], Language::CSharp, "Program.cs"), "dotnet-8.0");
        assert_eq!(stack_of(&[("pom.xml", "<project><properties><java.version>17</java.version></properties></project>")], Language::Java, "src/A.java"), "java-maven", "21 builds a release 17");
        assert_eq!(stack_of(&[("pom.xml", "<project><properties><java.version>25</java.version></properties></project>")], Language::Java, "src/A.java"), "java-maven-25");

        // ASP.NET's conventional routing: an action without a route of its own or of its class is
        // the program's pattern filled with the controller's and the action's names (AspGoat).
        let mvc = crate::util::temp_dir("spector-conventions-mvc").unwrap();
        write(&mvc, "Program.cs", "var app = builder.Build();\napp.MapControllerRoute(\n    name: \"default\",\n    pattern: \"{controller=Account}/{action=Login}/{id?}\");\napp.Run();\n");
        write(&mvc, "Controllers/HomeController.cs", "public class HomeController : Controller\n{\n    [HttpGet]\n    public IActionResult SqlInjection(string id)\n    {\n        var cmd = new SqlCommand(\"SELECT \" + id);\n        return View();\n    }\n\n    [HttpPost]\n    [ActionName(\"Ping\")]\n    public IActionResult RunPing(string domain)\n    {\n        return View();\n    }\n}\n");
        assert_eq!(route(&mvc, "Controllers/HomeController.cs", 6), Some(("GET".to_string(), "/Home/SqlInjection".to_string())));
        assert_eq!(route(&mvc, "Controllers/HomeController.cs", 13), Some(("POST".to_string(), "/Home/Ping".to_string())));
        let _ = std::fs::remove_dir_all(mvc);

        let rb_root = crate::util::temp_dir("spector-conventions-rb").unwrap();
        write(&rb_root, "Gemfile", "gem 'sinatra'\n");
        write(&rb_root, "app.rb", "require 'sinatra'\n");
        assert_eq!(plan(&rb_root, Language::Ruby, &["app.rb".to_string()]).unwrap().start, "bundle exec ruby app.rb -o 0.0.0.0 -p 8080");

        let routes_root = crate::util::temp_dir("spector-conventions-routes").unwrap();
        write(&routes_root, "views.py", "from fastapi import APIRouter\nrouter = APIRouter(prefix=\"/api\")\n\n@router.post(\"/files/{name}\")\ndef read(name: str):\n    return open(name).read()\n");
        assert_eq!(route(&routes_root, "views.py", 6), Some(("POST".to_string(), "/api/files/{name}".to_string())));
        write(&routes_root, "flask_app.py", "@app.route('/ping', methods=['POST'])\ndef ping():\n    host = request.form['host']\n    os.system('ping ' + host)\n");
        assert_eq!(route(&routes_root, "flask_app.py", 4), Some(("POST".to_string(), "/ping".to_string())));
        write(&routes_root, "server.js", "app.get('/files', (req, res) => {\n  res.send(fs.readFileSync(req.query.name));\n});\n");
        assert_eq!(route(&routes_root, "server.js", 2), Some(("GET".to_string(), "/files".to_string())));
        write(&routes_root, "src/main/resources/application.properties", "server.servlet.context-path=/app\n");
        write(&routes_root, "Files.java", "@RestController\n@RequestMapping(\"/api/file\")\npublic class Files {\n  @GetMapping(\"/download\")\n  public String get(@RequestParam String name) {\n    return read(name);\n  }\n}\n");
        assert_eq!(route(&routes_root, "Files.java", 6), Some(("GET".to_string(), "/app/api/file/download".to_string())));
        write(&routes_root, "app.rb", "get '/files' do\n  File.read(params[:name])\nend\n");
        assert_eq!(route(&routes_root, "app.rb", 2), Some(("GET".to_string(), "/files".to_string())));
        write(&routes_root, "DocsController.cs", "[Route(\"api/[controller]\")]\npublic class DocsController : ControllerBase\n{\n    [HttpGet(\"read\")]\n    public IActionResult Read([FromQuery] string path)\n    {\n        return Ok(System.IO.File.ReadAllText(path));\n    }\n}\n");
        assert_eq!(route(&routes_root, "DocsController.cs", 7), Some(("GET".to_string(), "/api/Docs/read".to_string())));
        write(&routes_root, "Program.cs", "app.MapPost(\"/ping\", (string host) =>\n{\n    Process.Start(\"sh\", host);\n});\n");
        assert_eq!(route(&routes_root, "Program.cs", 3), Some(("POST".to_string(), "/ping".to_string())));
        for directory in [root, flask_root, factory_root, java_root, cs_root, rb_root, routes_root] {
            let _ = std::fs::remove_dir_all(directory);
        }
    }

    #[test]
    fn annotations_spread_over_lines_are_read_whole() {
        let lines: Vec<&str> = "@router.get(\n    \"/x\",  # the path\n    response_model=X,\n)\nasync def x():".lines().collect();
        assert_eq!(annotation(&lines, 0), Some(("@router.get(\n    \"/x\",\n    response_model=X,\n)".to_string(), 3)));
        assert_eq!(annotations_above(&lines, 4, '@').len(), 1);
        assert_eq!(annotation(&["@login_required"], 0), Some(("@login_required".to_string(), 0)));
        // Unclosed within the bound: none.
        let open = ["@app.route("; 40];
        assert_eq!(annotation(&open, 0), None);
        assert_eq!(annotation_arguments("[HttpGet(\"x\"), Authorize(Roles = \"a\")]"), "\"x\"");
        assert_eq!(annotation_path("\"/x\", response_model=X", &["path"]), Ok(Some("/x".to_string())));
        assert_eq!(annotation_path("consumes = ALL_VALUE, value = \"/upload\"", &["value", "path"]), Ok(Some("/upload".to_string())));
        assert_eq!(annotation_path("path = {\"/a\", \"/b\"}", &["value", "path"]), Ok(Some("/a".to_string())));
        assert_eq!(annotation_path("produces = \"application/json\"", &["value", "path"]), Ok(None), "not the path");
        assert_eq!(annotation_path("", &["value"]), Ok(None));
        assert_eq!(annotation_path("Routes.FILES", &["value"]), Err(()), "a constant: not certain");
        assert_eq!(annotation_path("BASE + \"/x\"", &["value"]), Err(()));
        assert_eq!(annotation_path("f\"/x/{y}\"", &["path"]), Err(()));
    }

    #[test]
    fn multi_line_decorators_and_annotations_give_their_routes() {
        let root = crate::util::temp_dir("spector-conventions-multiline").unwrap();
        // A black-formatted FastAPI decorator.
        write(
            &root,
            "admin.py",
            "from fastapi import APIRouter\nrouter = APIRouter(prefix=\"/api\")\n\n\n@router.get(\n    \"/admin/stats/disk\",\n    response_model=DiskStats,\n)\nasync def disk(path: str):\n    return os.statvfs(path)\n",
        );
        assert_eq!(route(&root, "admin.py", 10), Some(("GET".to_string(), "/api/admin/stats/disk".to_string())));
        // A multi-line route decorator above another decorator, its method on a later line.
        write(&root, "flask_app.py", "@app.route(\n    \"/ping\",\n    methods=[\"POST\"],\n)\n@login_required\n\ndef ping():\n    os.system(request.form['host'])\n");
        assert_eq!(route(&root, "flask_app.py", 8), Some(("POST".to_string(), "/ping".to_string())));
        // A path that is no literal: not certain.
        write(&root, "consts.py", "@router.get(\n    settings.DISK_PATH,\n)\ndef disk(path: str):\n    return os.statvfs(path)\n");
        assert_eq!(route(&root, "consts.py", 5), None);

        // Spring: the method's mapping over several lines (WebGoat's profile upload), and a class
        // mapping whose first argument is not its path.
        write(
            &root,
            "Upload.java",
            "@RestController\n@RequestMapping(\n    produces = \"application/json\",\n    value = \"/lesson\")\npublic class Upload {\n  @PostMapping(\n      value = \"/PathTraversal/profile-upload\",\n      consumes = ALL_VALUE,\n      produces = APPLICATION_JSON_VALUE)\n  @ResponseBody\n  public AttackResult upload(@RequestParam(\"fullName\") String fullName) {\n    return write(fullName);\n  }\n\n  @GetMapping(path = {\"/files\", \"/documents\"})\n  public String files(@RequestParam String name) {\n    return read(name);\n  }\n\n  @GetMapping(Paths.REPORT)\n  public String report(@RequestParam String name) {\n    return read(name);\n  }\n}\n",
        );
        assert_eq!(route(&root, "Upload.java", 12), Some(("POST".to_string(), "/lesson/PathTraversal/profile-upload".to_string())));
        assert_eq!(route(&root, "Upload.java", 17), Some(("GET".to_string(), "/lesson/files".to_string())));
        assert_eq!(route(&root, "Upload.java", 22), None, "a constant path is not certain");

        // C#: an action's attribute and the controller's route over several lines; a minimal
        // API whose pattern is on the next line.
        write(
            &root,
            "DocsController.cs",
            "[ApiController]\n[Route(\n    \"api/[controller]\")]\npublic class DocsController : ControllerBase\n{\n    [HttpPost(\n        \"run\",\n        Name = \"Run\")]\n    public IActionResult Run(string cmd)\n    {\n        Process.Start(cmd);\n        return Ok();\n    }\n}\n",
        );
        assert_eq!(route(&root, "DocsController.cs", 11), Some(("POST".to_string(), "/api/Docs/run".to_string())));
        write(&root, "Program.cs", "app.MapPost(\n    \"/ping\",\n    (string host) =>\n{\n    Process.Start(\"sh\", host);\n});\n");
        assert_eq!(route(&root, "Program.cs", 5), Some(("POST".to_string(), "/ping".to_string())));
        let _ = std::fs::remove_dir_all(root);
    }
}

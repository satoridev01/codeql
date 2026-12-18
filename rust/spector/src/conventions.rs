//! Build plans by convention, for the stacks whose programs are built and started the usual way:
//! a Node program by its package scripts, a Python one by its app object (Django, FastAPI,
//! Flask), a Maven or Gradle one by its jar, a Ruby one by Rails or Rack, a .NET one by its web
//! project. They need no model, which a run without one (a Satori playbook without an AI
//! provider) relies on; the model plans only where no convention fits, or replans one that
//! did not build or start, with what it printed.

use std::path::{Path, PathBuf};

use crate::build_agent::BuildPlan;
use crate::language::Language;

/// Directories never searched for a program's files.
const SKIPPED: &[&str] = &["node_modules", ".venv", "venv", "vendor", "target", "build", "dist", "bin", "obj", "test", "tests", ".git"];

/// The plan by convention for the program that holds `files` (the findings' files), in the
/// language the scan analyzed; `None` when no convention fits.
pub fn plan(root: &Path, language: Language, files: &[String]) -> Option<BuildPlan> {
    let manifests: &[&str] = match language {
        Language::JavaScript => &["package.json"],
        Language::Python => &["requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "manage.py"],
        Language::Java => &["pom.xml", "build.gradle", "build.gradle.kts"],
        Language::Ruby => &["Gemfile"],
        Language::CSharp => &[".csproj"],
        _ => return None,
    };
    let directory = program_directory(root, manifests, files);
    let base = root.join(&directory);
    let mut plan = match language {
        Language::JavaScript => node(&base)?,
        Language::Python => python(&base)?,
        Language::Java => java(&base)?,
        Language::Ruby => ruby(&base)?,
        Language::CSharp => dotnet(&base)?,
        _ => return None,
    };
    plan.workdir = if directory.is_empty() { ".".to_string() } else { directory };
    Some(plan)
}

/// The directory of the program: the nearest one above the findings' first file that holds one
/// of the stack's manifests, else the repository root.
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
fn python_files(base: &Path) -> Vec<(PathBuf, String)> {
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

/// The module and variable of the first `name = <constructor>(` in the files: `pkg.app:app`.
fn app_object(base: &Path, files: &[(PathBuf, String)], constructor: &str) -> Option<String> {
    files.iter().find_map(|(path, text)| {
        let line = text.lines().find(|line| {
            let line = line.trim_start();
            !line.starts_with('#') && line.contains(&format!("= {constructor}(")) && !line.starts_with("def ")
        })?;
        let variable = line.split('=').next()?.trim();
        if variable.is_empty() || !variable.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return None;
        }
        let relative = path.strip_prefix(base).ok()?.with_extension("");
        let module = relative.to_string_lossy().replace(['/', '\\'], ".");
        Some(format!("{}:{variable}", module.trim_end_matches(".__init__")))
    })
}

fn python(base: &Path) -> Option<BuildPlan> {
    let mut fetch = vec!["python3 -m venv .venv"];
    if base.join("requirements.txt").is_file() {
        fetch.push(".venv/bin/pip install -q -r requirements.txt");
    } else if base.join("pyproject.toml").is_file() || base.join("setup.py").is_file() {
        fetch.push(".venv/bin/pip install -q .");
    } else if base.join("Pipfile").is_file() {
        fetch.push(".venv/bin/pip install -q pipenv && .venv/bin/pipenv requirements > .spector-requirements.txt && .venv/bin/pip install -q -r .spector-requirements.txt");
    }
    let env = [("PORT", "8080"), ("HOST", "0.0.0.0"), ("DEBUG", "1"), ("DJANGO_DEBUG", "1"), ("PYTHONUNBUFFERED", "1")];
    if base.join("manage.py").is_file() {
        return Some(plan_of(
            "python",
            &fetch,
            &[".venv/bin/python manage.py migrate --noinput"],
            ".venv/bin/python manage.py runserver 0.0.0.0:8080 --noreload",
            &env,
        ));
    }
    let files = python_files(base);
    if let Some(app) = app_object(base, &files, "FastAPI") {
        fetch.push(".venv/bin/pip install -q uvicorn");
        return Some(plan_of("python", &fetch, &[], &format!(".venv/bin/python -m uvicorn {app} --host 0.0.0.0 --port 8080"), &env));
    }
    if let Some(app) = app_object(base, &files, "Flask") {
        return Some(plan_of("python", &fetch, &[], &format!(".venv/bin/python -m flask --app {app} run --host 0.0.0.0 --port 8080"), &env));
    }
    let script = ["app.py", "main.py", "server.py", "run.py"].iter().find(|name| {
        std::fs::read_to_string(base.join(name)).is_ok_and(|text| text.contains("__main__"))
    })?;
    Some(plan_of("python", &fetch, &[], &format!(".venv/bin/python {script}"), &env))
}

fn java(base: &Path) -> Option<BuildPlan> {
    let env = [("SERVER_PORT", "8080"), ("PORT", "8080")];
    if base.join("pom.xml").is_file() {
        // Every plugin and dependency downloaded, nothing compiled, then the jar built offline.
        return Some(plan_of(
            "java-maven",
            &["mvn -B -q dependency:go-offline", "mvn -B -q -Dmaven.test.skip=true -Dmaven.main.skip=true -Dspring-boot.repackage.skip=true package"],
            &["mvn -B -o -q -Dmaven.test.skip=true package"],
            "java -jar $(ls target/*.jar | grep -v -e '-sources' -e '-javadoc' -e '\\.original$' | head -n 1)",
            &env,
        ));
    }
    if base.join("build.gradle").is_file() || base.join("build.gradle.kts").is_file() {
        return Some(plan_of(
            "java-gradle",
            &["gradle --no-daemon -q -x test assemble"],
            &["gradle --no-daemon --offline -q -x test assemble"],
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
    // The web project: the one that uses the web SDK, else the only one.
    let projects: Vec<PathBuf> = std::fs::read_dir(base).into_iter().flatten().flatten().map(|entry| entry.path()).filter(|path| path.extension().is_some_and(|extension| extension == "csproj")).collect();
    let project = projects
        .iter()
        .find(|path| std::fs::read_to_string(path).is_ok_and(|text| text.contains("Microsoft.NET.Sdk.Web")))
        .or_else(|| (projects.len() == 1).then(|| &projects[0]))?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!((node.workdir.as_str(), node.fetch[0].as_str(), node.start.as_str()), ("api", "npm ci", "npm start"));

        write(&root, "svc/requirements.txt", "fastapi\n");
        write(&root, "svc/app/main.py", "from fastapi import FastAPI\napi = FastAPI(title='x')\n");
        let fastapi = plan(&root, Language::Python, &["svc/app/main.py".to_string()]).unwrap();
        assert!(fastapi.start.contains("uvicorn app.main:api --host 0.0.0.0 --port 8080"), "{}", fastapi.start);

        let flask_root = crate::util::temp_dir("spector-conventions-flask").unwrap();
        write(&flask_root, "requirements.txt", "flask\n");
        write(&flask_root, "app.py", "from flask import Flask\napp = Flask(__name__)\n");
        assert!(plan(&flask_root, Language::Python, &["app.py".to_string()]).unwrap().start.contains("flask --app app:app run"));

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

        let rb_root = crate::util::temp_dir("spector-conventions-rb").unwrap();
        write(&rb_root, "Gemfile", "gem 'sinatra'\n");
        write(&rb_root, "app.rb", "require 'sinatra'\n");
        assert_eq!(plan(&rb_root, Language::Ruby, &["app.rb".to_string()]).unwrap().start, "bundle exec ruby app.rb -o 0.0.0.0 -p 8080");

        for directory in [root, flask_root, java_root, cs_root, rb_root] {
            let _ = std::fs::remove_dir_all(directory);
        }
    }
}

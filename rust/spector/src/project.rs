//! Reads a Cargo project well enough to build and start it: which package a file belongs
//! to, which binary to run, where the workspace root is, and a digest of the dependency set
//! for caching the compiled dependencies.

use std::path::{Path, PathBuf};

use crate::util;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bin {
    pub name: String,
    /// The binary's main file, relative to the repository root.
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct Package {
    pub name: String,
    /// Directory of the manifest, relative to the repository root ("" for the root).
    pub dir: String,
    pub bins: Vec<Bin>,
    pub default_run: Option<String>,
    /// Names of the dependencies the manifest lists.
    pub dependencies: Vec<String>,
}

/// How to build and start the program a finding lives in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub package: String,
    pub bin: String,
    /// Where `cargo build` runs and the program starts, relative to the repository root.
    pub package_dir: String,
    /// The workspace root, relative to the repository root.
    pub workspace_dir: String,
    /// Digest of the lockfile (or of the manifests when there is none).
    pub dependency_digest: String,
    pub has_lockfile: bool,
    /// For a program no deterministic recipe builds, the build agent's plan.
    pub plan: Option<crate::build_agent::BuildPlan>,
}

#[derive(Debug, Clone, Default)]
pub struct Workspace {
    pub packages: Vec<Package>,
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn manifest(root: &Path, dir: &str) -> Option<toml::Value> {
    let text = std::fs::read_to_string(root.join(dir).join("Cargo.toml")).ok()?;
    text.parse::<toml::Value>().ok()
}

impl Workspace {
    /// Finds every package under `root` (a few levels deep, build output and VCS excluded).
    pub fn load(root: &Path) -> Workspace {
        let mut dirs = Vec::new();
        find_manifests(root, "", 0, &mut dirs);
        dirs.sort();
        let packages = dirs.iter().filter_map(|dir| read_package(root, dir)).collect();
        Workspace { packages }
    }

    /// The package whose directory is the longest prefix of `file`.
    pub fn package_of(&self, file: &str) -> Option<&Package> {
        self.packages
            .iter()
            .filter(|package| package.dir.is_empty() || file.starts_with(&format!("{}/", package.dir)))
            .max_by_key(|package| package.dir.len())
    }

    /// Chooses the binary that runs the code in `file`: the file's own package when it has
    /// one, otherwise a package that depends on it, otherwise nothing (a library).
    pub fn launch_for(&self, root: &Path, file: &str) -> Result<Launch, String> {
        let owner = self
            .package_of(file)
            .ok_or_else(|| format!("no Cargo package contains `{file}`"))?;
        let runner = if owner.bins.is_empty() {
            // A fuzzing harness is never the program; a dependent that serves comes first.
            let mut dependents: Vec<&Package> = self
                .packages
                .iter()
                .filter(|package| !package.bins.is_empty() && package.dependencies.contains(&owner.name) && !is_fuzzing(package))
                .collect();
            dependents.sort_by_key(|package| (!serves(root, package), package.dir.len()));
            *dependents.first().ok_or_else(|| {
                format!(
                    "`{}` is a library and no binary in the repository depends on it, so there is no program to start",
                    owner.name
                )
            })?
        } else {
            owner
        };
        let bin = choose_bin(root, runner).ok_or_else(|| format!("`{}` declares no binary", runner.name))?;
        let workspace_dir = workspace_dir_of(root, &runner.dir);
        let lock = root.join(&workspace_dir).join("Cargo.lock");
        let (dependency_digest, has_lockfile) = match std::fs::read(&lock) {
            Ok(bytes) => (util::sha256_hex(&bytes), true),
            Err(_) => {
                let mut manifests = String::new();
                for package in &self.packages {
                    if let Ok(text) = std::fs::read_to_string(root.join(&package.dir).join("Cargo.toml")) {
                        manifests.push_str(&text);
                        manifests.push('\0');
                    }
                }
                (util::sha256_hex(manifests.as_bytes()), false)
            }
        };
        Ok(Launch {
            package: runner.name.clone(),
            bin: bin.name,
            package_dir: runner.dir.clone(),
            workspace_dir,
            dependency_digest,
            has_lockfile,
            plan: None,
        })
    }
}

/// The program a Go finding runs in: the module that holds the file (the nearest `go.mod`
/// above it) and the main package of that module most likely to be its server. `bin` is the
/// package's path relative to the module (`./cmd/server`, `.`), `package` the module's path.
pub fn go_launch_for(root: &Path, file: &str) -> Result<Launch, String> {
    let mut directory = Path::new(file).parent().map(Path::to_path_buf).unwrap_or_default();
    let module_dir = loop {
        if root.join(&directory).join("go.mod").is_file() {
            break directory.to_string_lossy().replace('\\', "/");
        }
        if !directory.pop() {
            return Err(format!("no Go module (go.mod) contains `{file}`"));
        }
    };
    let module_root = root.join(&module_dir);
    let module_text = std::fs::read_to_string(module_root.join("go.mod")).unwrap_or_default();
    let module_path = module_text
        .lines()
        .find_map(|line| line.trim().strip_prefix("module ").map(|path| path.trim().trim_matches('"').to_string()))
        .unwrap_or_else(|| module_dir.clone());
    let mains = go_main_packages(&module_root);
    if mains.is_empty() {
        return Err(format!("the Go module `{module_path}` has no main package, so there is no program to start"));
    }
    // The finding's own package, the one the repository's container recipe builds, then the
    // conventional names of a server; tools, generators and examples last.
    let own = Path::new(file).parent().and_then(|parent| parent.strip_prefix(&module_dir).ok()).map(|path| path.to_string_lossy().replace('\\', "/"));
    let recipe = [module_root.join("Dockerfile"), root.join("Dockerfile")]
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .collect::<Vec<_>>()
        .join("\n");
    let repository = root.file_name().map(|name| name.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let module_base = module_path.rsplit('/').next().unwrap_or_default().to_ascii_lowercase();
    // A main package under an example, sample, demo, test or benchmark directory demonstrates
    // the module; it is not the program the repository deploys.
    let demonstrates = |dir: &String| {
        dir.split('/').any(|part| {
            ["example", "examples", "_examples", "sample", "samples", "demo", "demos", "test", "tests", "testdata", "bench", "benchmarks"]
                .contains(&part.to_ascii_lowercase().as_str())
        })
    };
    // The main packages that import the finding's own package: the programs that run its code
    // (go-test-bench's `cmd/std` imports `pkg/servestd`, `cmd/chi` does not).
    // Of several, the most specific: the one importing fewest of its sibling packages (a client
    // that exercises every server, go-test-bench's `cmd/exercise`, imports them all).
    let imported = own.as_deref().filter(|own| !own.is_empty()).map(|own| format!("\"{module_path}/{own}\""));
    let siblings = own.as_deref().and_then(|own| own.rsplit_once('/')).map(|(parent, _)| format!("\"{module_path}/{parent}/"));
    let program_text = |dir: &str| -> String {
        std::fs::read_dir(module_root.join(dir))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.ends_with(".go") && !name.ends_with("_test.go")
            })
            .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let importers: Vec<(String, usize)> = mains
        .iter()
        .filter_map(|dir| {
            let imported = imported.as_ref()?;
            let text = program_text(dir);
            text.contains(imported.as_str()).then(|| (dir.clone(), siblings.as_ref().map_or(0, |siblings| text.matches(siblings.as_str()).count())))
        })
        .collect();
    let specificity = |dir: &String| importers.iter().find(|(known, _)| known == dir).map_or(0, |(_, count)| *count);
    let rank = |dir: &String| -> (u8, usize, usize) {
        let name = dir.rsplit('/').next().unwrap_or(dir).to_ascii_lowercase();
        let built = !dir.is_empty() && (recipe.contains(&format!("./{dir}")) || recipe.contains(&format!(" {dir} ")));
        let score = if demonstrates(dir) {
            10
        } else if own.as_deref() == Some(dir.as_str()) {
            0
        } else if importers.iter().any(|(known, _)| known == dir) {
            1
        } else if built {
            2
        } else if dir == &format!("cmd/{repository}") || dir == &format!("cmd/{module_base}") {
            3
        } else if ["server", "api", "web", "app", "backend", "http", "service"].iter().any(|word| dir == &format!("cmd/{word}")) {
            4
        } else if dir.is_empty() || dir == "cmd" {
            5
        } else if ["migrate", "seed", "setup", "gen", "tool", "tools", "cli", "ctl", "client", "worker", "cron", "bench", "loadtest", "example", "examples", "mcp", "openapi"]
            .iter()
            .any(|word| name == *word || name.starts_with("create-"))
        {
            9
        } else {
            6
        };
        (score, specificity(dir), dir.matches('/').count())
    };
    let chosen = mains.iter().min_by_key(|dir| rank(dir)).cloned().unwrap_or_default();
    if demonstrates(&chosen) {
        return Err(format!(
            "the Go module `{module_path}` starts only examples (`{chosen}`): it is a library or a framework, with no program of its own to attack"
        ));
    }
    let bin = if chosen.is_empty() { ".".to_string() } else { format!("./{chosen}") };
    let lock = std::fs::read(module_root.join("go.sum"));
    let (dependency_digest, has_lockfile) = match lock {
        Ok(bytes) => (util::sha256_hex(&bytes), true),
        Err(_) => (util::sha256_hex(module_text.as_bytes()), false),
    };
    Ok(Launch { package: module_path, bin, package_dir: module_dir.clone(), workspace_dir: module_dir, dependency_digest, has_lockfile, plan: None })
}

/// The directories (relative to the module, `""` for its root) of a Go module's main packages:
/// non-test files declaring `package main` with a `func main(`, outside nested modules, vendored
/// code and test data.
fn go_main_packages(module_root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec![module_root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let mut is_main = false;
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                let nested_module = path.join("go.mod").is_file();
                if !name.starts_with('.') && !["vendor", "testdata", "node_modules", "_examples"].contains(&name.as_str()) && !nested_module {
                    pending.push(path);
                }
            } else if name.ends_with(".go") && !name.ends_with("_test.go") && !is_main {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    let declares_main = text.lines().any(|line| line.trim() == "package main");
                    is_main = declares_main && text.contains("func main(");
                }
            }
        }
        if is_main {
            let relative = directory.strip_prefix(module_root).map(|path| path.to_string_lossy().replace('\\', "/")).unwrap_or_default();
            found.push(relative);
        }
    }
    found.sort();
    found
}

fn find_manifests(root: &Path, dir: &str, depth: usize, found: &mut Vec<String>) {
    let absolute = root.join(dir);
    if absolute.join("Cargo.toml").is_file() {
        found.push(dir.to_string());
    }
    if depth >= 5 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&absolute) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
        if !is_dir || name.starts_with('.') || util::is_skipped_dir(&name) || name == "vendor" {
            continue;
        }
        find_manifests(root, &join(dir, &name), depth + 1, found);
    }
}

fn read_package(root: &Path, dir: &str) -> Option<Package> {
    let manifest = manifest(root, dir)?;
    let package = manifest.get("package")?;
    let name = package.get("name")?.as_str()?.to_string();
    let default_run = package.get("default-run").and_then(|value| value.as_str()).map(str::to_string);
    let mut bins: Vec<Bin> = Vec::new();
    for bin in manifest.get("bin").and_then(|value| value.as_array()).into_iter().flatten() {
        let Some(bin_name) = bin.get("name").and_then(|value| value.as_str()) else { continue };
        let path = bin
            .get("path")
            .and_then(|value| value.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("src/bin/{bin_name}.rs"));
        bins.push(Bin { name: bin_name.to_string(), path: join(dir, path.trim_start_matches("./")) });
    }
    // Cargo infers a binary from a file only when no declared `[[bin]]` already builds it.
    let declared = |path: &str, bins: &[Bin]| bins.iter().any(|bin| bin.path == path);
    let autobins = package.get("autobins").and_then(|value| value.as_bool()).unwrap_or(true);
    if autobins {
        let base = root.join(dir);
        let main = join(dir, "src/main.rs");
        if base.join("src/main.rs").is_file() && !bins.iter().any(|bin| bin.name == name) && !declared(&main, &bins) {
            bins.push(Bin { name: name.clone(), path: main });
        }
        if let Ok(entries) = std::fs::read_dir(base.join("src/bin")) {
            let mut extra = Vec::new();
            for entry in entries.flatten() {
                let file_name = entry.file_name().to_string_lossy().into_owned();
                let path = entry.path();
                if path.is_file() && file_name.ends_with(".rs") {
                    let stem = file_name.trim_end_matches(".rs").to_string();
                    extra.push(Bin { name: stem, path: join(dir, &format!("src/bin/{file_name}")) });
                } else if path.join("main.rs").is_file() {
                    extra.push(Bin { name: file_name.clone(), path: join(dir, &format!("src/bin/{file_name}/main.rs")) });
                }
            }
            extra.sort_by(|a, b| a.name.cmp(&b.name));
            for bin in extra {
                if !bins.iter().any(|known| known.name == bin.name) && !declared(&bin.path, &bins) {
                    bins.push(bin);
                }
            }
        }
    }
    let mut dependencies = Vec::new();
    for table in ["dependencies", "build-dependencies"] {
        if let Some(entries) = manifest.get(table).and_then(|value| value.as_table()) {
            for (key, value) in entries {
                // `alias = { package = "real-name" }`
                let real = value.get("package").and_then(|package| package.as_str()).unwrap_or(key);
                dependencies.push(real.to_string());
            }
        }
    }
    Some(Package { name, dir: dir.to_string(), bins, default_run, dependencies })
}

/// Whether a package is a fuzzing harness (cargo-fuzz, AFL, honggfuzz), not a program.
fn is_fuzzing(package: &Package) -> bool {
    package.dependencies.iter().any(|name| matches!(name.as_str(), "libfuzzer-sys" | "afl" | "honggfuzz" | "bolero"))
        || package.dir.split('/').any(|part| part == "fuzz")
        || package.bins.iter().any(|bin| bin.path.contains("fuzz_targets/"))
}

const SERVER_HINTS: &[&str] =
    &["HttpServer", "axum::serve", "TcpListener", ".bind(", "rocket::build", "warp::serve", ".listen(", "Server::bind"];

/// Whether one of a package's binaries looks like it serves HTTP.
fn serves(root: &Path, package: &Package) -> bool {
    package.bins.iter().any(|bin| {
        std::fs::read_to_string(root.join(&bin.path)).map(|text| SERVER_HINTS.iter().any(|hint| text.contains(hint))).unwrap_or(false)
    })
}

/// The binary to start: `default-run`, the only one, the one that looks like a server, or
/// the one named after the package.
fn choose_bin(root: &Path, package: &Package) -> Option<Bin> {
    if let Some(wanted) = &package.default_run {
        if let Some(bin) = package.bins.iter().find(|bin| &bin.name == wanted) {
            return Some(bin.clone());
        }
    }
    if package.bins.len() <= 1 {
        return package.bins.first().cloned();
    }
    let serving = package.bins.iter().find(|bin| {
        std::fs::read_to_string(root.join(&bin.path))
            .map(|text| SERVER_HINTS.iter().any(|hint| text.contains(hint)))
            .unwrap_or(false)
    });
    serving
        .or_else(|| package.bins.iter().find(|bin| bin.name == package.name))
        .or(package.bins.first())
        .cloned()
}

/// The highest ancestor of `package_dir` whose manifest declares a `[workspace]`, or the
/// package's own directory.
fn workspace_dir_of(root: &Path, package_dir: &str) -> String {
    let mut best = package_dir.to_string();
    let mut current = PathBuf::from(package_dir);
    loop {
        let dir = current.to_string_lossy().replace('\\', "/");
        if manifest(root, &dir).is_some_and(|manifest| manifest.get("workspace").is_some()) {
            best = dir;
        }
        if !current.pop() {
            break;
        }
    }
    best
}

/// Environment the program is started with, read from the repository's example env files.
/// Values are taken as written; a secret-looking empty value gets a placeholder so the
/// program starts.
pub fn example_env(root: &Path, dir: &str) -> Vec<(String, String)> {
    let mut variables: Vec<(String, String)> = Vec::new();
    for name in [".env.example", ".env.sample", ".env.template", ".env.dist", "env.example"] {
        let Ok(text) = std::fs::read_to_string(root.join(dir).join(name)) else { continue };
        for line in text.lines() {
            let line = line.trim().trim_start_matches("export ").trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else { continue };
            let key = key.trim();
            if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
                continue;
            }
            if variables.iter().any(|(known, _)| known == key) {
                continue;
            }
            let value = value.trim().trim_matches('"').trim_matches('\'');
            let value = if value.is_empty() || value.contains("<") || value.to_ascii_lowercase().contains("changeme") {
                // Where the program listens has a shape (an address, a host, a port).
                crate::verify::listen_value(key).unwrap_or_else(|| "codeql-placeholder".to_string())
            } else {
                value.to_string()
            };
            variables.push((key.to_string(), value));
        }
        break;
    }
    variables
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_go_finding_runs_in_its_modules_server_package() {
        let root = util::temp_dir("spector-go-launch").unwrap();
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write("go.mod", "module github.com/acme/notes\n\ngo 1.22\n");
        write("go.sum", "x\n");
        write("internal/files/files.go", "package files\n");
        write("cmd/notes/main.go", "package main\n\nfunc main() {}\n");
        write("cmd/migrate/main.go", "package main\n\nfunc main() {}\n");
        write("tools/gen/main.go", "package main\n\nfunc main() {}\n");
        let launch = go_launch_for(&root, "internal/files/files.go").unwrap();
        assert_eq!(launch.package, "github.com/acme/notes");
        assert_eq!(launch.bin, "./cmd/notes");
        assert_eq!(launch.package_dir, "");
        assert!(launch.has_lockfile);
        let own = go_launch_for(&root, "cmd/migrate/main.go").unwrap();
        assert_eq!(own.bin, "./cmd/migrate", "the finding's own main package comes first");
        // go-test-bench: one server per framework, each importing its own package; a finding of
        // `pkg/servestd` runs in `cmd/std`, not in the server ranked first by its name.
        write("pkg/servestd/servestd.go", "package servestd\n");
        write("pkg/servechi/servechi.go", "package servechi\n");
        write("cmd/std/main.go", "package main\n\nimport \"github.com/acme/notes/pkg/servestd\"\n\nfunc main() { servestd.Setup() }\n");
        write("cmd/chi/main.go", "package main\n\nimport \"github.com/acme/notes/pkg/servechi\"\n\nfunc main() { servechi.Setup() }\n");
        write(
            "cmd/exercise/exercise.go",
            "package main\n\nimport (\n\t\"github.com/acme/notes/pkg/servechi\"\n\t\"github.com/acme/notes/pkg/servestd\"\n)\n\nfunc main() {}\n",
        );
        write("cmd/std/std_test.go", "package main\n\nimport \"github.com/acme/notes/pkg/servechi\"\n");
        assert_eq!(go_launch_for(&root, "pkg/servestd/servestd.go").unwrap().bin, "./cmd/std", "not the client that imports every server");
        assert_eq!(go_launch_for(&root, "pkg/servechi/servechi.go").unwrap().bin, "./cmd/chi");
        assert_eq!(go_launch_for(&root, "internal/files/files.go").unwrap().bin, "./cmd/notes", "a package no main imports: as before");
        assert!(go_launch_for(&root, "README.md").is_ok());
        let _ = std::fs::remove_dir_all(&root);

        // A framework: its only main packages are examples, so there is no program to attack.
        let framework = util::temp_dir("spector-go-framework").unwrap();
        self::write(&framework, "go.mod", "module github.com/acme/web\n\ngo 1.22\n");
        self::write(&framework, "context.go", "package web\n");
        self::write(&framework, "examples/hello/main.go", "package main\n\nfunc main() {}\n");
        let refused = go_launch_for(&framework, "context.go").unwrap_err();
        assert!(refused.contains("only examples"), "{refused}");
        // A program and its examples: the program.
        self::write(&framework, "cmd/web/main.go", "package main\n\nfunc main() {}\n");
        assert_eq!(go_launch_for(&framework, "examples/hello/main.go").unwrap().bin, "./cmd/web");
        let _ = std::fs::remove_dir_all(&framework);
    }

    fn write(root: &Path, path: &str, text: &str) {
        let target = root.join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, text).unwrap();
    }

    #[test]
    fn single_package_with_a_main() {
        let root = util::temp_dir("rustspector-test").unwrap();
        write(&root, "Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\naxum = \"0.8\"\n");
        write(&root, "src/main.rs", "fn main() {}\n");
        write(&root, "Cargo.lock", "# lock\n");
        let workspace = Workspace::load(&root);
        let launch = workspace.launch_for(&root, "src/handlers/files.rs").unwrap();
        assert_eq!((launch.package.as_str(), launch.bin.as_str(), launch.package_dir.as_str()), ("app", "app", ""));
        assert!(launch.has_lockfile);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_declared_binary_for_the_main_file_is_the_only_one() {
        let root = util::temp_dir("rustspector-test").unwrap();
        write(&root, "Cargo.toml", "[package]\nname = \"tool-cli\"\nversion = \"0.1.0\"\n[[bin]]\nname = \"tool\"\npath = \"./src/main.rs\"\n");
        write(&root, "src/main.rs", "fn main() { let _ = std::net::TcpListener::bind(\"0.0.0.0:3000\"); }\n");
        let workspace = Workspace::load(&root);
        let launch = workspace.launch_for(&root, "src/main.rs").unwrap();
        assert_eq!(launch.bin, "tool", "no binary named after the package is invented for a file a declared one builds");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn library_member_is_run_through_the_binary_that_depends_on_it() {
        let root = util::temp_dir("rustspector-test").unwrap();
        write(&root, "Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        write(&root, "crates/core/Cargo.toml", "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\n");
        write(&root, "crates/core/src/lib.rs", "pub fn f() {}\n");
        write(
            &root,
            "crates/server/Cargo.toml",
            "[package]\nname = \"server\"\nversion = \"0.1.0\"\ndefault-run = \"serve\"\n[dependencies]\ncore-lib = { path = \"../core\" }\n",
        );
        write(&root, "crates/server/src/bin/serve.rs", "fn main() {}\n");
        write(&root, "crates/server/src/bin/admin.rs", "fn main() {}\n");
        let workspace = Workspace::load(&root);
        let launch = workspace.launch_for(&root, "crates/core/src/lib.rs").unwrap();
        assert_eq!(launch.package, "server");
        assert_eq!(launch.bin, "serve");
        assert_eq!(launch.package_dir, "crates/server");
        assert_eq!(launch.workspace_dir, "");
        assert!(!launch.has_lockfile);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_fuzzing_harness_is_not_the_program() {
        let root = util::temp_dir("rustspector-project").unwrap();
        write(&root, "Cargo.toml", "[workspace]\nmembers = [\"crates/parser\", \"apps/api\", \"fuzz\"]\n");
        write(&root, "crates/parser/Cargo.toml", "[package]\nname = \"parser\"\n");
        write(&root, "crates/parser/src/lib.rs", "pub fn parse() {}\n");
        write(&root, "fuzz/Cargo.toml", "[package]\nname = \"parser-fuzz\"\n[dependencies]\nlibfuzzer-sys = \"0.4\"\nparser = { path = \"../crates/parser\" }\n[[bin]]\nname = \"parse\"\npath = \"fuzz_targets/parse.rs\"\n");
        write(&root, "fuzz/fuzz_targets/parse.rs", "fn main() {}\n");
        write(&root, "apps/api/Cargo.toml", "[package]\nname = \"api\"\n[dependencies]\nparser = { path = \"../../crates/parser\" }\n");
        write(&root, "apps/api/src/main.rs", "fn main() { let _ = std::net::TcpListener::bind(\"0.0.0.0:3000\"); }\n");
        let launch = Workspace::load(&root).launch_for(&root, "crates/parser/src/lib.rs").unwrap();
        assert_eq!(launch.package, "api");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_lone_library_cannot_be_started() {
        let root = util::temp_dir("rustspector-test").unwrap();
        write(&root, "Cargo.toml", "[package]\nname = \"only-lib\"\nversion = \"0.1.0\"\n");
        write(&root, "src/lib.rs", "pub fn f() {}\n");
        let error = Workspace::load(&root).launch_for(&root, "src/lib.rs").unwrap_err();
        assert!(error.contains("is a library"), "{error}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn picks_the_serving_binary_among_several() {
        let root = util::temp_dir("rustspector-test").unwrap();
        write(&root, "Cargo.toml", "[package]\nname = \"tools\"\nversion = \"0.1.0\"\n");
        write(&root, "src/bin/cli.rs", "fn main() { println!(\"cli\"); }\n");
        write(&root, "src/bin/web.rs", "fn main() { let _ = std::net::TcpListener::bind(\"0.0.0.0:1\"); }\n");
        let launch = Workspace::load(&root).launch_for(&root, "src/lib.rs").unwrap();
        assert_eq!(launch.bin, "web");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reads_example_env_files() {
        let root = util::temp_dir("rustspector-test").unwrap();
        write(&root, ".env.example", "# comment\nDATABASE_URL=sqlite://data.db\nexport JWT_SECRET=\nAPI_KEY=<your key>\nbad key=1\n");
        let variables = example_env(&root, "");
        assert_eq!(variables[0], ("DATABASE_URL".to_string(), "sqlite://data.db".to_string()));
        assert_eq!(variables[1].1, "codeql-placeholder");
        assert_eq!(variables[2].1, "codeql-placeholder");
        assert_eq!(variables.len(), 3);
        std::fs::remove_dir_all(root).unwrap();
    }
}

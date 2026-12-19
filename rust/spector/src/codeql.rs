//! Drives the CodeQL CLI: finds or installs the pinned release, builds a Rust database and
//! runs the security queries together with the adapter's own fact queries and model rows.
//!
//! The CLI is GitHub's proprietary engine. It is downloaded from GitHub's own release, never
//! redistributed, and its terms limit what it may analyze (see `license.rs`).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};

use crate::util;

/// The CLI release this adapter is built against. The `satori` branch is cut from the
/// upstream tag `codeql-cli/v<this>`, so the query sources, the extractor and the database
/// schema agree. Bump all three together (`scripts/sync-upstream.sh`).
pub const CODEQL_VERSION: &str = "2.27.7";

/// The Rust toolchain the extractor of that release loads a project with
/// (`FIXED_RUST_TOOLCHAIN` in `rust/extractor/src/toolchain.rs`). The sandbox image carries
/// it with the standard library's sources, because a scan in the sandbox has no network to
/// download it with.
pub const EXTRACTOR_TOOLCHAIN: &str = "1.99.0";

/// sha256 of each bundle of `CODEQL_VERSION`, as published next to it. Recorded here so a
/// replaced release asset is refused instead of executed.
const BUNDLES: &[(&str, &str, &str)] = &[
    ("linux64", "tar.zst", "929faa2683c903257ba137f4433611ba7780993fa323286173211949cf6cf29e"),
    ("linux64", "tar.gz", "3305b7323394d5a0e31b1804bdb6869ecb79417d14b8a7d1ae66e5fdc347ff60"),
    ("linux-arm64", "tar.zst", "ddcd762cd3ca62255e8ebfe5e24e085e002c390642ea435df9e8d0bc9734e037"),
    ("linux-arm64", "tar.gz", "aaee40ab6b257c31016322b850a069936075b45f3819c62efca9863df5e4203f"),
    ("osx64", "tar.zst", "677e4202b73c68033e41a082757ece04de17be016910847b2e36a34725ab53b8"),
    ("osx64", "tar.gz", "28d9d65c3f477c859927e6c1cc6b52ae9c8939b310876ab130e862634cdff4ad"),
];

/// The queries the scan runs from the bundle's precompiled Rust pack.
pub const DEFAULT_SUITE: &str = "codeql/rust-queries:codeql-suites/rust-security-extended.qls";

/// The same suite in a checkout of this repository.
const SOURCE_SUITE: &str = "rust/ql/src/codeql-suites/rust-security-extended.qls";

const FACTS_PACK: &[(&str, &str)] = &[
    ("qlpack.yml", include_str!("../ql/facts/qlpack.yml")),
    ("SinkFacts.ql", include_str!("../ql/facts/SinkFacts.ql")),
    ("SourceFacts.ql", include_str!("../ql/facts/SourceFacts.ql")),
];

const MODELS_PACK: &[(&str, &str)] = &[
    ("qlpack.yml", include_str!("../ql/models/qlpack.yml")),
    ("std-collections.model.yml", include_str!("../ql/models/std-collections.model.yml")),
    ("core-option.model.yml", include_str!("../ql/models/core-option.model.yml")),
];

const MODELS_PACK_NAME: &str = "satori/rust-spector-models";

/// The Go facts (entry points, sources with their input's name, sinks) and the Go model rows for
/// inputs CodeQL's library does not model (`PathValue`, httprouter, fiber).
const GO_FACTS_PACK: &[(&str, &str)] = &[
    ("qlpack.yml", include_str!("../ql/go-facts/qlpack.yml")),
    ("GoSpector.qll", include_str!("../ql/go-facts/GoSpector.qll")),
    ("EntryFacts.ql", include_str!("../ql/go-facts/EntryFacts.ql")),
    ("SourceFacts.ql", include_str!("../ql/go-facts/SourceFacts.ql")),
    ("SinkFacts.ql", include_str!("../ql/go-facts/SinkFacts.ql")),
];

const GO_MODELS_PACK: &[(&str, &str)] = &[
    ("qlpack.yml", include_str!("../ql/go-models/qlpack.yml")),
    ("http-sources.model.yml", include_str!("../ql/go-models/http-sources.model.yml")),
];

const GO_MODELS_PACK_NAME: &str = "satori/go-spector-models";

/// Java model rows the library lacks: Spring Boot 3's jakarta.servlet header sinks.
const JAVA_MODELS_PACK: &[(&str, &str)] = &[
    ("qlpack.yml", include_str!("../ql/java-models/qlpack.yml")),
    ("servlet-jakarta.model.yml", include_str!("../ql/java-models/servlet-jakarta.model.yml")),
];

const JAVA_MODELS_PACK_NAME: &str = "satori/java-spector-models";

/// Python model rows the library lacks: Zope's and Plone's request in their views and services.
const PYTHON_MODELS_PACK: &[(&str, &str)] = &[
    ("qlpack.yml", include_str!("../ql/python-models/qlpack.yml")),
    ("zope-plone.model.yml", include_str!("../ql/python-models/zope-plone.model.yml")),
];

const PYTHON_MODELS_PACK_NAME: &str = "satori/python-spector-models";

/// C and C++ model rows the library lacks: the request inputs of the HTTP servers programs embed.
const CPP_MODELS_PACK: &[(&str, &str)] = &[
    ("qlpack.yml", include_str!("../ql/cpp-models/qlpack.yml")),
    ("http-servers.model.yml", include_str!("../ql/cpp-models/http-servers.model.yml")),
];

const CPP_MODELS_PACK_NAME: &str = "satori/cpp-spector-models";

/// Where the database is built and queried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanRuntime {
    /// On this host. Building a Rust database compiles and runs the project's build
    /// scripts and procedural macros, so this is for code the operator trusts.
    Host,
    /// In containers without network (`sandbox::scan`).
    Docker,
}

pub struct CodeQl {
    pub binary: PathBuf,
    pub version: String,
}

pub struct ScanOptions {
    /// The language whose extractor and queries run (detected from the checkout).
    pub language: crate::language::Language,
    pub threads: usize,
    pub ram_mb: usize,
    pub timeout: Duration,
    /// A query suite or pack to run instead of `DEFAULT_SUITE`.
    pub suite: Option<String>,
    /// Extra threat models to enable (`local`, `commandargs`, …).
    pub threat_models: Vec<String>,
    /// Leave out the adapter's own model rows (to measure what they add).
    pub no_models: bool,
    /// A checkout of this repository whose query sources are compiled and run instead of
    /// the bundle's precompiled pack. Changes to the QL library on the `satori` branch
    /// take effect only this way.
    pub ql_root: Option<PathBuf>,
    /// Packs built from this repository with `scripts/build-packs.sh`: the suite and the
    /// fact queries, compiled once. Nothing is compiled during the scan.
    pub packs: Option<PathBuf>,
    pub runtime: ScanRuntime,
}

/// What `database analyze` runs, as host paths.
struct Queries {
    suite: String,
    /// Queries run beside the suite (`Language::extra_queries`).
    extra: Vec<String>,
    /// The adapter's fact queries, for the languages that have them.
    facts: Option<PathBuf>,
    /// Directories the CLI resolves pack names in.
    search: Vec<PathBuf>,
}

/// The single version directory of a built pack (`<packs>/<scope>/<name>/<version>`).
fn built_pack(packs: &Path, name: &str) -> Result<PathBuf> {
    let parent = packs.join(name);
    let mut versions: Vec<PathBuf> = std::fs::read_dir(&parent)
        .with_context(|| format!("`{}` holds no built `{name}` pack; build it with scripts/build-packs.sh", packs.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.join("qlpack.yml").is_file())
        .collect();
    versions.sort();
    versions.pop().ok_or_else(|| anyhow!("`{}` holds no version of `{name}`", parent.display()))
}

impl Queries {
    fn resolve(options: &ScanOptions, own_packs: &Path) -> Result<Queries> {
        let mut search = vec![own_packs.to_path_buf()];
        if options.language != crate::language::Language::Rust {
            // Another language: the bundle's own security suite for it, precompiled, with the
            // adapter's facts where it has them (Go); the Rust facts and models do not apply.
            // A query pack built from this fork for the language (`build-packs.sh`: Java, with the
            // branch's changes to its library) takes the place of the bundle's.
            let built = options.packs.as_ref().filter(|_| options.suite.is_none()).and_then(|packs| {
                let pack = built_pack(packs, &format!("codeql/{}-queries", options.language.codeql())).ok()?;
                let suite = pack.join(format!("codeql-suites/{}-security-extended.qls", options.language.codeql()));
                suite.is_file().then(|| (packs.clone(), suite))
            });
            let suite = match &built {
                Some((packs, suite)) => {
                    search.push(packs.clone());
                    suite.to_string_lossy().into_owned()
                }
                None => options.suite.clone().unwrap_or_else(|| options.language.suite().to_string()),
            };
            let facts = (options.language == crate::language::Language::Go).then(|| own_packs.join("go-facts"));
            let extra = if options.suite.is_none() { options.language.extra_queries().iter().map(|query| query.to_string()).collect() } else { Vec::new() };
            return Ok(Queries { suite, extra, facts, search });
        }
        if let Some(packs) = &options.packs {
            let facts = built_pack(packs, "satori/rust-spector-facts")?;
            for (name, text) in FACTS_PACK.iter().filter(|(name, _)| name.ends_with(".ql")) {
                if std::fs::read_to_string(facts.join(name)).ok().as_deref() != Some(*text) {
                    bail!(
                        "the packs in `{}` were built from other fact queries than this adapter's ({name} differs); rebuild them with scripts/build-packs.sh",
                        packs.display()
                    );
                }
            }
            let suite = match &options.suite {
                Some(suite) => suite.clone(),
                None => {
                    let suite = built_pack(packs, "codeql/rust-queries")?.join("codeql-suites/rust-security-extended.qls");
                    if !suite.is_file() {
                        bail!("`{}` is missing: the built query pack is incomplete", suite.display());
                    }
                    suite.to_string_lossy().into_owned()
                }
            };
            return Ok(Queries { suite, extra: Vec::new(), facts: Some(facts), search });
        }
        let suite = match (&options.suite, &options.ql_root) {
            (Some(suite), _) => suite.clone(),
            (None, Some(root)) => root.join(SOURCE_SUITE).to_string_lossy().into_owned(),
            (None, None) => DEFAULT_SUITE.to_string(),
        };
        if let Some(root) = &options.ql_root {
            if !root.join(SOURCE_SUITE).is_file() {
                bail!("`{}` is not a checkout of this repository: it has no {SOURCE_SUITE}", root.display());
            }
            search.push(root.clone());
        }
        Ok(Queries { suite, extra: Vec::new(), facts: Some(own_packs.join("facts")), search })
    }
}

fn platform() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("linux64"),
        ("linux", "aarch64") => Ok("linux-arm64"),
        ("macos", _) => Ok("osx64"),
        (os, arch) => bail!("CodeQL publishes no bundle for {os}/{arch}"),
    }
}

fn install_root() -> PathBuf {
    util::cache_dir().join("codeql").join(CODEQL_VERSION)
}

/// The first `name` on PATH.
fn on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|directory| directory.join(name)).find(|path| path.is_file())
}

/// Whether `path` is this program (through any link).
fn is_this_program(path: &std::path::Path) -> bool {
    let canonical = |path: &std::path::Path| std::fs::canonicalize(path).ok();
    match (canonical(path), std::env::current_exe().ok().as_deref().and_then(canonical)) {
        (Some(found), Some(this)) => found == this,
        _ => false,
    }
}

impl CodeQl {
    /// Finds a CLI: `RUSTSPECTOR_CODEQL`, then the adapter's own install, then `PATH` (never this
    /// adapter, which a playbook may install as `codeql`).
    pub fn locate() -> Option<CodeQl> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(path) = std::env::var_os("RUSTSPECTOR_CODEQL") {
            candidates.push(PathBuf::from(path));
        }
        candidates.push(install_root().join("codeql").join("codeql"));
        // `codeql` on PATH, unless it is this adapter itself, installed under that name.
        candidates.extend(on_path("codeql").filter(|found| !is_this_program(found)));
        candidates.into_iter().find_map(|binary| {
            let output = util::run(
                Command::new(&binary).args(["version", "--format=terse"]),
                None,
                Duration::from_secs(120),
            );
            let version = output.out().trim().to_string();
            (output.ok() && !version.is_empty()).then_some(CodeQl { binary, version })
        })
    }

    /// Finds a CLI or, when `install` is set, downloads the pinned bundle.
    pub fn locate_or_install(install: bool) -> Result<CodeQl> {
        if let Some(found) = CodeQl::locate() {
            return Ok(found);
        }
        if !install {
            bail!(
                "the CodeQL CLI was not found. Put `codeql` {CODEQL_VERSION} on PATH, set RUSTSPECTOR_CODEQL, or run `rustspector install-codeql`"
            );
        }
        install_bundle()?;
        CodeQl::locate().ok_or_else(|| anyhow!("CodeQL was installed but does not run"))
    }

    /// A note when the CLI is not the release this adapter is built against.
    pub fn version_note(&self) -> Option<String> {
        (self.version != CODEQL_VERSION).then(|| {
            format!(
                "CodeQL {} is in use, but this adapter is built against {CODEQL_VERSION}; results may differ",
                self.version
            )
        })
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.binary);
        // The extractor loads the project with `cargo` and `rustup`.
        if let Some(home) = std::env::var_os("HOME") {
            let cargo_bin = PathBuf::from(home).join(".cargo").join("bin");
            if cargo_bin.is_dir() {
                let path = std::env::var_os("PATH").unwrap_or_default();
                let mut parts = vec![cargo_bin];
                parts.extend(std::env::split_paths(&path));
                if let Ok(joined) = std::env::join_paths(parts) {
                    command.env("PATH", joined);
                }
            }
        }
        command
    }

    /// Builds the database and runs the queries. Returns the SARIF log's text and notes
    /// about what the analysis lacked.
    pub fn scan(&self, source_root: &Path, work: &Path, options: &ScanOptions) -> Result<(String, Vec<String>)> {
        let packs = write_packs()?;
        let queries = Queries::resolve(options, &packs)?;
        match options.runtime {
            ScanRuntime::Host => Ok((self.scan_on_host(source_root, work, options, &queries)?, Vec::new())),
            ScanRuntime::Docker => self.scan_in_sandbox(source_root, options, &queries, &packs),
        }
    }

    /// The arguments of `database analyze` after the database, for either runtime: `path`
    /// maps a host path to where the CLI sees it.
    fn analyze_arguments(options: &ScanOptions, queries: &Queries, path: &dyn Fn(&Path) -> String) -> Vec<String> {
        let suite = Path::new(&queries.suite);
        let mut arguments = vec![if suite.is_absolute() { path(suite) } else { queries.suite.clone() }];
        arguments.extend(queries.extra.iter().cloned());
        if let Some(facts) = &queries.facts {
            arguments.push(path(facts));
        }
        arguments.extend([
            "--additional-packs".to_string(),
            queries.search.iter().map(|directory| path(directory)).collect::<Vec<_>>().join(":"),
            "--format=sarif-latest".to_string(),
            "--no-sarif-add-snippets".to_string(),
            format!("--threads={}", options.threads),
            format!("--ram={}", options.ram_mb),
        ]);
        if !options.no_models {
            match options.language {
                crate::language::Language::Rust => arguments.extend(["--model-packs".to_string(), MODELS_PACK_NAME.to_string()]),
                crate::language::Language::Go => arguments.extend(["--model-packs".to_string(), GO_MODELS_PACK_NAME.to_string()]),
                crate::language::Language::Java => arguments.extend(["--model-packs".to_string(), JAVA_MODELS_PACK_NAME.to_string()]),
                crate::language::Language::Python => arguments.extend(["--model-packs".to_string(), PYTHON_MODELS_PACK_NAME.to_string()]),
                crate::language::Language::Cpp => arguments.extend(["--model-packs".to_string(), CPP_MODELS_PACK_NAME.to_string()]),
                _ => {}
            }
        }
        for model in &options.threat_models {
            arguments.push(format!("--threat-model={model}"));
        }
        arguments
    }

    fn scan_on_host(&self, source_root: &Path, work: &Path, options: &ScanOptions, queries: &Queries) -> Result<String> {
        let database = work.join("db");
        let sarif = work.join("results.sarif");
        let threads = format!("--threads={}", options.threads);
        let started = std::time::Instant::now();
        let created = util::run(
            self.command()
                .args(["database", "create"])
                .arg(&database)
                .arg(format!("--language={}", options.language.codeql()))
                .args(["--overwrite", &threads, "--source-root"])
                .arg(source_root),
            None,
            options.timeout,
        );
        if !created.ok() {
            bail!("CodeQL could not build the database:\n{}", util::tail(&created.combined(), 40));
        }
        let remaining = options.timeout.saturating_sub(started.elapsed()).max(Duration::from_secs(60));
        let mut analyze = self.command();
        analyze
            .args(["database", "analyze"])
            .arg(&database)
            .args(CodeQl::analyze_arguments(options, queries, &|path| path.to_string_lossy().into_owned()))
            .arg("--output")
            .arg(&sarif);
        let analyzed = util::run(&mut analyze, None, remaining);
        // The database holds the extracted source of every dependency; it is hundreds of
        // megabytes for a small project and has no use once the queries have run.
        let _ = std::fs::remove_dir_all(&database);
        if !analyzed.ok() {
            bail!("CodeQL could not run the queries:\n{}", util::tail(&analyzed.combined(), 40));
        }
        std::fs::read_to_string(&sarif).with_context(|| format!("reading {}", sarif.display()))
    }

    fn scan_in_sandbox(&self, source_root: &Path, options: &ScanOptions, queries: &Queries, own_packs: &Path) -> Result<(String, Vec<String>)> {
        use crate::sandbox::scan;
        if options.ql_root.is_some() && options.packs.is_none() {
            bail!("a scan in the sandbox cannot compile the queries of a checkout; build them once with scripts/build-packs.sh and pass --packs");
        }
        if Path::new(&queries.suite).is_absolute() && options.packs.as_ref().is_none_or(|packs| !Path::new(&queries.suite).starts_with(packs)) {
            bail!("a scan in the sandbox takes a suite by pack name, or from the directory given with --packs");
        }
        let launcher = std::fs::canonicalize(&self.binary)
            .or_else(|_| which(&self.binary))
            .with_context(|| format!("locating `{}`", self.binary.display()))?;
        let dist = launcher.parent().ok_or_else(|| anyhow!("`{}` has no directory", launcher.display()))?;
        let compiled = options.packs.as_deref();
        let map = |path: &Path| -> String {
            if let Some(inside) = compiled.and_then(|compiled| path.strip_prefix(compiled).ok()) {
                return format!("{}/{}", scan::COMPILED_MOUNT, inside.to_string_lossy());
            }
            match path.strip_prefix(own_packs) {
                Ok(inside) if inside.as_os_str().is_empty() => scan::PACKS_WORK.to_string(),
                Ok(inside) => format!("{}/{}", scan::PACKS_WORK, inside.to_string_lossy()),
                Err(_) => path.to_string_lossy().into_owned(),
            }
        };
        let request = scan::Request {
            language: options.language,
            source: source_root,
            dist,
            packs: own_packs,
            compiled,
            analyze: CodeQl::analyze_arguments(options, queries, &map),
            threads: options.threads,
            ram_mb: options.ram_mb,
            timeout: options.timeout,
        };
        scan::scan(&request).map_err(|message| anyhow!(message))
    }
}

/// The file a bare program name resolves to on `PATH`.
fn which(program: &Path) -> std::io::Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|directory| directory.join(program))
        .find(|candidate| candidate.is_file())
        .map(std::fs::canonicalize)
        .unwrap_or_else(|| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "not on PATH")))
}

/// Writes the embedded fact queries and model rows where the CLI can load them. The
/// directory is named after their content, so a new adapter version never reuses a stale
/// compilation cache.
fn write_packs() -> Result<PathBuf> {
    let mut digest_input = String::new();
    for (name, text) in FACTS_PACK.iter().chain(MODELS_PACK).chain(GO_FACTS_PACK).chain(GO_MODELS_PACK).chain(JAVA_MODELS_PACK).chain(PYTHON_MODELS_PACK).chain(CPP_MODELS_PACK) {
        digest_input.push_str(name);
        digest_input.push('\0');
        digest_input.push_str(text);
        digest_input.push('\0');
    }
    let digest = util::sha256_hex(digest_input.as_bytes());
    let root = util::cache_dir().join("packs").join(&digest[..16]);
    for (directory, files) in [("facts", FACTS_PACK), ("models", MODELS_PACK), ("go-facts", GO_FACTS_PACK), ("go-models", GO_MODELS_PACK), ("java-models", JAVA_MODELS_PACK), ("python-models", PYTHON_MODELS_PACK), ("cpp-models", CPP_MODELS_PACK)] {
        let target = root.join(directory);
        std::fs::create_dir_all(&target).with_context(|| format!("creating {}", target.display()))?;
        for (name, text) in files {
            let path = target.join(name);
            if std::fs::read_to_string(&path).ok().as_deref() != Some(*text) {
                std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
            }
        }
    }
    Ok(root)
}

/// Downloads and unpacks the pinned bundle for this platform, checking its sha256 against
/// the value recorded in this file.
pub fn install_bundle() -> Result<PathBuf> {
    let platform = platform()?;
    let format = if util::program_exists("zstd") { "tar.zst" } else { "tar.gz" };
    let expected = BUNDLES
        .iter()
        .find(|(name, kind, _)| *name == platform && *kind == format)
        .map(|(_, _, sha)| *sha)
        .ok_or_else(|| anyhow!("no checksum is recorded for the {platform} {format} bundle"))?;
    let root = install_root();
    std::fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
    let archive = root.join(format!("codeql-bundle-{platform}.{format}"));
    let url = format!(
        "https://github.com/github/codeql-action/releases/download/codeql-bundle-v{CODEQL_VERSION}/codeql-bundle-{platform}.{format}"
    );
    eprintln!("codeql-spector: downloading CodeQL {CODEQL_VERSION} ({platform}) from github.com");
    let mut curl = Command::new("curl");
    curl.args(["--proto", "=https", "--tlsv1.2", "-fsSL", "--retry", "3", "-o"]).arg(&archive).arg(&url);
    // Within the host's download budget, as every other download.
    if let Some(proxy) = crate::sandbox::proxy::ensure() {
        curl.env("https_proxy", &proxy.host_url).env("HTTPS_PROXY", &proxy.host_url);
    }
    let downloaded = util::run(&mut curl, None, Duration::from_secs(3600));
    if !downloaded.ok() {
        bail!("downloading {url} failed:\n{}", downloaded.combined());
    }
    let actual = sha256_of_file(&archive)?;
    if actual != expected {
        let _ = std::fs::remove_file(&archive);
        bail!("the CodeQL bundle's sha256 is {actual}, expected {expected}; the download was discarded");
    }
    let mut tar = Command::new("tar");
    if format == "tar.zst" {
        tar.arg("--zstd");
    } else {
        tar.arg("-z");
    }
    let unpacked = util::run(tar.arg("-xf").arg(&archive).arg("-C").arg(&root), None, Duration::from_secs(1800));
    let _ = std::fs::remove_file(&archive);
    if !unpacked.ok() {
        bail!("unpacking the CodeQL bundle failed:\n{}", unpacked.combined());
    }
    Ok(root.join("codeql").join("codeql"))
}

fn sha256_of_file(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(util::hex(&hasher.finalize()))
}

/// One `key=value;key=value` message of a fact query.
pub fn fact_fields(message: &str) -> Vec<(&str, &str)> {
    message.split(';').filter_map(|pair| pair.split_once('=')).collect()
}

pub fn fact<'a>(message: &'a str, key: &str) -> Option<&'a str> {
    fact_fields(message).into_iter().find(|(name, _)| *name == key).map(|(_, value)| value)
}

#[cfg(test)]
mod tests {
    #[test]
    fn this_adapter_is_never_taken_for_the_codeql_cli() {
        let this = std::env::current_exe().unwrap();
        assert!(super::is_this_program(&this));
        let directory = crate::util::temp_dir("spector-codeql-link").unwrap();
        #[cfg(unix)]
        {
            let link = directory.join("codeql");
            std::os::unix::fs::symlink(&this, &link).unwrap();
            assert!(super::is_this_program(&link));
        }
        assert!(!super::is_this_program(&directory.join("missing")));
        let _ = std::fs::remove_dir_all(directory);
    }

    use super::*;

    #[test]
    fn every_platform_has_both_archive_formats() {
        for platform in ["linux64", "linux-arm64", "osx64"] {
            for format in ["tar.zst", "tar.gz"] {
                let entry = BUNDLES.iter().find(|(name, kind, _)| *name == platform && *kind == format);
                let (_, _, sha) = entry.unwrap_or_else(|| panic!("{platform} {format}"));
                assert_eq!(sha.len(), 64);
                assert!(sha.bytes().all(|byte| byte.is_ascii_hexdigit()));
            }
        }
    }

    #[test]
    fn reads_fact_messages() {
        let message = "callee=<std::fs::File>::open;kinds=TaintedPath";
        assert_eq!(fact(message, "callee"), Some("<std::fs::File>::open"));
        assert_eq!(fact(message, "kinds"), Some("TaintedPath"));
        assert_eq!(fact(message, "missing"), None);
        assert_eq!(fact("callee=;kinds=Xss", "callee"), Some(""));
    }

    #[test]
    fn the_sandbox_toolchain_is_the_one_the_extractor_asks_for() {
        let extractor = include_str!("../../extractor/src/toolchain.rs");
        assert!(
            extractor.contains(&format!("const FIXED_RUST_TOOLCHAIN: &str = \"{EXTRACTOR_TOOLCHAIN}\";")),
            "EXTRACTOR_TOOLCHAIN must follow rust/extractor/src/toolchain.rs"
        );
    }

    #[test]
    fn built_packs_are_used_without_compiling_and_refused_when_stale() {
        let own = util::temp_dir("rustspector-own-packs").unwrap();
        let built = util::temp_dir("rustspector-built-packs").unwrap();
        let facts = built.join("satori/rust-spector-facts/0.1.0");
        let queries = built.join("codeql/rust-queries/0.1.48");
        std::fs::create_dir_all(&facts).unwrap();
        std::fs::create_dir_all(queries.join("codeql-suites")).unwrap();
        for (name, text) in FACTS_PACK {
            std::fs::write(facts.join(name), text).unwrap();
        }
        std::fs::write(queries.join("qlpack.yml"), "name: codeql/rust-queries\n").unwrap();
        std::fs::write(queries.join("codeql-suites/rust-security-extended.qls"), "").unwrap();
        let options = ScanOptions {
            language: crate::language::Language::Rust,
            threads: 2,
            ram_mb: 2000,
            timeout: Duration::from_secs(60),
            suite: None,
            threat_models: vec!["local".to_string()],
            no_models: false,
            ql_root: None,
            packs: Some(built.clone()),
            runtime: ScanRuntime::Docker,
        };
        let resolved = Queries::resolve(&options, &own).unwrap();
        assert!(resolved.suite.ends_with("codeql/rust-queries/0.1.48/codeql-suites/rust-security-extended.qls"));
        assert_eq!(resolved.facts, Some(facts.clone()));
        let arguments = CodeQl::analyze_arguments(&options, &resolved, &|path| {
            path.strip_prefix(&built).map(|inside| format!("/opt/rs-compiled/{}", inside.display())).unwrap_or_else(|_| "/work/packs".to_string())
        });
        assert_eq!(arguments[0], "/opt/rs-compiled/codeql/rust-queries/0.1.48/codeql-suites/rust-security-extended.qls");
        assert_eq!(arguments[1], "/opt/rs-compiled/satori/rust-spector-facts/0.1.0");
        assert_eq!(&arguments[2..4], ["--additional-packs", "/work/packs"]);
        assert!(arguments.contains(&"--threat-model=local".to_string()));
        assert!(arguments.windows(2).any(|pair| pair == ["--model-packs", MODELS_PACK_NAME]));

        std::fs::write(facts.join("SinkFacts.ql"), "select 1").unwrap();
        let stale = Queries::resolve(&options, &own).err().map(|error| error.to_string()).unwrap_or_default();
        assert!(stale.contains("rebuild them"), "{stale}");
        for directory in [own, built] {
            let _ = std::fs::remove_dir_all(directory);
        }
    }

    #[test]
    fn the_embedded_packs_declare_their_names() {
        assert!(FACTS_PACK[0].1.contains("name: satori/rust-spector-facts"));
        assert!(MODELS_PACK[0].1.contains(&format!("name: {MODELS_PACK_NAME}")));
    }
}

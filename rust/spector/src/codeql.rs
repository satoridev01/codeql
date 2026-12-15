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
    ("std-path.model.yml", include_str!("../ql/models/std-path.model.yml")),
];

const MODELS_PACK_NAME: &str = "satori/rust-spector-models";

pub struct CodeQl {
    pub binary: PathBuf,
    pub version: String,
}

pub struct ScanOptions {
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

impl CodeQl {
    /// Finds a CLI: `RUSTSPECTOR_CODEQL`, then the adapter's own install, then `PATH`.
    pub fn locate() -> Option<CodeQl> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(path) = std::env::var_os("RUSTSPECTOR_CODEQL") {
            candidates.push(PathBuf::from(path));
        }
        candidates.push(install_root().join("codeql").join("codeql"));
        candidates.push(PathBuf::from("codeql"));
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

    /// Builds the database and runs the queries. Returns the SARIF log's text.
    pub fn scan(&self, source_root: &Path, work: &Path, options: &ScanOptions) -> Result<String> {
        let database = work.join("db");
        let sarif = work.join("results.sarif");
        let threads = format!("--threads={}", options.threads);
        let started = std::time::Instant::now();
        let created = util::run(
            self.command()
                .args(["database", "create"])
                .arg(&database)
                .args(["--language=rust", "--overwrite", &threads, "--source-root"])
                .arg(source_root),
            None,
            options.timeout,
        );
        if !created.ok() {
            bail!("CodeQL could not build the database:\n{}", util::tail(&created.combined(), 40));
        }
        let packs = write_packs()?;
        let remaining = options.timeout.saturating_sub(started.elapsed()).max(Duration::from_secs(60));
        let suite = match (&options.suite, &options.ql_root) {
            (Some(suite), _) => suite.clone(),
            (None, Some(root)) => root.join(SOURCE_SUITE).to_string_lossy().into_owned(),
            (None, None) => DEFAULT_SUITE.to_string(),
        };
        let mut search = packs.clone().into_os_string();
        if let Some(root) = &options.ql_root {
            if !root.join(SOURCE_SUITE).is_file() {
                bail!("`{}` is not a checkout of this repository: it has no {SOURCE_SUITE}", root.display());
            }
            search.push(":");
            search.push(root);
        }
        let mut analyze = self.command();
        analyze
            .args(["database", "analyze"])
            .arg(&database)
            .arg(&suite)
            .arg(packs.join("facts"))
            .arg("--additional-packs")
            .arg(&search)
            .args(["--format=sarif-latest", "--no-sarif-add-snippets", &threads])
            .arg(format!("--ram={}", options.ram_mb))
            .arg("--output")
            .arg(&sarif);
        if !options.no_models {
            analyze.args(["--model-packs", MODELS_PACK_NAME]);
        }
        for model in &options.threat_models {
            analyze.arg(format!("--threat-model={model}"));
        }
        let analyzed = util::run(&mut analyze, None, remaining);
        // The database holds the extracted source of every dependency; it is hundreds of
        // megabytes for a small project and has no use once the queries have run.
        let _ = std::fs::remove_dir_all(&database);
        if !analyzed.ok() {
            bail!("CodeQL could not run the queries:\n{}", util::tail(&analyzed.combined(), 40));
        }
        std::fs::read_to_string(&sarif).with_context(|| format!("reading {}", sarif.display()))
    }
}

/// Writes the embedded fact queries and model rows where the CLI can load them. The
/// directory is named after their content, so a new adapter version never reuses a stale
/// compilation cache.
fn write_packs() -> Result<PathBuf> {
    let mut digest_input = String::new();
    for (name, text) in FACTS_PACK.iter().chain(MODELS_PACK) {
        digest_input.push_str(name);
        digest_input.push('\0');
        digest_input.push_str(text);
        digest_input.push('\0');
    }
    let digest = util::sha256_hex(digest_input.as_bytes());
    let root = util::cache_dir().join("packs").join(&digest[..16]);
    for (directory, files) in [("facts", FACTS_PACK), ("models", MODELS_PACK)] {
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
    eprintln!("rustspector: downloading CodeQL {CODEQL_VERSION} ({platform}) from github.com");
    let downloaded = util::run(
        Command::new("curl")
            .args(["--proto", "=https", "--tlsv1.2", "-fsSL", "--retry", "3", "-o"])
            .arg(&archive)
            .arg(&url),
        None,
        Duration::from_secs(3600),
    );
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
    fn the_embedded_packs_declare_their_names() {
        assert!(FACTS_PACK[0].1.contains("name: satori/rust-spector-facts"));
        assert!(MODELS_PACK[0].1.contains(&format!("name: {MODELS_PACK_NAME}")));
    }
}

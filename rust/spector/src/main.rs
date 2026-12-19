//! RustSpector: the spector adapter for Rust, on top of CodeQL.
//!
//! `scan` runs CodeQL's Rust security queries and turns the results into candidates.
//! `verify` builds the program, drives each candidate from the outside and proves it with a
//! per-run oracle, then asks a model for a fix and proves the fix. `replay` repeats one
//! finding of a report, for review and backfill.

mod build_agent;
mod callback;
mod candidates;
mod classes;
mod codeql;
mod convention_signin;
mod conventions;
mod crawl;
mod driver;
mod exploit;
mod framework_signin;
mod fix;
mod go_facts;
mod hint;
mod instrument;
mod instrument_lines;
mod language;
mod jwt;
mod license;
mod marker;
mod mcp;
mod model;
mod online;
mod progress;
mod promote;
mod project;
mod learned;
mod repair;
mod report;
mod route_files;
mod routes;
mod sandbox;
mod sarif;
mod signin;
mod switches;
mod util;
mod verify;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::model::{CandidateFile, Git, Report, Severity, Tool};
use crate::progress::Progress;
use crate::verify::{Runtime, RuntimeUnavailable, VerifyOptions};

const EXIT_FINDINGS: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_ENGINE: u8 = 3;

#[derive(Parser)]
#[command(name = "codeql-spector", version, about = "Builds, exploits and fixes what CodeQL reports")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Analyze a repository with CodeQL; optionally verify and fix what it reports
    Scan(ScanArgs),
    /// Build, exploit and fix the candidates of an earlier scan
    Verify(VerifyCommand),
    /// Repeat one finding of a report: its exploit and, when it has one, its fix
    Replay(ReplayArgs),
    /// List the HTTP entry points recovered from the source
    Routes { path: PathBuf },
    /// Research recently pushed public repositories autonomously
    #[command(disable_help_flag = true)]
    Online {
        /// Options of the online controller (`codeql-spector online --help` lists them)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Download the pinned CodeQL bundle
    InstallCodeql,
    /// Build the sandbox and browser images when they are missing and print their tags
    BaseImage,
    /// Show what this host can and cannot do
    Doctor,
    /// Run the host's download proxy, through which every download of the containers and clones
    /// goes within one bandwidth budget (`SPECTOR_DOWNLOAD_KBPS`, 300 KB/s); the first download
    /// starts it in the background
    DownloadProxy(DownloadProxyArgs),
    /// Remove what earlier runs left in Docker
    Clean {
        /// Also remove the dependency caches and the base image
        #[arg(long)]
        caches: bool,
    },
}

#[derive(Args)]
struct DownloadProxyArgs {
    /// Make sure the host's proxy runs (starting it in the background) and print where it
    /// listens, as JSON
    #[arg(long, conflicts_with_all = ["set_kbps", "stop"])]
    ensure: bool,
    /// Change the host's budget, in KB/s for all connections and both directions together (0:
    /// unlimited); the running proxy takes it within seconds, and it stays until changed again
    #[arg(long, value_name = "KBPS", conflicts_with = "stop")]
    set_kbps: Option<u64>,
    /// Stop the host's proxy (the next download starts another)
    #[arg(long)]
    stop: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    /// The shape Satori's findings parser reads
    Json,
    /// The spector adapter contract
    Spector,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum VerifyMode {
    /// Skip verification when no sandbox runtime is available
    BestEffort,
    /// Fail when no sandbox runtime is available
    Strict,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ScanRuntimeArg {
    /// On this host: the extractor runs the project's build scripts, so only for trusted code
    Host,
    /// In containers without network
    Docker,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RuntimeArg {
    Auto,
    Docker,
    Local,
}

#[derive(Args)]
struct OutputArgs {
    #[arg(short = 'f', long, value_enum, default_value = "text")]
    format: Format,
    /// Same as `--format json`
    #[arg(long, hide = true)]
    json: bool,
    /// Write the report here instead of standard output
    #[arg(short = 'o', long)]
    output: Option<PathBuf>,
    /// Leave out findings below this severity
    #[arg(long, value_parser = parse_severity, default_value = "low")]
    min_severity: Severity,
    /// Exit 1 when a finding at or above this severity exists
    #[arg(long, value_parser = parse_severity)]
    fail_on: Option<Severity>,
}

#[derive(Args)]
struct VerifyArgs {
    /// The language to analyze (rust, go, java, javascript, python, ruby, csharp); detected from
    /// the checkout's nearest manifest when absent
    #[arg(long, env = "SPECTOR_LANGUAGE")]
    language: Option<String>,
    /// Sandbox runtime
    #[arg(long, value_enum, default_value = "auto")]
    runtime: RuntimeArg,
    /// Same as `--runtime local`
    #[arg(long)]
    local: bool,
    /// Ask a model for a fix of every verified finding and prove it
    #[arg(long)]
    fix: bool,
    /// Only replay recorded fixes; never call a model
    #[arg(long)]
    no_fix_llm: bool,
    /// Model candidates per finding
    #[arg(long, default_value_t = 3)]
    fix_attempts: usize,
    /// Seconds to prove a fix for one finding
    #[arg(long, default_value_t = 1200)]
    fix_timeout: u64,
    /// Model for fix candidates (the `claude` CLI's own default otherwise)
    #[arg(long)]
    fix_model: Option<String>,
    /// Write proven fixes here as replayable examples
    #[arg(long)]
    stage_fixes: Option<PathBuf>,
    /// Candidates driven per repository
    #[arg(long, default_value_t = 5)]
    max_candidates: usize,
    /// Programs of one repository planned, built and started (a training repository's labs
    /// are one each)
    #[arg(long, default_value_t = crate::verify::MAX_PROGRAMS)]
    max_programs: usize,
    /// A model plans each program's build first, before an earlier run's plan or a stack's
    /// convention (a first pass over repositories of stacks without conventions)
    #[arg(long)]
    plan_by_model: bool,
    /// Verify only this finding (repeatable; the order is the priority)
    #[arg(long = "verify-fingerprint")]
    fingerprints: Vec<String>,
    /// Stop after the first verified finding
    #[arg(long)]
    verify_until_first: bool,
    /// Seconds the compilation may take
    #[arg(long, default_value_t = 1800)]
    build_timeout: u64,
    /// Seconds the program may take to listen
    #[arg(long, default_value_t = 90)]
    start_timeout: u64,
    /// Until this many seconds after the engine started, a program that verified none of the
    /// candidates the budget allowed is attacked with more of them, over the budget (at most 32),
    /// without a model; 0: none
    #[arg(long, default_value_t = 0)]
    reserve_until: u64,
}

#[derive(Args)]
struct ScanArgs {
    /// The repository to analyze
    path: PathBuf,
    /// Write the candidates here (the input of `verify`)
    #[arg(long)]
    out: Option<PathBuf>,
    /// Build, exploit and prove each finding
    #[arg(long, value_enum, num_args = 0..=1, default_missing_value = "best-effort", require_equals = true)]
    verify: Option<VerifyMode>,
    #[command(flatten)]
    verification: VerifyArgs,
    #[command(flatten)]
    output: OutputArgs,
    /// Keep verifying when CodeQL could not extract every file
    #[arg(long)]
    allow_incomplete: bool,
    /// Use this SARIF log instead of running CodeQL
    #[arg(long)]
    sarif: Option<PathBuf>,
    /// Keep CodeQL's SARIF log here
    #[arg(long)]
    keep_sarif: Option<PathBuf>,
    /// Download the pinned CodeQL bundle when no CLI is found
    #[arg(long)]
    install_codeql: bool,
    /// State that a GitHub Advanced Security license covers this codebase
    #[arg(long, env = "RUSTSPECTOR_CODEQL_LICENSED", value_parser = clap::builder::FalseyValueParser::new())]
    codeql_licensed: bool,
    /// State that this run tests CodeQL queries released under an OSI-approved license against
    /// a known-vulnerable benchmark application (a use the CodeQL terms allow on any codebase)
    #[arg(long, env = "RUSTSPECTOR_CODEQL_QUERY_TEST", value_parser = clap::builder::FalseyValueParser::new())]
    codeql_query_test: bool,
    /// A query suite or pack to run instead of the Rust security-extended suite
    #[arg(long)]
    suite: Option<String>,
    /// Extra threat model to enable (repeatable): local, commandargs, environment, file, stdin
    #[arg(long = "threat-model")]
    threat_models: Vec<String>,
    /// Leave out the adapter's own model rows
    #[arg(long)]
    no_models: bool,
    /// Compile and run the queries from this checkout of the repository instead of the
    /// bundle's precompiled pack (needed for the branch's own QL library changes)
    #[arg(long, env = "RUSTSPECTOR_QL_ROOT")]
    ql_root: Option<PathBuf>,
    /// Run the queries from packs built once with `scripts/build-packs.sh` (the branch's
    /// queries and the adapter's fact queries, compiled), instead of the bundle's pack
    #[arg(long, env = "RUSTSPECTOR_PACKS")]
    packs: Option<PathBuf>,
    /// Where CodeQL builds the database. Building one runs the project's build scripts and
    /// procedural macros: use `docker` for a repository nobody has reviewed
    #[arg(long, value_enum, env = "RUSTSPECTOR_SCAN_RUNTIME", default_value = "host")]
    scan_runtime: ScanRuntimeArg,
    #[arg(long, default_value_t = default_threads())]
    threads: usize,
    /// Memory for the CodeQL evaluator, in MB
    #[arg(long, default_value_t = 6000)]
    ram: usize,
    /// Seconds the analysis may take
    #[arg(long, default_value_t = 3600)]
    scan_timeout: u64,
}

#[derive(Args)]
struct VerifyCommand {
    /// The repository the candidates were found in
    path: PathBuf,
    /// The candidate file written by `scan --out`
    #[arg(long)]
    candidates: PathBuf,
    /// Write the report (spector contract) here
    #[arg(long)]
    out: PathBuf,
    /// Fail when no sandbox runtime is available
    #[arg(long)]
    strict: bool,
    #[command(flatten)]
    verification: VerifyArgs,
    #[command(flatten)]
    output: OutputArgs,
}

#[derive(Args)]
struct ReplayArgs {
    /// The repository, at the revision the report was made from
    path: PathBuf,
    #[arg(long)]
    report: PathBuf,
    #[arg(long)]
    fingerprint: String,
    #[arg(long, value_enum, default_value = "auto")]
    runtime: RuntimeArg,
}

fn default_threads() -> usize {
    std::thread::available_parallelism().map(usize::from).unwrap_or(4).clamp(1, 8)
}

fn parse_severity(text: &str) -> Result<Severity, String> {
    Severity::parse(text).ok_or_else(|| format!("`{text}` is not one of low, medium, high, critical"))
}

/// Source files are parsed recursively, and a hostile repository can nest expressions deeply
/// enough to overflow an ordinary stack, which aborts the process instead of failing one
/// file. The work therefore runs on a thread with a stack that such input does not exhaust.
const STACK_BYTES: usize = 1 << 30;

fn main() -> ExitCode {
    let worker = std::thread::Builder::new().name("rustspector".to_string()).stack_size(STACK_BYTES).spawn(run);
    match worker.map(|handle| handle.join()) {
        Ok(Ok(code)) => code,
        Ok(Err(_)) => ExitCode::from(EXIT_ENGINE),
        Err(error) => {
            eprintln!("codeql-spector: could not start: {error}");
            ExitCode::from(EXIT_ENGINE)
        }
    }
}

/// When the engine started: `--reserve-until` counts from it.
fn engine_started() -> Instant {
    static STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *STARTED.get_or_init(Instant::now)
}

fn run() -> ExitCode {
    engine_started();
    let cli = Cli::parse();
    let outcome = match cli.command {
        Commands::Scan(args) => scan(args),
        Commands::Verify(args) => verify_command(args),
        Commands::Replay(args) => replay(args),
        Commands::Routes { path } => routes_command(&path),
        Commands::Online { args } => online::run(&args),
        Commands::InstallCodeql => codeql::install_bundle().map(|binary| {
            println!("{}", binary.display());
            0
        }),
        Commands::BaseImage => sandbox::docker::ensure_base_image()
            .and_then(|base| sandbox::docker::ensure_browser_image().map(|browser| (base, browser)))
            .map(|(base, browser)| {
                println!("{base}\n{browser}");
                0
            })
            .map_err(|error| anyhow!(error.message().to_string())),
        Commands::Doctor => Ok(doctor()),
        Commands::DownloadProxy(args) => download_proxy(&args),
        Commands::Clean { caches } => {
            for removed in sandbox::docker::clean(caches) {
                println!("removed {removed}");
            }
            Ok(0)
        }
    };
    match outcome {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            if error.downcast_ref::<RuntimeUnavailable>().is_some() || error.downcast_ref::<Usage>().is_some() {
                eprintln!("codeql-spector: {error}");
                return ExitCode::from(EXIT_USAGE);
            }
            eprintln!("codeql-spector: {error:#}");
            ExitCode::from(EXIT_ENGINE)
        }
    }
}

/// A refusal that is the caller's to resolve: exit 2.
#[derive(Debug)]
struct Usage(String);

impl std::fmt::Display for Usage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Usage {}

fn repository_root(path: &Path) -> Result<PathBuf> {
    let root = std::fs::canonicalize(path).with_context(|| format!("`{}` does not exist", path.display()))?;
    if !root.is_dir() {
        return Err(Usage(format!("`{}` is not a directory", path.display())).into());
    }
    Ok(root)
}

fn git_info(root: &Path) -> Option<Git> {
    let git = |args: &[&str]| -> Option<String> {
        let output = util::run(Command::new("git").arg("-C").arg(root).args(args), None, Duration::from_secs(20));
        output.ok().then(|| output.out().trim().to_string())
    };
    let revision = git(&["rev-parse", "HEAD"])?;
    let repository = git(&["remote", "get-url", "origin"]).map(|url| {
        let trimmed = url.trim_end_matches(".git").trim_end_matches('/');
        let mut parts = trimmed.rsplit(['/', ':']);
        match (parts.next(), parts.next()) {
            (Some(name), Some(owner)) if !owner.is_empty() && !owner.contains('.') => format!("{owner}/{name}"),
            _ => trimmed.to_string(),
        }
    });
    let dirty = git(&["status", "--porcelain"]).is_some_and(|status| !status.is_empty());
    Some(Git { repository, revision: Some(revision), dirty })
}

fn verify_options(args: &VerifyArgs, strict: bool) -> VerifyOptions {
    let sandbox_options = sandbox::Options {
        build_timeout: Duration::from_secs(args.build_timeout),
        start_timeout: Duration::from_secs(args.start_timeout),
        ..sandbox::Options::default()
    };
    let runtime = match (args.local, args.runtime) {
        (true, _) | (_, RuntimeArg::Local) => Runtime::Local,
        (_, RuntimeArg::Docker) => Runtime::Docker,
        // The adapter contract lets a controller choose the runtime through the environment.
        (_, RuntimeArg::Auto) => match std::env::var("SPECTOR_RUNTIME").as_deref() {
            Ok("docker") => Runtime::Docker,
            Ok("local") => Runtime::Local,
            _ => Runtime::Auto,
        },
    };
    let fix = args.fix.then(|| fix::FixOptions {
        llm: !args.no_fix_llm,
        attempts: args.fix_attempts.max(1),
        model: args.fix_model.clone(),
        timeout: Duration::from_secs(args.fix_timeout),
        call_timeout: Duration::from_secs(300),
        recipes: std::env::var_os("SPECTOR_FIX_RECIPES").map(PathBuf::from),
        stage: args.stage_fixes.clone(),
        feedback: std::env::var("SPECTOR_FIX_REVIEW_FEEDBACK").ok().filter(|text| !text.trim().is_empty()),
    });
    VerifyOptions {
        language: args.language.as_deref().and_then(crate::language::Language::from_name),
        runtime,
        strict,
        max_candidates: args.max_candidates.max(1),
        max_programs: args.max_programs.max(1),
        plan_by_model: args.plan_by_model,
        only: args.fingerprints.clone(),
        until_first: args.verify_until_first,
        fix,
        sandbox: sandbox_options,
        reserve_until: (args.reserve_until > 0).then(|| engine_started() + Duration::from_secs(args.reserve_until)),
    }
}

fn emit(mut report: Report, output: &OutputArgs) -> Result<u8> {
    report::retain_severity(&mut report, output.min_severity);
    let format = if output.json { Format::Json } else { output.format };
    let text = match format {
        Format::Text => report::to_text(&report),
        Format::Json => report::to_satori_json(&report),
        Format::Spector => report::to_spector_json(&report),
    };
    match &output.output {
        Some(path) => write_atomically(path, &text)?,
        None => println!("{}", text.trim_end()),
    }
    Ok(match output.fail_on {
        Some(level) if report::has_finding_at(&report, level) => EXIT_FINDINGS,
        _ => 0,
    })
}

fn write_atomically(path: &Path, text: &str) -> Result<()> {
    let temporary = path.with_extension(format!("tmp-{}", util::hex(&util::random_bytes(4))));
    std::fs::write(&temporary, text).with_context(|| format!("writing {}", temporary.display()))?;
    std::fs::rename(&temporary, path).with_context(|| format!("writing {}", path.display()))
}

fn scan(args: ScanArgs) -> Result<u8> {
    let root = repository_root(&args.path)?;
    let mut notes = Vec::new();
    let sarif_text = match &args.sarif {
        Some(path) => std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
        None => {
            // The engine's terms limit which codebases it may analyze.
            let found = license::detect(&root);
            match &found {
                license::Finding::Open { spdx, evidence } => {
                    notes.push(format!("license: {spdx} ({evidence}); the CodeQL terms allow analyzing open-source codebases"));
                }
                _ if args.codeql_licensed => {
                    notes.push("no OSI-approved license was found; CodeQL ran because the operator stated that a GitHub Advanced Security license covers this codebase".to_string());
                }
                _ if args.codeql_query_test => {
                    notes.push("no OSI-approved license was found; CodeQL ran because the operator stated that this run tests CodeQL queries released under an OSI-approved license against a known-vulnerable benchmark application".to_string());
                }
                _ => return Err(Usage(license::refusal(&found)).into()),
            }
            let engine = codeql::CodeQl::locate_or_install(args.install_codeql).map_err(|error| Usage(error.to_string()))?;
            if let Some(note) = engine.version_note() {
                notes.push(note);
            }
            let work = util::temp_dir("rustspector-scan").context("creating a work directory")?;
            let language = args
                .verification
                .language
                .as_deref()
                .and_then(crate::language::Language::from_name)
                .unwrap_or_else(|| crate::language::Language::detect(&root));
            if language != crate::language::Language::Rust {
                notes.push(format!("the checkout is analyzed as {} (its manifest is nearest the root)", language.codeql()));
            }
            let options = codeql::ScanOptions {
                language,
                threads: args.threads.max(1),
                ram_mb: args.ram,
                timeout: Duration::from_secs(args.scan_timeout),
                suite: args.suite.clone(),
                threat_models: args.threat_models.clone(),
                no_models: args.no_models,
                ql_root: args.ql_root.clone(),
                // Resolved once, here: a controller swaps in newly built packs by moving a
                // symbolic link, and one scan must use one version throughout.
                packs: args.packs.as_ref().map(|path| std::fs::canonicalize(path).unwrap_or_else(|_| path.clone())),
                runtime: match args.scan_runtime {
                    ScanRuntimeArg::Host => codeql::ScanRuntime::Host,
                    ScanRuntimeArg::Docker => codeql::ScanRuntime::Docker,
                },
            };
            let scanned = engine.scan(&root, &work, &options);
            let _ = std::fs::remove_dir_all(&work);
            let (sarif, lacking) = scanned?;
            notes.extend(lacking);
            sarif
        }
    };
    if let Some(path) = &args.keep_sarif {
        write_atomically(path, &sarif_text)?;
    }
    let log = sarif::parse(&sarif_text)?;
    let project = routes::Project::load(&root);
    let built = candidates::build(&root, &log, &project);
    notes.extend(built.notes);
    if !log.complete() {
        notes.push(format!(
            "CodeQL could not extract every file ({} with errors, {} extraction errors); flows may be missing",
            log.files_with_errors, log.extraction_errors
        ));
    }
    let file = CandidateFile { tool: Tool::current(), git: git_info(&root), complete: log.complete(), notes, candidates: built.candidates };
    if let Some(path) = &args.out {
        write_atomically(path, &serde_json::to_string_pretty(&file)?)?;
    }

    let incomplete = !file.complete && !args.allow_incomplete;
    let report = match args.verify {
        Some(_) if incomplete => {
            eprintln!("codeql-spector: the analysis is incomplete, so verification was skipped (pass --allow-incomplete to verify what was found)");
            verify::unverified(&root, &file)
        }
        Some(mode) => {
            let options = verify_options(&args.verification, mode == VerifyMode::Strict);
            verify::verify(&root, &file, &options, &Progress::from_env())?
        }
        None => verify::unverified(&root, &file),
    };
    let code = emit(report, &args.output)?;
    Ok(if incomplete { EXIT_ENGINE } else { code })
}

fn verify_command(args: VerifyCommand) -> Result<u8> {
    let root = repository_root(&args.path)?;
    let file = verify::read_candidates(&args.candidates)?;
    let options = verify_options(&args.verification, args.strict);
    let report = verify::verify(&root, &file, &options, &Progress::from_env())?;
    // The contract shape is always written, even when the run stopped early.
    write_atomically(&args.out, &report::to_spector_json(&report))?;
    if args.output.output.is_some() || args.output.json || args.output.format != Format::Text {
        return emit(report, &args.output);
    }
    eprint!("{}", report::to_text(&report));
    Ok(match args.output.fail_on {
        Some(level) if report::has_finding_at(&report, level) => EXIT_FINDINGS,
        _ => 0,
    })
}

/// Repeats one finding. Exit 0 when the exploit reproduces (and, when the report carries a
/// fix, the fix is proven again); 1 otherwise.
fn replay(args: ReplayArgs) -> Result<u8> {
    let root = repository_root(&args.path)?;
    let text = std::fs::read_to_string(&args.report).with_context(|| format!("reading {}", args.report.display()))?;
    let report = report::from_json(&text)?;
    let finding = report
        .findings
        .iter()
        .find(|finding| finding.candidate.fingerprint == args.fingerprint)
        .ok_or_else(|| Usage(format!("the report has no finding with fingerprint {}", args.fingerprint)))?;
    let recorded_diff = finding.fix.as_ref().and_then(|fix| fix.diff.clone());

    // A recorded diff is replayed through the fix proof, without a model.
    let mut store = None;
    if let Some(diff) = &recorded_diff {
        let file = &finding.candidate.sink.file;
        let pristine = std::fs::read_to_string(root.join(file)).with_context(|| format!("reading {file}"))?;
        let patched = apply_diff(file, &pristine, diff)?;
        let directory = util::temp_dir("rustspector-replay").context("creating a work directory")?;
        fix::record_fix(&directory, &args.fingerprint, &util::sha256_hex(pristine.as_bytes()), file, &patched);
        store = Some(directory);
    }
    let file = CandidateFile {
        tool: Tool::current(),
        git: report.git.clone(),
        complete: report.complete,
        notes: Vec::new(),
        candidates: vec![finding.candidate.clone()],
    };
    let options = VerifyOptions {
        language: None,
        runtime: match args.runtime {
            RuntimeArg::Local => Runtime::Local,
            RuntimeArg::Docker => Runtime::Docker,
            RuntimeArg::Auto => Runtime::Auto,
        },
        strict: true,
        max_candidates: 1,
        max_programs: crate::verify::MAX_PROGRAMS,
        plan_by_model: false,
        only: vec![args.fingerprint.clone()],
        until_first: false,
        fix: store.as_ref().map(|store| fix::FixOptions {
            llm: false,
            attempts: 1,
            model: None,
            timeout: Duration::from_secs(1200),
            call_timeout: Duration::from_secs(300),
            recipes: Some(store.clone()),
            stage: None,
            feedback: None,
        }),
        sandbox: sandbox::Options::default(),
        reserve_until: None,
    };
    let replayed = verify::verify(&root, &file, &options, &Progress::from_env());
    if let Some(store) = store {
        let _ = std::fs::remove_dir_all(store);
    }
    let replayed = replayed?;
    let again = replayed.findings.first().ok_or_else(|| anyhow!("the replay produced no finding"))?;
    let reproduced = again.exploitation.is_verified();
    let fix_proven = again.fix.as_ref().map(|fix| fix.outcome == "proven");
    let summary = serde_json::json!({
        "fingerprint": args.fingerprint,
        "reproduced": reproduced,
        "fix_proven": fix_proven,
        "exploitation": again.exploitation,
        "fix": again.fix,
    });
    println!("{}", serde_json::to_string_pretty(&summary)?);
    let ok = reproduced && (recorded_diff.is_none() || fix_proven == Some(true));
    Ok(if ok { 0 } else { EXIT_FINDINGS })
}

/// Applies a unified diff to one file's text with `patch`, in a scratch directory.
fn apply_diff(file: &str, pristine: &str, diff: &str) -> Result<String> {
    let directory = util::temp_dir("rustspector-patch").context("creating a work directory")?;
    let target = directory.join(file);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&target, pristine)?;
    let applied = util::run(
        Command::new("patch").args(["-p1", "--no-backup-if-mismatch", "-s", "-d"]).arg(&directory),
        Some(diff.as_bytes()),
        Duration::from_secs(60),
    );
    let patched = std::fs::read_to_string(&target);
    let _ = std::fs::remove_dir_all(&directory);
    if !applied.ok() {
        bail!("the recorded diff does not apply to `{file}` at this revision: {}", applied.combined().trim());
    }
    Ok(patched?)
}

fn routes_command(path: &Path) -> Result<u8> {
    let root = repository_root(path)?;
    let project = routes::Project::load(&root);
    for route in project.routes() {
        let handler = match &route.handler {
            routes::Handler::Function { name, file, line } => format!("{name} ({file}:{line})"),
            routes::Handler::Closure { file, start, .. } => format!("closure ({file}:{})", start.0),
            routes::Handler::Unresolved { expr } => format!("unresolved `{expr}`"),
        };
        println!("{:<7} {:<40} {}", route.method, route.path, handler);
    }
    for file in project.unparsed() {
        eprintln!("not parsed: {file}");
    }
    Ok(0)
}

fn download_proxy(args: &DownloadProxyArgs) -> Result<u8> {
    use sandbox::proxy;
    if args.ensure {
        return match proxy::ensure() {
            Some(state) => {
                println!("{}", serde_json::to_string(&state)?);
                Ok(0)
            }
            None => Err(anyhow!("the host's download proxy is off or could not be started")),
        };
    }
    if let Some(kbps) = args.set_kbps {
        proxy::set_kbps(kbps).context("writing the host's budget")?;
        println!("the host's download budget is {kbps} KB/s{}", if kbps == 0 { " (unlimited)" } else { "" });
        return Ok(0);
    }
    if args.stop {
        println!("{}", if proxy::stop() { "the host's download proxy was asked to stop" } else { "no download proxy runs on this host" });
        return Ok(0);
    }
    proxy::serve_host()
}

fn doctor() -> u8 {
    let check = |name: &str, state: Result<String, String>| -> bool {
        match state {
            Ok(detail) => {
                println!("ok       {name}: {detail}");
                true
            }
            Err(detail) => {
                println!("missing  {name}: {detail}");
                false
            }
        }
    };
    let engine = codeql::CodeQl::locate();
    let scan_ready = check(
        "codeql",
        match &engine {
            Some(engine) => Ok(format!("{} at {}", engine.version, engine.binary.display())),
            None => Err(format!("not found; `codeql-spector install-codeql` downloads {}", codeql::CODEQL_VERSION)),
        },
    );
    if let Some(note) = engine.as_ref().and_then(|engine| engine.version_note()) {
        println!("note     {note}");
    }
    let cargo = check(
        "cargo",
        if util::program_exists("cargo") { Ok("on PATH (the CodeQL extractor needs it)".to_string()) } else { Err("not on PATH".to_string()) },
    );
    let docker = check(
        "docker",
        if sandbox::docker::available() { Ok("daemon answers".to_string()) } else { Err("no daemon answers".to_string()) },
    );
    // The host-wide slots every engine process of this host shares (`sandbox::slots`).
    let slots = sandbox::slots::Slots::host();
    let pools: Vec<String> = [sandbox::slots::Pool::Deterministic, sandbox::slots::Pool::Ai, sandbox::slots::Pool::Downloads]
        .into_iter()
        .map(|pool| format!("{} {}/{}", pool.name(), slots.in_use(pool), slots.size(pool)))
        .collect();
    println!("note     slots in use on this host: {}", pools.join(", "));
    println!("note     download proxy: {}", sandbox::proxy::describe());
    let local = check(
        "local runtime",
        if sandbox::local::disposable() {
            Ok("this host is marked disposable".to_string())
        } else {
            Err("refused here (not a disposable host)".to_string())
        },
    );
    check("curl", if util::program_exists("curl") { Ok("on PATH".to_string()) } else { Err("not on PATH (the local runtime needs it)".to_string()) });
    check(
        "claude",
        if util::program_exists("claude") { Ok("on PATH (fix candidates)".to_string()) } else { Err("not on PATH; fixes are limited to recorded ones".to_string()) },
    );
    if scan_ready && cargo && (docker || local) {
        0
    } else {
        EXIT_FINDINGS
    }
}

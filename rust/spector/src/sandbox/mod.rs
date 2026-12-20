//! The disposable environment a candidate is proven in.
//!
//! Two runtimes implement the same operations. `docker` is the real sandbox: the program
//! runs in a container with no capabilities, a read-only root, an internal network and no
//! published port. `local` runs it as a child process and is refused outside a throwaway
//! environment (a Satori job, a CI container).

pub mod docker;
#[cfg(test)]
pub mod fake;
pub mod host;
pub mod local;
pub mod proxy;
pub mod scan;
pub mod services;
pub mod slots;

use std::path::PathBuf;
use std::time::Duration;

use crate::driver::{RequestSpec, Response};
use crate::project::Launch;

#[derive(Debug, Clone)]
pub struct Options {
    /// Limits of the running program.
    pub cpus: String,
    pub memory: String,
    /// The memory of a program a plan builds and starts (a Java application server, a Node
    /// monorepo): its working copy of the repository and the build's output live in its memory
    /// (`/app` is a tmpfs) beside the program. `SPECTOR_PROGRAM_MEMORY`, 6g by default.
    pub planned_memory: String,
    pub pids: u32,
    /// Limits of the compilation.
    pub build_jobs: usize,
    pub build_memory: String,
    pub build_timeout: Duration,
    pub start_timeout: Duration,
    /// Keep the compiled dependencies for the next run of the same dependency set.
    pub cache: bool,
    /// Extra label for every container, network and volume, so a controller can clean up.
    pub run_label: Option<String>,
    /// Relative CPU weight of every container (Docker's default is 1024). A controller that
    /// shares its host sets a lower one, so its builds yield under contention.
    pub cpu_shares: Option<u32>,
    /// The link is slow or shared: downloads use plain connections in parallel instead of
    /// one multiplexed connection (which gets one share of a saturated link), and retry more.
    pub slow_link: bool,
}

impl Options {
    /// Environment of a container that downloads dependencies.
    pub fn fetch_env(&self) -> Vec<String> {
        // A download that crawls (a large git dependency from a slow remote) is given up: it
        // holds cargo's package-cache lock, which every other fetch and build on the host waits
        // for. Below 2 KB/s for a minute (two on a slow link), the transfer is aborted.
        let settings: &[&str] = if self.slow_link {
            &["CARGO_HTTP_MULTIPLEXING=false", "CARGO_NET_RETRY=6", "CARGO_HTTP_TIMEOUT=120", "CARGO_HTTP_LOW_SPEED_LIMIT=1024"]
        } else {
            &["CARGO_HTTP_TIMEOUT=60", "CARGO_HTTP_LOW_SPEED_LIMIT=2048"]
        };
        settings.iter().flat_map(|pair| ["-e".to_string(), (*pair).to_string()]).collect()
    }
}

fn env_number<T: std::str::FromStr>(name: &str) -> Option<T> {
    std::env::var(name).ok().and_then(|value| value.trim().parse().ok())
}

/// A Docker memory size from the environment (`8g`, `512m`), when it is one.
fn env_memory(name: &str) -> Option<String> {
    let value = std::env::var(name).ok()?.trim().to_ascii_lowercase();
    let digits = value.trim_end_matches(['g', 'm']);
    (value.len() == digits.len() + 1 && !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())).then_some(value)
}

impl Default for Options {
    fn default() -> Options {
        let parallelism = std::thread::available_parallelism().map(usize::from).unwrap_or(4);
        Options {
            cpus: "2".to_string(),
            memory: "1g".to_string(),
            planned_memory: env_memory("SPECTOR_PROGRAM_MEMORY").unwrap_or_else(|| "6g".to_string()),
            pids: 256,
            build_jobs: env_number::<usize>("SPECTOR_BUILD_JOBS").filter(|jobs| (1..=64).contains(jobs)).unwrap_or(parallelism.clamp(1, 8)),
            build_memory: env_memory("SPECTOR_BUILD_MEMORY").unwrap_or_else(|| "8g".to_string()),
            build_timeout: Duration::from_secs(1800),
            start_timeout: Duration::from_secs(90),
            cache: std::env::var("SPECTOR_IMAGE_CACHE").is_ok_and(|value| value == "1"),
            run_label: std::env::var("SPECTOR_RUN_LABEL").ok().filter(|label| {
                !label.is_empty()
                    && label.len() <= 64
                    && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            }),
            cpu_shares: env_number::<u32>("SPECTOR_CPU_SHARES").filter(|shares| (2..=262_144).contains(shares)),
            slow_link: std::env::var("SPECTOR_SLOW_LINK").is_ok_and(|value| value == "1"),
        }
    }
}

/// What is built and started.
#[derive(Debug, Clone)]
pub struct Target {
    /// The language the program is written in: which image builds and runs it.
    pub language: crate::language::Language,
    /// The instrumented copy of the repository, on this host.
    pub source: PathBuf,
    pub launch: Launch,
    /// Environment for the program, from the repository's example env file.
    pub env: Vec<(String, String)>,
    /// Arguments the program is started with.
    pub args: Vec<String>,
    /// Services the program needs beside it (a database, a cache).
    pub services: Vec<services::Service>,
    /// The directory the program is started in, relative to the repository root, when it is
    /// not the package's own (a workspace member that reads files of the workspace root).
    pub workdir: Option<String>,
    /// A candidate's oracle renders a response in a browser (a container of its own).
    pub renders_html: bool,
}

impl Target {
    /// Where the program starts, relative to the repository root.
    pub fn start_dir(&self) -> &str {
        self.workdir.as_deref().unwrap_or(&self.launch.package_dir)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageError {
    /// The project does not compile (in this environment).
    Build(String),
    /// It compiled but did not come up listening.
    Start(String),
    /// The sandbox itself failed; nothing can be concluded about the project.
    Infrastructure(String),
}

impl StageError {
    pub fn message(&self) -> &str {
        match self {
            StageError::Build(message) | StageError::Start(message) | StageError::Infrastructure(message) => message,
        }
    }
}

pub trait Sandbox {
    fn runtime(&self) -> &'static str;

    /// Compiles the source as it currently is and keeps the binary under `variant`.
    fn build(&mut self, variant: &str) -> Result<(), StageError>;

    /// Replaces one source file (relative to the repository root) for the next build.
    fn update_source(&mut self, file: &str, content: &str) -> Result<(), StageError>;

    /// Whether every variant runs from the one source tree (a program a plan starts from its
    /// sources, not a binary kept per variant): switching variants then means writing the
    /// variant's source back and building it again.
    fn variants_share_source(&self) -> bool {
        false
    }

    /// Takes another build agent's plan for the program: its stack, and its fetch, build and
    /// start commands, fetched again before the next build. Only a planned program can.
    fn replan(&mut self, _plan: &crate::build_agent::BuildPlan) -> Result<(), StageError> {
        Err(StageError::Build("this program was not built from a plan".to_string()))
    }

    /// Whether the sandbox's containers prove a model's fix from now on: AI work, which takes
    /// the host's AI slots (`slots`) from the next build or start on.
    fn set_model_fix(&mut self, _proving: bool) {}

    /// How long the sandbox has waited for the host's slots so far: a stage's clock leaves it out.
    fn slot_wait(&self) -> Duration {
        Duration::ZERO
    }

    /// Starts `variant` with a fresh copy of the source tree as its working state, and
    /// returns once it accepts HTTP. Any earlier instance is stopped first.
    fn start(&mut self, variant: &str) -> Result<(), StageError>;

    /// Whether the program is driven over its own protocol on a TCP port (a candidate whose
    /// input is the bytes written to its socket), from the next start on: a port it listens on
    /// is then ready without answering HTTP.
    fn set_raw_entry(&mut self, _raw: bool) {}

    /// Adds or replaces an environment variable for the next start.
    fn set_env(&mut self, key: &str, value: &str);

    /// The environment variables the verifier set for the program (`set_env` and the target's).
    fn settings(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// Removes an environment variable set with `set_env`, from the next start on.
    fn remove_env(&mut self, key: &str);

    /// Sets the arguments the program is started with from the next start on (a serving
    /// subcommand). None by default.
    fn set_args(&mut self, args: Vec<String>);

    /// Starts the program in this directory (relative to the repository root) from the next
    /// start on, instead of its package's.
    fn set_workdir(&mut self, directory: String);

    /// Makes the marker also answer under `host` (a registered Satori callback host) on the
    /// sandbox network, and name it as its base from then on. Returns whether it does.
    fn set_callback_host(&mut self, _host: &str) -> bool {
        false
    }

    /// Credentials the program wrote since it started (a token generated at first start, as
    /// `daemon.token` or `admin.token`): (path, value), most likely first.
    fn created_credentials(&mut self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// The small one-line files the program wrote since it started whose names say they hold
    /// a code a person reads at first start (`setup.code`, `invite_code`, `admin.pin`):
    /// (path, content).
    fn created_codes(&mut self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// Whether the program serves HTTPS, so its requests and PoCs use `https://`.
    fn tls(&self) -> bool {
        false
    }

    /// How the program ended, when it did and the runtime recorded it: its exit status, or
    /// 128 plus the signal that ended it.
    fn exit_status(&mut self) -> Option<i32> {
        None
    }

    /// Renders an HTML document in a headless browser with no network and returns the
    /// document as its scripts left it. Runtimes without a browser say so.
    fn render_html(&mut self, _html: &str) -> Result<String, String> {
        Err("this runtime has no browser".to_string())
    }

    /// Opens the program's page at `path` (with its query and fragment) in a headless browser
    /// that reaches only the program, runs its scripts, and returns the document as they left
    /// it: a single-page application's own code reads the URL. Runtimes without one say so.
    fn render_url(&mut self, _path: &str) -> Result<String, String> {
        Err("this runtime has no browser that reaches the program".to_string())
    }

    /// Gives the program an empty, writable directory at this absolute path from the next
    /// start on: one it wanted to create or write into outside its working tree. Returns
    /// whether the runtime can; one that runs the program on the host cannot.
    fn add_writable(&mut self, _directory: String) -> bool {
        false
    }

    /// Whether the started program is still running.
    fn alive(&mut self) -> bool;

    fn send(&mut self, spec: &RequestSpec) -> Response;

    /// Directory for canaries the program may read or execute, outside its working tree.
    fn canary_dir(&self) -> String;

    /// Empty directory outside the working tree where an exploit's effect is looked for.
    fn out_dir(&self) -> String;

    /// The program's working directory.
    fn app_dir(&self) -> String;

    /// Writes a file under the canary directory and returns its absolute path. `name` may name
    /// a file in a directory planted with `plant_dir`.
    fn plant(&mut self, name: &str, content: &str, executable: bool) -> Result<String, String>;

    /// Creates a directory (and its parents) under the canary directory, as the program's own
    /// user, and returns its absolute path.
    fn plant_dir(&mut self, name: &str) -> Result<String, String>;

    /// The names of the entries in a directory; `None` when it could not be listed (it does not
    /// exist, or the runtime did not answer).
    fn list_dir(&mut self, path: &str) -> Option<Vec<String>>;

    /// Writes a file under the program's working directory.
    fn plant_in_app(&mut self, relative: &str, content: &str) -> Result<(), String>;

    fn read_file(&mut self, path: &str) -> Option<String>;

    /// Names of the entries directly in the out directory.
    fn list_out(&mut self) -> Vec<String>;

    /// Paths, relative to the working directory, of files whose name contains `needle`.
    fn find_in_app(&mut self, needle: &str) -> Vec<String>;

    /// Whether an entry (a file or a directory) whose name contains `needle` exists anywhere
    /// the program may write: its directory, `/tmp`, `/data` and the directories it was given.
    fn written_anywhere(&mut self, needle: &str) -> bool {
        !self.find_in_app(needle).is_empty()
    }

    /// Runs a shell script in the application's container, as the program's user, with `input`
    /// on its standard input: what it printed, or why it failed.
    fn run_in_app(&mut self, _script: &str, _input: Option<&str>) -> Result<String, String> {
        Err("this runtime runs nothing beside the program".to_string())
    }

    /// Runs `command` in the container of `service`, one the sandbox runs beside the program
    /// (`services`), with `input` on its standard input: what it printed, or why it failed.
    fn run_in_service(&mut self, service: services::Service, _command: &[&str], _input: Option<&str>) -> Result<String, String> {
        Err(format!("this runtime runs no {} service beside the program: not available", service.name()))
    }

    /// Sink identifiers recorded since the last call; the record is cleared.
    fn take_sink_hits(&mut self) -> Vec<String>;

    /// Paths of every request the marker service has received.
    fn marker_paths(&mut self) -> Vec<String>;

    /// Every request the marker service has received, with where it came from and what made
    /// it, when the runtime records that; the paths alone otherwise.
    fn marker_requests(&mut self) -> Vec<crate::marker::Recorded> {
        self.marker_paths().into_iter().map(|path| crate::marker::Recorded { method: "GET".to_string(), path, ..Default::default() }).collect()
    }

    /// Base URL of the marker service as the program reaches it. `public` asks for the
    /// address on the public-looking control network, which only the Docker runtime has.
    fn marker_base(&self, public: bool) -> Option<String>;

    /// The end of the program's output.
    fn logs(&mut self) -> String;

    /// What the sandbox did or could not do that a reader of the report should know (a
    /// service it started, one it could not). Each note is returned once.
    fn take_notes(&mut self) -> Vec<String> {
        Vec::new()
    }

    /// The services running beside the program.
    fn services(&self) -> Vec<services::Service> {
        Vec::new()
    }

    fn teardown(&mut self);
}

/// A build input that does not exist: a directory a crate embeds (`#[derive(RustEmbed)]`,
/// `include_dir!`) or a file it includes (`include_str!`, `include_bytes!`). Such inputs are
/// usually produced by another build (a web frontend) that the repository does not commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingInput {
    /// Relative to the source root, normalized, never leaving it.
    pub path: String,
    pub directory: bool,
}

/// Normalizes `path` (as the compiler printed it, under `root`) to a path relative to `root`;
/// `None` when it is elsewhere or would leave it.
fn under(root: &str, path: &str) -> Option<String> {
    let rest = path.strip_prefix(root)?.trim_start_matches('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// The missing build inputs a failed build names, for a source tree at `root` as the
/// compiler saw it (`/src` in the Docker runtime).
pub fn missing_inputs(output: &str, root: &str) -> Vec<MissingInput> {
    let mut found: Vec<MissingInput> = Vec::new();
    let mut add = |path: &str, directory: bool| {
        if let Some(path) = under(root, path) {
            let input = MissingInput { path, directory };
            if !found.contains(&input) {
                found.push(input);
            }
        }
    };
    for line in output.lines() {
        // `#[derive(RustEmbed)] folder '/src/web/../dist' does not exist. cwd: '/src'`
        if let Some(rest) = line.split("folder '").nth(1) {
            if let Some((path, tail)) = rest.split_once('\'') {
                if tail.trim_start().starts_with("does not exist") {
                    add(path, true);
                }
            }
        }
        // `error: couldn't read `/src/templates/index.html`: No such file or directory (os error 2)`
        if let Some(rest) = line.split("couldn't read `").nth(1) {
            if let Some((path, tail)) = rest.split_once('`') {
                if tail.contains("No such file or directory") {
                    add(path, false);
                }
            }
        }
        // `include_dir!`: `= help: message: "/src/server/../web/dist" is not a directory`
        if let Some(rest) = line.split("message: \"").nth(1) {
            if let Some((path, tail)) = rest.split_once('"') {
                if tail.trim_start().starts_with("is not a directory") {
                    add(path, true);
                }
            }
        }
        // `sqlx::migrate!`: `error canonicalizing migration directory /src/api/../migrations: No such file …`
        if let Some(rest) = line.split("migration directory ").nth(1) {
            if let Some((path, tail)) = rest.split_once(": ") {
                if tail.contains("No such file or directory") {
                    add(path, true);
                }
            }
        }
    }
    found.truncate(8);
    found
}

/// Why a build failed, from everything cargo printed: the compiler's own error blocks, which
/// are rarely at the end (cargo keeps printing the crates that were still compiling), or the
/// fact that the build was killed. The end of the output is the fallback.
pub fn build_failure(output: &str, exit_code: Option<i32>) -> String {
    let lines: Vec<&str> = output.lines().collect();
    let mut blocks: Vec<String> = Vec::new();
    let mut index = 0;
    while index < lines.len() && blocks.len() < 4 {
        let line = lines[index];
        let starts = line.starts_with("error") && !line.starts_with("error: could not compile") && !line.starts_with("error: aborting");
        if !starts {
            index += 1;
            continue;
        }
        let mut block = vec![line];
        index += 1;
        while index < lines.len() && block.len() < 10 && !lines[index].trim().is_empty() && !lines[index].starts_with("error") {
            block.push(lines[index]);
            index += 1;
        }
        // A build script that failed says why on its standard error, after a blank line and
        // `Caused by:`: what it looked for (`protoc`, a pkg-config library, a tool).
        if line.contains("failed to run custom build command") {
            if let Some(start) = lines[index..].iter().take(200).position(|line| line.trim() == "--- stderr") {
                let stderr: Vec<&str> = lines[index + start + 1..]
                    .iter()
                    .take_while(|line| !line.starts_with("error") && !line.starts_with("warning: build failed"))
                    .filter(|line| !line.trim().is_empty())
                    .take(8)
                    .copied()
                    .collect();
                block.push("  --- stderr");
                block.extend(stderr);
            }
        }
        blocks.push(block.join("\n"));
    }
    let killed = exit_code == Some(137) || output.contains("signal: 9") || output.contains("SIGKILL");
    let mut text = String::new();
    if killed {
        text.push_str("the build was killed, most likely at its memory limit\n");
    }
    if blocks.is_empty() {
        if !killed {
            text.push_str(&format!("the build ended with status {} and no compiler error\n", exit_code.map_or("unknown".to_string(), |code| code.to_string())));
        }
        // The lines that say what failed, wherever they are (a tool's banner or an update notice
        // can fill the end: `sh: 1: nest: not found` was above a box of Prisma's), then the end.
        let telling = telling_lines(&lines, 8);
        if !telling.is_empty() {
            text.push_str(&telling.join("\n"));
            text.push_str("\n…\n");
        }
        text.push_str(&crate::util::tail(output, if telling.is_empty() { 25 } else { 12 }));
    } else {
        text.push_str(&blocks.join("\n"));
    }
    text
}

/// The end of a program's output (`tail` lines), with the lines before it that say what failed
/// (a traceback's exception, printed first, which a long stack pushes out of the end).
pub(crate) fn failure_excerpt(output: &str, tail: usize) -> String {
    let lines: Vec<&str> = output.lines().collect();
    let end = crate::util::tail(output, tail);
    let before = &lines[..lines.len().saturating_sub(tail)];
    let telling = telling_lines(before, 6);
    if telling.is_empty() {
        end
    } else {
        format!("{}\n…\n{end}", telling.join("\n"))
    }
}

/// Up to `limit` lines of a tool's output that say what failed: a command not found, npm's
/// `ERR!`, an error, an exception, a missing file or module; in their order, without repeats.
fn telling_lines<'a>(lines: &[&'a str], limit: usize) -> Vec<&'a str> {
    let mut found: Vec<&str> = Vec::new();
    for line in lines {
        let lower = line.to_ascii_lowercase();
        let tells = lower.contains("not found")
            || lower.contains("err!")
            || lower.contains("error")
            || lower.contains("exception")
            || lower.contains("cannot find")
            || lower.contains("no such file")
            || lower.contains("traceback")
            || lower.contains("permission denied");
        if tells && !line.trim().is_empty() && line.len() < 400 && !found.contains(line) {
            found.push(line);
            if found.len() >= limit {
                break;
            }
        }
    }
    found
}

/// Ports with a listening TCP socket, from `/proc/net/tcp` and `/proc/net/tcp6`. Docker's
/// embedded DNS resolver (127.0.0.11) is left out.
pub fn listening_ports(proc_net_tcp: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in proc_net_tcp.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[3] != "0A" {
            continue;
        }
        let Some((address, port)) = fields[1].rsplit_once(':') else { continue };
        if address.eq_ignore_ascii_case("0B00007F") {
            continue;
        }
        if let Ok(port) = u16::from_str_radix(port, 16) {
            if port != 0 && !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    ports.sort_unstable();
    ports
}

/// The listening ports bound to the loopback address only (`127.0.0.1`, `::1`): what a
/// program keeps for itself, such as a health or metrics endpoint, while it serves on all.
/// Whether an application server's output says it is still deploying the application: WildFly
/// listens from early in its boot and deploys what its scanner found while it boots (the boot
/// ends with `WFLYSRV0025`, or `WFLYSRV0026` with errors) or later (`WFLYSRV0027`, ended by
/// `WFLYSRV0010` deployed or `WFLYSRV0021` rolled back); Tomcat deploying an archive or a
/// directory after it started ends each with `… has finished`. Until then it answers 404 for the
/// application's every path.
pub fn still_deploying(logs: &str) -> bool {
    let wildfly_booting = logs.contains("WFLYSRV0049") && !logs.contains("WFLYSRV0025") && !logs.contains("WFLYSRV0026");
    let wildfly_deploying = logs.matches("WFLYSRV0027").count() > logs.matches("WFLYSRV0010").count() + logs.matches("WFLYSRV0021").count();
    let tomcat_deploying = logs.matches("Deploying web application").count() > logs.matches("has finished").count();
    wildfly_booting || wildfly_deploying || tomcat_deploying
}

/// Where a program that waits for its first-run installation sends every request: a redirect
/// to its installation page (OpenMRS's `initialsetup`, an `install`, `installer` or
/// `installation` path), which no handler behind it is reached past until the program is
/// installed. Not a first account's sign-up (`/setup`, `/onboarding`), which the sign-in drives.
pub fn installation_redirect(status: u16, location: Option<&str>) -> Option<String> {
    let location = location?;
    let path = location.split(['?', '#']).next().unwrap_or_default().to_ascii_lowercase();
    let installing = path.split('/').any(|segment| segment.contains("install") || segment == "initialsetup");
    (matches!(status, 301 | 302 | 303 | 307 | 308) && installing).then(|| location.to_string())
}

/// The path of a redirect's location on the program's own server: an absolute URL's path, a
/// scheme-relative one's (`//initialsetup` from a root context is `/initialsetup`), a path as it
/// is.
pub fn location_path(location: &str) -> String {
    let rest = location.split_once("://").map(|(_, rest)| rest.find('/').map(|at| &rest[at..]).unwrap_or("/")).unwrap_or(location);
    let trimmed = rest.trim_start_matches('/');
    format!("/{trimmed}")
}

/// The context paths an application server says it deployed applications at, other than the
/// root: Tomcat's archives and directories by their name (`webapps/openmrs.war` at `/openmrs`,
/// `ROOT` at `/`), WildFly's registered web contexts (`WFLYUT0021: Registered web context:
/// '/openmrs'`). At most three.
pub fn deployed_contexts(logs: &str) -> Vec<String> {
    let mut contexts: Vec<String> = Vec::new();
    for line in logs.lines() {
        let named = if let Some(at) = line.find("Deploying web application archive [").or_else(|| line.find("Deploying web application directory [")) {
            let rest = &line[at..];
            let inside = rest.split_once('[').and_then(|(_, after)| after.split_once(']')).map(|(path, _)| path).unwrap_or_default();
            let name = inside.rsplit(['/', '\\']).next().unwrap_or_default().trim_end_matches(".war");
            (!name.is_empty() && name != "ROOT").then(|| format!("/{}", name.replace('#', "/")))
        } else if let Some(at) = line.find("Registered web context: '") {
            let rest = &line[at + "Registered web context: '".len()..];
            rest.split('\'').next().filter(|context| context.starts_with('/') && *context != "/").map(str::to_string)
        } else {
            None
        };
        if let Some(context) = named.filter(|context| context.len() <= 80 && !contexts.contains(context)) {
            contexts.push(context);
        }
    }
    contexts.truncate(3);
    contexts
}

/// Why an application server could not deploy the application, when its output says it failed
/// (Tomcat's "startup failed due to previous errors" or "One or more listeners failed to start",
/// WildFly's `WFLYCTL0013` or `WFLYSRV0021`, Spring Boot's "APPLICATION FAILED TO START"): that
/// line and the causes of the exception (`Caused by:`), the deepest last, at most eight. The
/// server then answers 404 for the application's every path.
pub fn deployment_failed(logs: &str) -> Option<String> {
    const FAILED: &[&str] = &[
        "startup failed due to previous errors",
        "One or more listeners failed to start",
        "Error deploying web application",
        "WFLYCTL0013",
        "WFLYSRV0021",
        "APPLICATION FAILED TO START",
    ];
    let marker = logs.lines().find(|line| FAILED.iter().any(|failed| line.contains(failed)))?;
    let mut said = vec![crate::util::clip(marker.trim(), 300)];
    let causes: Vec<&str> = logs.lines().filter(|line| line.trim_start().starts_with("Caused by:")).collect();
    let mut seen: Vec<&str> = Vec::new();
    for cause in causes.iter().rev().take(16).rev() {
        let cause = cause.trim();
        if !seen.contains(&cause) {
            seen.push(cause);
        }
    }
    for cause in seen.iter().rev().take(8).rev() {
        said.push(crate::util::clip(cause, 300));
    }
    Some(said.join("\n"))
}

/// The last line a program printed that is not blank: what a start that is still making progress
/// keeps changing.
pub fn last_output_line(logs: &str) -> String {
    logs.lines().rev().find(|line| !line.trim().is_empty()).unwrap_or_default().trim().to_string()
}

/// Whether an application server's output says a deployment ended, deployed or not: what ends
/// `still_deploying`, read from the end of the output when its start has scrolled out.
pub fn deployment_ended(logs: &str) -> bool {
    ["WFLYSRV0025", "WFLYSRV0026", "WFLYSRV0010", "WFLYSRV0021", "has finished"].iter().any(|marker| logs.contains(marker))
}

pub fn loopback_ports(proc_net_tcp: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in proc_net_tcp.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[3] != "0A" {
            continue;
        }
        let Some((address, port)) = fields[1].rsplit_once(':') else { continue };
        let loopback = address.eq_ignore_ascii_case("0100007F") || address.eq_ignore_ascii_case("00000000000000000000000001000000");
        if let (true, Ok(port)) = (loopback, u16::from_str_radix(port, 16)) {
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    ports
}

/// Environment every started program gets, before the repository's own example values.
pub fn base_env(port: u16, host: &str) -> Vec<(String, String)> {
    [
        ("PORT", port.to_string()),
        ("HOST", host.to_string()),
        ("BIND_ADDRESS", format!("{host}:{port}")),
        ("LISTEN_ADDR", format!("{host}:{port}")),
        ("ROCKET_ADDRESS", host.to_string()),
        ("ROCKET_PORT", port.to_string()),
        // Spring Boot and ASP.NET Core read their own names, not PORT.
        ("SERVER_PORT", port.to_string()),
        ("ASPNETCORE_URLS", format!("http://{host}:{port}")),
        ("RUST_BACKTRACE", "0".to_string()),
        // `env_logger` prints only errors without it, and a `tracing` filter read from it
        // drops `info!` and `debug!`: a log sink would run and print nothing.
        ("RUST_LOG", "debug".to_string()),
        ("LANG", "C.UTF-8".to_string()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect()
}

/// RAM-backed scratch directories under `/dev/shm/rustspector` (or `SPECTOR_RAM_DIR`; `off`
/// disables them). The online host is bound by its disk while most of its memory is idle: a
/// CodeQL database and a build's target directory written to RAM leave the disk to the rest.
const RAM_RESERVE_GB: u64 = 16;

fn ram_base() -> Option<std::path::PathBuf> {
    match std::env::var("SPECTOR_RAM_DIR") {
        Ok(value) if value == "off" => None,
        Ok(value) if !value.is_empty() => Some(std::path::PathBuf::from(value)),
        _ => Some(std::path::PathBuf::from("/dev/shm/rustspector")),
    }
}

/// Kilobytes available to unprivileged writers on the file system of `path`.
fn available_kb(path: &std::path::Path) -> Option<u64> {
    let output = std::process::Command::new("df").arg("-Pk").arg(path).output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines().nth(1)?.split_whitespace().nth(3)?.parse().ok()
}

/// A fresh directory in RAM named `name`, writable by the sandbox's user, when the RAM file
/// system has `need_gb` free beyond a reserve; `None` (use the disk) otherwise.
pub fn ram_dir(name: &str, need_gb: u64) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let base = ram_base()?;
    std::fs::create_dir_all(&base).ok()?;
    if available_kb(&base)? / (1024 * 1024) < need_gb + RAM_RESERVE_GB {
        return None;
    }
    let dir = base.join(name);
    std::fs::create_dir_all(&dir).ok()?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).ok()?;
    Some(dir.display().to_string())
}

/// Removes a RAM directory: its files belong to the sandbox's user, so a container of that user
/// empties it, then the empty directory goes.
pub fn remove_ram_dir(dir: &str, image: &str) {
    let _ = std::process::Command::new("docker")
        .args(["run", "--rm", "--network", "none", "--user", "10001:10001", "-v", &format!("{dir}:/w"), image, "sh", "-c", "rm -rf /w/* /w/.[!.]* 2>/dev/null; true"])
        .output();
    let _ = std::fs::remove_dir(dir);
}

/// Removes RAM directories older than `max_age`: a run that died left them behind.
pub fn sweep_ram_dirs(max_age: std::time::Duration, image: &str) {
    let Some(base) = ram_base() else { return };
    let Ok(entries) = std::fs::read_dir(&base) else { return };
    for entry in entries.flatten() {
        let old = entry.metadata().ok().and_then(|meta| meta.modified().ok()).and_then(|time| time.elapsed().ok()).is_some_and(|age| age > max_age);
        if old {
            remove_ram_dir(&entry.path().display().to_string(), image);
        }
    }
}

/// A shell script that lists, as `path<TAB>content`, the small files under `directories` newer
/// than `started` and named like a credential.
pub fn credential_script(directories: &str, started: &str) -> String {
    // Two listings, `path<TAB>value`: the small files named like a credential (a token alone in
    // a file), then the lines of the configuration files the program wrote that set a key named
    // like a token (`api_token = "…"`), marked `path#config`.
    const SCRIPT: &str = r#"for d in DIRS; do [ -d "$d" ] && find "$d" -maxdepth 5 -type f -size -2k -newer STARTED \( -iname '*token*' -o -iname '*secret*' -o -iname '*api*key*' -o -iname '*password*' -o -iname '*credential*' -o -iname '*passwd*' \) 2>/dev/null; done | sort -u | head -8 | while read -r f; do printf '%s\t%s\n' "$f" "$(head -c 400 "$f" | tr -d '\r\n')"; done; for d in DIRS; do [ -d "$d" ] && find "$d" -maxdepth 5 -type f -size -64k -newer STARTED \( -iname '*.toml' -o -iname '*.json' -o -iname '*.yaml' -o -iname '*.yml' -o -iname '*.ini' -o -iname '*.conf' -o -iname '*.env' -o -iname '.env' \) 2>/dev/null; done | sort -u | head -12 | while read -r f; do grep -i -E '(token|api[_-]?key)["'"'"']?[[:space:]]*[:=]' "$f" 2>/dev/null | head -4 | while IFS= read -r line; do printf '%s#config\t%s\n' "$f" "$line"; done; done"#;
    SCRIPT.replace("DIRS", directories).replace("STARTED", started)
}

/// A shell script that lists, as `path<TAB>content`, the small files under `directories` newer
/// than `started` whose names say they hold a first-start code.
pub fn code_script(directories: &str, started: &str) -> String {
    const SCRIPT: &str = r#"for d in DIRS; do [ -d "$d" ] && find "$d" -maxdepth 5 -type f -size -1k -newer STARTED \( -iname '*code*' -o -iname '*setup*' -o -iname '*invite*' -o -iname '*pin*' -o -iname '*otp*' \) 2>/dev/null; done | sort -u | head -8 | while read -r f; do printf '%s\t%s\n' "$f" "$(head -c 200 "$f" | tr -d '\r\n')"; done"#;
    SCRIPT.replace("DIRS", directories).replace("STARTED", started)
}

/// The value a configuration line sets (`api_token = "abc"`, `"apiToken": "abc",`, `TOKEN=abc`),
/// when its key names a token or an API key, never a token that refreshes another or guards
/// against forged requests.
fn configured_value(line: &str) -> Option<String> {
    let (key, value) = line.split_once([':', '='])?;
    let key = key.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
    if !(key.contains("token") || key.contains("api_key") || key.contains("apikey") || key.contains("api-key"))
        || ["refresh", "csrf", "xsrf", "expires", "ttl", "url", "path", "file", "type"].iter().any(|word| key.contains(word))
    {
        return None;
    }
    Some(value.trim().trim_end_matches(',').trim().trim_matches(['"', '\'']).to_string())
}

/// The credentials in `path<TAB>content` lines: one-line values that look like a token (8 to
/// 256 characters, no white space); those in a file named `token` first, then the ones a
/// configuration file the program wrote sets, then the rest.
pub fn credentials_in(listing: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = listing
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .filter_map(|(path, content)| {
            let path = path.trim();
            let value = if path.ends_with("#config") { configured_value(content)? } else { content.trim().to_string() };
            Some((path.to_string(), value))
        })
        .filter(|(path, value)| {
            // A file of its own is presented as a bearer token only when its name says it is one
            // (`daemon.token`, `admin.token`, `api_key`): a `secret.key` signs tokens and a
            // `password` file is a password, neither is accepted as a bearer token.
            let name = path.rsplit('/').next().unwrap_or_default().to_ascii_lowercase();
            let bearer = path.ends_with("#config") || name.contains("token") || name.contains("api") && name.contains("key");
            bearer
                && !path.ends_with(".rs")
                && (8..=256).contains(&value.len())
                && value.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .collect();
    found.sort_by_key(|(path, _)| {
        let name = path.rsplit('/').next().unwrap_or_default().to_ascii_lowercase();
        if name.contains("token") && !path.ends_with("#config") {
            0
        } else if path.ends_with("#config") {
            1
        } else {
            2
        }
    });
    found
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_application_server_deploying_the_application_is_not_ready() {
        let booting = "WFLYSRV0049: WildFly 34.0.0.Final starting\nWFLYUT0006: Undertow HTTP listener default listening on 0.0.0.0:8080\nWFLYSRV0027: Starting deployment of \"ROOT.war\"\n";
        assert!(still_deploying(booting));
        assert!(!still_deploying(&format!("{booting}WFLYSRV0010: Deployed \"ROOT.war\"\nWFLYSRV0025: WildFly started in 61234ms\n")));
        assert!(!still_deploying(&format!("{booting}WFLYSRV0021: Deploy of deployment \"ROOT.war\" was rolled back\nWFLYSRV0026: WildFly started (with errors)\n")));
        let tomcat = "INFO [main] Deploying web application archive [/app/webapps/openmrs.war]\n";
        assert!(still_deploying(tomcat));
        assert!(!still_deploying(&format!("{tomcat}INFO [main] Deployment of web application archive [/app/webapps/openmrs.war] has finished in [80,000] ms\n")));
        assert!(!still_deploying("Listening on :8080\n"));
        assert!(!deployment_ended("liquibase: ChangeSet ran successfully\n"));
        assert!(deployment_ended("WFLYSRV0025: WildFly started in 61234ms\n"));
        let tomcat_failed = "SEVERE [main] org.apache.catalina.core.StandardContext.startInternal One or more listeners failed to start.\n\tat x\nCaused by: org.springframework.beans.factory.BeanCreationException: Error creating bean 'dataSource'\nCaused by: org.postgresql.util.PSQLException: FATAL: database \"clinlims\" does not exist\nCaused by: org.postgresql.util.PSQLException: FATAL: database \"clinlims\" does not exist\n";
        let why = deployment_failed(tomcat_failed).unwrap();
        assert!(why.starts_with("SEVERE [main]") && why.contains("database \"clinlims\" does not exist") && why.matches("does not exist").count() == 1, "{why}");
        assert!(deployment_failed("INFO Deployment of web application archive [/app/x.war] has finished in [6,882] ms\n").is_none());
        assert_eq!(last_output_line("{\"msg\":\"Database pre-deploy migration\",\"version\":\"v84\"}\n\n  \n"), "{\"msg\":\"Database pre-deploy migration\",\"version\":\"v84\"}");
        assert_eq!(last_output_line(""), "");
        assert_eq!(installation_redirect(302, Some("http://app:8080/initialsetup")).as_deref(), Some("http://app:8080/initialsetup"));
        assert!(installation_redirect(302, Some("/wp-admin/install.php")).is_some());
        assert!(installation_redirect(302, Some("/setup")).is_none(), "a first account's sign-up is the sign-in's");
        assert!(installation_redirect(302, Some("/login?next=/install")).is_none(), "only the path counts");
        assert!(installation_redirect(200, Some("/initialsetup")).is_none());
        assert_eq!(location_path("http://app:8080/openmrs/initialsetup"), "/openmrs/initialsetup");
        assert_eq!(location_path("//initialsetup"), "/initialsetup");
        assert_eq!(location_path("/openmrs/initialsetup?page=x"), "/openmrs/initialsetup?page=x");
        let tomcat = "INFO [main] org.apache.catalina.startup.HostConfig.deployWAR Deploying web application archive [/app/tomcat/webapps/openmrs.war]\nINFO [main] Deploying web application directory [/app/tomcat/webapps/ROOT]\n";
        assert_eq!(deployed_contexts(tomcat), vec!["/openmrs".to_string()]);
        assert_eq!(deployed_contexts("INFO [org.wildfly.extension.undertow] WFLYUT0021: Registered web context: '/dhis' for server 'default-server'\n"), vec!["/dhis".to_string()]);
        assert!(deployed_contexts("WFLYUT0021: Registered web context: '/' for server").is_empty());
    }

    #[test]
    fn a_start_failure_keeps_the_exception_a_long_traceback_pushed_out() {
        let output = "/app/config/application.rb:12:in `<main>': uninitialized constant Foo (NameError)\n".to_string()
            + &"\tfrom /app/vendor/bundle/ruby/3.3.0/gems/railties/lib/rails/command.rb:63:in `invoke'\n".repeat(60);
        let excerpt = super::failure_excerpt(&output, 40);
        assert!(excerpt.starts_with("/app/config/application.rb:12") && excerpt.contains("(NameError)"), "{excerpt}");
        assert_eq!(super::failure_excerpt("short\noutput", 40), "short\noutput");
    }

    #[test]
    fn a_failure_says_what_was_not_found_above_a_tool_banner() {
        let output = "> nest build\n\nsh: 1: nest: not found\n┌──────────┐\n│  Update available 5.22.0 -> 8.0.0  │\n".to_string() + &"│ line │\n".repeat(30);
        let text = super::build_failure(&output, Some(127));
        assert!(text.contains("status 127") && text.find("nest: not found").unwrap() < text.find("Update available").unwrap_or(usize::MAX), "{text}");
    }

    use super::*;

    #[test]
    fn lists_the_setup_code_a_program_wrote() {
        let root = crate::util::temp_dir("rustspector-codes").unwrap();
        std::fs::create_dir_all(root.join("data")).unwrap();
        let started = root.join("started");
        std::fs::write(&started, "").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(root.join("data/setup.code"), "7G2KQ9\n").unwrap();
        std::fs::write(root.join("data/notes.txt"), "not a code").unwrap();
        let script = code_script(&root.join("data").display().to_string(), &started.display().to_string());
        let output = std::process::Command::new("sh").args(["-c", &script]).output().unwrap();
        let listing = String::from_utf8_lossy(&output.stdout).to_string();
        assert_eq!(listing.lines().count(), 1, "{listing}");
        assert!(listing.trim_end().ends_with("data/setup.code\t7G2KQ9"), "{listing:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_failed_build_script_says_what_it_missed() {
        let output = "   Compiling lance-encoding v0.24.1\nerror: failed to run custom build command for `lance-encoding v0.24.1`\n\nCaused by:\n  process didn't exit successfully: `/target/debug/build/lance-encoding-1/build-script-build` (exit status: 1)\n  --- stdout\n  cargo:rerun-if-changed=protos\n\n  --- stderr\n  Error: Custom { kind: NotFound, error: \"Could not find `protoc`. If `protoc` is installed, try setting the `PROTOC` environment variable.\" }\nwarning: build failed, waiting for other jobs to finish...\n";
        let text = build_failure(output, Some(101));
        assert!(text.contains("Could not find `protoc`"), "{text}");
        assert!(text.starts_with("error: failed to run custom build command for `lance-encoding v0.24.1`"), "{text}");
    }

    #[test]
    fn finds_the_token_a_program_wrote_since_it_started() {
        let root = crate::util::temp_dir("rustspector-credentials").unwrap();
        for directory in ["home/.xita", "app/src", "data"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        std::fs::write(root.join("home/old.token"), "0123456789abcdef-old").unwrap();
        let old = std::process::Command::new("touch").args(["-t", "200001010000"]).arg(root.join("home/old.token")).status().unwrap();
        assert!(old.success());
        let started = root.join("started");
        std::fs::write(&started, "").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(root.join("home/.xita/daemon.token"), "9f86d081884c7d659a2feaa0c55ad015\n").unwrap();
        std::fs::write(root.join("app/src/token.rs"), "pub fn token() {}").unwrap();
        std::fs::write(root.join("data/secret.pem"), "-----BEGIN KEY-----\nabc def\n-----END KEY-----\n").unwrap();
        let directories = ["home", "app", "data", "missing"].map(|name| root.join(name).display().to_string()).join(" ");
        let script = credential_script(&directories, &started.display().to_string());
        let output = std::process::Command::new("sh").args(["-c", &script]).output().unwrap();
        let found = credentials_in(&String::from_utf8_lossy(&output.stdout));
        assert_eq!(found.len(), 1, "{found:?}");
        // A configuration file the program wrote with its token in it.
        let listing = "/root/.orca/config.toml#config\tapi_token = \"5f2c9a1e7b3d4c6a8e0f1a2b\"\n\
                       /root/.orca/config.toml#config\trefresh_token = \"zzzzzzzzzzzzzzzz\"\n\
                       /data/settings.json#config\t  \"apiKey\": \"k_1234567890abcdef\",\n\
                       /data/notes.txt\tsome text with spaces";
        let configured = credentials_in(listing);
        assert_eq!(configured.iter().map(|(_, value)| value.as_str()).collect::<Vec<_>>(), vec!["5f2c9a1e7b3d4c6a8e0f1a2b", "k_1234567890abcdef"]);
        assert!(credentials_in("/app/data/secret.key\tc2VjcmV0LXNpZ25pbmcta2V5\n/root/.app/initial_password\tHunter22Hunter22").is_empty());
        assert_eq!(credentials_in("/data/api_key\tak_0123456789abcdef").len(), 1);
        assert!(found[0].0.ends_with("home/.xita/daemon.token"));
        assert_eq!(found[0].1, "9f86d081884c7d659a2feaa0c55ad015");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tells_loopback_listeners_apart() {
        let table = "  sl  local_address rem_address   st\n   0: 0100007F:270F 00000000:0000 0A 0\n   1: 00000000:11D7 00000000:0000 0A 0\n";
        assert_eq!(loopback_ports(table), vec![9999]);
        assert_eq!(listening_ports(table), vec![4567, 9999]);
    }

    #[test]
    fn reads_listening_sockets() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10001        0 1 1 0\n   1: 0B00007F:A1B2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0\n   2: 0100007F:C350 0100007F:0BB8 01 00000000:00000000 00:00000000 00000000 10001        0 3 1 0\n   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 10001 0 4 1 0\n";
        assert_eq!(listening_ports(table), vec![3000, 8080]);
        assert!(listening_ports("").is_empty());
    }

    #[test]
    fn memory_sizes_from_the_environment_are_checked() {
        std::env::set_var("RUSTSPECTOR_TEST_MEMORY", "12G");
        assert_eq!(env_memory("RUSTSPECTOR_TEST_MEMORY").as_deref(), Some("12g"));
        for bad in ["", "g", "12", "12gb", "-1g", "1g --privileged"] {
            std::env::set_var("RUSTSPECTOR_TEST_MEMORY", bad);
            assert_eq!(env_memory("RUSTSPECTOR_TEST_MEMORY"), None, "{bad}");
        }
        std::env::remove_var("RUSTSPECTOR_TEST_MEMORY");
    }

    #[test]
    fn missing_build_inputs_are_found_and_kept_inside_the_tree() {
        let output = "error: proc-macro derive panicked\n  = help: message: #[derive(RustEmbed)] folder '/src/crates/server/../../web/dist' does not exist. cwd: '/src'\nerror: couldn't read `/src/templates/index.html`: No such file or directory (os error 2)\nerror: couldn't read `/etc/x`: No such file or directory\nerror: #[derive(RustEmbed)] folder '/src/../../etc' does not exist.\n";
        assert_eq!(
            missing_inputs(output, "/src"),
            vec![
                MissingInput { path: "web/dist".to_string(), directory: true },
                MissingInput { path: "templates/index.html".to_string(), directory: false },
            ]
        );
        assert!(missing_inputs("error[E0432]: unresolved import", "/src").is_empty());
    }

    #[test]
    fn directories_that_include_dir_and_sqlx_migrations_want_are_found() {
        let output = "error: proc macro panicked\n    = help: message: \"/src/crates/server/../../ui/dist\" is not a directory\nerror: error canonicalizing migration directory /src/backend/crates/api/../../migrations: No such file or directory (os error 2)\n    = help: message: \"/etc/../x\" is not a directory\n";
        assert_eq!(
            missing_inputs(output, "/src"),
            vec![
                MissingInput { path: "ui/dist".to_string(), directory: true },
                MissingInput { path: "backend/migrations".to_string(), directory: true },
            ]
        );
    }

    #[test]
    fn a_build_failure_names_the_compiler_error_not_the_last_crate() {
        let output = "   Compiling a v1.0.0\nerror[E0432]: unresolved import `sqlx::query`\n --> src/db.rs:3:5\n  |\n3 | use sqlx::query;\n\n   Compiling b v1.0.0\n   Compiling c v1.0.0\nerror: could not compile `app` (bin \"app\") due to 1 previous error\n";
        let said = build_failure(output, Some(101));
        assert!(said.starts_with("error[E0432]: unresolved import `sqlx::query`"), "{said}");
        assert!(said.contains("src/db.rs:3:5") && !said.contains("Compiling c"), "{said}");
        let killed = build_failure("   Compiling big v1.0.0\n", Some(137));
        assert!(killed.starts_with("the build was killed"), "{killed}");
        let silent = build_failure("   Compiling x v1.0.0\n", Some(101));
        assert!(silent.contains("status 101") && silent.contains("Compiling x"), "{silent}");
    }

    #[test]
    fn stage_errors_carry_their_message() {
        assert_eq!(StageError::Build("x".into()).message(), "x");
        assert_eq!(StageError::Start("y".into()).message(), "y");
    }
}

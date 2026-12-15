//! The disposable environment a candidate is proven in.
//!
//! Two runtimes implement the same operations. `docker` is the real sandbox: the program
//! runs in a container with no capabilities, a read-only root, an internal network and no
//! published port. `local` runs it as a child process and is refused outside a throwaway
//! environment (a Satori job, a CI container).

pub mod docker;
pub mod local;

use std::path::PathBuf;
use std::time::Duration;

use crate::driver::{RequestSpec, Response};
use crate::project::Launch;

#[derive(Debug, Clone)]
pub struct Options {
    /// Limits of the running program.
    pub cpus: String,
    pub memory: String,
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
}

impl Default for Options {
    fn default() -> Options {
        let parallelism = std::thread::available_parallelism().map(usize::from).unwrap_or(4);
        Options {
            cpus: "2".to_string(),
            memory: "1g".to_string(),
            pids: 256,
            build_jobs: parallelism.clamp(1, 8),
            build_memory: "8g".to_string(),
            build_timeout: Duration::from_secs(1800),
            start_timeout: Duration::from_secs(90),
            cache: std::env::var("SPECTOR_IMAGE_CACHE").is_ok_and(|value| value == "1"),
            run_label: std::env::var("SPECTOR_RUN_LABEL").ok().filter(|label| {
                !label.is_empty()
                    && label.len() <= 64
                    && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            }),
        }
    }
}

/// What is built and started.
#[derive(Debug, Clone)]
pub struct Target {
    /// The instrumented copy of the repository, on this host.
    pub source: PathBuf,
    pub launch: Launch,
    /// Environment for the program, from the repository's example env file.
    pub env: Vec<(String, String)>,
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

    /// Starts `variant` with a fresh copy of the source tree as its working state, and
    /// returns once it accepts HTTP. Any earlier instance is stopped first.
    fn start(&mut self, variant: &str) -> Result<(), StageError>;

    /// Adds or replaces an environment variable for the next start.
    fn set_env(&mut self, key: &str, value: &str);

    /// Whether the started program is still running.
    fn alive(&mut self) -> bool;

    fn send(&mut self, spec: &RequestSpec) -> Response;

    /// Directory for canaries the program may read or execute, outside its working tree.
    fn canary_dir(&self) -> String;

    /// Empty directory outside the working tree where an exploit's effect is looked for.
    fn out_dir(&self) -> String;

    /// The program's working directory.
    fn app_dir(&self) -> String;

    /// Writes a file under the canary directory and returns its absolute path.
    fn plant(&mut self, name: &str, content: &str, executable: bool) -> Result<String, String>;

    /// Writes a file under the program's working directory.
    fn plant_in_app(&mut self, relative: &str, content: &str) -> Result<(), String>;

    fn read_file(&mut self, path: &str) -> Option<String>;

    /// Names of the entries directly in the out directory.
    fn list_out(&mut self) -> Vec<String>;

    /// Paths, relative to the working directory, of files whose name contains `needle`.
    fn find_in_app(&mut self, needle: &str) -> Vec<String>;

    /// Sink identifiers recorded since the last call; the record is cleared.
    fn take_sink_hits(&mut self) -> Vec<String>;

    /// Paths of every request the marker service has received.
    fn marker_paths(&mut self) -> Vec<String>;

    /// Base URL of the marker service as the program reaches it. `public` asks for the
    /// address on the public-looking control network, which only the Docker runtime has.
    fn marker_base(&self, public: bool) -> Option<String>;

    /// The end of the program's output.
    fn logs(&mut self) -> String;

    fn teardown(&mut self);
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

/// Environment every started program gets, before the repository's own example values.
pub fn base_env(port: u16, host: &str) -> Vec<(String, String)> {
    [
        ("PORT", port.to_string()),
        ("HOST", host.to_string()),
        ("BIND_ADDRESS", format!("{host}:{port}")),
        ("LISTEN_ADDR", format!("{host}:{port}")),
        ("ROCKET_ADDRESS", host.to_string()),
        ("ROCKET_PORT", port.to_string()),
        ("RUST_BACKTRACE", "0".to_string()),
        ("LANG", "C.UTF-8".to_string()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_listening_sockets() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10001        0 1 1 0\n   1: 0B00007F:A1B2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0\n   2: 0100007F:C350 0100007F:0BB8 01 00000000:00000000 00:00000000 00000000 10001        0 3 1 0\n   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 10001 0 4 1 0\n";
        assert_eq!(listening_ports(table), vec![3000, 8080]);
        assert!(listening_ports("").is_empty());
    }

    #[test]
    fn stage_errors_carry_their_message() {
        assert_eq!(StageError::Build("x".into()).message(), "x");
        assert_eq!(StageError::Start("y".into()).message(), "y");
    }
}

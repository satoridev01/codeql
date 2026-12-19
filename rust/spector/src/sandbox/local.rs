//! The local runtime: the program is compiled and started as a child process of the
//! adapter. There is no isolation from the host's filesystem or network, so it is refused
//! unless the host itself is disposable (a Satori job, a CI container).
//!
//! Differences from the Docker runtime, all of which make a result weaker, never stronger:
//! the marker service listens on loopback, there is no public-looking control network (so
//! an SSRF fix cannot be proven here), and one program runs at a time.

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::driver::{self, RequestSpec, Response};
use crate::instrument::SINK_LOG_ENV;
use crate::marker;
use crate::sandbox::{base_env, listening_ports, Options, Sandbox, StageError, Target};
use crate::util;

pub struct LocalSandbox {
    work: PathBuf,
    target: Target,
    options: Options,
    child: Option<Child>,
    port: Option<u16>,
    marker_port: u16,
    marker_hits: Arc<Mutex<Vec<String>>>,
}

/// Whether this host may run untrusted repository code directly.
pub fn disposable() -> bool {
    Path::new("/.dockerenv").exists()
        || std::env::var("SPECTOR_DISPOSABLE").is_ok_and(|value| value == "1")
        || std::env::var("SATORI_CONTAINER").is_ok_and(|value| value == "True")
}

impl LocalSandbox {
    pub fn new(target: Target, options: Options) -> Result<LocalSandbox, StageError> {
        if !disposable() {
            return Err(StageError::Infrastructure(
                "the local runtime runs the repository's code directly on this host and is refused outside a disposable environment; start Docker, or set SPECTOR_DISPOSABLE=1 in a throwaway container".to_string(),
            ));
        }
        for program in ["cargo", "curl"] {
            if !util::program_exists(program) {
                return Err(StageError::Infrastructure(format!("the local runtime needs `{program}` on PATH")));
            }
        }
        let work = util::temp_dir("codeql-spector-local")
            .map_err(|error| StageError::Infrastructure(format!("could not create a work directory: {error}")))?;
        for directory in ["app", "canary", "out", "sink", "bin", "home"] {
            std::fs::create_dir_all(work.join(directory))
                .map_err(|error| StageError::Infrastructure(format!("could not create a work directory: {error}")))?;
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|error| StageError::Infrastructure(format!("could not start the marker service: {error}")))?;
        let marker_port = listener.local_addr().map(|address| address.port()).unwrap_or(0);
        let marker_hits = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&marker_hits);
        std::thread::spawn(move || {
            marker::serve(listener, move |line| {
                if let Ok(mut hits) = sink.lock() {
                    hits.push(line);
                }
            })
        });
        Ok(LocalSandbox { work, target, options, child: None, port: None, marker_port, marker_hits })
    }

    fn target_dir(&self) -> PathBuf {
        util::cache_dir().join(format!("target-{}", &self.target.launch.dependency_digest[..16]))
    }

    fn sink_log(&self) -> PathBuf {
        self.work.join("sink").join("hits")
    }

    fn log_file(&self) -> PathBuf {
        self.work.join("app.log")
    }

    fn package_dir(&self, root: &Path) -> PathBuf {
        root.join(&self.target.launch.package_dir)
    }

    /// Ports this host is listening on.
    fn host_listeners() -> Vec<u16> {
        let mut table = String::new();
        for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(text) = std::fs::read_to_string(file) {
                table.push_str(&text);
            }
        }
        if !table.is_empty() {
            return listening_ports(&table);
        }
        // No procfs (macOS): ask lsof.
        let listed = util::run(
            Command::new("lsof").args(["-nP", "-iTCP", "-sTCP:LISTEN", "-Fn"]),
            None,
            Duration::from_secs(20),
        );
        let mut ports: Vec<u16> = listed
            .out()
            .lines()
            .filter_map(|line| line.strip_prefix('n'))
            .filter_map(|name| name.rsplit(':').next())
            .filter_map(|port| port.parse().ok())
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .map(|address| address.port())
            .unwrap_or(18080)
    }

    fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let group = format!("-{}", child.id());
            // The program was started in its own process group; signal the whole group, or
            // a worker it spawned would keep the port for the next candidate.
            let _ = Command::new("kill").args(["-TERM", "--", &group]).stderr(Stdio::null()).status();
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
                    _ => {
                        let _ = Command::new("kill").args(["-KILL", "--", &group]).stderr(Stdio::null()).status();
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
        self.port = None;
    }
}

impl Sandbox for LocalSandbox {
    fn runtime(&self) -> &'static str {
        "local"
    }

    fn build(&mut self, variant: &str) -> Result<(), StageError> {
        let launch = &self.target.launch;
        let target_dir = self.target_dir();
        let mut command = Command::new("cargo");
        command
            .args(["build", "-p", &launch.package, "--bin", &launch.bin])
            .current_dir(self.package_dir(&self.target.source))
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("CARGO_TERM_COLOR", "never")
            .env("CARGO_BUILD_JOBS", self.options.build_jobs.to_string());
        let mut built = util::run(&mut command, None, self.options.build_timeout);
        let source = self.target.source.to_string_lossy().into_owned();
        for _ in 0..2 {
            if built.ok() || built.timed_out {
                break;
            }
            let missing = crate::sandbox::missing_inputs(&built.combined(), &source);
            if missing.is_empty() {
                break;
            }
            for input in &missing {
                let path = self.target.source.join(&input.path);
                let _ = if input.directory {
                    std::fs::create_dir_all(&path)
                } else {
                    path.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|()| {
                        if path.exists() { Ok(()) } else { std::fs::write(&path, "") }
                    })
                };
            }
            built = util::run(&mut command, None, self.options.build_timeout);
        }
        if built.timed_out {
            return Err(StageError::Build(format!(
                "the build did not finish within {} s",
                self.options.build_timeout.as_secs()
            )));
        }
        if !built.ok() {
            return Err(StageError::Build(format!(
                "the project does not compile:\n{}",
                crate::sandbox::build_failure(&built.combined(), built.code)
            )));
        }
        let binary = target_dir.join("debug").join(&launch.bin);
        std::fs::copy(&binary, self.work.join("bin").join(variant))
            .map(|_| ())
            .map_err(|error| StageError::Build(format!("the build left no binary at {}: {error}", binary.display())))
    }

    fn update_source(&mut self, file: &str, content: &str) -> Result<(), StageError> {
        std::fs::write(self.target.source.join(file), content)
            .map_err(|error| StageError::Infrastructure(format!("could not update `{file}`: {error}")))
    }

    fn start(&mut self, variant: &str) -> Result<(), StageError> {
        self.kill();
        let app = self.work.join("app");
        let _ = std::fs::remove_dir_all(&app);
        util::copy_tree(&self.target.source, &app)
            .map_err(|error| StageError::Infrastructure(format!("could not copy the source tree: {error}")))?;
        for directory in ["out", "canary", "sink"] {
            let path = self.work.join(directory);
            let _ = std::fs::remove_dir_all(&path);
            let _ = std::fs::create_dir_all(&path);
        }
        let before = Self::host_listeners();
        let wanted = Self::free_port();
        let log = std::fs::File::create(self.log_file())
            .map_err(|error| StageError::Infrastructure(format!("could not create the log file: {error}")))?;
        let log_err = log
            .try_clone()
            .map_err(|error| StageError::Infrastructure(format!("could not create the log file: {error}")))?;
        let mut command = Command::new(self.work.join("bin").join(variant));
        command
            .args(&self.target.args)
            .current_dir(app.join(self.target.start_dir()))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.work.join("home"))
            .env("TMPDIR", std::env::temp_dir())
            .env(SINK_LOG_ENV, self.sink_log())
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));
        let mut environment = base_env(wanted, "127.0.0.1");
        for (key, value) in &self.target.env {
            if !environment.iter().any(|(known, _)| known == key) {
                environment.push((key.clone(), value.clone()));
            }
        }
        command.envs(environment);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let child = command
            .spawn()
            .map_err(|error| StageError::Start(format!("the program could not be started: {error}")))?;
        self.child = Some(child);

        let deadline = Instant::now() + self.options.start_timeout;
        let mut opened: Vec<u16>;
        loop {
            let exited = self.child.as_mut().is_some_and(|child| !matches!(child.try_wait(), Ok(None)));
            if exited {
                self.child = None;
                return Err(StageError::Start(format!(
                    "the program exited before it listened:\n{}",
                    util::tail(&self.logs(), 40)
                )));
            }
            opened = Self::host_listeners().into_iter().filter(|port| !before.contains(port)).collect();
            opened.sort_by_key(|port| *port != wanted);
            for port in &opened {
                self.port = Some(*port);
                if self.send(&RequestSpec::get("/")).answered() {
                    return Ok(());
                }
            }
            self.port = None;
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        let seconds = self.options.start_timeout.as_secs();
        let logs = util::tail(&self.logs(), 40);
        self.kill();
        Err(StageError::Start(if opened.is_empty() {
            format!("the program did not listen within {seconds} s:\n{logs}")
        } else {
            format!("the program listens on port(s) {opened:?} but did not answer HTTP within {seconds} s")
        }))
    }

    fn set_env(&mut self, key: &str, value: &str) {
        self.target.env.retain(|(known, _)| known != key);
        self.target.env.push((key.to_string(), value.to_string()));
    }

    fn remove_env(&mut self, key: &str) {
        self.target.env.retain(|(known, _)| known != key);
    }

    fn set_args(&mut self, args: Vec<String>) {
        self.target.args = args;
    }

    fn set_workdir(&mut self, directory: String) {
        self.target.workdir = Some(directory);
    }

    fn alive(&mut self) -> bool {
        self.port.is_some() && self.child.as_mut().is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    }

    fn send(&mut self, spec: &RequestSpec) -> Response {
        let Some(port) = self.port else {
            return Response { error: Some("the program is not running".to_string()), ..Response::default() };
        };
        let args = driver::curl_args(spec, &format!("http://127.0.0.1:{port}"));
        let body = spec.body.as_ref().map(|body| body.as_bytes());
        let output = util::run(Command::new("curl").args(&args), body, Duration::from_secs(30));
        driver::parse_response(&output)
    }

    fn canary_dir(&self) -> String {
        self.work.join("canary").to_string_lossy().into_owned()
    }

    fn out_dir(&self) -> String {
        self.work.join("out").to_string_lossy().into_owned()
    }

    fn app_dir(&self) -> String {
        self.work.join("app").join(self.target.start_dir()).to_string_lossy().into_owned()
    }

    fn plant(&mut self, name: &str, content: &str, executable: bool) -> Result<String, String> {
        let path = self.work.join("canary").join(name);
        let mut file = std::fs::File::create(&path).map_err(|error| format!("could not plant `{}`: {error}", path.display()))?;
        file.write_all(content.as_bytes()).map_err(|error| format!("could not plant `{}`: {error}", path.display()))?;
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755));
        }
        #[cfg(not(unix))]
        let _ = executable;
        Ok(path.to_string_lossy().into_owned())
    }

    fn plant_dir(&mut self, name: &str) -> Result<String, String> {
        let path = self.work.join("canary").join(name);
        std::fs::create_dir_all(&path).map_err(|error| format!("could not plant `{}`: {error}", path.display()))?;
        Ok(path.to_string_lossy().into_owned())
    }

    fn list_dir(&mut self, path: &str) -> Option<Vec<String>> {
        let entries = std::fs::read_dir(path).ok()?;
        Some(entries.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect())
    }

    fn plant_in_app(&mut self, relative: &str, content: &str) -> Result<(), String> {
        let path = PathBuf::from(self.app_dir()).join(relative);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&path, content).map_err(|error| format!("could not write `{}`: {error}", path.display()))
    }

    fn read_file(&mut self, path: &str) -> Option<String> {
        std::fs::read(path).ok().map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    fn list_out(&mut self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.work.join("out"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn find_in_app(&mut self, needle: &str) -> Vec<String> {
        fn walk(root: &Path, directory: &Path, needle: &str, depth: usize, found: &mut Vec<String>) {
            if depth > 6 {
                return;
            }
            for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(root, &path, needle, depth + 1, found);
                } else if entry.file_name().to_string_lossy().contains(needle) {
                    if let Ok(relative) = path.strip_prefix(root) {
                        found.push(relative.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
        let root = PathBuf::from(self.app_dir());
        let mut found = Vec::new();
        walk(&root, &root, needle, 0, &mut found);
        found.sort();
        found
    }

    fn take_sink_hits(&mut self) -> Vec<String> {
        let path = self.sink_log();
        let hits = std::fs::read_to_string(&path).unwrap_or_default();
        let _ = std::fs::write(&path, "");
        hits.lines().map(str::to_string).filter(|line| !line.is_empty()).collect()
    }

    fn marker_paths(&mut self) -> Vec<String> {
        let log = self.marker_hits.lock().map(|hits| hits.join("\n")).unwrap_or_default();
        marker::recorded_paths(&log)
    }

    fn marker_requests(&mut self) -> Vec<marker::Recorded> {
        let log = self.marker_hits.lock().map(|hits| hits.join("\n")).unwrap_or_default();
        marker::recorded_requests(&log)
    }

    fn marker_base(&self, public: bool) -> Option<String> {
        (!public).then(|| format!("http://127.0.0.1:{}", self.marker_port))
    }

    fn logs(&mut self) -> String {
        std::fs::read_to_string(self.log_file()).map(|text| util::tail(&text, 1000)).unwrap_or_default()
    }

    fn teardown(&mut self) {
        self.kill();
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

impl Drop for LocalSandbox {
    fn drop(&mut self) {
        self.teardown();
    }
}

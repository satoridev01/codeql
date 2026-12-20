//! The Docker runtime.
//!
//! Dependencies are downloaded in one container that has network access but runs none of
//! the project's code (`cargo fetch`). The project is then compiled in a second container
//! with no network at all, so build scripts and procedural macros run offline, with the
//! shared download cache mounted read-only. The program finally runs with no capabilities,
//! a read-only root, as an unprivileged user, on a network that reaches nothing but the
//! marker service.

use std::process::Command;
use std::time::{Duration, Instant};

use crate::driver::{self, RequestSpec, Response};
use crate::instrument::SINK_LOG_ENV;
use crate::marker;
use crate::sandbox::services::{self, Service};
use crate::sandbox::proxy;
use crate::sandbox::slots::{Held, Pool, Slots};
use crate::sandbox::{base_env, listening_ports, Options, Sandbox, StageError, Target};
use crate::util::{self, Output};

/// `1.99.0` is the toolchain the CodeQL extractor of the pinned release loads a project
/// with (`codeql::EXTRACTOR_TOOLCHAIN`); it needs the standard library's sources, and it
/// cannot download either inside a container that has no network.
///
/// The last layer holds the programs web services commonly run with `std::process::Command`
/// (network diagnostics, archives, file inspection). A route whose program is missing fails
/// on every request, the legitimate one included, so neither its exploit's harmless
/// spelling nor a fix's proof could pass. It comes last so that adding a program rebuilds
/// only that layer.
const DOCKERFILE: &str = r#"FROM rust:1-slim
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      build-essential pkg-config cmake clang libclang-dev protobuf-compiler git curl ca-certificates perl sqlite3 nodejs \
      libssl-dev libpq-dev libsqlite3-dev default-libmysqlclient-dev zlib1g-dev libzstd-dev liblzma-dev \
      libbz2-dev libsasl2-dev \
 && rm -rf /var/lib/apt/lists/*
RUN rustup toolchain install 1.99.0 --profile minimal --component rust-src
COPY marker.rs /opt/spector/marker.rs
RUN rustc -O --edition 2021 -o /usr/local/bin/spector-marker /opt/spector/marker.rs
RUN groupadd -g 10001 spector && useradd -u 10001 -g 10001 -m -d /home/spector spector \
 && mkdir -p /cargo-home /target /src /app /spector-bin /work \
 && chown 10001:10001 /cargo-home /target /src /app /spector-bin /work
ENV CARGO_HOME=/cargo-home
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      iputils-ping dnsutils netcat-openbsd traceroute whois iproute2 procps file zip unzip xz-utils jq \
      wget openssl sqlite3 socat \
      libdbus-1-dev libasound2-dev libudev-dev libheif-dev \
      protobuf-compiler libprotobuf-dev cmake clang libclang-dev libglib2.0-dev libpq-dev libsqlite3-dev libzstd-dev \
 && rm -rf /var/lib/apt/lists/*
"#;

const MARKER_SOURCE: &str = include_str!("../marker.rs");

/// The browser a response is rendered in: Debian's Chromium, run headless, as the sandbox
/// user, with no network at all. It never reaches the program; it is handed the HTML the
/// program answered with.
const BROWSER_DOCKERFILE: &str = r#"FROM debian:13-slim
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends chromium \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 spector && useradd -u 10001 -g 10001 -m -d /home/spector spector
"#;
/// Renders the page on standard input and prints the document as the scripts left it.
const BROWSER_SCRIPT: &str = "cat > /tmp/page.html && exec timeout 45 chromium --headless --no-sandbox --disable-gpu \
    --disable-dev-shm-usage --no-first-run --no-default-browser-check --disable-extensions --disable-sync \
    --user-data-dir=/tmp/profile --virtual-time-budget=3000 --dump-dom file:///tmp/page.html 2>/tmp/chromium.err";
pub(super) const USER: &str = "10001:10001";
/// What the name of every container, image, network and volume of the adapter starts with.
pub(super) const PREFIX: &str = "codeql-";
/// What they started with before the adapter was named `codeql-spector`: its cache volumes are
/// copied once to the new names (`cache_volume`), and `clean` removes what a crashed run left
/// under either.
const LEGACY_PREFIX: &str = "rustspector-";
pub(super) const CARGO_VOLUME: &str = "codeql-cargo-v1";
pub(super) const LABEL: &str = "ci.satori.rustspector";
const APP_PORT: u16 = 8080;
/// Where the program's exit status is written when it ends.
const EXIT_FILE: &str = "/spector-sink/exit";
/// Touched right before the program starts: what it writes is newer.
const STARTED_FILE: &str = "/spector-sink/started";
const MARKER_ALIAS: &str = "spector-marker";
const PUBLIC_ALIAS: &str = "public.callback.spector.test";

pub struct DockerSandbox {
    id: String,
    image: String,
    target: Target,
    options: Options,
    port: Option<u16>,
    /// The build's target directory in RAM, when there was room for it.
    ram_target: Option<String>,
    /// The program answers HTTPS on its port (a self-signed certificate is accepted).
    tls: bool,
    networks_ready: bool,
    source_loaded: bool,
    fetched: bool,
    has_public_network: bool,
    /// Services that are up beside the program.
    services: Vec<Service>,
    /// Absolute directories the program is given empty and writable (`add_writable`).
    writable: Vec<String>,
    /// The browser container runs (`render_html`).
    browser_started: bool,
    /// The browser on the sandbox's network that opens the program's pages was started.
    page_browser_started: bool,
    /// The program is driven over its own protocol: a listening port is ready (`set_raw_entry`).
    raw_entry: bool,
    /// A start already failed because the program waits for its first-run installation: once is
    /// enough to have it planned again; a program that still waits is then attacked as it is
    /// (its installer is an attack surface too: OpenMRS's verified SSRF is its).
    installation_reported: bool,
    /// A program planned again to install itself was waited for once, until its installation
    /// page gave way (OpenMRS installs in the background after it starts, redirecting meanwhile).
    installation_waited: bool,
    /// The files container runs (`files_exec`).
    files_started: bool,
    /// How many times the application container moved to a new name (`app_name`).
    app_generation: usize,
    /// Containers whose removal did not finish when it was asked for, or whose names a
    /// slow daemon held: the teardown removes them.
    stale_apps: Vec<String>,
    /// The marker container's name (`start_marker` may move it to a fresh one).
    marker_name: String,
    /// A registered Satori callback host the marker also answers under.
    callback_host: Option<String>,
    notes: Vec<String>,
    /// The host's container slots this sandbox holds (`ensure_slots`), until its containers are
    /// removed.
    slots: Option<Held>,
    /// Its containers prove a model's fix (`set_model_fix`): AI work.
    model_fix: bool,
    /// How long it waited for the host's slots, containers and downloads: no stage counts it.
    slot_wait: Duration,
}

/// Seconds a service may take to accept connections.
const SERVICE_READY: Duration = Duration::from_secs(300);

/// An image of `repository` to run: one of the preferred tags when the host has it, else any
/// tag the host has, else the first preferred tag, downloaded.
fn service_image(repository: &str, preferred: &[&str]) -> Option<String> {
    for tag in preferred {
        let name = format!("{repository}:{tag}");
        if docker(&["image", "inspect", "--format", "{{.Id}}", &name], None, QUICK).ok() {
            return Some(name);
        }
    }
    let listed = docker(&["images", repository, "--format", "{{.Repository}}:{{.Tag}}"], None, QUICK);
    if let Some(name) = listed.out().lines().map(str::trim).find(|name| !name.is_empty() && !name.ends_with(":<none>")) {
        return Some(name.to_string());
    }
    let name = format!("{repository}:{}", preferred.first()?);
    let _download = Slots::host().acquire(Pool::Downloads, 1);
    docker(&["pull", "--quiet", &name], None, Duration::from_secs(1800)).ok().then_some(name)
}

/// Whether `docker run` failed because a container of that name still exists.
fn name_in_use(output: &str) -> bool {
    output.contains("is already in use by container") || output.contains("Conflict. The container name")
}

/// The state of the container `name` (`running`, `exited`, `created`, …); `None` when there
/// is none, or when the daemon does not answer.
fn container_status(name: &str) -> Option<String> {
    let state = docker(&["inspect", "-f", "{{.State.Status}}", name], None, SLOW);
    if state.ok() {
        return Some(state.out().trim().to_string());
    }
    // A daemon that did not answer says nothing about the container: it may well exist.
    let gone = state.combined().contains("No such object") || state.combined().contains("No such container");
    (!gone).then(|| "unknown".to_string())
}

/// Whether a container in that state was started: its program ran, whatever it did since.
/// One that was only created never started it.
fn was_started(status: Option<&str>) -> bool {
    matches!(status, Some(status) if !status.is_empty() && !matches!(status, "created" | "removing" | "dead"))
}

/// Removes the container `name` and waits until the daemon has let go of its name.
fn remove_container(name: &str) {
    let deadline = Instant::now() + SLOW;
    loop {
        let _ = docker(&["rm", "-f", "-v", name], None, SLOW);
        if container_status(name).is_none() || Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Runs `args`, a whole `docker run -d --name <name> …` command. A daemon under load can
/// create and start the container after the client stopped waiting for it, and a second
/// `docker run` then fails on the name: a container this call started is kept, whatever is
/// left under the name otherwise is removed (its removal awaited) before the next attempt.
fn run_detached(args: &[String], name: &str) -> Result<(), String> {
    let mut ours_may_exist = false;
    let mut failure = String::new();
    for attempt in 0..3 {
        let started = docker_owned(args, None, SLOW);
        if started.ok() {
            return Ok(());
        }
        failure = started.combined();
        if started.timed_out {
            ours_may_exist = true;
        } else if !name_in_use(&failure) {
            break;
        } else if attempt > 0 {
            // The name was free when this call began: what holds it now, this call made.
            ours_may_exist = true;
        }
        if ours_may_exist {
            let status = container_status(name);
            if was_started(status.as_deref()) {
                return Ok(());
            }
            // Created by this call but not started yet: starting it finishes the run, where
            // removing it would leave its name held while the busy daemon removes it.
            if status.as_deref() == Some("created") {
                let resumed = docker(&["start", name], None, SLOW);
                if resumed.ok() || was_started(container_status(name).as_deref()) {
                    return Ok(());
                }
            }
        }
        remove_container(name);
    }
    Err(failure)
}

/// Whether a Docker daemon answers.
pub fn available() -> bool {
    util::run(Command::new("docker").args(["info", "--format", "{{.ServerVersion}}"]), None, Duration::from_secs(20)).ok()
}

pub(super) fn docker(args: &[&str], stdin: Option<&[u8]>, timeout: Duration) -> Output {
    util::run(Command::new("docker").args(args), stdin, timeout)
}

pub(super) fn docker_owned(args: &[String], stdin: Option<&[u8]>, timeout: Duration) -> Output {
    util::run(Command::new("docker").args(args), stdin, timeout)
}

pub(super) const QUICK: Duration = Duration::from_secs(60);
/// For creating and starting a container: a daemon that is busy building for other work
/// can take minutes to do it.
const SLOW: Duration = Duration::from_secs(240);

impl DockerSandbox {
    pub fn new(target: Target, options: Options) -> Result<DockerSandbox, StageError> {
        let image = match target.launch.plan.as_ref().and_then(|plan| plan.image().map(|image| (plan.stack.clone(), image))) {
            Some((stack, image)) => ensure_stack_image(&stack, &image)?,
            None => ensure_language_image(target.language)?,
        };
        let id = util::hex(&util::random_bytes(6));
        Ok(DockerSandbox {
            marker_name: format!("{PREFIX}marker-{id}"),
            id,
            image,
            target,
            options,
            port: None,
            ram_target: None,
            tls: false,
            networks_ready: false,
            source_loaded: false,
            fetched: false,
            has_public_network: false,
            services: Vec::new(),
            writable: Vec::new(),
            browser_started: false,
            page_browser_started: false,
            raw_entry: false,
            installation_reported: false,
            installation_waited: false,
            files_started: false,
            app_generation: 0,
            stale_apps: Vec::new(),
            callback_host: None,
            notes: Vec::new(),
            slots: None,
            model_fix: false,
            slot_wait: Duration::ZERO,
        })
    }

    /// AI work: a program a model planned (not a convention, not a plan an earlier run learned),
    /// or containers that prove a model's fix. Everything else is deterministic.
    fn slot_pool(&self) -> Pool {
        let planned_by_model = self.target.launch.plan.as_ref().is_some_and(|plan| crate::learned::plan_source(plan) == "model");
        if planned_by_model || self.model_fix {
            Pool::Ai
        } else {
            Pool::Deterministic
        }
    }

    /// Why a program that answers is not serving yet, when it waits for its first-run
    /// installation: its root (`root`, the answer it gave) or a context an application server
    /// deployed it at (OpenMRS at `/openmrs`, whose root is the server's 404) redirects to an
    /// installation page.
    fn installation_pending(&mut self, root: Option<&Response>) -> Option<String> {
        if self.installation_reported && self.installation_waited {
            return None;
        }
        let said = |path: &str, location: &str| {
            format!("the program waits for its first-run installation: it answers `{path}` with a redirect to its installation page `{location}`; plan its unattended installation")
        };
        let mut pending: Option<(String, String)> =
            root.and_then(|answer| crate::sandbox::installation_redirect(answer.status, answer.header("location"))).map(|location| ("/".to_string(), location));
        if pending.is_none() {
            for context in crate::sandbox::deployed_contexts(&self.logs()) {
                let path = format!("{context}/");
                let answer = self.send(&RequestSpec::get(&path));
                if let Some(location) = crate::sandbox::installation_redirect(answer.status, answer.header("location")) {
                    pending = Some((path, location));
                    break;
                }
            }
        }
        let (path, location) = pending?;
        if !self.installation_reported {
            // Once: planned again, to install it unattended.
            self.installation_reported = true;
            return Some(said(&path, &location));
        }
        // Planned again: a program that installs itself in the background redirects meanwhile;
        // it is waited for once, then attacked as it is. Its installation page is visited first:
        // an installer given its settings may start only when it is (OpenMRS's `initialsetup`
        // runs its unattended installation on a visit).
        self.installation_waited = true;
        let _ = self.send(&RequestSpec::get(&crate::sandbox::location_path(&location)));
        let deadline = Instant::now() + INSTALLATION_WAIT;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_secs(5));
            let answer = self.send(&RequestSpec::get(&path));
            if crate::sandbox::installation_redirect(answer.status, answer.header("location")).is_none() {
                break;
            }
        }
        None
    }

    /// The program container's memory: a planned program's working copy (`/app`, a tmpfs of up
    /// to 3g) and the program share it, and HAPI FHIR's copy was killed at the 1g every program
    /// had; a program the adapter builds itself keeps the default.
    fn program_memory(&self) -> &str {
        if self.target.launch.plan.is_some() {
            &self.options.planned_memory
        } else {
            &self.options.memory
        }
    }

    /// The containers of the sandbox that work at once: the program, every service, and the
    /// browser when an oracle renders a page. The marker (a callback listener) and the files
    /// container stay idle beside them and take no slot, so two programs with a database each
    /// fit in a unit of low priority's reach of the AI pool. A build container runs in the
    /// program's slot, before it.
    fn slot_weight(&self) -> usize {
        1 + self.target.services.len() + usize::from(self.target.renders_html)
    }

    /// Holds the host's container slots for this sandbox before its first container, in the pool
    /// of its work now (one that became AI work lets go of its deterministic slots, then waits for
    /// AI ones).
    fn ensure_slots(&mut self) {
        let (pool, weight) = (self.slot_pool(), self.slot_weight());
        self.slot_wait += Slots::host().hold(&mut self.slots, pool, weight);
    }

    /// One of the host's download slots, held while a container of this sandbox downloads; the
    /// wait is the sandbox's slot wait, which no stage's clock counts.
    fn download_slot(&mut self) -> Held {
        let slot = Slots::host().acquire(Pool::Downloads, 1);
        self.slot_wait += slot.waited();
        slot
    }

    /// What is left of `budget` for a stage that started at `started`, when the sandbox had waited
    /// `waited` for slots by then: the waits since are not the stage's. Thirty seconds at least.
    fn left(&self, started: Instant, waited: Duration, budget: Duration) -> Duration {
        let spent = started.elapsed().saturating_sub(self.slot_wait.saturating_sub(waited));
        budget.saturating_sub(spent).max(Duration::from_secs(30))
    }

    /// Starts every service the program needs on the sandbox's network. One that does not
    /// come up is noted and left out: the program's own output then says what it missed.
    fn start_services(&mut self) {
        for service in self.target.services.clone() {
            let (repository, preferred) = service.images();
            let Some(mut image) = service_image(repository, preferred) else {
                self.notes.push(format!("no {} image could be obtained; the program runs without that service", service.name()));
                continue;
            };
            if matches!(service, services::Service::Postgres) {
                match ensure_postgis_image(&image) {
                    Ok(built) => image = built,
                    Err(error) => self.notes.push(format!("PostGIS could not be added to PostgreSQL ({}); it runs without it", util::clip(error.message(), 200))),
                }
            }
            let name = self.name(&format!("svc-{}", service.name()));
            let mut args = vec!["run".to_string(), "-d".to_string(), "--name".to_string(), name.clone()];
            args.extend(self.labels());
            args.extend(self.weight());
            args.extend(
                [
                    "--tmpfs", &format!("{}:rw,size=1g", service.data_dir()),
                    "--network", &self.name("net"), "--network-alias", service.alias(),
                    "--memory", service.memory(), "--memory-swap", service.memory(), "--cpus", "1", "--pids-limit", "512",
                    // The official images start as root and drop to their own user.
                    "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "SETUID", "--cap-add", "SETGID",
                    "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER", "--security-opt", "no-new-privileges",
                    "--log-driver", "json-file", "--log-opt", "max-size=2m", "--log-opt", "max-file=1",
                ]
                .iter()
                .map(|arg| (*arg).to_string()),
            );
            for (key, value) in service.container_env() {
                args.push("-e".to_string());
                args.push(format!("{key}={value}"));
            }
            args.push(image.clone());
            if let Err(failure) = run_detached(&args, &name) {
                self.notes.push(format!("the {} service could not be started: {}", service.name(), util::clip(&failure, 300)));
                let _ = docker(&["rm", "-f", "-v", &name], None, QUICK);
                continue;
            }
            let deadline = Instant::now() + SERVICE_READY;
            let mut ready = false;
            while Instant::now() < deadline {
                let mut probe = vec!["exec".to_string(), name.clone()];
                probe.extend(service.ready());
                if docker_owned(&probe, None, Duration::from_secs(20)).ok() {
                    ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            if ready {
                self.notes.push(format!("a {} service ({image}) runs beside the program, empty", service.name()));
                self.services.push(service);
            } else {
                let logs = docker(&["logs", "--tail", "15", &name], None, QUICK);
                self.notes.push(format!(
                    "the {} service did not accept connections within {} s: {}",
                    service.name(),
                    SERVICE_READY.as_secs(),
                    util::clip(&logs.combined(), 300)
                ));
                let _ = docker(&["rm", "-f", "-v", &name], None, QUICK);
            }
        }
    }

    fn name(&self, kind: &str) -> String {
        format!("{PREFIX}{kind}-{}", self.id)
    }

    /// The application container's name. A daemon slow to remove the previous one can hold
    /// its name for minutes; the program then starts under the next one.
    fn app_name(&self) -> String {
        match self.app_generation {
            0 => self.name("app"),
            generation => format!("{}-{generation}", self.name("app")),
        }
    }

    fn target_volume(&self) -> String {
        if let Some(dir) = &self.ram_target {
            return dir.clone();
        }
        if self.options.cache {
            cached(&self.cached_target_name())
        } else {
            self.name("target")
        }
    }

    fn labels(&self) -> Vec<String> {
        let mut labels = vec!["--label".to_string(), format!("{LABEL}.run={}", self.id)];
        if let Some(label) = &self.options.run_label {
            labels.push("--label".to_string());
            labels.push(format!("ci.satori.spector.verify-run={label}"));
        }
        labels
    }

    /// `--cpu-shares` for every container of this sandbox, when a weight was asked for.
    fn weight(&self) -> Vec<String> {
        self.options.cpu_shares.map(|shares| vec!["--cpu-shares".to_string(), shares.to_string()]).unwrap_or_default()
    }

    fn package_dir(&self, root: &str) -> String {
        if self.target.launch.package_dir.is_empty() {
            root.to_string()
        } else {
            format!("{root}/{}", self.target.launch.package_dir)
        }
    }

    /// Where the program starts, under `root`.
    fn start_dir(&self, root: &str) -> String {
        match self.target.start_dir() {
            "" => root.to_string(),
            directory => format!("{root}/{directory}"),
        }
    }

    /// The name of the target volume kept for the next run of the same dependency set.
    fn cached_target_name(&self) -> String {
        format!("{PREFIX}target-{}", &self.target.launch.dependency_digest[..16])
    }

    /// Makes sure of the cache volumes the program's build mounts (`cache_volume`), before any
    /// of its clocks starts: the first use of one on a host may copy it from its old name.
    fn ensure_caches(&mut self) -> Result<(), StageError> {
        let mut caches = vec![(CARGO_VOLUME.to_string(), true)];
        if self.target.language == crate::language::Language::Go {
            caches.push((GOMOD_VOLUME.to_string(), true));
        }
        if let Some(plan) = &self.target.launch.plan {
            caches.push((format!("{PREFIX}deps-{}", plan.stack), false));
        }
        if self.options.cache && self.ram_target.is_none() {
            caches.push((self.cached_target_name(), true));
        }
        for (volume, create) in caches {
            cache_volume(&volume, &self.image, create).map_err(StageError::Infrastructure)?;
        }
        Ok(())
    }

    fn ensure_networks(&mut self) -> Result<(), StageError> {
        self.ensure_slots();
        self.ensure_caches()?;
        if self.networks_ready {
            return Ok(());
        }
        let mut create = vec!["network".to_string(), "create".to_string(), "--internal".to_string()];
        create.extend(self.labels());
        create.push(self.name("net"));
        let created = docker_owned(&create, None, QUICK);
        if !created.ok() {
            return Err(StageError::Infrastructure(format!("could not create the sandbox network: {}", created.combined())));
        }
        // A second internal network in public-looking address space: the destination of the
        // legitimate request an SSRF fix must keep working.
        for _ in 0..4 {
            let subnet = format!(
                "11.{}.{}.{}/29",
                util::random_between(1, 250),
                util::random_between(1, 250),
                util::random_between(1, 30) * 8
            );
            let mut public = vec!["network".to_string(), "create".to_string(), "--internal".to_string()];
            public.extend(["--subnet".to_string(), subnet]);
            public.extend(self.labels());
            public.push(self.name("pub"));
            if docker_owned(&public, None, QUICK).ok() {
                self.has_public_network = true;
                break;
            }
        }
        // The build's target directory in RAM, when there is room: builds write more than
        // anything else the verifier runs, on a disk the scans saturate.
        if !self.options.cache && self.ram_target.is_none() {
            self.ram_target = crate::sandbox::ram_dir(&format!("target-{}", self.id), 10);
        }
        // The caches, which outlive the run and carry no run label, are made sure of already.
        let mut volumes = vec![self.name("src"), self.name("bin")];
        if self.ram_target.is_none() && !self.options.cache {
            volumes.push(self.target_volume());
        }
        for volume in volumes {
            let mut args = vec!["volume".to_string(), "create".to_string()];
            args.extend(self.labels());
            args.push(volume);
            let created = docker_owned(&args, None, QUICK);
            if !created.ok() {
                return Err(StageError::Infrastructure(format!("could not create a sandbox volume: {}", created.combined())));
            }
        }
        self.networks_ready = true;
        self.start_marker()?;
        self.start_services();
        Ok(())
    }

    fn start_marker(&mut self) -> Result<(), StageError> {
        let mut args = vec!["run".to_string(), "-d".to_string(), "--name".to_string(), "MARKER-NAME".to_string()];
        args.extend(self.labels());
        args.extend(
            [
                "--network", &self.name("net"), "--network-alias", MARKER_ALIAS, "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "128m", "--cpus", "0.5",
                "--tmpfs", "/tmp:rw,nosuid,size=8m,mode=1777",
                "--user", USER, "--sysctl", "net.ipv4.ip_unprivileged_port_start=0", &self.image, "sh", "-c",
                // HTTP on 80; HTTPS on 443 with a certificate made now and signed by nobody, which a
                // client that verifies certificates refuses: a request that arrives through it
                // came from a client that does not.
                "openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=spector-marker -keyout /tmp/key.pem -out /tmp/cert.pem >/dev/null 2>&1; \
                 cat /tmp/cert.pem /tmp/key.pem > /tmp/marker.pem; \
                 spector-marker 0.0.0.0:80 & \
                 exec socat OPENSSL-LISTEN:443,fork,reuseaddr,cert=/tmp/marker.pem,verify=0 TCP:127.0.0.1:80",
            ]
            .iter()
            .map(|arg| (*arg).to_string()),
        );
        // A name the busy daemon still holds is left to the teardown; the marker starts under
        // the next one.
        let mut started = Err(String::new());
        for generation in 0..3 {
            let name = match generation {
                0 => self.name("marker"),
                generation => format!("{}-{generation}", self.name("marker")),
            };
            args[3] = name.clone();
            started = run_detached(&args, &name);
            match &started {
                Ok(()) => {
                    self.marker_name = name;
                    break;
                }
                Err(failure) if name_in_use(failure) || failure.contains("time limit") => self.stale_apps.push(name),
                Err(_) => break,
            }
        }
        if let Err(failure) = started {
            return Err(StageError::Infrastructure(format!("could not start the marker service: {failure}")));
        }
        if self.has_public_network {
            let connected = docker(
                &["network", "connect", "--alias", PUBLIC_ALIAS, &self.name("pub"), &self.marker_name],
                None,
                QUICK,
            );
            self.has_public_network = connected.ok();
        }
        Ok(())
    }

    /// Streams the source tree into the source volume as the sandbox user.
    fn load_source(&mut self) -> Result<(), StageError> {
        if self.source_loaded {
            return Ok(());
        }
        let archive = util::run(
            Command::new("tar").arg("-C").arg(&self.target.source).args(["-cf", "-", "."]),
            None,
            Duration::from_secs(300),
        );
        if !archive.ok() {
            return Err(StageError::Infrastructure(format!("could not archive the source tree: {}", archive.err())));
        }
        let mut args = vec!["run".to_string(), "--rm".to_string(), "-i".to_string()];
        args.extend(self.labels());
        args.extend(
            ["--network", "none", "--user", USER, "--cap-drop", "ALL", "-v", &format!("{}:/src", self.name("src")), &self.image, "tar", "-xf", "-", "-C", "/src"]
                .iter()
                .map(|arg| (*arg).to_string()),
        );
        let loaded = docker_owned(&args, Some(&archive.stdout), Duration::from_secs(600));
        if !loaded.ok() {
            return Err(StageError::Infrastructure(format!("could not copy the source into the sandbox: {}", loaded.combined())));
        }
        self.source_loaded = true;
        Ok(())
    }

    /// Runs a cargo command in a build container.
    /// Builds what a build agent planned: its fetch commands once (with the network; HOME is a
    /// cache the stack's builds share), its build commands offline, then the start command made
    /// the variant's program in `/spector-bin`, so starting it is as for any program.
    fn build_planned(&mut self, variant: &str, started: Instant, waited: Duration, budget: Duration) -> Result<(), StageError> {
        let Some(plan) = self.target.launch.plan.clone() else { return Err(StageError::Build("no plan".to_string())) };
        if !self.fetched && !plan.fetch.is_empty() {
            let fetched = self.planned(&plan.stack, &in_subshells(&plan.fetch), true, self.left(started, waited, budget));
            if !fetched.ok() {
                return Err(StageError::Build(format!("the plan's dependencies could not be downloaded:\n{}", util::tail(&fetched.combined(), 30))));
            }
        }
        self.fetched = true;
        let mut steps = plan.build.clone();
        // The start command, as the variant's program.
        steps.push(format!(
            "printf '#!/bin/sh\\n%s\\n' {start} > \"/spector-bin/.{variant}.new\" && chmod 755 \"/spector-bin/.{variant}.new\" && mv -f \"/spector-bin/.{variant}.new\" \"/spector-bin/{variant}\"",
            start = util::shell_quote(&start_script_body(&plan.start))
        ));
        let built = self.planned(&plan.stack, &in_subshells(&steps), false, self.left(started, waited, budget));
        if built.ok() {
            return Ok(());
        }
        if built.timed_out {
            return Err(StageError::Build(format!("the plan's build did not finish within {} s", budget.as_secs())));
        }
        Err(StageError::Build(format!("the plan's build failed:\n{}", crate::sandbox::build_failure(&built.combined(), built.code))))
    }

    /// Writes `body` (its bytes, or `hex:` bytes) to the program's port from inside its container
    /// and reads what it answers until it closes or goes quiet: a native server's own protocol.
    fn send_raw(&mut self, port: u16, body: &str) -> Response {
        let bytes = match body.strip_prefix("hex:") {
            Some(hex) => (0..hex.len() / 2).filter_map(|at| u8::from_str_radix(&hex[at * 2..at * 2 + 2], 16).ok()).collect::<Vec<u8>>(),
            None => body.as_bytes().to_vec(),
        };
        let target = format!("TCP:127.0.0.1:{port}");
        let output = self.exec(&["socat", "-t", "3", "-T", "10", "-", &target], Some(&bytes), Duration::from_secs(30));
        let answered = output.ok() || !output.stdout.is_empty();
        Response {
            status: if answered { 200 } else { 0 },
            body: String::from_utf8_lossy(&output.stdout).into_owned(),
            error: (!answered).then(|| format!("the program did not answer on its port: {}", util::clip(&output.combined(), 200))),
            ..Response::default()
        }
    }

    /// Runs a plan's commands at the repository's root in a build container of its stack.
    fn planned(&mut self, stack: &str, script: &str, network: bool, timeout: Duration) -> Output {
        let proxy = download_proxy(network);
        let args = self.planned_args(stack, script, network, proxy.as_ref());
        self.run_build(&args, &self.name("build"), network, timeout)
    }

    /// The `docker run` of `planned`; one that downloads goes through `proxy`.
    fn planned_args(&self, stack: &str, script: &str, network: bool, proxy: Option<&proxy::Endpoint>) -> Vec<String> {
        let mut args = vec!["run".to_string(), "--rm".to_string(), "--name".to_string(), self.name("build")];
        args.extend(self.labels());
        args.extend(self.weight());
        if network {
            args.extend(self.options.fetch_env());
        } else {
            args.extend(["--network".to_string(), "none".to_string()]);
        }
        let deps = format!("{}:/deps", cached(&format!("{PREFIX}deps-{stack}")));
        // The plan's own settings, for its fetch and build commands too; a native stack's
        // sanitizer flags where the plan set none of its own.
        let plan_env: Vec<(String, String)> = self.target.launch.plan.iter().flat_map(|plan| plan.env.clone()).collect();
        for (key, value) in &plan_env {
            args.extend(["-e".to_string(), format!("{key}={value}")]);
        }
        for (key, value) in stack_env(stack).iter().filter(|(key, _)| !plan_env.iter().any(|(known, _)| known == key)) {
            args.extend(["-e".to_string(), format!("{key}={value}")]);
        }
        // The build runs as a user without a passwd entry: a JVM takes `/root` for its home
        // (Maven's repository, Gradle's caches) unless told otherwise; a download's JVM is also
        // told the proxy, in the same variable (Docker keeps the last of two).
        args.extend(proxy::docker_env(proxy, "-Duser.home=/deps/home"));
        let prelude = proxy.map(proxy::Endpoint::shell_prelude).unwrap_or_default();
        let script = format!("{prelude}mkdir -p \"$HOME\" 2>/dev/null; {script}");
        args.extend(
            [
                "--user", USER, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "4096",
                "--memory", &self.options.build_memory, "--cpus", &self.options.build_jobs.to_string(),
                "--tmpfs", "/tmp:rw,exec,nosuid,size=2g,mode=1777",
                "-e", "HOME=/deps/home", "-e", "CI=1",
                // The Maven image also names `/root/.m2` in MAVEN_CONFIG, which its launcher creates.
                "-e", "MAVEN_CONFIG=/deps/home/.m2", "-e", "GRADLE_USER_HOME=/deps/home/.gradle",
                "-e", "DOTNET_CLI_HOME=/deps/home", "-e", "NUGET_PACKAGES=/deps/home/.nuget/packages",
                "-v", &format!("{}:/src", self.name("src")),
                "-v", &deps,
                "-v", &format!("{}:/spector-bin", self.name("bin")),
                "-w", "/src",
                &self.image, "sh", "-c", &script,
            ]
            .iter()
            .map(|arg| (*arg).to_string()),
        );
        args
    }

    /// Runs a build container (`args`, a whole `docker run --rm --name <name> …`); one that
    /// downloads (`network`) holds a host's download slot while it runs. A build that outlives its
    /// time limit is removed: killing the `docker run` client leaves its container working.
    fn run_build(&mut self, args: &[String], name: &str, network: bool, timeout: Duration) -> Output {
        let download = network.then(|| self.download_slot());
        let output = docker_owned(args, None, timeout);
        if output.timed_out {
            let _ = docker(&["rm", "-f", "-v", name], None, QUICK);
        }
        drop(download);
        output
    }

    /// Builds a Go program: its module's dependencies once (with the network, into the shared
    /// module cache), then the main package offline. `go build` runs none of the project's code.
    fn build_go(&mut self, variant: &str, started: Instant, waited: Duration, budget: Duration) -> Result<(), StageError> {
        if !self.fetched {
            let fetched = self.go("go mod download", true, self.left(started, waited, budget));
            if !fetched.ok() && !fetched.combined().contains("no dependencies") {
                return Err(StageError::Build(format!("the dependencies could not be downloaded:\n{}", util::tail(&fetched.combined(), 30))));
            }
            self.fetched = true;
        }
        let bin = util::shell_quote(&self.target.launch.bin);
        let script = format!(
            "go build -trimpath -o \"/spector-bin/.{variant}.new\" {bin} && mv -f \"/spector-bin/.{variant}.new\" \"/spector-bin/{variant}\""
        );
        let built = self.go(&script, false, self.left(started, waited, budget));
        if built.ok() {
            return Ok(());
        }
        if built.timed_out {
            return Err(StageError::Build(format!("the build did not finish within {} s", budget.as_secs())));
        }
        Err(StageError::Build(format!("the project does not compile:\n{}", crate::sandbox::build_failure(&built.combined(), built.code))))
    }

    /// Runs a Go toolchain command in the module's directory, in a build container of the Go
    /// image: the shared module cache, the build cache in the sandbox's target volume, offline
    /// unless `network`.
    fn go(&mut self, script: &str, network: bool, timeout: Duration) -> Output {
        let proxy = download_proxy(network);
        let args = self.go_args(script, proxy.as_ref(), network);
        self.run_build(&args, &self.name("build"), network, timeout)
    }

    /// The `docker run` of `go`; one that downloads goes through `proxy`.
    fn go_args(&self, script: &str, proxy: Option<&proxy::Endpoint>, network: bool) -> Vec<String> {
        let mut args = vec!["run".to_string(), "--rm".to_string(), "--name".to_string(), self.name("build")];
        args.extend(self.labels());
        args.extend(self.weight());
        let script = if network {
            args.extend(self.options.fetch_env());
            args.extend(proxy::docker_env(proxy, ""));
            format!("{}{script}", proxy.map(proxy::Endpoint::shell_prelude).unwrap_or_default())
        } else {
            args.extend(["--network".to_string(), "none".to_string(), "-e".to_string(), "GOPROXY=off".to_string()]);
            script.to_string()
        };
        args.extend(
            [
                "--user", USER, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "4096",
                "--memory", &self.options.build_memory, "--cpus", &self.options.build_jobs.to_string(),
                "--tmpfs", "/tmp:rw,exec,nosuid,size=2g,mode=1777",
                "-e", "HOME=/tmp", "-e", "GOCACHE=/target/gocache", "-e", "GOFLAGS=-mod=mod -buildvcs=false",
                "-e", "CGO_ENABLED=1",
                "-v", &format!("{}:/src", self.name("src")),
                "-v", &format!("{}:/gomod", cached(GOMOD_VOLUME)),
                "-v", &format!("{}:/target", self.target_volume()),
                "-v", &format!("{}:/spector-bin", self.name("bin")),
                "-w", &self.package_dir("/src"),
                &self.image, "sh", "-c", &script,
            ]
            .iter()
            .map(|arg| (*arg).to_string()),
        );
        args
    }

    fn cargo(&mut self, script: &str, network: bool, cargo_home_writable: bool, timeout: Duration) -> Output {
        let proxy = download_proxy(network);
        let args = self.cargo_args(script, proxy.as_ref(), network, cargo_home_writable);
        self.run_build(&args, &self.name("build"), network, timeout)
    }

    /// The `docker run` of `cargo`; one that downloads goes through `proxy`.
    fn cargo_args(&self, script: &str, proxy: Option<&proxy::Endpoint>, network: bool, cargo_home_writable: bool) -> Vec<String> {
        // Named, so a build that outlives its time limit can be removed: killing the
        // `docker run` client leaves its container compiling.
        let mut args = vec!["run".to_string(), "--rm".to_string(), "--name".to_string(), self.name("build")];
        args.extend(self.labels());
        args.extend(self.weight());
        let prelude = if network {
            args.extend(self.options.fetch_env());
            args.extend(proxy::docker_env(proxy, ""));
            proxy.map(proxy::Endpoint::shell_prelude).unwrap_or_default()
        } else {
            args.extend(["--network".to_string(), "none".to_string()]);
            String::new()
        };
        let cargo_volume = cached(CARGO_VOLUME);
        let cargo_mount = if cargo_home_writable { format!("{cargo_volume}:/cargo-home") } else { format!("{cargo_volume}:/cargo-home:ro") };
        args.extend(
            [
                "--user", USER, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "4096",
                "--memory", &self.options.build_memory, "--cpus", &self.options.build_jobs.to_string(),
                "--tmpfs", "/tmp:rw,exec,nosuid,size=2g,mode=1777",
                "-e", "HOME=/tmp", "-e", "CARGO_TARGET_DIR=/target", "-e", "CARGO_TERM_COLOR=never",
                // No debug information and no incremental state: the program is only run,
                // never debugged, and both multiply what a build writes to a shared disk.
                "-e", "CARGO_PROFILE_DEV_DEBUG=0", "-e", "CARGO_INCREMENTAL=0",
                "-e", &format!("CARGO_BUILD_JOBS={}", self.options.build_jobs),
                "-v", &format!("{}:/src", self.name("src")),
                "-v", &cargo_mount,
                "-v", &format!("{}:/target", self.target_volume()),
                "-v", &format!("{}:/spector-bin", self.name("bin")),
                "-w", &self.package_dir("/src"),
                &self.image, "sh", "-c",
                // The image's own toolchain is used whatever the project pins: a pinned
                // toolchain would have to be downloaded, and the build has no network. On
                // an ARM host the code is compiled for its CPU: crates with inline assembly
                // for its extensions (half-precision arithmetic, in machine-learning crates)
                // do not assemble for the baseline target, and the program only runs here.
                &format!(
                    "{prelude}export RUSTUP_TOOLCHAIN=\"$RUST_VERSION\"; \
                     case \"$(uname -m)\" in aarch64|arm64) export RUSTFLAGS=\"-C target-cpu=native\";; esac; {script}"
                ),
            ]
            .iter()
            .map(|arg| (*arg).to_string()),
        );
        args
    }

    fn exec(&self, args: &[&str], stdin: Option<&[u8]>, timeout: Duration) -> Output {
        let app = self.app_name();
        let mut full = vec!["exec"];
        if stdin.is_some() {
            full.push("-i");
        }
        full.push(&app);
        full.extend_from_slice(args);
        docker(&full, stdin, timeout)
    }

    /// Whether the program runs: its container does, and has not recorded its exit.
    fn running(&self) -> bool {
        let state = docker(&["inspect", "-f", "{{.State.Running}}", &self.app_name()], None, QUICK);
        if !(state.ok() && state.out().trim() == "true") {
            return false;
        }
        // Only a recorded exit ends it: an exec the busy daemon does not answer in time says
        // nothing about the program.
        let ended = self.exec(&["test", "-e", EXIT_FILE], None, QUICK);
        ended.code != Some(0)
    }

    /// Runs a command in the files container: one per sandbox, started when first needed,
    /// with the source volume and nothing else, no network, no capabilities.
    fn files_exec(&mut self, args: &[&str], stdin: Option<&[u8]>) -> Output {
        let output = self.files_exec_once(args, stdin);
        // A files container that stopped or went away (a busy daemon, a removal) is started
        // again once: a fix's proof writes through it, and losing it lost proven fixes.
        let text = output.combined();
        if !output.ok() && (text.contains("No such container") || text.contains("is not running")) {
            let _ = docker(&["rm", "-f", &self.name("files")], None, QUICK);
            self.files_started = false;
            return self.files_exec_once(args, stdin);
        }
        output
    }

    fn files_exec_once(&mut self, args: &[&str], stdin: Option<&[u8]>) -> Output {
        let name = self.name("files");
        if !self.files_started {
            let mut run = vec!["run".to_string(), "-d".to_string(), "--name".to_string(), name.clone()];
            run.extend(self.labels());
            run.extend(
                [
                    "--network", "none", "--user", USER, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "--memory", "256m", "--pids-limit", "64", "--init", "-v", &format!("{}:/src", self.name("src")), &self.image,
                    "sleep", "infinity",
                ]
                .iter()
                .map(|arg| (*arg).to_string()),
            );
            if let Err(failure) = run_detached(&run, &name) {
                return Output { code: None, stdout: Vec::new(), stderr: failure.into_bytes(), timed_out: false, spawn_error: None };
            }
            self.files_started = true;
        }
        let mut full = vec!["exec"];
        if stdin.is_some() {
            full.push("-i");
        }
        full.push(&name);
        full.extend_from_slice(args);
        docker(&full, stdin, SLOW)
    }

    /// Creates the missing build inputs, empty, in the source volume.
    fn create_inputs(&self, missing: &[crate::sandbox::MissingInput]) -> bool {
        let mut script = String::from("set -e; cd /src");
        for input in missing {
            let path = util::shell_quote(&input.path);
            if input.directory {
                script.push_str(&format!("; mkdir -p {path}"));
            } else {
                script.push_str(&format!("; mkdir -p \"$(dirname {path})\"; [ -e {path} ] || : > {path}"));
            }
        }
        let mut args = vec!["run".to_string(), "--rm".to_string()];
        args.extend(self.labels());
        args.extend(
            ["--network", "none", "--user", USER, "--cap-drop", "ALL", "-v", &format!("{}:/src", self.name("src")), &self.image, "sh", "-c", &script]
                .iter()
                .map(|arg| (*arg).to_string()),
        );
        docker_owned(&args, None, SLOW).ok()
    }

    fn remove_app(&mut self) {
        let name = self.app_name();
        let removed = docker(&["rm", "-f", "-v", &name], None, SLOW);
        if !removed.ok() && !removed.combined().contains("No such container") {
            // The daemon may still be removing it: the teardown asks again.
            self.stale_apps.push(name);
        }
    }
}

/// The host's download proxy for a container that downloads (`network`): looked up (and started)
/// when one runs, so a proxy started again since is found; none when it cannot be used, and the
/// container downloads directly.
fn download_proxy(network: bool) -> Option<proxy::Endpoint> {
    if network {
        proxy::for_containers()
    } else {
        None
    }
}

/// Builds the base image once per content of its Dockerfile and helper.
/// The Go image: the latest Go on Debian (glibc, a C compiler for cgo), the same tools as the
/// base image, and the marker built there. `GOTOOLCHAIN=auto` fetches a newer Go a module asks for
/// into the module cache, during the fetch, which has the network.
const GO_DOCKERFILE: &str = r#"FROM BASE AS rust
FROM golang:1.27-trixie
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      gcc libc6-dev pkg-config git curl ca-certificates tzdata sqlite3 nodejs \
      iputils-ping dnsutils netcat-openbsd iproute2 procps file zip unzip xz-utils jq wget openssl socat \
 && rm -rf /var/lib/apt/lists/*
COPY --from=rust /usr/local/bin/spector-marker /usr/local/bin/spector-marker
RUN groupadd -g 10001 spector && useradd -u 10001 -g 10001 -m -d /home/spector spector \
 && mkdir -p /gomod /gocache /src /app /spector-bin /work \
 && chown 10001:10001 /gomod /gocache /src /app /spector-bin /work
ENV GOMODCACHE=/gomod GOCACHE=/gocache GOPATH=/tmp/go GOTELEMETRY=off GOFLAGS=-buildvcs=false GOTOOLCHAIN=auto
"#;

/// The image buildless scans run in: the base image with the runtimes CodeQL's extractors for
/// Java, JavaScript/TypeScript, Python and Ruby look for.
const POLYGLOT_DOCKERFILE: &str = r#"FROM BASE
USER root
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      python3 python3-venv python3-pip default-jdk-headless maven ruby-full \
 && rm -rf /var/lib/apt/lists/*
COPY --from=mcr.microsoft.com/dotnet/sdk:10.0 /usr/share/dotnet /usr/share/dotnet
RUN ln -sf /usr/share/dotnet/dotnet /usr/local/bin/dotnet
ENV DOTNET_ROOT=/usr/share/dotnet DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
"#;

/// C and C++: the build systems and the libraries native programs most often link against, on
/// the base image's compilers (gcc with its sanitizers, clang with compiler-rt's). Each package is
/// installed on its own, so a name a release does not have leaves the others in.
const CPP_DOCKERFILE: &str = r#"FROM BASE
USER root
RUN apt-get update -qq && for package in \
      ninja-build meson autoconf automake libtool gettext bison flex gperf ccache libclang-rt-dev \
      libboost-dev libboost-filesystem-dev libboost-thread-dev libboost-system-dev libboost-regex-dev \
      libboost-date-time-dev libboost-locale-dev libboost-iostreams-dev libboost-program-options-dev \
      libcurl4-openssl-dev libxml2-dev libxslt1-dev libexpat1-dev libpugixml-dev libjsoncpp-dev nlohmann-json3-dev \
      libyaml-cpp-dev libcjson-dev libjansson-dev libpng-dev libjpeg-dev libtiff-dev libopenjp2-7-dev libcharls-dev \
      libwebp-dev libgif-dev uuid-dev libicu-dev libpcre2-dev libreadline-dev libncurses-dev libsodium-dev \
      libgcrypt20-dev libgnutls28-dev libmicrohttpd-dev libevent-dev libuv1-dev libwebsockets-dev libcivetweb-dev \
      libfmt-dev libspdlog-dev libgtest-dev libgmock-dev liblua5.4-dev libmariadb-dev libwrap0-dev libdcmtk-dev \
      libgdcm-dev libssh-dev libarchive-dev libmagic-dev libminizip-dev liblz4-dev libyaml-dev libgflags-dev \
      libgoogle-glog-dev libprotobuf-dev protobuf-compiler libunwind-dev libcap-dev libpcap-dev libgmp-dev \
      libfreetype-dev libfontconfig-dev libtinyxml2-dev libzip-dev libbrotli-dev libnghttp2-dev libldap-dev \
      libkrb5-dev libpam0g-dev libsasl2-dev libmosquitto-dev libzmq3-dev libmbedtls-dev; do \
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$package" >/dev/null 2>&1 \
        || echo "not installed: $package"; \
    done && rm -rf /var/lib/apt/lists/*
"#;

/// Jakarta EE and Java EE: Maven to build the archive and WildFly to deploy it, in a
/// `JBOSS_HOME` the sandbox's unprivileged user may write (deployments, data, logs).
const WILDFLY_DOCKERFILE: &str = r#"FROM maven:3.9-eclipse-temurin-21
USER root
COPY --from=quay.io/wildfly/wildfly:latest-jdk21 /opt/jboss/wildfly /opt/wildfly
RUN chmod -R a+rwX /opt/wildfly
ENV JBOSS_HOME=/opt/wildfly
"#;

/// Maven on a Java release, with Tomcat 9, 10.1 and 11 beside it (`build_agent::TOMCAT_STACK_IMAGE`):
/// a WAR plan copies the one it needs instead of downloading it over the host's slow link.
const TOMCAT_DOCKERFILE: &str = r#"FROM maven:3.9-eclipse-temurin-JAVA
USER root
COPY --from=tomcat:9.0 /usr/local/tomcat /opt/tomcat9
COPY --from=tomcat:10.1 /usr/local/tomcat /opt/tomcat10
COPY --from=tomcat:11.0 /usr/local/tomcat /opt/tomcat11
RUN chmod -R a+rX /opt/tomcat9 /opt/tomcat10 /opt/tomcat11
ENV TOMCAT9_HOME=/opt/tomcat9 TOMCAT10_HOME=/opt/tomcat10 TOMCAT11_HOME=/opt/tomcat11
"#;

/// A Tomcat stack's image for a Java release, once per content of its Dockerfile.
pub fn ensure_tomcat_image(java: &str) -> Result<String, StageError> {
    let dockerfile = TOMCAT_DOCKERFILE.replacen("JAVA", java, 1);
    let digest = util::sha256_hex(dockerfile.as_bytes());
    ensure_image(&format!("{PREFIX}tomcat-{java}:{}", &digest[..12]), "tomcat", &[("Dockerfile", &dockerfile)])
}

/// PostgreSQL with PostGIS beside pgvector, the extension created in the database at its first
/// start: a program that stores geometries (DHIS2's tables have `geometry` columns, its
/// migration fails without the type) runs on it as its deployments document, with the
/// extension an administrator creates; the others do not notice.
const POSTGIS_DOCKERFILE: &str = r#"FROM BASE
RUN set -e; major=$(ls /usr/lib/postgresql | sort -n | tail -n 1); apt-get update; apt-get install -y --no-install-recommends postgresql-$major-postgis-3 postgresql-$major-postgis-3-scripts; rm -rf /var/lib/apt/lists/*
COPY postgis.sql /docker-entrypoint-initdb.d/10-postgis.sql
"#;
const POSTGIS_SQL: &str = "CREATE EXTENSION IF NOT EXISTS postgis;\n";

/// The PostGIS image built on the PostgreSQL image `base`, once per base and Dockerfile.
pub fn ensure_postgis_image(base: &str) -> Result<String, StageError> {
    let dockerfile = POSTGIS_DOCKERFILE.replacen("BASE", base, 1);
    let digest = util::sha256_hex(format!("{dockerfile}{POSTGIS_SQL}").as_bytes());
    ensure_image(&format!("{PREFIX}postgis:{}", &digest[..12]), "postgis", &[("Dockerfile", &dockerfile), ("postgis.sql", POSTGIS_SQL)])
}

/// How long a program planned again to install itself is waited for, once, until its
/// installation page gives way.
const INSTALLATION_WAIT: Duration = Duration::from_secs(360);

/// The WildFly stack's image, once per content of its Dockerfile.
pub fn ensure_wildfly_image() -> Result<String, StageError> {
    let digest = util::sha256_hex(WILDFLY_DOCKERFILE.as_bytes());
    ensure_image(&format!("{PREFIX}wildfly:{}", &digest[..12]), "wildfly", &[("Dockerfile", WILDFLY_DOCKERFILE)])
}

/// The C and C++ toolchain image, once per content of its Dockerfile.
pub fn ensure_cpp_image() -> Result<String, StageError> {
    let base = ensure_base_image()?;
    let dockerfile = CPP_DOCKERFILE.replacen("BASE", &base, 1);
    let digest = util::sha256_hex(dockerfile.as_bytes());
    ensure_image(&format!("{PREFIX}cpp:{}", &digest[..12]), "cpp", &[("Dockerfile", &dockerfile)])
}

/// What a C or C++ program is built and run with: AddressSanitizer and UndefinedBehaviorSanitizer
/// compiled in (a plan's own flags come first), their reports on standard error with the stack,
/// the first error ending the program. A memory error at the planned sink is then a report whose
/// stack names it: the oracle of a memory-safety finding.
pub const SANITIZER_ENV: &[(&str, &str)] = &[
    ("CFLAGS", "-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined"),
    ("CXXFLAGS", "-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined"),
    ("LDFLAGS", "-fsanitize=address,undefined"),
    ("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=0:halt_on_error=1:print_summary=1:print_legend=0:symbolize=1:detect_stack_use_after_return=1"),
    ("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1:print_summary=1"),
];

/// The sanitizer settings of a stack: C and C++'s, none for another.
pub fn stack_env(stack: &str) -> &'static [(&'static str, &'static str)] {
    if stack == "cpp" || stack.starts_with("cpp-") {
        SANITIZER_ENV
    } else {
        &[]
    }
}

/// A build agent's stack, made a sandbox image: the stack's own image with what the sandbox
/// needs in every program's container (curl to send requests, socat and openssl for the HTTPS
/// marker, the marker itself, the unprivileged user and its directories).
const STACK_DOCKERFILE: &str = r#"FROM BASE AS rust
FROM STACK
USER root
RUN (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      curl ca-certificates procps iproute2 socat openssl nodejs && rm -rf /var/lib/apt/lists/*) || true
# Bundler's settings live in the repository (the Ruby image keeps them outside it, where the next
# container does not find them), and the gems with them: only the repository moves to the start.
ENV BUNDLE_APP_CONFIG=.bundle BUNDLE_PATH=vendor/bundle
COPY --from=rust /usr/local/bin/spector-marker /usr/local/bin/spector-marker
RUN (getent group 10001 >/dev/null || groupadd -g 10001 spector) \
 && (getent passwd 10001 >/dev/null || useradd -u 10001 -g 10001 -m -d /home/spector spector) \
 && mkdir -p /src /app /spector-bin /work /deps \
 && chown -R 10001:10001 /src /app /spector-bin /work /deps
"#;

/// The image a build agent's plan runs in.
pub fn ensure_stack_image(stack: &str, image: &str) -> Result<String, StageError> {
    // The stacks whose image this adapter builds (C and C++'s toolchain, WildFly), not one to pull.
    let built;
    let image = if image == crate::build_agent::CPP_STACK_IMAGE {
        built = ensure_cpp_image()?;
        built.as_str()
    } else if image == crate::build_agent::WILDFLY_STACK_IMAGE {
        built = ensure_wildfly_image()?;
        built.as_str()
    } else if let Some(java) = image.strip_prefix("codeql-java-tomcat-") {
        built = ensure_tomcat_image(java)?;
        built.as_str()
    } else {
        image
    };
    let base = ensure_base_image()?;
    let dockerfile = STACK_DOCKERFILE.replacen("BASE", &base, 1).replacen("STACK", image, 1);
    let digest = util::sha256_hex(dockerfile.as_bytes());
    ensure_image(&format!("{PREFIX}stack-{stack}:{}", &digest[..12]), "stack", &[("Dockerfile", &dockerfile)])
}

/// The shared Go module cache: downloads once per module version for every scan and build.
pub const GOMOD_VOLUME: &str = "codeql-gomod";

/// The cache volumes this process made sure of (`cache_volume`): the name each one is used under.
static CACHE_VOLUMES: std::sync::Mutex<std::collections::BTreeMap<String, String>> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The volume the cache `name` is used under: `name`, once `cache_volume` made sure of it.
pub(super) fn cached(name: &str) -> String {
    CACHE_VOLUMES.lock().ok().and_then(|known| known.get(name).cloned()).unwrap_or_else(|| name.to_string())
}

/// The same name under the adapter's old prefix, for a name under its own.
fn legacy_name(name: &str) -> Option<String> {
    name.strip_prefix(PREFIX).map(|rest| format!("{LEGACY_PREFIX}{rest}"))
}

/// Whether the volume exists; `None` when the daemon did not say.
fn volume_exists(name: &str) -> Option<bool> {
    let inspected = docker(&["volume", "inspect", "--format", "{{.Name}}", name], None, QUICK);
    if inspected.ok() {
        return Some(true);
    }
    inspected.combined().to_ascii_lowercase().contains("no such volume").then_some(false)
}

fn create_cache_volume(name: &str) -> Result<(), String> {
    let created = docker(&["volume", "create", "--label", &format!("{LABEL}.cache=1"), name], None, QUICK);
    created.ok().then_some(()).ok_or_else(|| format!("could not create a sandbox volume: {}", created.combined()))
}

/// Makes sure of the cache volume `name` (one that outlives the runs: downloads, compiled
/// dependencies) and returns the volume to mount for it. With `create` it is created when missing;
/// without, Docker creates it at its first mount, filled from the image (its owner among it).
///
/// The adapter's caches were named `rustspector-…`: a new name must not mean downloading every
/// crate and module again over a slow link. When the volume does not exist and the old one does,
/// the old one is copied into it on this host, once, by a container with no network; the old one
/// is left for an operator to remove. One process copies while the others wait (a host-wide lock
/// per volume); a copy that was cut short is done again, and one that fails leaves the old volume
/// in use until the next process tries.
pub(super) fn cache_volume(name: &str, image: &str, create: bool) -> Result<String, String> {
    if let Some(known) = CACHE_VOLUMES.lock().ok().and_then(|known| known.get(name).cloned()) {
        return Ok(known);
    }
    let resolved = resolve_cache_volume(name, image, create)?;
    if let Ok(mut known) = CACHE_VOLUMES.lock() {
        known.insert(name.to_string(), resolved.clone());
    }
    Ok(resolved)
}

fn resolve_cache_volume(name: &str, image: &str, create: bool) -> Result<String, String> {
    let Some(legacy) = legacy_name(name) else { return Ok(name.to_string()) };
    let directory = crate::sandbox::host::dir().join("volumes");
    let lock = crate::sandbox::host::open(&directory.join(format!("{name}.lock"))).ok();
    if let Some(file) = &lock {
        if !crate::sandbox::host::try_lock(file).unwrap_or(true) {
            eprintln!("[cache] waiting while another process copies the volume {legacy} to {name}");
            // Not the stage's time: a controller leaves it out, as a wait for a slot.
            let waiting = Instant::now();
            crate::progress::announce("waiting", Some(&format!("copy {name}")), None);
            let _ = crate::sandbox::host::lock(file);
            crate::progress::announce("waited", Some("copy"), Some(waiting.elapsed()));
        }
    }
    // Left behind by a process that died while it copied.
    let copying = directory.join(format!("{name}.copying"));
    let interrupted = copying.exists();
    match volume_exists(name) {
        Some(true) if !interrupted => return Ok(name.to_string()),
        // A daemon that does not answer: what follows would not either.
        None => return Ok(name.to_string()),
        _ => {}
    }
    if volume_exists(&legacy) != Some(true) || lock.is_none() {
        // Nothing to copy (or no way to keep two processes from copying at once).
        if volume_exists(&legacy) == Some(true) {
            return Ok(legacy);
        }
        let _ = std::fs::remove_file(&copying);
        if create {
            create_cache_volume(name)?;
        }
        return Ok(name.to_string());
    }
    eprintln!("[cache] copying the volume {legacy} to {name} on this host (once; the old one is kept)");
    let started = Instant::now();
    if std::fs::write(&copying, std::process::id().to_string()).is_err() {
        return Ok(legacy);
    }
    // A copy cut short is finished over what it left: every file is written again.
    let container = format!("{PREFIX}copy-{}", &util::sha256_hex(name.as_bytes())[..12]);
    let _ = docker(&["rm", "-f", "-v", &container], None, QUICK);
    create_cache_volume(name)?;
    crate::progress::announce("waiting", Some(&format!("copy {name}")), None);
    let copied = docker(
        &[
            "run", "--rm", "--name", &container, "--label", &format!("{LABEL}.copy=1"), "--network", "none", "--user", "0:0",
            "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER", "--cap-add", "FSETID",
            "--security-opt", "no-new-privileges", "-v", &format!("{legacy}:/from:ro"), "-v", &format!("{name}:/to"), image, "sh", "-c",
            // The volume's own directory keeps its owner and mode: the sandbox user writes there.
            "cp -a /from/. /to/ && chown \"$(stat -c %u:%g /from)\" /to && chmod \"$(stat -c %a /from)\" /to",
        ],
        None,
        Duration::from_secs(4 * 3600),
    );
    crate::progress::announce("waited", Some("copy"), Some(started.elapsed()));
    if copied.ok() {
        let _ = std::fs::remove_file(&copying);
        eprintln!("[cache] copied the volume {legacy} to {name} in {} s", started.elapsed().as_secs());
        return Ok(name.to_string());
    }
    eprintln!("[cache] the volume {legacy} could not be copied to {name}; the old one is used: {}", util::clip(&copied.combined(), 300));
    let _ = docker(&["rm", "-f", "-v", &container], None, QUICK);
    // Removed, the next process copies it afresh; otherwise it copies over what is there.
    if docker(&["volume", "rm", "-f", name], None, QUICK).ok() {
        let _ = std::fs::remove_file(&copying);
    }
    Ok(legacy)
}

/// The image a language's scans and programs run in.
pub fn ensure_language_image(language: crate::language::Language) -> Result<String, StageError> {
    let base = ensure_base_image()?;
    match language {
        crate::language::Language::Rust => Ok(base),
        // C and C++ are extracted from a build: the toolchain and the common libraries.
        crate::language::Language::Cpp => ensure_cpp_image(),
        crate::language::Language::Go => {
            let dockerfile = GO_DOCKERFILE.replacen("BASE", &base, 1);
            let digest = util::sha256_hex(dockerfile.as_bytes());
            ensure_image(&format!("{PREFIX}go:{}", &digest[..12]), "go", &[("Dockerfile", &dockerfile)])
        }
        // CodeQL extracts these from source without building them; its extractors and their
        // dependency resolution still want the language's runtime at hand.
        _ => {
            let dockerfile = POLYGLOT_DOCKERFILE.replacen("BASE", &base, 1);
            let digest = util::sha256_hex(dockerfile.as_bytes());
            ensure_image(&format!("{PREFIX}poly:{}", &digest[..12]), "polyglot", &[("Dockerfile", &dockerfile)])
        }
    }
}

pub fn ensure_base_image() -> Result<String, StageError> {
    ensure_image(&base_image_tag(), "base", &[("Dockerfile", DOCKERFILE), ("marker.rs", MARKER_SOURCE)])
}

/// The base image's tag, built or not.
pub fn base_image_tag() -> String {
    let digest = util::sha256_hex(format!("{DOCKERFILE}\0{MARKER_SOURCE}").as_bytes());
    format!("{PREFIX}base:{}", &digest[..12])
}

/// Builds the browser image once per content of its Dockerfile.
pub fn ensure_browser_image() -> Result<String, StageError> {
    let digest = util::sha256_hex(BROWSER_DOCKERFILE.as_bytes());
    ensure_image(&format!("{PREFIX}browser:{}", &digest[..12]), "browser", &[("Dockerfile", BROWSER_DOCKERFILE)])
}

fn ensure_image(tag: &str, kind: &str, files: &[(&str, &str)]) -> Result<String, StageError> {
    if docker(&["image", "inspect", "--format", "{{.Id}}", tag], None, QUICK).ok() {
        return Ok(tag.to_string());
    }
    let context = util::temp_dir("codeql-spector-image")
        .map_err(|error| StageError::Infrastructure(format!("could not create the image build directory: {error}")))?;
    // The Dockerfile lives inside the context: `-f -` and paths outside it are unreliable
    // under Docker Desktop.
    for (name, content) in files {
        if let Err(error) = std::fs::write(context.join(name), content) {
            let _ = std::fs::remove_dir_all(&context);
            return Err(StageError::Infrastructure(format!("could not write the image build context: {error}")));
        }
    }
    // An image build downloads (its base image, packages): one of the host's download slots.
    let download = Slots::host().acquire(Pool::Downloads, 1);
    if docker(&["image", "inspect", "--format", "{{.Id}}", tag], None, QUICK).ok() {
        // Built by a process that held the slot meanwhile.
        let _ = std::fs::remove_dir_all(&context);
        return Ok(tag.to_string());
    }
    eprintln!("rustspector: building the sandbox {kind} image {tag} (once)");
    let dockerfile = context.join("Dockerfile");
    let build = |proxy: Option<&proxy::Endpoint>| {
        util::run(
            Command::new("docker")
                .args(["build", "-t", tag, "--label", &format!("{LABEL}.{kind}=1")])
                .args(proxy.map(proxy::build_args).unwrap_or_default())
                .arg("-f")
                .arg(&dockerfile)
                .arg(&context),
            None,
            Duration::from_secs(3600),
        )
    };
    // Its `RUN` steps download through the host's proxy (the images it starts from are pulled by
    // the daemon, which does not). A build that fails through it is tried once without it: the
    // proxy is never the reason an image is missing.
    let proxy = proxy::for_containers();
    let mut built = build(proxy.as_ref());
    if !built.ok() && proxy.is_some() {
        eprintln!("rustspector: the {kind} image did not build through the download proxy; building it once more without");
        built = build(None);
    }
    drop(download);
    let _ = std::fs::remove_dir_all(&context);
    if !built.ok() {
        return Err(StageError::Infrastructure(format!(
            "could not build the sandbox {kind} image:\n{}",
            util::tail(&built.combined(), 30)
        )));
    }
    Ok(tag.to_string())
}

/// The body of a planned program's start script. A single command replaces the shell
/// (`exec`), so the program receives the container's signals itself; a compound one
/// (`prisma db push && node index.js`, `python manage.py migrate && gunicorn …`) is run as it
/// is: `exec` in front of it would run its first command alone.
fn start_script_body(start: &str) -> String {
    let compound = ["&&", "||", ";", "|", "\n", "`", "$("].iter().any(|operator| start.contains(operator));
    if compound {
        return start.to_string();
    }
    // `exec VAR=value cmd` would look for a program named `VAR=value`: settings go through env.
    let first = start.split_whitespace().next().unwrap_or_default();
    let assignment = first.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !name.starts_with(|c: char| c.is_ascii_digit())
    });
    if assignment { format!("exec env {start}") } else { format!("exec {start}") }
}

/// A plan's commands, each in its own subshell from the repository's root: a `cd` in one does
/// not move the next.
fn in_subshells(commands: &[String]) -> String {
    commands.iter().map(|command| format!("( {command} )")).collect::<Vec<_>>().join(" && ")
}

impl Sandbox for DockerSandbox {
    fn runtime(&self) -> &'static str {
        "docker"
    }

    fn build(&mut self, variant: &str) -> Result<(), StageError> {
        // The slots first (`ensure_networks`): the build's clock starts once they are held, and
        // leaves out the waits for a download slot.
        self.ensure_networks()?;
        self.load_source()?;
        let started = Instant::now();
        let waited = self.slot_wait;
        let budget = self.options.build_timeout;
        if self.target.launch.plan.is_some() {
            return self.build_planned(variant, started, waited, budget);
        }
        if self.target.language == crate::language::Language::Go {
            return self.build_go(variant, started, waited, budget);
        }
        if !self.fetched {
            let locked = if self.target.launch.has_lockfile { " --locked" } else { "" };
            // The build's whole budget: a fetch may first wait for cargo's package-cache lock,
            // which every scan and build on the host shares, and a download that crawls is
            // aborted by the low-speed limit (`fetch_env`), never by a clock that also counts the
            // wait. Ten minutes ended five builds an hour while they waited.
            let mut fetched = self.cargo(&format!("cargo fetch{locked}"), true, true, self.left(started, waited, budget));
            if !fetched.ok() && !locked.is_empty() && !fetched.timed_out {
                // A lockfile that is behind the manifest is common in repositories under
                // development; let cargo update it in the sandbox copy.
                fetched = self.cargo("cargo fetch", true, true, self.left(started, waited, budget));
            }
            if !fetched.ok() {
                return Err(StageError::Build(format!(
                    "the dependencies could not be downloaded:\n{}",
                    util::tail(&fetched.combined(), 30)
                )));
            }
            self.fetched = true;
        }
        let launch = &self.target.launch;
        let script = format!(
            // Copied under another name and renamed: the previous build of the variant may
            // still be running from that file, which cannot be written while it executes.
            "cargo build --offline -p {package} --bin {bin} && cp \"/target/debug/{bin}\" \"/spector-bin/.{variant}.new\" \
             && mv -f \"/spector-bin/.{variant}.new\" \"/spector-bin/{variant}\"",
            package = util::shell_quote(&launch.package),
            bin = util::shell_quote(&launch.bin),
        );
        let mut built = self.cargo(&script, false, false, self.left(started, waited, budget));
        let text = built.combined();
        if !built.ok() && !built.timed_out && (text.contains("Read-only file system") || text.contains("failed to open") && text.contains("/cargo-home")) {
            // Some cargo versions need to write lock files in their home even when offline.
            built = self.cargo(&script, false, true, self.left(started, waited, budget));
        }
        // A crate that embeds the output of another build (a web frontend) the repository
        // does not commit gets an empty one; the server compiles and its routes still run.
        for _ in 0..2 {
            if built.ok() || built.timed_out {
                break;
            }
            let missing = crate::sandbox::missing_inputs(&built.combined(), "/src");
            if missing.is_empty() || !self.create_inputs(&missing) {
                break;
            }
            let names: Vec<&str> = missing.iter().map(|input| input.path.as_str()).collect();
            self.notes.push(format!("the build embeds files the repository does not contain; empty ones were created: {}", names.join(", ")));
            built = self.cargo(&script, false, false, self.left(started, waited, budget));
        }
        if built.ok() {
            return Ok(());
        }
        if built.timed_out {
            return Err(StageError::Build(format!(
                "the build did not finish within {} s",
                self.options.build_timeout.as_secs()
            )));
        }
        Err(StageError::Build(format!(
            "the project does not compile:\n{}",
            crate::sandbox::build_failure(&built.combined(), built.code)
        )))
    }

    fn replan(&mut self, plan: &crate::build_agent::BuildPlan) -> Result<(), StageError> {
        if self.target.launch.plan.is_none() {
            return Err(StageError::Build("this program was not built from a plan".to_string()));
        }
        let image = plan.image().ok_or_else(|| StageError::Build(format!("the stack `{}` is not allowed", plan.stack)))?;
        self.image = ensure_stack_image(&plan.stack, &image)?;
        self.target.launch.plan = Some(plan.clone());
        self.fetched = false;
        Ok(())
    }

    fn variants_share_source(&self) -> bool {
        // A planned program starts from its source tree (`/src` copied to `/app`); only its
        // start script is kept per variant.
        self.target.launch.plan.is_some()
    }

    fn set_model_fix(&mut self, proving: bool) {
        self.model_fix = proving;
    }

    fn slot_wait(&self) -> Duration {
        self.slot_wait
    }

    fn update_source(&mut self, file: &str, content: &str) -> Result<(), StageError> {
        self.ensure_networks()?;
        self.load_source()?;
        // Through the files container: a busy daemon can take minutes to create a
        // container, and a fix's proof writes the file for every attempt.
        let path = format!("/src/{file}");
        let mut written = self.files_exec(&["sh", "-c", "cat > \"$1\"", "sh", &path], Some(content.as_bytes()));
        if !written.ok() {
            written = self.files_exec(&["sh", "-c", "cat > \"$1\"", "sh", &path], Some(content.as_bytes()));
        }
        if written.ok() {
            Ok(())
        } else {
            Err(StageError::Infrastructure(format!("could not update `{file}` in the sandbox: {}", written.combined())))
        }
    }

    fn start(&mut self, variant: &str) -> Result<(), StageError> {
        match self.start_once(variant) {
            // The container itself went away (removed on a shared host, a daemon that lost
            // it): that says nothing of the program, and taken as its failure it cost every
            // later candidate of the repository. Started again once.
            Err(StageError::Start(message)) if vanished(&message) => {
                self.notes.push("the application container went away while the program started; it was started again".to_string());
                self.start_once(variant)
            }
            other => other,
        }
    }

    fn settings(&self) -> Vec<(String, String)> {
        self.target.env.clone()
    }

    fn set_raw_entry(&mut self, raw: bool) {
        self.raw_entry = raw;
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

    fn add_writable(&mut self, directory: String) -> bool {
        if !self.writable.contains(&directory) {
            self.writable.push(directory);
        }
        true
    }

    fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn services(&self) -> Vec<Service> {
        self.services.clone()
    }

    fn alive(&mut self) -> bool {
        self.port.is_some() && self.running()
    }

    fn send(&mut self, spec: &RequestSpec) -> Response {
        let Some(port) = self.port else {
            return Response { error: Some("the program is not running".to_string()), ..Response::default() };
        };
        if spec.method == "RAW" {
            return self.send_raw(port, spec.body.as_deref().unwrap_or_default());
        }
        let mut args = vec!["curl".to_string()];
        if self.tls {
            args.push("-k".to_string());
        }
        let scheme = if self.tls { "https" } else { "http" };
        args.extend(driver::curl_args(spec, &format!("{scheme}://127.0.0.1:{port}")));
        let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
        // The body, when there is one, is piped on standard input (`exec -i`).
        let body = spec.body.as_ref().map(|body| body.as_bytes());
        let output = self.exec(&borrowed, body, Duration::from_secs(30));
        driver::parse_response(&output)
    }

    fn canary_dir(&self) -> String {
        "/spector-canary".to_string()
    }

    fn out_dir(&self) -> String {
        "/spector-out".to_string()
    }

    fn app_dir(&self) -> String {
        self.start_dir("/app")
    }

    fn plant(&mut self, name: &str, content: &str, executable: bool) -> Result<String, String> {
        let path = format!("/spector-canary/{name}");
        let mode = if executable { "755" } else { "644" };
        let script = "cat > \"$1\" && chmod \"$2\" \"$1\"";
        let written = self.exec(&["sh", "-c", script, "sh", &path, mode], Some(content.as_bytes()), QUICK);
        if written.ok() {
            Ok(path)
        } else {
            Err(format!("could not plant `{path}`: {}", written.combined()))
        }
    }

    fn plant_dir(&mut self, name: &str) -> Result<String, String> {
        let path = format!("/spector-canary/{name}");
        let made = self.exec(&["mkdir", "-p", "--", &path], None, QUICK);
        if made.ok() {
            Ok(path)
        } else {
            Err(format!("could not plant `{path}`: {}", made.combined()))
        }
    }

    fn list_dir(&mut self, path: &str) -> Option<Vec<String>> {
        let listed = self.exec(&["ls", "-1A", "--", path], None, QUICK);
        listed.ok().then(|| listed.out().lines().map(str::to_string).filter(|name| !name.is_empty()).collect())
    }

    fn plant_in_app(&mut self, relative: &str, content: &str) -> Result<(), String> {
        let path = format!("{}/{relative}", self.app_dir());
        let script = "mkdir -p \"$(dirname \"$1\")\" && cat > \"$1\"";
        let written = self.exec(&["sh", "-c", script, "sh", &path], Some(content.as_bytes()), QUICK);
        written.ok().then_some(()).ok_or_else(|| format!("could not write `{path}`: {}", written.combined()))
    }

    fn read_file(&mut self, path: &str) -> Option<String> {
        let read = self.exec(&["head", "-c", "1048576", "--", path], None, QUICK);
        read.ok().then(|| read.out())
    }

    fn list_out(&mut self) -> Vec<String> {
        let listed = self.exec(&["ls", "-1A", "/spector-out"], None, QUICK);
        listed.out().lines().map(str::to_string).filter(|name| !name.is_empty()).collect()
    }

    fn run_in_app(&mut self, script: &str, input: Option<&str>) -> Result<String, String> {
        let run = self.exec(&["sh", "-c", script], input.map(str::as_bytes), QUICK);
        if run.ok() {
            Ok(run.out())
        } else {
            Err(util::clip(&run.combined(), 400))
        }
    }

    fn run_in_service(&mut self, service: Service, command: &[&str], input: Option<&str>) -> Result<String, String> {
        if !self.services.contains(&service) {
            return Err(format!("no {} service runs beside the program", service.name()));
        }
        let name = self.name(&format!("svc-{}", service.name()));
        let mut full = vec!["exec"];
        if input.is_some() {
            full.push("-i");
        }
        full.push(&name);
        full.extend_from_slice(command);
        let run = docker(&full, input.map(str::as_bytes), QUICK);
        if run.ok() {
            Ok(run.out())
        } else {
            Err(util::clip(&run.combined(), 400))
        }
    }

    fn written_anywhere(&mut self, needle: &str) -> bool {
        let mut roots = vec![self.app_dir(), "/tmp".to_string(), "/data".to_string()];
        roots.extend(self.writable.iter().cloned());
        let mut args: Vec<String> = vec!["find".to_string()];
        args.extend(roots);
        args.extend(["-maxdepth", "8", "-name"].iter().map(|arg| arg.to_string()));
        args.push(format!("*{needle}*"));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let found = self.exec(&args, None, QUICK);
        found.out().lines().any(|line| !line.trim().is_empty())
    }

    fn find_in_app(&mut self, needle: &str) -> Vec<String> {
        let root = self.app_dir();
        let pattern = format!("*{needle}*");
        let found = self.exec(&["find", &root, "-maxdepth", "6", "-name", &pattern, "-type", "f"], None, QUICK);
        found
            .out()
            .lines()
            .filter_map(|line| line.strip_prefix(&format!("{root}/")))
            .map(str::to_string)
            .collect()
    }

    fn tls(&self) -> bool {
        self.tls
    }

    fn created_codes(&mut self) -> Vec<(String, String)> {
        let script = crate::sandbox::code_script("/app /data \"$HOME\" /root /home /tmp /var/lib", STARTED_FILE);
        let found = self.exec(&["sh", "-c", &script], None, QUICK);
        found
            .out()
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .map(|(path, value)| (path.trim().to_string(), value.trim().to_string()))
            .filter(|(path, value)| !path.ends_with(".rs") && (4..=128).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic()))
            .collect()
    }

    fn created_credentials(&mut self) -> Vec<(String, String)> {
        // Small files the program wrote since it started, named like a credential, in the
        // places a program keeps its state.
        let script = crate::sandbox::credential_script("/app /data \"$HOME\" /root /home /tmp /var/lib", STARTED_FILE);
        let found = self.exec(&["sh", "-c", &script], None, QUICK);
        crate::sandbox::credentials_in(&found.out())
    }

    fn exit_status(&mut self) -> Option<i32> {
        let read = self.exec(&["cat", EXIT_FILE], None, QUICK);
        read.ok().then(|| read.out().trim().parse().ok()).flatten()
    }

    fn take_sink_hits(&mut self) -> Vec<String> {
        let read = self.exec(
            &["sh", "-c", "cat /spector-sink/hits 2>/dev/null; : > /spector-sink/hits"],
            None,
            QUICK,
        );
        read.out().lines().map(str::to_string).filter(|line| !line.is_empty()).collect()
    }

    fn marker_paths(&mut self) -> Vec<String> {
        let logs = docker(&["logs", &self.marker_name], None, QUICK);
        marker::recorded_paths(&logs.out())
    }

    fn marker_requests(&mut self) -> Vec<marker::Recorded> {
        let logs = docker(&["logs", &self.marker_name], None, QUICK);
        marker::recorded_requests(&logs.out())
    }

    fn marker_base(&self, public: bool) -> Option<String> {
        if public {
            self.has_public_network.then(|| format!("http://{PUBLIC_ALIAS}"))
        } else {
            Some(format!("http://{}", self.callback_host.as_deref().unwrap_or(MARKER_ALIAS)))
        }
    }

    fn set_callback_host(&mut self, host: &str) -> bool {
        if crate::callback::token_of(host).is_none() || self.ensure_networks().is_err() {
            return false;
        }
        // An alias is given when a container joins a network: the marker joins again with both.
        let (network, marker) = (self.name("net"), self.marker_name.clone());
        let _ = docker(&["network", "disconnect", "-f", &network, &marker], None, QUICK);
        let joined = docker(&["network", "connect", "--alias", MARKER_ALIAS, "--alias", host, &network, &marker], None, QUICK);
        if joined.ok() {
            self.callback_host = Some(host.to_string());
            true
        } else {
            // Back under its own name only.
            let _ = docker(&["network", "connect", "--alias", MARKER_ALIAS, &network, &marker], None, QUICK);
            self.callback_host = None;
            false
        }
    }

    fn logs(&mut self) -> String {
        let logs = docker(&["logs", "--tail", "1000", &self.app_name()], None, QUICK);
        logs.combined()
    }

    fn render_html(&mut self, html: &str) -> Result<String, String> {
        let name = self.name("browser");
        if !self.browser_started {
            let image = ensure_browser_image().map_err(|error| error.message().to_string())?;
            let mut args = vec!["run".to_string(), "-d".to_string(), "--name".to_string(), name.clone()];
            args.extend(self.labels());
            args.extend(self.weight());
            args.extend(
                [
                    // An init that reaps what each render leaves: under `sleep` as PID 1, the
                    // processes Chromium orphans stayed as zombies (74 after 15 renders), and the
                    // pids limit ended the renders of a program with many pages ("Cannot fork").
                    "--init", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,size=512m,mode=1777",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "1g", "--memory-swap", "1g",
                    "--pids-limit", "512", "--user", USER, "-e", "HOME=/tmp", &image, "sleep", "infinity",
                ]
                .iter()
                .map(|arg| (*arg).to_string()),
            );
            run_detached(&args, &name).map_err(|failure| format!("could not start the browser: {}", util::clip(&failure, 300)))?;
            self.browser_started = true;
        }
        let rendered = docker(&["exec", "-i", &name, "sh", "-c", BROWSER_SCRIPT], Some(html.as_bytes()), Duration::from_secs(90));
        if rendered.stdout.is_empty() {
            // What the browser said, then a fresh browser for the next page: one that hung until
            // its timeout left the next renders empty at once (zerove/opencodepro).
            let said = docker(&["exec", &name, "sh", "-c", "grep -v -i dbus /tmp/chromium.err | tail -c 400"], None, QUICK).out();
            let _ = docker(&["rm", "-f", "-v", &name], None, QUICK);
            self.browser_started = false;
            let exit = if rendered.combined().trim().is_empty() { String::new() } else { format!("{}; ", util::clip(&rendered.combined(), 200)) };
            return Err(format!("the browser rendered nothing: {exit}{}", util::clip(said.trim(), 300)));
        }
        Ok(rendered.out())
    }

    fn render_url(&mut self, path: &str) -> Result<String, String> {
        let port = self.port.ok_or("the program is not running")?;
        let name = self.name("page-browser");
        if !self.page_browser_started {
            let image = ensure_browser_image().map_err(|error| error.message().to_string())?;
            let mut args = vec!["run".to_string(), "-d".to_string(), "--name".to_string(), name.clone()];
            args.extend(self.labels());
            args.extend(self.weight());
            // On the sandbox's internal network: it reaches the program (as `app`) and the
            // sandbox's own services, nothing outside.
            let network = self.name("net");
            args.extend(
                [
                    "--init", "--network", network.as_str(), "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,size=512m,mode=1777",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "1g", "--memory-swap", "1g",
                    "--pids-limit", "512", "--user", USER, "-e", "HOME=/tmp", &image, "sleep", "infinity",
                ]
                .iter()
                .map(|arg| (*arg).to_string()),
            );
            run_detached(&args, &name).map_err(|failure| format!("could not start the page browser: {}", util::clip(&failure, 300)))?;
            self.page_browser_started = true;
        }
        let scheme = if self.tls { "https" } else { "http" };
        let url = format!("{scheme}://app:{port}{}", if path.starts_with('/') { path.to_string() } else { format!("/{path}") });
        let script = "exec timeout 45 chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run \
            --no-default-browser-check --disable-extensions --disable-sync --ignore-certificate-errors \
            --user-data-dir=/tmp/page-profile --virtual-time-budget=8000 --dump-dom \"$1\" 2>/tmp/page.err";
        let rendered = docker(&["exec", &name, "sh", "-c", script, "sh", &url], None, Duration::from_secs(90));
        if rendered.stdout.is_empty() {
            let said = docker(&["exec", &name, "sh", "-c", "grep -v -i dbus /tmp/page.err | tail -c 400"], None, QUICK).out();
            let _ = docker(&["rm", "-f", "-v", &name], None, QUICK);
            self.page_browser_started = false;
            return Err(format!("the browser rendered nothing at {url}: {}", util::clip(said.trim(), 300)));
        }
        Ok(rendered.out())
    }

    fn teardown(&mut self) {
        let mut containers = vec![self.marker_name.clone(), self.name("build"), self.name("browser"), self.name("page-browser"), self.name("files")];
        containers.push(self.app_name());
        containers.extend(self.stale_apps.drain(..));
        containers.extend(Service::ALL.iter().map(|service| self.name(&format!("svc-{}", service.name()))));
        self.services.clear();
        for container in containers {
            // `-v` also removes anonymous volumes, which otherwise leak.
            let _ = docker(&["rm", "-f", "-v", &container], None, QUICK);
        }
        for network in [self.name("net"), self.name("pub")] {
            let _ = docker(&["network", "rm", &network], None, QUICK);
        }
        let mut volumes = vec![self.name("src"), self.name("bin")];
        if !self.options.cache {
            volumes.push(self.name("target"));
        }
        for volume in volumes {
            let _ = docker(&["volume", "rm", "-f", &volume], None, QUICK);
        }
        if let Some(dir) = self.ram_target.take() {
            crate::sandbox::remove_ram_dir(&dir, &self.image);
        }
        self.networks_ready = false;
        self.source_loaded = false;
        // Its containers are gone: the host's slots go to the next unit.
        self.slots = None;
    }
}

/// Whether a start failure is the container's disappearance, not the program's exit.
fn vanished(message: &str) -> bool {
    message.contains("No such container")
}

impl DockerSandbox {
    fn start_once(&mut self, variant: &str) -> Result<(), StageError> {
        self.ensure_networks()?;
        // Every start runs under a name of its own: the previous container, still being
        // removed by a busy daemon, never holds the new one's name (the teardown removes them all).
        self.remove_app();
        self.app_generation += 1;
        self.port = None;
        let mut args = vec!["run".to_string(), "-d".to_string(), "--name".to_string(), "APP-NAME".to_string()];
        args.extend(self.labels());
        args.extend(self.weight());
        let tmpfs = |path: &str, size: &str, exec: bool| {
            format!("{path}:rw,nosuid,{}size={size},uid=10001,gid=10001,mode=0755", if exec { "exec," } else { "" })
        };
        let memory = self.program_memory().to_string();
        let memory = memory.as_str();
        args.extend(
            [
                "--network", &self.name("net"), "--network-alias", "app", "--read-only",
                "--tmpfs", "/tmp:rw,exec,nosuid,size=256m,mode=1777",
                "--tmpfs", &tmpfs("/app", if self.target.launch.plan.is_some() { "3g" } else { "768m" }, true),
                "--tmpfs", &tmpfs("/spector-canary", "16m", true),
                "--tmpfs", &tmpfs("/spector-out", "16m", false),
                "--tmpfs", &tmpfs("/spector-sink", "8m", false),
                "-v", &format!("{}:/src:ro", self.name("src")),
                "-v", &format!("{}:/spector-bin:ro", self.name("bin")),
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--pids-limit", &self.options.pids.to_string(),
                "--memory", memory, "--memory-swap", memory,
                "--cpus", &self.options.cpus, "--user", USER, "--init", "--workdir", "/app",
                "--log-driver", "json-file", "--log-opt", "max-size=5m", "--log-opt", "max-file=1",
                "-e", "HOME=/tmp", "-e", &format!("{SINK_LOG_ENV}=/spector-sink/hits"),
                // The JVM takes its home from the user database, where the sandbox's user has
                // no entry: a program that keeps its data under it (`~/.OpenMRS`) gets `/tmp`.
                // Its heap may take 40% of the container's memory, which also holds `/app`.
                "-e", "JAVA_TOOL_OPTIONS=-Duser.home=/tmp -XX:MaxRAMPercentage=40",
                // The Maven images' entrypoint copies its settings to MAVEN_CONFIG (`/root/.m2`),
                // which the sandbox's user cannot write: every start error of a Java program
                // began with its complaint, which a model reading the error took for the cause.
                "-e", "MAVEN_CONFIG=/tmp/.m2",
            ]
            .iter()
            .map(|arg| (*arg).to_string()),
        );
        // `/data` is where a program packaged for containers keeps its state by convention; it
        // is there, empty and writable, before the program asks.
        args.push("--tmpfs".to_string());
        args.push(tmpfs("/data", "256m", false));
        for directory in self.writable.iter().filter(|directory| directory.as_str() != "/data") {
            args.push("--tmpfs".to_string());
            args.push(tmpfs(directory, "64m", false));
        }
        let mut environment = base_env(APP_PORT, "0.0.0.0");
        // A native program reports a memory error on standard error, with the stack.
        if let Some(plan) = self.target.launch.plan.as_ref() {
            for (key, value) in stack_env(&plan.stack).iter().filter(|(key, _)| key.ends_with("SAN_OPTIONS")) {
                environment.push(((*key).to_string(), (*value).to_string()));
            }
        }
        for (key, value) in &self.target.env {
            if !environment.iter().any(|(known, _)| known == key) {
                environment.push((key.clone(), value.clone()));
            }
        }
        services::apply(&self.services, &mut environment);
        for (key, value) in environment {
            args.push("-e".to_string());
            args.push(format!("{key}={value}"));
        }
        args.push(self.image.clone());
        args.extend(["sh".to_string(), "-c".to_string()]);
        let arguments: String = self.target.args.iter().map(|arg| format!(" {}", util::shell_quote(arg))).collect();
        args.push(format!(
            // The container outlives the program and records how it ended, so what the
            // program left (the sink record, its output) can be read after it died.
            "cp -a /src/. /app/ && cd {} || exit 1; touch {STARTED_FILE}; /spector-bin/{variant}{arguments}; echo $? > {EXIT_FILE}; exec sleep infinity",
            util::shell_quote(&self.start_dir("/app"))
        ));
        // The previous program's container can outlive its removal when the daemon is slow to
        // answer: the run removes it and starts again.
        let mut started = Err(String::new());
        for _ in 0..2 {
            let name = self.app_name();
            args[3] = name.clone();
            started = run_detached(&args, &name);
            match &started {
                Err(failure) if name_in_use(failure) => {
                    // The old container still holds the name: leave it to the daemon (the
                    // teardown removes every name used) and start under the next one.
                    self.app_generation += 1;
                }
                _ => break,
            }
        }
        if let Err(failure) = started {
            return Err(StageError::Infrastructure(format!("could not start the application container: {failure}")));
        }
        if self.has_public_network {
            let _ = docker(&["network", "connect", &self.name("pub"), &self.app_name()], None, QUICK);
        }

        let started_at = Instant::now();
        let mut deadline = started_at + self.options.start_timeout;
        // An application server still deploying the application has up to four times as long.
        let deploying_deadline = started_at + self.options.start_timeout * 4;
        let mut deploying = false;
        // The last line the program printed, at the last look: a program that has not listened
        // yet but keeps printing (migrating its database: Medplum's "Database pre-deploy
        // migration" past 120 s) is still starting.
        let mut last_line = String::new();
        let mut listening: Vec<u16>;
        // One exec per round says both whether the program ended and what listens: the
        // daemon serves every sandbox on the host, and each call costs it.
        let probe = format!("test -e {EXIT_FILE} && echo SPECTOR-ENDED; cat /proc/net/tcp /proc/net/tcp6 2>/dev/null; true");
        loop {
            let table = self.exec(&["sh", "-c", &probe], None, QUICK);
            let ended = table.out().contains("SPECTOR-ENDED") || (!table.ok() && !self.running());
            if ended {
                return Err(StageError::Start(format!(
                    "the program exited before it listened:\n{}",
                    crate::sandbox::failure_excerpt(&self.logs(), 40)
                )));
            }
            listening = listening_ports(&table.out());
            // The port the program was asked to use first, then any other listener. A program
            // may also serve a health or metrics endpoint on another port, which answers `/`
            // with 404: a port whose `/` is something else is the application's.
            let private = crate::sandbox::loopback_ports(&table.out());
            listening.sort_by_key(|port| (*port != APP_PORT, private.contains(port)));
            let mut answering: Option<(u16, bool)> = None;
            for port in &listening {
                self.port = Some(*port);
                // HTTP, then HTTPS when the port took the connection but did not speak HTTP.
                let mut reply = None;
                for tls in [false, true] {
                    self.tls = tls;
                    let answer = self.send(&RequestSpec::get("/"));
                    if answer.answered() {
                        reply = Some(answer);
                        break;
                    }
                    if answer.error.as_deref().is_some_and(|error| error.contains("Failed to connect") || error.contains("Connection refused")) {
                        break;
                    }
                }
                let Some(answer) = reply else { continue };
                if answer.status != 404 {
                    // Serving, but only its installation: planned again, with the installation
                    // done unattended.
                    if let Some(waiting) = self.installation_pending(Some(&answer)) {
                        return Err(StageError::Start(waiting));
                    }
                    return Ok(());
                }
                // A 404 from an application server that is still deploying the application is
                // not the application's answer.
                // Once seen deploying, until the deployment ends: its start may scroll out of the
                // output's tail.
                let logs = self.logs();
                deploying = if deploying { !crate::sandbox::deployment_ended(&logs) } else { crate::sandbox::still_deploying(&logs) };
                if deploying {
                    // Waited for, not passed over for another port (WildFly's management one
                    // answers while the application deploys).
                    break;
                }
                if listening.len() == 1 {
                    // An application server that answers 404 because it could not deploy the
                    // application (its context failed): not started, and why.
                    if let Some(why) = crate::sandbox::deployment_failed(&logs) {
                        return Err(StageError::Start(format!("the application server could not deploy the application (it answers 404):\n{why}")));
                    }
                    if let Some(waiting) = self.installation_pending(None) {
                        return Err(StageError::Start(waiting));
                    }
                    return Ok(());
                }
                answering.get_or_insert((*port, self.tls));
            }
            if let Some((port, tls)) = answering.filter(|_| !deploying) {
                self.port = Some(port);
                self.tls = tls;
                if let Some(why) = crate::sandbox::deployment_failed(&self.logs()) {
                    return Err(StageError::Start(format!("the application server could not deploy the application (it answers 404):\n{why}")));
                }
                if let Some(waiting) = self.installation_pending(None) {
                    return Err(StageError::Start(waiting));
                }
                return Ok(());
            }
            // A program driven over its own protocol (syslog, HL7's MLLP, DICOM, a native
            // server's): the port it listens on, the one it was asked to use first.
            if self.raw_entry && !listening.is_empty() {
                self.port = listening.first().copied();
                self.tls = false;
                return Ok(());
            }
            self.port = None;
            self.tls = false;
            if deploying && deadline < deploying_deadline {
                deadline = deploying_deadline;
            }
            if Instant::now() >= deadline && listening.is_empty() && deadline < deploying_deadline {
                let line = crate::sandbox::last_output_line(&self.logs());
                if !line.is_empty() && line != last_line {
                    last_line = line;
                    deadline = (Instant::now() + Duration::from_secs(30)).min(deploying_deadline);
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(1000));
        }
        let seconds = started_at.elapsed().as_secs();
        if deploying {
            return Err(StageError::Start(format!(
                "the application server was still deploying the application after {seconds} s (it answered 404 meanwhile):\n{}",
                util::tail(&self.logs(), 40)
            )));
        }
        Err(StageError::Start(if listening.is_empty() {
            format!("the program did not listen within {seconds} s:\n{}", util::tail(&self.logs(), 40))
        } else {
            format!("the program listens on port(s) {listening:?} but did not answer HTTP within {seconds} s")
        }))
    }
}

impl Drop for DockerSandbox {
    fn drop(&mut self) {
        if self.networks_ready {
            self.teardown();
        }
    }
}

/// What a run names its containers, networks and volumes after: `<prefix><kind>-<id>`.
const RUN_KINDS: &[&str] = &[
    "app", "marker", "build", "browser", "files", "svc-postgres", "svc-mysql", "svc-redis", "svc-mongo", "copy", "net", "pub", "src",
    "bin", "target", "scan-fetch", "scan-extract", "scan-analyze", "scan-load", "scan-src", "scan-work",
];

/// `name` without the adapter's prefix, its own or its old one.
fn unprefixed(name: &str) -> Option<&str> {
    name.strip_prefix(PREFIX).or_else(|| name.strip_prefix(LEGACY_PREFIX))
}

fn lower_hex(text: &str, digits: usize) -> bool {
    text.len() == digits && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether a container, network or volume is one a run of this adapter made, under its name or
/// its old one: a kind of its own and the run's id (twelve hex digits), a container moved to a
/// fresh name followed by `-<n>`. Anything else that starts the same is someone else's.
fn run_resource(name: &str) -> bool {
    let Some(rest) = unprefixed(name) else { return false };
    RUN_KINDS.iter().any(|kind| {
        rest.strip_prefix(kind).and_then(|rest| rest.strip_prefix('-')).is_some_and(|id| match id.split_once('-') {
            Some((id, generation)) => lower_hex(id, 12) && !generation.is_empty() && generation.bytes().all(|byte| byte.is_ascii_digit()),
            None => lower_hex(id, 12),
        })
    })
}

/// Whether a volume is one of the adapter's caches, under its name or its old one.
fn cache_resource(name: &str) -> bool {
    let Some(rest) = unprefixed(name) else { return false };
    rest == "cargo-v1"
        || rest == "gomod"
        || rest.strip_prefix("deps-").is_some_and(|stack| crate::build_agent::stack_image(stack).is_some())
        || rest.strip_prefix("target-").is_some_and(|digest| lower_hex(digest, 16))
}

/// Removes everything this adapter left in Docker, under its name or its old one: run resources
/// that survived a crash and, with `caches`, the dependency caches and the base image.
pub fn clean(caches: bool) -> Vec<String> {
    let mut removed = Vec::new();
    // Docker's name filter matches anywhere in the name: what it lists is checked again.
    let list = |kind: &[&str], format: &str| -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for prefix in [PREFIX, LEGACY_PREFIX] {
            let mut args: Vec<&str> = kind.to_vec();
            let filter = format!("name={prefix}");
            args.extend(["--filter", &filter, "--format", format]);
            for name in docker(&args, None, QUICK).out().lines().map(str::trim) {
                if !name.is_empty() && !names.iter().any(|known| known == name) {
                    names.push(name.to_string());
                }
            }
        }
        names
    };
    for name in list(&["ps", "-a"], "{{.Names}}").into_iter().filter(|name| run_resource(name)) {
        if docker(&["rm", "-f", "-v", &name], None, QUICK).ok() {
            removed.push(format!("container {name}"));
        }
    }
    for name in list(&["network", "ls"], "{{.Name}}").into_iter().filter(|name| run_resource(name)) {
        if docker(&["network", "rm", &name], None, QUICK).ok() {
            removed.push(format!("network {name}"));
        }
    }
    for name in list(&["volume", "ls"], "{{.Name}}") {
        let ours = run_resource(&name) || caches && cache_resource(&name);
        if ours && docker(&["volume", "rm", &name], None, QUICK).ok() {
            removed.push(format!("volume {name}"));
        }
    }
    if caches {
        for repository in [format!("{PREFIX}base"), format!("{LEGACY_PREFIX}base")] {
            let images = docker(&["images", &repository, "--format", "{{.Repository}}:{{.Tag}}"], None, QUICK);
            for name in images.out().lines().filter(|name| !name.is_empty()) {
                if docker(&["rmi", name], None, QUICK).ok() {
                    removed.push(format!("image {name}"));
                }
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_start_with_settings_and_plan_commands_each_in_their_shell() {
        assert_eq!(super::start_script_body("PYTHONPATH=.deps python3 -m obs"), "exec env PYTHONPATH=.deps python3 -m obs");
        assert_eq!(super::start_script_body("node server.js"), "exec node server.js");
        assert_eq!(super::start_script_body("cd app && node server.js"), "cd app && node server.js");
        assert_eq!(super::in_subshells(&["cd a && make".to_string(), "cd a && make install".to_string()]), "( cd a && make ) && ( cd a && make install )");
    }

    use super::*;

    #[test]
    fn a_compound_start_runs_whole() {
        assert_eq!(start_script_body("node server.js"), "exec node server.js");
        let migrate = "mkdir -p /tmp/data && node node_modules/.bin/prisma db push --skip-generate && node index.js";
        assert_eq!(start_script_body(migrate), migrate, "exec would run only the first command");
        assert!(!start_script_body("python manage.py migrate; gunicorn app:app").starts_with("exec"));
    }

    #[test]
    fn a_container_that_went_away_is_not_the_program_exiting() {
        assert!(vanished("the program exited before it listened:\nError response from daemon: No such container: codeql-app-bcc699a07081-17"));
        assert!(!vanished("the program exited before it listened:\nError: DASHBOARD_URL not set"));
    }

    #[test]
    fn a_cleanup_takes_only_the_adapters_resources_under_either_name() {
        for ours in [
            "codeql-app-bcc699a07081",
            "codeql-app-bcc699a07081-17",
            "rustspector-marker-bcc699a07081-2",
            "codeql-svc-postgres-0123456789ab",
            "rustspector-net-0123456789ab",
            "codeql-scan-extract-0123456789ab",
            "rustspector-scan-work-0123456789ab",
            "codeql-target-0123456789ab",
            "codeql-copy-0123456789ab",
        ] {
            assert!(run_resource(ours), "{ours}");
            assert!(!cache_resource(ours), "{ours}");
        }
        for theirs in [
            "codeql-app",
            "codeql-app-BCC699A07081",
            "codeql-app-bcc699a0708",
            "codeql-app-bcc699a07081-",
            "codeql-app-bcc699a07081-x",
            "codeql-action-runner-0123456789ab",
            "my-codeql-app-bcc699a07081",
            "spector-app-bcc699a07081",
            "codeql-cargo-v1",
        ] {
            assert!(!run_resource(theirs), "{theirs}");
        }
        for cache in ["codeql-cargo-v1", "rustspector-cargo-v1", "codeql-gomod", "rustspector-deps-node", "codeql-target-0123456789abcdef"] {
            assert!(cache_resource(cache) && !run_resource(cache), "{cache}");
        }
        for other in ["codeql-deps-cobol", "codeql-target-0123456789ab", "codeql-cargo", "rustspectorcargo-v1"] {
            assert!(!cache_resource(other), "{other}");
        }
    }

    #[test]
    fn a_cache_is_copied_from_its_old_name() {
        assert_eq!(legacy_name(CARGO_VOLUME).as_deref(), Some("rustspector-cargo-v1"));
        assert_eq!(legacy_name(GOMOD_VOLUME).as_deref(), Some("rustspector-gomod"));
        assert_eq!(legacy_name("codeql-deps-node").as_deref(), Some("rustspector-deps-node"));
        assert_eq!(legacy_name("other"), None);
        // Until a process made sure of a cache, it is used under its own name.
        assert_eq!(cached("codeql-deps-not-made-sure-of"), "codeql-deps-not-made-sure-of");
    }

    #[test]
    fn a_name_conflict_is_recognized() {
        let said = "docker: Error response from daemon: Conflict. The container name \"/codeql-app-bec8f3029763\" is already in use by container \"ce52c0\".";
        assert!(name_in_use(said));
        assert!(!name_in_use("docker: Error response from daemon: pull access denied"));
    }

    #[test]
    fn a_container_the_daemon_started_late_is_kept() {
        // `docker run -d` timed out, yet the daemon started the container afterwards.
        assert!(was_started(Some("running")));
        // Its program exited already: the caller reads why from its logs.
        assert!(was_started(Some("exited")));
        // Only created: it never ran, and is removed before the next attempt.
        assert!(!was_started(Some("created")));
        assert!(!was_started(Some("")));
        assert!(!was_started(None));
    }

    /// A sandbox that created nothing in Docker (its drop removes nothing).
    fn sandbox(plan: Option<crate::build_agent::BuildPlan>) -> DockerSandbox {
        let launch = crate::project::Launch {
            package: "app".to_string(),
            bin: "app".to_string(),
            package_dir: String::new(),
            workspace_dir: String::new(),
            dependency_digest: "0123456789abcdef0123".to_string(),
            has_lockfile: true,
            plan,
        };
        let target = Target {
            language: crate::language::Language::Rust,
            source: std::path::PathBuf::from("/nonexistent"),
            launch,
            env: Vec::new(),
            args: Vec::new(),
            services: Vec::new(),
            workdir: None,
            renders_html: false,
        };
        DockerSandbox {
            id: "0123456789ab".to_string(),
            image: "codeql-stack-maven:0".to_string(),
            target,
            options: Options::default(),
            port: None,
            ram_target: None,
            tls: false,
            networks_ready: false,
            source_loaded: false,
            fetched: false,
            has_public_network: false,
            services: Vec::new(),
            writable: Vec::new(),
            browser_started: false,
            page_browser_started: false,
            raw_entry: false,
            installation_reported: false,
            installation_waited: false,
            files_started: false,
            app_generation: 0,
            stale_apps: Vec::new(),
            marker_name: "codeql-marker-0123456789ab".to_string(),
            callback_host: None,
            notes: Vec::new(),
            slots: None,
            model_fix: false,
            slot_wait: Duration::ZERO,
        }
    }

    #[test]
    fn a_program_waiting_for_its_installation_fails_its_start_once_then_is_attacked_as_it_is() {
        let mut waiting = sandbox(None);
        let redirect = Response { status: 302, headers: vec![("Location".to_string(), "/initialsetup".to_string())], ..Response::default() };
        let said = waiting.installation_pending(Some(&redirect)).expect("the first start says why");
        assert!(said.contains("first-run installation") && said.contains("/initialsetup"), "{said}");
        assert_eq!(waiting.installation_pending(Some(&redirect)), None, "planned again once; then its installer is attacked");
    }

    #[test]
    fn a_planned_program_has_room_for_its_working_copy() {
        assert_eq!(sandbox(None).program_memory(), "1g");
        let plan = crate::build_agent::BuildPlan {
            stack: "java-maven-21".to_string(),
            fetch: Vec::new(),
            build: Vec::new(),
            start: "java -jar target/app.war".to_string(),
            env: Default::default(),
            workdir: ".".to_string(),
            by_convention: false,
            learned: false,
        };
        let planned = sandbox(Some(plan));
        assert_eq!(planned.program_memory(), planned.options.planned_memory);
        assert_ne!(planned.program_memory(), "1g");
    }

    #[test]
    fn a_sandbox_weighs_the_containers_that_work_not_its_idle_helpers() {
        let mut alone = sandbox(None);
        assert_eq!(alone.slot_weight(), 1, "the program alone");
        alone.target.services.push(crate::sandbox::services::Service::Postgres);
        alone.target.renders_html = true;
        assert_eq!(alone.slot_weight(), 3, "with its database and the browser");
        // Two programs with a database each fit in a unit of low priority's reach of the AI pool.
        let reach = crate::sandbox::slots::Slots::with_priority(std::env::temp_dir(), crate::sandbox::slots::Sizes::new(18, 6, 3), true)
            .reach(crate::sandbox::slots::Pool::Ai);
        assert!(2 * (1 + 1) <= reach, "reach {reach}");
    }

    /// The value of the last `-e NAME=…` of a `docker run` (the one Docker keeps).
    fn env_of<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
        let prefix = format!("{name}=");
        args.windows(2).filter(|pair| pair[0] == "-e").filter_map(|pair| pair[1].strip_prefix(prefix.as_str())).last()
    }

    #[test]
    fn the_downloads_of_a_build_go_through_the_proxy_and_its_compilation_has_no_network() {
        let plan = crate::build_agent::BuildPlan {
            stack: "maven".to_string(),
            fetch: vec!["mvn -B -q dependency:go-offline".to_string()],
            build: Vec::new(),
            start: "java -jar target/app.jar".to_string(),
            env: Default::default(),
            workdir: ".".to_string(),
            by_convention: false,
            learned: false,
        };
        let planned = sandbox(Some(plan));
        let proxy = proxy::Endpoint { host: "172.17.0.1".to_string(), port: 30_501 };
        let fetch = planned.planned_args("maven", "mvn -B -q dependency:go-offline", true, Some(&proxy));
        assert_eq!(env_of(&fetch, "HTTPS_PROXY"), Some("http://172.17.0.1:30501"));
        assert_eq!(env_of(&fetch, "MAVEN_ARGS"), Some("-gs /tmp/codeql-spector-maven.xml"));
        // The JVM keeps its home and learns the proxy, in the one variable Docker keeps.
        let java = env_of(&fetch, "JAVA_TOOL_OPTIONS").unwrap();
        assert!(java.starts_with("-Duser.home=/deps/home ") && java.contains("-Dhttps.proxyHost=172.17.0.1 -Dhttps.proxyPort=30501"), "{java}");
        let script = fetch.last().unwrap();
        assert!(script.starts_with("printf ") && script.contains("> /tmp/codeql-spector-maven.xml") && script.ends_with("mvn -B -q dependency:go-offline"), "{script}");
        let build = planned.planned_args("maven", "mvn -B -o -q package", false, None);
        assert!(build.windows(2).any(|pair| pair == ["--network", "none"]));
        assert_eq!(env_of(&build, "JAVA_TOOL_OPTIONS"), Some("-Duser.home=/deps/home"));
        assert_eq!(env_of(&build, "HTTPS_PROXY"), None);

        let rust = sandbox(None);
        let fetch = rust.cargo_args("cargo fetch --locked", Some(&proxy), true, true);
        assert_eq!(env_of(&fetch, "CARGO_HTTP_PROXY"), Some("http://172.17.0.1:30501"));
        assert_eq!(env_of(&fetch, "https_proxy"), Some("http://172.17.0.1:30501"));
        assert!(fetch.last().unwrap().ends_with("cargo fetch --locked"));
        let build = rust.cargo_args("cargo build --offline", Some(&proxy), false, false);
        assert!(!build.iter().any(|arg| arg.contains("PROXY")), "a build that does not download is not given it: {build:?}");
        let go = rust.go_args("go mod download", Some(&proxy), true);
        assert_eq!(env_of(&go, "HTTPS_PROXY"), Some("http://172.17.0.1:30501"));
        // Without a proxy, a fetch downloads directly, as it did.
        let direct = rust.go_args("go mod download", None, true);
        assert!(!direct.iter().any(|arg| arg.contains("PROXY") || arg == "none"), "{direct:?}");
    }

    #[test]
    fn the_dockerfile_builds_the_marker_and_the_sandbox_user() {
        assert!(DOCKERFILE.contains("rustc -O --edition 2021 -o /usr/local/bin/spector-marker"));
        assert!(DOCKERFILE.contains("useradd -u 10001"));
        assert!(DOCKERFILE.contains(&format!(
            "rustup toolchain install {} --profile minimal --component rust-src",
            crate::codeql::EXTRACTOR_TOOLCHAIN
        )));
        assert!(MARKER_SOURCE.contains("fn main()"));
    }
}

//! CodeQL inside the sandbox.
//!
//! Building a Rust database is not a read-only operation on the project: the extractor
//! loads it the way an editor does, which compiles and runs its build scripts and loads
//! the procedural macros of every dependency. On a repository nobody has reviewed, that is
//! running its code. So the database is built in a container with no network and no
//! capabilities, after the dependencies were downloaded by a container that runs none of
//! the project's code, and the queries run in a third container that never saw that code
//! run. Nothing but the SARIF log leaves the sandbox.

use std::cell::Cell;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::codeql::EXTRACTOR_TOOLCHAIN;
use crate::sandbox::proxy;
use crate::sandbox::slots::{Held, Pool, Slots};
use crate::sandbox::docker::{cache_volume, docker, docker_owned, ensure_language_image, CARGO_VOLUME, GOMOD_VOLUME, LABEL, PREFIX, QUICK, USER};
use crate::util;

/// Where the host directories appear in the containers.
pub const DIST_MOUNT: &str = "/opt/codeql";
pub const PACKS_MOUNT: &str = "/opt/rs-packs";
pub const COMPILED_MOUNT: &str = "/opt/rs-compiled";
/// The writable copy of `PACKS_MOUNT`, so the CLI can keep its compilation cache.
pub const PACKS_WORK: &str = "/work/packs";

/// Manifests whose dependencies are downloaded, shallowest first. A workspace is covered by
/// its root manifest; the bound is for repositories that are a collection of projects.
const MAX_MANIFESTS: usize = 24;
/// One manifest's dependencies are given at most this long, as the whole fetch step is. A
/// download that crawls is aborted by the low-speed limit (`fetch_env`); a clock of its own would
/// also count the wait for cargo's package-cache lock, which every scan and build on the host
/// shares, and cut downloads that never started (five minutes cut large workspaces' roots).
const FETCH_PER_MANIFEST_S: u64 = 1800;

pub struct Request<'a> {
    /// The language whose extractor runs.
    pub language: crate::language::Language,
    pub source: &'a Path,
    /// The unpacked CodeQL distribution (the directory that holds the `codeql` launcher).
    pub dist: &'a Path,
    /// The adapter's own packs (fact queries and model rows), as sources.
    pub packs: &'a Path,
    /// Precompiled packs, when the scan uses them.
    pub compiled: Option<&'a Path>,
    /// Arguments of `codeql database analyze <db>`, with container paths.
    pub analyze: Vec<String>,
    pub threads: usize,
    pub ram_mb: usize,
    pub timeout: Duration,
}

/// What one container of the scan runs, and within which limits.
struct Step<'a> {
    name: &'a str,
    network: bool,
    memory: &'a str,
    cpus: usize,
    mounts: &'a [String],
    script: &'a str,
    args: &'a [String],
    timeout: Duration,
}

struct Scan {
    id: String,
    image: String,
    run_label: Option<String>,
    cpu_shares: Option<u32>,
    fetch_env: Vec<String>,
    /// The CodeQL work directory (database, results) in RAM, when there is room for it.
    ram_work: Option<String>,
    /// The host's container slot the scan holds until its containers are removed: it runs one at
    /// a time.
    slot: Option<Held>,
    /// How long its containers waited for a download slot: the scan's clock leaves it out.
    waited: Cell<Duration>,
}

impl Scan {
    fn name(&self, kind: &str) -> String {
        format!("{PREFIX}scan{kind}-{}", self.id)
    }

    fn labels(&self) -> Vec<String> {
        let mut labels = vec!["--label".to_string(), format!("{LABEL}.run={}", self.id)];
        if let Some(label) = &self.run_label {
            labels.push("--label".to_string());
            labels.push(format!("ci.satori.spector.verify-run={label}"));
        }
        labels
    }

    /// One container of the scan. It is named, so a step that outlives its time limit can
    /// be removed: killing the `docker run` client leaves its container running.
    fn container(&self, step: &Step) -> util::Output {
        let name = self.name(&format!("-{}", step.name));
        // A step with the network downloads: it holds one of the host's download slots while it
        // runs, and its time limit starts once it has one. Its downloads go through the host's
        // proxy, looked up when it runs.
        let download = step.network.then(|| {
            let held = Slots::host().acquire(Pool::Downloads, 1);
            self.waited.set(self.waited.get() + held.waited());
            held
        });
        let proxy = if step.network { proxy::for_containers() } else { None };
        let command = self.command(step, proxy.as_ref());
        let output = docker_owned(&command, None, step.timeout);
        if output.timed_out {
            let _ = docker(&["rm", "-f", "-v", &name], None, QUICK);
        }
        drop(download);
        output
    }

    /// The `docker run` of a step; one with the network downloads through `proxy`.
    fn command(&self, step: &Step, proxy: Option<&proxy::Endpoint>) -> Vec<String> {
        let name = self.name(&format!("-{}", step.name));
        let mut command = vec!["run".to_string(), "--rm".to_string(), "--name".to_string(), name];
        command.extend(self.labels());
        if let Some(shares) = self.cpu_shares {
            command.extend(["--cpu-shares".to_string(), shares.to_string()]);
        }
        let mut script = step.script.to_string();
        if step.network {
            command.extend(self.fetch_env.iter().cloned());
            command.extend(proxy::docker_env(proxy, ""));
            if let Some(proxy) = proxy {
                script = format!("{}{script}", proxy.shell_prelude());
            }
        } else {
            command.extend(["--network".to_string(), "none".to_string()]);
        }
        command.extend(
            [
                "--user", USER, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "4096",
                "--memory", step.memory, "--cpus", &step.cpus.to_string(),
                "--tmpfs", "/tmp:rw,exec,nosuid,size=4g,mode=1777",
                "-e", "HOME=/tmp", "-e", "CARGO_TERM_COLOR=never",
                "-e", &format!("CARGO_BUILD_JOBS={}", step.cpus),
            ]
            .iter()
            .map(|arg| (*arg).to_string()),
        );
        for mount in step.mounts {
            command.push("-v".to_string());
            command.push(mount.clone());
        }
        command.extend([self.image.clone(), "sh".to_string(), "-c".to_string(), script, "sh".to_string()]);
        command.extend(step.args.iter().cloned());
        command
    }

    fn remove(&self) {
        for step in ["-fetch", "-extract", "-analyze", "-load"] {
            let _ = docker(&["rm", "-f", "-v", &self.name(step)], None, QUICK);
        }
        for volume in [self.name("-src"), self.name("-work")] {
            let _ = docker(&["volume", "rm", "-f", &volume], None, QUICK);
        }
        if let Some(dir) = &self.ram_work {
            crate::sandbox::remove_ram_dir(dir, &self.image);
        }
    }
}

impl Drop for Scan {
    fn drop(&mut self) {
        self.remove();
        // Its containers are gone: the slot goes to the next unit.
        self.slot = None;
    }
}

fn bind(host: &Path, mount: &str) -> Result<String, String> {
    let real = std::fs::canonicalize(host).map_err(|error| format!("`{}` cannot be mounted: {error}", host.display()))?;
    let text = real.to_string_lossy().into_owned();
    if text.contains(':') {
        return Err(format!("`{text}` cannot be mounted into the sandbox: its path contains `:`"));
    }
    Ok(format!("{text}:{mount}:ro"))
}

/// The C# load: the archive, then every `partial class Program` renamed.
const CSHARP_LOAD_SCRIPT: &str = "tar -xf - -C /src || exit 1; \
    grep -rlE --include='*.cs' 'partial[[:space:]]+class[[:space:]]+Program\\b' /src 2>/dev/null \
    | while IFS= read -r file; do sed -i -E 's/\\bpartial([[:space:]]+)class([[:space:]]+)Program\\b/partial\\1class\\2ProgramSpectorScan/g' \"$file\"; done; true";

/// A phase of a native checkout's build: its configuration (with the network, in the scan's
/// fetch step) or its compilation (offline, traced by CodeQL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativePhase {
    Configure,
    Compile,
}

/// The build CodeQL traces for a C or C++ checkout (copied to `/work/src`), by the build system
/// it has: the shallowest `CMakeLists.txt` that declares a project (Ninja, else Makefiles), else
/// Meson, else Autotools (`configure`, generated from `configure.ac` when missing), else a
/// Makefile. `Configure` only configures (where a build downloads what it wants); `Compile`
/// compiles what was configured, configuring first (offline) when it was not, and keeps going
/// past the units that do not compile (a missing library): what compiled is extracted. Both
/// always exit 0; CodeQL says when nothing compiled at all.
pub fn native_build_script(threads: usize, phase: NativePhase) -> String {
    let configure_only = if phase == NativePhase::Configure { "1" } else { "0" };
    format!(
        r#"cd /work/src || exit 0
J={threads}; B=/work/cqbuild; ONLY_CONFIGURE={configure_only}; mkdir -p "$B"
say() {{ echo "[native build] $*" >&2; }}
top=$(find . -maxdepth 3 -name CMakeLists.txt -not -path '*/third*party*' -not -path '*/3rd*' -not -path '*/test*' -not -path '*/example*'       -exec grep -lis 'project *(' {{}} + 2>/dev/null | awk -F/ '{{ print NF, $0 }}' | sort -n | head -n 1 | cut -d' ' -f2-)
if [ -n "$top" ]; then
  dir=$(dirname "$top")
  if [ ! -f "$B/build.ninja" ] && [ ! -f "$B/Makefile" ]; then
    say "cmake in $dir"
    # A configuration that stops on an option of its own says which to set ("Please set the
    # ALLOW_DOWNLOADS option to ON", "use -DUSE_SYSTEM_X=OFF"): it is set, three times at most.
    EXTRA=""; hints=0; retries=0
    while :; do
      if cmake -S "$dir" -B "$B" -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=OFF $EXTRA > "$B/configure.log" 2>&1; then break; fi
      # A download that timed out or could not connect, on a slow or shared link: configured
      # again, what was downloaded kept (each round gets further), five times at most.
      downloads=0; grep -qE "Timeout was reached|failed download|Could not resolve host|Couldn.t connect|Connection reset" "$B/configure.log" && downloads=1
      if [ "$downloads" = 1 ] && [ "$retries" -lt 5 ]; then
        retries=$((retries + 1)); say "a download failed; configuring again ($retries)"; continue
      fi
      # CMake wraps its messages: the lines are joined before the hint is read.
      hint=$(tr "\\n" " " < "$B/configure.log" | tr -s " " | grep -oE "set the [A-Za-z0-9_]+ option to (ON|OFF)|-D[A-Z][A-Za-z0-9_]+=(ON|OFF)" | head -n 1 | sed -E "s/^set the ([A-Za-z0-9_]+) option to (ON|OFF)$/-D\\1=\\2/")
      if [ -n "$hint" ] && [ "$hints" -lt 3 ] && ! echo " $EXTRA " | grep -qF " $hint "; then
        hints=$((hints + 1)); say "configuring again with $hint"; EXTRA="$EXTRA $hint"; rm -rf "$B"; mkdir -p "$B"; continue
      fi
      # Ninja's generator itself may be what failed: Makefiles once, with what was set (not
      # for downloads, which it would only repeat).
      if [ "$downloads" = 0 ]; then
        rm -rf "$B"; mkdir -p "$B"
        cmake -S "$dir" -B "$B" -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=OFF $EXTRA > "$B/configure.log" 2>&1 || tail -n 30 "$B/configure.log" >&2
      else
        tail -n 30 "$B/configure.log" >&2
      fi
      break
    done
  fi
  [ "$ONLY_CONFIGURE" = 1 ] && exit 0
  if [ -f "$B/build.ninja" ]; then ninja -C "$B" -k 0 -j "$J" 2>&1 | tail -n 30 >&2; else make -C "$B" -k -j "$J" 2>&1 | tail -n 30 >&2; fi
elif [ -f meson.build ]; then
  [ -f "$B/build.ninja" ] || {{ say "meson"; meson setup "$B" > "$B/configure.log" 2>&1 || tail -n 30 "$B/configure.log" >&2; }}
  [ "$ONLY_CONFIGURE" = 1 ] && exit 0
  ninja -C "$B" -k 0 -j "$J" 2>&1 | tail -n 30 >&2
elif [ -f configure ] || [ -f configure.ac ] || [ -f configure.in ]; then
  if [ ! -f Makefile ]; then
    say "autotools"; [ -x configure ] || autoreconf -fi > /dev/null 2>&1
    ./configure > "$B/configure.log" 2>&1 || tail -n 30 "$B/configure.log" >&2
  fi
  [ "$ONLY_CONFIGURE" = 1 ] && exit 0
  make -k -j "$J" 2>&1 | tail -n 30 >&2
elif [ -f Makefile ] || [ -f makefile ] || [ -f GNUmakefile ]; then
  [ "$ONLY_CONFIGURE" = 1 ] && exit 0
  say "make"; make -k -j "$J" 2>&1 | tail -n 30 >&2
else
  say "no build system found"
fi
exit 0"#
    )
}

/// What stopped a native build, from its output: the first lines of a CMake or Meson error, a
/// configure check that failed, a compiler's fatal error (a header not found), at most 400
/// characters; `None` when it said none.
pub fn native_build_note(output: &str) -> Option<String> {
    let markers = ["CMake Error", "Configuring incomplete", "Could NOT find", "Please install", "ERROR: Dependency", "configure: error:", "fatal error:", "No targets specified"];
    let lines: Vec<&str> = output.lines().filter(|line| markers.iter().any(|marker| line.contains(marker))).take(4).collect();
    if lines.is_empty() {
        return None;
    }
    let said: String = lines.iter().map(|line| line.trim()).collect::<Vec<_>>().join(" | ");
    Some(format!("the native build did not complete, so CodeQL saw only what compiled: {}", crate::util::clip(&said, 400)))
}

/// Where the Java extractor keeps the jars it downloads for buildless extraction: in the shared
/// dependency volume, so each jar is downloaded once for every scan on the host.
const JAVA_DEPENDENCY_DIR_ENV: &str = "CODEQL_EXTRACTOR_JAVA_OPTION_BUILDLESS_DEPENDENCY_DIR";
const JAVA_DEPENDENCY_DIR: &str = "/cargo-home/codeql-java-dependencies";

/// Builds the database and runs the queries in containers. Returns the SARIF log's text and
/// notes about what the analysis lacked.
pub fn scan(request: &Request) -> Result<(String, Vec<String>), String> {
    let go = request.language == crate::language::Language::Go;
    let image = ensure_language_image(request.language).map_err(|error| error.message().to_string())?;
    // One of the host's deterministic container slots before the first container (the scan runs
    // one at a time), and before the scan's clock starts.
    let slot = Slots::host().acquire(Pool::Deterministic, 1);
    // The dependency cache the language's downloads go to, shared by every scan and build (made
    // sure of before the scan's clock starts: its first use on a host may copy it from its old name).
    let cache = cache_volume(if go { GOMOD_VOLUME } else { CARGO_VOLUME }, &image, true)?;
    let defaults = crate::sandbox::Options::default();
    // A database of a repository under the size limit stays well under 8 GB.
    crate::sandbox::sweep_ram_dirs(Duration::from_secs(6 * 3600), &image);
    let id = util::hex(&util::random_bytes(6));
    let ram_work = crate::sandbox::ram_dir(&format!("scan-work-{id}"), 8);
    let scan = Scan {
        id,
        image,
        fetch_env: defaults.fetch_env(),
        run_label: defaults.run_label,
        cpu_shares: defaults.cpu_shares,
        ram_work,
        slot: Some(slot),
        waited: Cell::new(Duration::ZERO),
    };
    let started = Instant::now();
    let remaining = |floor: u64| {
        let spent = started.elapsed().saturating_sub(scan.waited.get());
        request.timeout.saturating_sub(spent).max(Duration::from_secs(floor))
    };

    let volumes: Vec<String> = [scan.name("-src"), scan.name("-work")]
        .into_iter()
        .filter(|volume| !(scan.ram_work.is_some() && *volume == scan.name("-work")))
        .collect();
    for volume in volumes {
        let mut create = vec!["volume".to_string(), "create".to_string()];
        create.extend(scan.labels());
        create.push(volume);
        let created = docker_owned(&create, None, QUICK);
        if !created.ok() {
            return Err(format!("could not create a sandbox volume: {}", created.combined()));
        }
    }
    let src = format!("{}:/src", scan.name("-src"));
    let work = match &scan.ram_work {
        Some(dir) => format!("{dir}:/work"),
        None => format!("{}:/work", scan.name("-work")),
    };
    let dist = bind(request.dist, DIST_MOUNT)?;

    // The source goes in as an archive on standard input; nothing of the host is mounted
    // writable.
    let archive = util::run(
        Command::new("tar").arg("-C").arg(request.source).args(["--exclude=./.git", "-cf", "-", "."]),
        None,
        Duration::from_secs(300),
    );
    if !archive.ok() {
        return Err(format!("could not archive the source tree: {}", archive.err()));
    }
    let mut load = vec!["run".to_string(), "--rm".to_string(), "-i".to_string(), "--name".to_string(), scan.name("-load")];
    load.extend(scan.labels());
    load.extend(["--network", "none", "--user", USER, "--cap-drop", "ALL", "-v", &src, &scan.image].iter().map(|arg| (*arg).to_string()));
    if request.language == crate::language::Language::CSharp {
        // CodeQL's C# extractor drops a file whose top-level statements sit beside a
        // `public partial class Program` (the declaration test factories need): every
        // minimal-API route in it would be lost. In the scan's copy only, that class is renamed,
        // in any of its forms; the lines stay, and verification builds the checkout as it is.
        load.extend(["sh".to_string(), "-c".to_string(), CSHARP_LOAD_SCRIPT.to_string()]);
    } else {
        load.extend(["tar", "-xf", "-", "-C", "/src"].iter().map(|arg| (*arg).to_string()));
    }
    let loaded = docker_owned(&load, Some(&archive.stdout), Duration::from_secs(600));
    if !loaded.ok() {
        return Err(format!("could not copy the source into the sandbox: {}", loaded.combined()));
    }

    // Dependencies: downloaded with the extractor's own toolchain, by a container that
    // compiles nothing. A manifest that does not resolve is not fatal: its crate is
    // extracted without its dependencies. The manifests are taken shallowest first, and one a
    // workspace fetched already is not fetched again: every fetch takes cargo's package-cache
    // lock, which all the scans and builds on the host share.
    let cpp = request.language == crate::language::Language::Cpp;
    let fetch_script = if cpp {
        // C and C++: the checkout copied where a build may write, and configured with the
        // network, which a configuration that downloads its third-party sources and assets needs
        // (CMake's FetchContent, a project's own download step); the compilation that CodeQL
        // traces runs offline after it.
        format!(
            "cp -a /src /work/src || exit 0; cat > /work/cq-configure.sh <<'SPECTOR_BUILD'\n{configure}\nSPECTOR_BUILD\n\
             sh /work/cq-configure.sh; echo \"{FETCH_SUMMARY} manifests=1 failed=0\" >&2; true",
            configure = native_build_script(request.threads, NativePhase::Configure),
        )
    } else if request.language.buildless() {
        // Extracted from source: nothing to download, no project code to run.
        format!("echo \"{FETCH_SUMMARY} manifests=0 failed=0\" >&2; true")
    } else if go {
        // Each module, shallowest first: its dependencies (and a newer Go the module asks for,
        // `GOTOOLCHAIN=auto`) into the shared module cache. A module that does not resolve is
        // extracted without its dependencies.
        format!(
            "cd /src || exit 1; : > /tmp/failed; \
             find . -name go.mod -not -path '*/vendor/*' -not -path '*/testdata/*' -not -path '*/node_modules/*' \
             | awk -F/ '{{ print NF, $0 }}' | sort -n | cut -d' ' -f2- | head -n {MAX_MANIFESTS} > /tmp/manifests; \
             while IFS= read -r manifest; do \
                 directory=$(dirname \"$manifest\"); \
                 if ! (cd \"$directory\" && GOFLAGS=-mod=mod timeout {FETCH_PER_MANIFEST_S} go mod download >/dev/null 2>/tmp/fetch.err); then \
                     echo \"$manifest: $(grep -m2 . /tmp/fetch.err | tr '\\n' ' ' | cut -c1-300)\" >> /tmp/failed; \
                 fi; \
             done < /tmp/manifests; \
             echo \"{FETCH_SUMMARY} manifests=$(($(wc -l < /tmp/manifests))) failed=$(($(wc -l < /tmp/failed)))\" >&2; \
             head -n 3 /tmp/failed >&2; true"
        )
    } else { format!(
        "export RUSTUP_TOOLCHAIN={EXTRACTOR_TOOLCHAIN}; cd /src || exit 1; : > /tmp/failed; \
         find . -name Cargo.toml -not -path '*/target/*' -not -path '*/node_modules/*' -not -path '*/vendor/*' \
         | awk -F/ '{{ print NF, $0 }}' | sort -n | cut -d' ' -f2- | head -n {MAX_MANIFESTS} > /tmp/manifests; \
         : > /tmp/members; \
         while IFS= read -r manifest; do \
             grep -qxF \"$manifest\" /tmp/members && continue; \
             if timeout {FETCH_PER_MANIFEST_S} cargo fetch --manifest-path \"$manifest\" >/dev/null 2>/tmp/fetch.err; then \
                 cargo metadata --no-deps --offline --format-version 1 --manifest-path \"$manifest\" 2>/dev/null \
                   | grep -o '\"manifest_path\":\"[^\"]*\"' | sed 's/^\"manifest_path\":\"//; s/\"$//; s|^/src/|./|' >> /tmp/members; \
             else \
                 code=$?; \
                 if [ \"$code\" = 124 ]; then echo \"$manifest: the download did not finish within {FETCH_PER_MANIFEST_S} s\" >> /tmp/failed; \
                 else echo \"$manifest: $(grep -m1 -A2 '^error' /tmp/fetch.err | tr '\\n' ' ' | cut -c1-300)\" >> /tmp/failed; fi; \
             fi; \
         done < /tmp/manifests; \
         echo \"{FETCH_SUMMARY} manifests=$(($(wc -l < /tmp/manifests))) failed=$(($(wc -l < /tmp/failed)))\" >&2; \
         head -n 3 /tmp/failed >&2; true"
    ) };
    let cargo_rw = if go { format!("{cache}:/gomod") } else { format!("{cache}:/cargo-home") };
    // At most half of the scan's time: on a slow link the downloads are most of it, and
    // what was not downloaded only costs precision.
    let fetch_limit = remaining(60).min(request.timeout / 2);
    let phase = Instant::now();
    let fetched = scan.container(&Step {
        name: "fetch",
        network: true,
        memory: "4g",
        cpus: 2,
        mounts: &if cpp { vec![src.clone(), cargo_rw.clone(), work.clone()] } else { vec![src.clone(), cargo_rw.clone()] },
        script: &fetch_script,
        args: &[],
        timeout: fetch_limit,
    });
    let mut notes = Vec::new();
    if fetched.timed_out {
        notes.push("the dependencies were not all downloaded within the time limit; crates were analyzed without the missing ones".to_string());
    } else if let Some(note) = fetch_note(&fetched.err()) {
        notes.push(note);
    }

    // The database: the project's build scripts and procedural macros run here, offline.
    // Java is extracted from source too, but its types come from the dependencies' jars, which
    // its extractor downloads itself (from the build files' coordinates): without them a
    // Spring handler's `@RequestParam` is no source and no flow starts. It runs with the
    // network, into a jar cache kept in the shared dependency volume; it compiles nothing.
    let java = request.language == crate::language::Language::Java;
    // C# likewise: the extractor restores the projects' NuGet packages itself; without them
    // their types (a SQLite client, say) stay unresolved and the flows through them are lost.
    let csharp = request.language == crate::language::Language::CSharp;
    let online_extract = java || csharp;
    let memory = format!("{}m", (request.ram_mb + 6144).max(8192));
    // Go's extractor builds the module: its cache is mounted where Go reads it.
    let cargo_ro = if go {
        format!("{cache}:/gomod")
    } else if online_extract {
        format!("{cache}:/cargo-home")
    } else {
        format!("{cache}:/cargo-home:ro")
    };
    let java_env = if java {
        format!("export {JAVA_DEPENDENCY_DIR_ENV}={JAVA_DEPENDENCY_DIR}; ")
    } else if csharp {
        // NuGet's download cache in the shared volume: each package is downloaded once.
        "export NUGET_HTTP_CACHE_PATH=/cargo-home/nuget-http-cache DOTNET_CLI_HOME=/tmp; ".to_string()
    } else {
        String::new()
    };
    let extract_script = if cpp {
        // C and C++ are extracted from the compilations CodeQL traces: the checkout is copied
        // where a build may write, and built by its own build system, offline.
        format!(
            "[ -d /work/src ] || cp -a /src /work/src || exit 1; cat > /work/cq-build.sh <<'SPECTOR_BUILD'\n{build}\nSPECTOR_BUILD\n\
             exec {DIST_MOUNT}/codeql database create /work/db --language=cpp --overwrite \
             --threads={threads} --ram={ram} --source-root /work/src --command 'sh /work/cq-build.sh'",
            build = native_build_script(request.threads, NativePhase::Compile),
            threads = request.threads,
            ram = request.ram_mb,
        )
    } else {
        format!(
            "export CARGO_NET_OFFLINE=true GOPROXY=off GOFLAGS='-mod=mod -buildvcs=false'; {java_env}\
             exec {DIST_MOUNT}/codeql database create /work/db --language={language}{mode} --overwrite \
             --threads={threads} --ram={ram} --source-root /src",
            language = request.language.codeql(),
            mode = if request.language.buildless() { " --build-mode=none" } else { "" },
            threads = request.threads,
            ram = request.ram_mb,
        )
    };
    // How long each phase took, for deciding where a scan's time goes.
    eprintln!("[scan] fetch took {} s", phase.elapsed().as_secs());
    let phase = Instant::now();
    let extracted = scan.container(&Step {
        name: "extract",
        network: online_extract,
        memory: &memory,
        cpus: request.threads,
        mounts: &[src, cargo_ro, work.clone(), dist.clone()],
        script: &extract_script,
        args: &[],
        timeout: remaining(120),
    });
    if cpp {
        // A native build that did not configure or compile still leaves a database (of what
        // compiled, maybe nothing): what stopped it is said, the library it wanted among it.
        if let Some(note) = native_build_note(&extracted.combined()) {
            notes.push(note);
        }
    }
    if !extracted.ok() {
        let why = if extracted.timed_out { " within the time limit" } else { "" };
        return Err(format!(
            "CodeQL could not build the database{why}:\n{}\n{}",
            util::tail(&extracted.combined(), 40),
            notes.join("\n")
        ));
    }

    // The queries: a container that never ran the project's code.
    let mut mounts = vec![work, dist, bind(request.packs, PACKS_MOUNT)?];
    if let Some(compiled) = request.compiled {
        mounts.push(bind(compiled, COMPILED_MOUNT)?);
    }
    let analyze_script = format!(
        "rm -rf {PACKS_WORK} && cp -r {PACKS_MOUNT} {PACKS_WORK} || exit 1; \
         {DIST_MOUNT}/codeql database analyze /work/db \"$@\" --output /work/results.sarif >&2 || exit 1; \
         cat /work/results.sarif"
    );
    eprintln!("[scan] extract took {} s", phase.elapsed().as_secs());
    let phase = Instant::now();
    let analyzed = scan.container(&Step {
        name: "analyze",
        network: false,
        memory: &memory,
        cpus: request.threads,
        mounts: &mounts,
        script: &analyze_script,
        args: &request.analyze,
        timeout: remaining(120),
    });
    eprintln!("[scan] analyze took {} s", phase.elapsed().as_secs());
    if !analyzed.ok() {
        let why = if analyzed.timed_out { " within the time limit" } else { "" };
        return Err(format!("CodeQL could not run the queries{why}:\n{}", util::tail(&analyzed.err(), 40)));
    }
    let sarif = analyzed.out();
    if !sarif.trim_start().starts_with('{') {
        return Err(format!("CodeQL returned no SARIF log:\n{}", util::tail(&analyzed.err(), 20)));
    }
    Ok((sarif, notes))
}

/// The line the fetch step ends with: how many manifests it saw and how many did not resolve.
const FETCH_SUMMARY: &str = "SPECTOR_FETCH";

/// What the fetch step's output says went wrong, for the report's notes. A crate whose
/// dependencies are missing is still analyzed, but flows through them are not found.
fn fetch_note(stderr: &str) -> Option<String> {
    let mut lines = stderr.lines().skip_while(|line| !line.starts_with(FETCH_SUMMARY));
    let summary = lines.next()?;
    let number = |key: &str| -> Option<usize> {
        summary.split_whitespace().find_map(|word| word.strip_prefix(key)).and_then(|value| value.parse().ok())
    };
    let (manifests, failed) = (number("manifests=")?, number("failed=")?);
    if failed == 0 {
        return None;
    }
    let first = lines.next().map(|line| format!(" (first: {})", util::clip(line.trim(), 240))).unwrap_or_default();
    Some(format!(
        "the dependencies of {failed} of {manifests} manifest(s) could not be downloaded; their crates were analyzed without them{first}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_native_checkout_is_built_by_its_own_build_system_and_never_fails_the_trace() {
        let script = native_build_script(2, NativePhase::Compile);
        let root = crate::util::temp_dir("spector-native-build").unwrap();
        std::fs::write(root.join("build.sh"), &script).unwrap();
        let parsed = std::process::Command::new("sh").arg("-n").arg(root.join("build.sh")).output().unwrap();
        assert!(parsed.status.success(), "{}", String::from_utf8_lossy(&parsed.stderr));
        // A Makefile project, where /work/src is the checkout: the script's paths moved to the temp dir.
        let has = |tool: &str| std::process::Command::new("sh").arg("-c").arg(format!("command -v {tool}")).output().is_ok_and(|out| out.status.success());
        if has("make") && has("cc") {
            let work = root.join("work");
            std::fs::create_dir_all(work.join("src")).unwrap();
            std::fs::write(work.join("src/hello.c"), "int main(void) { return 0; }\n").unwrap();
            std::fs::write(work.join("src/Makefile"), "hello: hello.c\n\tcc -o hello hello.c\n").unwrap();
            let local = script.replace("/work", &work.to_string_lossy());
            let ran = std::process::Command::new("sh").arg("-c").arg(&local).output().unwrap();
            assert!(ran.status.success());
            assert!(work.join("src/hello").is_file(), "{}", String::from_utf8_lossy(&ran.stderr));
            // A unit that does not compile leaves the script's exit at 0.
            std::fs::write(work.join("src/Makefile"), "all:\n\tfalse\n").unwrap();
            assert!(std::process::Command::new("sh").arg("-c").arg(&local).output().unwrap().status.success());
        }
        // A CMake project that refuses an option until it is set, as its message says (wrapped
        // over two lines), configured in the fetch step's phase.
        if has("cmake") && has("ninja") && has("cc") {
            let work = root.join("cmake-work");
            std::fs::create_dir_all(work.join("src")).unwrap();
            std::fs::write(work.join("src/hello.c"), "int main(void) { return 0; }\n").unwrap();
            std::fs::write(
                work.join("src/CMakeLists.txt"),
                "cmake_minimum_required(VERSION 3.10)\nproject(hello C)\noption(ALLOW_DOWNLOADS \"x\" OFF)\nif (NOT ALLOW_DOWNLOADS)\n  message(FATAL_ERROR \"CMake is not allowed to download from Internet.  Please set the\n  ALLOW_DOWNLOADS option to ON\")\nendif()\nadd_executable(hello hello.c)\n",
            )
            .unwrap();
            let configure = native_build_script(2, NativePhase::Configure).replace("/work", &work.to_string_lossy());
            let ran = std::process::Command::new("sh").arg("-c").arg(&configure).output().unwrap();
            assert!(ran.status.success());
            let said = String::from_utf8_lossy(&ran.stderr);
            assert!(said.contains("configuring again with -DALLOW_DOWNLOADS=ON"), "{said}");
            assert!(work.join("cqbuild/build.ninja").is_file(), "{said}");
            assert!(!work.join("cqbuild/hello").exists(), "the configure phase compiles nothing");
            let compile = native_build_script(2, NativePhase::Compile).replace("/work", &work.to_string_lossy());
            assert!(std::process::Command::new("sh").arg("-c").arg(&compile).output().unwrap().status.success());
            assert!(work.join("cqbuild/hello").is_file(), "the compile phase builds what was configured");
        }
        let said = "-- Looking for C++ include minizip/zip.h - not found\nCMake Error at OrthancFramework/Resources/CMake/MinizipConfiguration.cmake:49 (message):\n  Please install the libminizip-dev package\n-- Configuring incomplete, errors occurred!\n";
        let note = native_build_note(said).unwrap();
        assert!(note.contains("Please install the libminizip-dev package") && note.contains("CMake Error"), "{note}");
        assert!(native_build_note("[100%] Built target app\n").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_mount_is_read_only_and_refuses_a_path_docker_would_misread() {
        let directory = util::temp_dir("rustspector-scan-test").unwrap();
        let mount = bind(&directory, DIST_MOUNT).unwrap();
        assert!(mount.ends_with(":/opt/codeql:ro"), "{mount}");
        assert!(bind(&directory.join("missing"), DIST_MOUNT).is_err());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_failed_download_becomes_a_note_and_a_clean_one_does_not() {
        assert_eq!(fetch_note("SPECTOR_FETCH manifests=3 failed=0\n"), None);
        assert_eq!(fetch_note("warning: something\n"), None);
        let note = fetch_note("noise\nSPECTOR_FETCH manifests=4 failed=2\n./api/Cargo.toml: error: failed to get `x`\n").unwrap();
        assert!(note.starts_with("the dependencies of 2 of 4 manifest(s) could not be downloaded"), "{note}");
        assert!(note.contains("first: ./api/Cargo.toml: error: failed to get `x`"), "{note}");
    }

    #[test]
    fn resources_are_named_after_the_scan_so_a_cleanup_finds_them() {
        let scan = Scan {
            id: "abc123".to_string(),
            image: String::new(),
            run_label: Some("pass_1".to_string()),
            cpu_shares: None,
            fetch_env: Vec::new(),
            ram_work: None,
            slot: None,
            waited: Cell::new(Duration::ZERO),
        };
        assert_eq!(scan.name("-src"), "codeql-scan-src-abc123");
        assert!(scan.labels().contains(&"ci.satori.spector.verify-run=pass_1".to_string()));
        // Nothing was created: dropping it only issues removals that find nothing.
        std::mem::forget(scan);
    }

    #[test]
    fn the_steps_with_the_network_download_through_the_proxy_and_the_others_have_no_network() {
        let scan = Scan {
            id: "abc123".to_string(),
            image: "codeql-poly:0".to_string(),
            run_label: None,
            cpu_shares: None,
            fetch_env: vec!["-e".to_string(), "CARGO_HTTP_TIMEOUT=60".to_string()],
            ram_work: None,
            slot: None,
            waited: Cell::new(Duration::ZERO),
        };
        let proxy = proxy::Endpoint { host: "172.17.0.1".to_string(), port: 30_501 };
        let step = |name, network| Step {
            name,
            network,
            memory: "4g",
            cpus: 2,
            mounts: &[],
            script: "exec codeql database create /work/db",
            args: &[],
            timeout: Duration::from_secs(60),
        };
        for name in ["fetch", "extract"] {
            let command = scan.command(&step(name, true), Some(&proxy));
            for expected in ["HTTPS_PROXY=http://172.17.0.1:30501", "https_proxy=http://172.17.0.1:30501", "CARGO_HTTP_TIMEOUT=60", "bridge"] {
                assert!(command.iter().any(|arg| arg == expected), "{expected} missing from {command:?}");
            }
            assert!(command.iter().any(|arg| arg.starts_with("JAVA_TOOL_OPTIONS=-Dhttp.proxyHost=172.17.0.1")), "{command:?}");
            let script = &command[command.len() - 2];
            assert!(script.contains("codeql-spector-maven.xml") && script.ends_with("exec codeql database create /work/db"), "{script}");
        }
        let offline = scan.command(&step("analyze", false), Some(&proxy));
        assert!(offline.windows(2).any(|pair| pair == ["--network", "none"]));
        assert!(!offline.iter().any(|arg| arg.contains("PROXY") || arg.contains("proxyHost")), "{offline:?}");
        // No proxy to be had: the step downloads directly, as before.
        let direct = scan.command(&step("fetch", true), None);
        assert!(!direct.iter().any(|arg| arg.contains("PROXY") || arg == "none"), "{direct:?}");
        std::mem::forget(scan);
    }
}

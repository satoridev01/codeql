# CodeQL spector adapter (`codeql-spector`)

**Static findings in, proven and fixed vulnerabilities out.**

The CodeQL fork's spector adapter (formerly RustSpector) takes what CodeQL reports in a codebase (Rust today; Go, Java and the other CodeQL languages next) and, for each reported flow:

1. builds the program and starts it in a disposable sandbox;
2. exploits it from the outside, with a per-run oracle and negative controls, and binds the
   effect to the reported sink;
3. asks a model for a fix;
4. proves the fix: the exploit is blocked and the route still does its job.

It is the Rust member of the family of [JSSpector](https://github.com/satoridev01/JSSpector)
(JavaScript/TypeScript) and PySpector (Python), and follows the same adapter contract:
`scan`, `verify` and `replay` are that contract's three subcommands, and the candidate,
report and progress formats are its schemas.

This directory is the whole tool. The rest of the repository is upstream
[github/codeql](https://github.com/github/codeql), tracked on `main` and merged into the
`satori` branch; see [Updating from upstream](#updating-from-upstream).

## What a result looks like

```text
$ codeql-spector scan . --verify=strict --fix

[HIGH] Path traversal in GET /files: `name` reaches `std::fs::read_to_string` (CWE-22)
  src/main.rs:62  rss1-acd3cc43d7e07b10
  exploitation: VERIFIED
    a canary file planted outside the application's directory was returned in the response,
    and the planned sink ran during that request
    curl -sS -i --path-as-is --globoff -X GET 'http://TARGET_HOST/files?name=..%2F..%2F…'
    control: a sibling path that was never planted did not return the canary [held]
    control: a harmless name did not return the canary [held]
  fix: proven (llm, 2 attempt(s))
    --- a/src/main.rs
    +++ b/src/main.rs
    …
```

Every finding ends in one of three outcomes:

| Outcome | Meaning |
|---|---|
| `verified` | A request produced an effect only its payload could cause, the reported sink ran during that request, and the negative controls did not show the effect. |
| `not-reproduced` | Every planned payload was sent and none had an effect. |
| `skipped` | Nothing can be concluded, and the report says why: no oracle for the class, the entry point was not recovered, the program did not build or start, or a budget ran out. |

A status code, a crash or a model's opinion never verifies anything.

## How it works

```
scan ─ CodeQL database ─ security queries + fact queries + model rows ─ SARIF
     └ candidates: class, sink API, entry point, request input

verify ─ instrumented copy ─ build (offline) ─ start ─ exploit ─ controls ─ fix ─ proof
       └ report
```

**Scan.** `codeql database create --language=rust`, then one `database analyze` with the
Rust `security-extended` suite, two fact queries of ours ([`ql/facts`](ql/facts)) and our
model rows ([`ql/models`](ql/models)). The suite comes from the bundle's precompiled pack, or
from this checkout's sources with `--ql-root`. The fact queries give the resolved function behind
every sink (`std::fs::write`, `<rusqlite::Connection>::prepare`) and the threat model of every
source. The model rows close detection gaps found on the fixtures. The database is deleted
when the queries are done.

**Entry points.** For a web handler, CodeQL's path starts at the route registration and then
enters the handler parameter. [`src/routes.rs`](src/routes.rs) parses the project and
recovers the method and path template (actix-web and rocket attributes, axum and actix call
routes, `nest`/`scope`/`configure`/`mount` prefixes). The parameter's extractor type says
which part of the request carries the value (`Query`, `Path`, `Json`, `Form`, body, header),
and the flow's own steps say which field.

**Build and start.** In the Docker runtime, dependencies are downloaded by `cargo fetch` in a
container that has network access but runs none of the project's code. The project is then
compiled with `--offline` in a container with no network, the shared download cache mounted
read-only, so build scripts and procedural macros run offline. The program runs with no
capabilities, a read-only root, as an unprivileged user, on an internal network that reaches
only the marker service. No port is published: requests are sent by `curl` from inside the
container's network namespace, so a server bound to `127.0.0.1` is driven like any other.
Each candidate gets a fresh program started from a pristine copy of the tree.

**Sink binding.** Rust is compiled, so the hook goes in before the build:
[`src/instrument.rs`](src/instrument.rs) places a marker statement in front of the statement
that holds each reported sink. It appends the finding's fingerprint to a file the verifier
clears before each request and reads after it. An effect seen without the sink having run is
reported as `skipped`.

**Oracles.**

| Class | CWE | What proves it | Negative controls |
|---|---|---|---|
| `path-traversal` (read) | 22 | A canary file planted outside the tree comes back in the response. Its content is minted per attempt; its path never contains it. | A sibling path that was never planted; a harmless name |
| `path-traversal` (write) | 22, 73 | A file with a per-attempt name appears in a canary directory outside the tree | A harmless name writes nothing there |
| `path-traversal` (delete) | 22 | A canary outside the tree disappears while its sibling survives | A harmless name |
| `path-traversal` (directory listed) | 22 | A sink that only takes a directory (`read_dir`, `is_dir`) is pointed at a directory planted outside the tree; the response names its entry (or a file beside it), whose name is minted per attempt and is not in the request | A sibling path that was never planted; a harmless name |
| `path-traversal` (directory deleted) | 22 | A directory planted outside the tree (with a file in it, empty for `remove_dir`) disappears while a sibling directory survives | A harmless name deletes no planted directory |
| `command-injection` | 78 | A file holds the product of two numbers minted for the attempt; the product is not in the request. Nine shell contexts and the program position are tried. | A harmless value runs nothing |
| `sql-injection` | 89 | The response holds a string the database concatenated in an injected `UNION SELECT`; or an always-true condition returns rows that two always-false ones do not | A harmless value |
| `ssrf` | 918 | The marker service records a token minted for the attempt | A value that is not a URL causes no request |

**Fix.** The model is reached through the `claude` CLI: one turn, no tools, one file. A
candidate change is accepted only when all of this holds: it compiles and the program starts;
the verified request, replayed with fresh values, and every other spelling of its matrix have
no effect; a legitimate request through the same route still gets its result (an in-root file
is served, an ordinary name is written, an ordinary value gets the same answer, a
public-looking URL is fetched); with the original source restored the exploit reproduces
again; with the change applied again it is blocked again. A rejection, compiler errors
included, goes back to the model for the next attempt. Changes that mention a name of the
sandbox, delete the call, or touch more than 80 lines are refused before any sandbox time is
spent.

## Scope

Driven end to end: path traversal (read, write, delete), command injection, SQL injection,
SSRF, log injection, reflected XSS and uncontrolled allocation, in axum and actix-web handlers.
An uncontrolled allocation is proven when a request asking for a huge size ends the program
(killed at the sandbox's memory limit, or aborted on a failed allocation) while the marker in
front of the planned allocation ran, and a small size is answered with the program running. Log injection is proven
by a line of the program's own output that starts with a token minted for the request, after a
line break in the value; the same text without the line break must not start one. Reflected
XSS is proven by rendering the HTML the program answered with in a headless Chromium that has
no network: the injected script writes the product of two numbers minted for the request into
the page, under the response's own content security policy.

When an attack is not reproduced and the program's workspace compares environment variables
to string literals (`env::var("MODE").as_deref() == Ok("on")`), it is tried once more with
those configuration switches set; a finding proven that way names them as its precondition.

Reported with the reason they are not driven:

- `regex-injection`, `deserialization`,
  `invalid-pointer-access`, `use-after-lifetime`: no oracle yet.
- The configuration and cryptography queries (cleartext logging, storage and transmission,
  plain HTTP, weak algorithms and hashes, disabled certificate checks, cookie attributes,
  hard-coded cryptographic values, `ctor` initialization): static-only by nature.
- Flows whose source is not a handler parameter (command line, environment, files, client
  responses, raw sockets): no driver yet.

A program that needs a database or a cache to start gets one beside it in the Docker
runtime: PostgreSQL, MySQL, Redis or MongoDB, chosen from its dependencies and from the URLs
of its example environment, empty, on the sandbox's internal network. A program that serves
through a subcommand (`serve`, `server`, `start`…) is started with it, read from the usage
text it prints, and one that names a missing environment variable gets a placeholder.

Not built yet: schemas a program expects to exist already, queries checked against a live
database at compile time (`sqlx::query!` without committed metadata), authenticated routes,
model-proposed exploit alternatives and recipe learning. [`PLAN.txt`](PLAN.txt) has the order.

Detection gaps of the analyzer are listed there too. Closed on this branch: two taint steps
in the QL library (a field read through an implicit `Deref`, as in `params.field` on an actix
`web::Query<T>`; and a reference to tainted data, as in `&request.field` or a `&str`
parameter, which upstream loses at `format!`), and model rows for a query or form taken as a
map (`HashMap::get`, `Option::map` with a function passed by its path, `Option::cloned`).
The library changes apply only when the queries come from this checkout: compiled on the fly
(`--ql-root`) or built once into packs (`scripts/build-packs.sh`, then `--packs`). Without
either, the bundle's precompiled queries run.

## The CodeQL CLI and its license

The queries and libraries in this repository are MIT-licensed. The engine that runs them, the
CodeQL CLI, is GitHub's proprietary software. RustSpector does not redistribute it:
`codeql-spector install-codeql` downloads the pinned bundle from GitHub's release and checks its
sha256 against the value recorded in [`src/codeql.rs`](src/codeql.rs).

GitHub's terms allow using the CLI to analyze a codebase only when that codebase is released
under an OSI-approved license, and to generate databases in automated analysis only when it is
hosted on GitHub.com. Other uses need a GitHub Advanced Security license, and the terms do not
allow offering the CLI to others as a hosted service. RustSpector therefore looks for the
repository's license before it runs the engine, and refuses when it finds no OSI-approved one
unless `--codeql-licensed` (or `RUSTSPECTOR_CODEQL_LICENSED=1`) states that a license covers
the codebase. Read the
[terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md) before running it
on anything that is not open source. The terms also allow testing queries that are released
under an OSI-approved license, to confirm that they find the right vulnerabilities, on any
codebase: `--codeql-query-test` states that a run against a known-vulnerable benchmark
application is that, and the report records the statement.

## Usage

```sh
cargo build --release --manifest-path rust/spector/Cargo.toml
codeql-spector doctor                       # what this host can do
codeql-spector install-codeql               # once

codeql-spector scan PATH                                   # static only
codeql-spector scan PATH --verify=strict --fix             # the whole pipeline
codeql-spector scan PATH --verify=strict --format json     # what Satori's parser reads

# The adapter contract, in two steps:
codeql-spector scan   PATH --out candidates.json
codeql-spector verify PATH --candidates candidates.json --out report.json --fix
codeql-spector replay PATH --report report.json --fingerprint rss1-…
```

| Flag | Default | Meaning |
|---|---|---|
| `--verify[=best-effort\|strict]` | off | Build, exploit and prove. `strict` fails (exit 2) when no sandbox runtime is available. |
| `--runtime auto\|docker\|local`, `--local` | `auto` | `local` runs the program as a child process and is refused outside a disposable host. |
| `--fix`, `--no-fix-llm`, `--fix-attempts`, `--fix-timeout`, `--fix-model` | off, –, 3, 1200 s, the CLI's own | The fix stage. `--no-fix-llm` only replays recorded fixes. |
| `--stage-fixes DIR` | – | Write proven fixes as replayable examples (they hold repository code: keep the directory private). |
| `--max-candidates N` | 5 | Candidates driven per repository; the rest are `skipped` for budget. |
| `--reserve-until S` | 0 (none) | Until `S` seconds after the engine started, a program that verified none of the budget's candidates is attacked with up to 32 more over the budget, in their rank, until one verifies: on the program already built and started (never one of their own), without a model (a candidate whose route neither the source, a convention nor the program's own pages give is not attempted). Their ledger says `reserve`. |
| `--verify-fingerprint FP`, `--verify-until-first` | – | Select findings; stop at the first verified one. |
| `--format text\|json\|spector`, `-o FILE` | `text` | `json` is Satori's shape, `spector` the contract. |
| `--min-severity`, `--fail-on` | `low`, – | Filter; exit 1 at or above a severity. |
| `--allow-incomplete` | off | Verify even when CodeQL could not extract every file. |
| `--threat-model M`, `--suite S`, `--no-models` | – | Passed to the analysis. |
| `--ql-root DIR` (`RUSTSPECTOR_QL_ROOT`) | – | Compile and run the queries from this checkout instead of the bundle's precompiled pack. |
| `--packs DIR` (`RUSTSPECTOR_PACKS`) | – | Run the queries from packs built once with `scripts/build-packs.sh`: this checkout's queries and the adapter's fact queries, compiled. Nothing is compiled during the scan. |
| `--scan-runtime host\|docker` (`RUSTSPECTOR_SCAN_RUNTIME`) | `host` | Where CodeQL builds the database. See "Scanning code nobody has reviewed". |

Exit codes: 0; 1 a finding at or above `--fail-on`; 2 a refusal the caller must resolve (no
runtime in strict mode, no license); 3 the analysis failed or was incomplete.

Environment, as the adapter contract names it:

| Variable | Meaning |
|---|---|
| `SPECTOR_PROGRESS=1` | Print progress events on standard error after `@@SPECTOR_PROGRESS@@` |
| `SPECTOR_PROBE_BUDGET_S` | Seconds a candidate may probe after `app_ready` without a sink signal. The first signal extends it once, to two budgets. A candidate stopped by it is `skipped`. |
| `SPECTOR_RUN_LABEL` | Extra label on every container, network and volume |
| `SPECTOR_BUILD_JOBS`, `SPECTOR_BUILD_MEMORY` | Processors and memory (`8g`) of a build container |
| `SPECTOR_CPU_SHARES` | CPU weight of every container (Docker's default is 1024), for a host shared with other work |
| `SPECTOR_CONTAINERS`, `SPECTOR_AI_CONTAINERS` | The most containers of the adapter running at once on the host, across every process (12), and how many of them are for AI work (2); see "Slots" |
| `SPECTOR_DOWNLOADS` | The most containers (and online clones) downloading at once on the host (1) |
| `SPECTOR_DOWNLOAD_KBPS` | The host's bandwidth budget for every download, KB/s for all connections and both directions together (300; `0`: unlimited); see "Download proxy" |
| `SPECTOR_DOWNLOAD_PROXY=0` | No download proxy: downloads go out directly, outside the budget |
| `SPECTOR_PROXY_PORT` | The port the download proxy prefers (30000 + uid % 2000) |
| `SPECTOR_IMAGE_CACHE=1` | Keep the compiled dependencies for the next run of the same dependency set |
| `SPECTOR_DISPOSABLE=1` | This host may run repository code directly (also implied by `/.dockerenv` and `SATORI_CONTAINER=True`) |
| `SPECTOR_FIX_RECIPES` | Read-only store of recorded fixes |
| `SPECTOR_FIX_REVIEW_FEEDBACK` | Reviewer feedback for a `retry_fix` run |
| `SPECTOR_DEBUG=1` | One line per request on standard error |
| `LLM_API_KEY`, `LLM_BASE_URL` | Endpoint for the fix model (any Anthropic-compatible one) |
| `RUSTSPECTOR_CODEQL`, `RUSTSPECTOR_CACHE` | A CLI to use; where downloads and caches go |

Every container, image, network and volume the adapter makes is named `codeql-…`
(`codeql-app-<run>`, `codeql-base:<hash>`, the caches `codeql-cargo-v1`, `codeql-gomod`,
`codeql-deps-<stack>`, `codeql-target-<digest>`). They were named `rustspector-…` before: a cache
of the old name is copied once, on the host and without the network, to the new name the first
time a run needs it, and the old volume is left for an operator to remove.

**Slots.** Every engine process on a host shares three counting semaphores, lock files under
`~/.cache/codeql-spector/slots/{deterministic,ai,downloads}/<n>.lock` (or `$XDG_CACHE_HOME`),
held with `flock` so a process that dies lets go of them. A scan takes one `deterministic` slot
before its first container; a sandbox takes as many as it runs containers at once (the marker,
the program, the files container, each service, the browser for a cross-site scripting
oracle), all or none and at most its pool, until its containers are removed. A sandbox is AI
work, in the `ai` pool, while a model's plan builds and starts its program (a convention or a
learned plan is deterministic) or while its containers prove a model's fix; a sandbox whose work
changes pool lets go of its slots, then waits for the other pool's. A container that downloads
(a fetch, a plan's `fetch` commands, an extraction with the network, an image pull or build)
holds a `downloads` slot while it runs, and so does each clone of the online controller. Waits
are printed (`waiting for a container slot (deterministic 10/10 in use)`), sent as `waiting` and
`waited` progress events, and counted by no stage's time limit; `codeql-spector doctor` shows the
slots in use.

**Download proxy.** One download at full speed fills a slow shared link, so every download also
goes through one HTTP proxy per host and user, `codeql-spector download-proxy`, within one budget:
a token bucket of `SPECTOR_DOWNLOAD_KBPS` (300) KB/s that all connections share, both directions
counted. The first process that needs it starts it in the background (`setsid`; a flock'd
`~/.cache/codeql-spector/proxy/proxy.lock` held while it serves, where it listens in `state.json`,
its output in `proxy.log`); the others use it, and a dead one is replaced. It listens on
`127.0.0.1` and on the default Docker bridge's gateway (`172.17.0.1`), the network every container
that downloads runs on, never on every address. It takes `CONNECT` tunnels and plain HTTP requests
with an absolute URI to ports 80 and 443 only; the name is resolved once and refused when any of
its addresses is loopback, private, link-local, carrier-grade NAT, unique-local, unspecified,
multicast, reserved or in the sandboxes' own `11.0.0.0/8`, and the connection goes to an address it
checked. A refusal is logged with the destination and why; a line a minute says what went through
(`stats.json` keeps the last minute, which `doctor` and the online controller's `resources` events
show).

The containers that download (a scan's fetch and networked extraction, `cargo fetch`, `go mod
download`, a plan's fetch, an image build's `RUN` steps through `--build-arg`) are given
`HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, `NO_PROXY`, `npm_config_proxy`,
`npm_config_https_proxy`, `YARN_HTTP(S)_PROXY`, `CARGO_HTTP_PROXY`, the JVM's
`-Dhttp(s).proxyHost/Port` in `JAVA_TOOL_OPTIONS` (Gradle, a Maven wrapper) and, since Maven's
resolver ignores those, `MAVEN_ARGS=-gs <settings with the proxy>` (Maven 3.9 and later); the
online controller's clones run `git -c http.proxy=…`, and `install-codeql` downloads through it.
These are settings a tool reads, not a wall: a build script that opens its own connections still
goes out directly, and images the daemon pulls (`FROM`, `docker pull`) do not pass through it.
When the proxy cannot be started or a container cannot reach it (checked once per proxy, from a
container), downloads go out directly with a warning. `download-proxy --set-kbps N` changes the
budget of the running proxy and the ones after it; `--stop` ends it; `--ensure` starts it and
prints where it listens.

`codeql-spector clean` removes what a crashed run left in Docker, under either name; `clean
--caches` also removes the dependency caches and the base image. Do not run it while another
`codeql-spector` works on the same host: it removes that one's containers too.

### Scanning code nobody has reviewed

Building a CodeQL database for Rust is not a read-only operation on the project. The
extractor loads it the way an editor does: it compiles and runs the build scripts and loads
the procedural macros of the project and of every dependency. On your own code that is what
`cargo check` does anyway. On a repository nobody has read, it is running its code on the
host.

`--scan-runtime docker` moves the scan into the sandbox, in three containers:

1. **fetch**: downloads the dependencies (`cargo fetch` for every manifest) with network
   access; it compiles nothing.
2. **extract**: builds the database with no network, no capabilities and an unprivileged
   user. The project's code runs here.
3. **analyze**: runs the queries, in a container in which that code never ran, and prints
   the SARIF log. Only that log leaves the sandbox.

The CodeQL distribution and the query packs are mounted read-only, so the scan cannot keep a
compilation cache: build the packs once and pass them with `--packs`.

```sh
rust/spector/scripts/build-packs.sh ~/.cache/rustspector/built-packs     # about two minutes
codeql-spector scan PATH --scan-runtime docker --packs ~/.cache/rustspector/built-packs
```

The sandbox image carries the toolchain the extractor asks for (`EXTRACTOR_TOOLCHAIN` in
`src/codeql.rs`, checked against `rust/extractor/src/toolchain.rs` by a test) with the
standard library's sources; `codeql-spector base-image` builds the image ahead of time.

## Autonomous online research

```sh
codeql-spector online --preflight      # every account and tool, and how to fix what is missing
codeql-spector online                  # a pass, with the dashboard
```

`online` discovers public Rust repositories pushed during the last 24 hours (`--since`),
analyzes each in the sandbox, proves and fixes what it finds, has every proof reviewed by a
second model, and, with `--satori-sync`, synchronizes the approved findings to private Satori
reports. It never opens a public issue and never contacts a maintainer. It is the Rust member
of the controller family that JSSpector and the PySpector fork have, and it follows their
rules: only dynamically verified, peer-approved findings leave the host.

What one repository goes through, and where it can stop:

| Stage | How | Stops with |
|---|---|---|
| discovery | GitHub search, newest pushes first: the targeted words (`--terms`, `axum` and `actix` by default) and then every Rust repository | `fork`, `archived`, `oversized`, `unlicensed`, already settled, already known to Satori |
| precheck | `Cargo.lock` or `Cargo.toml` over HTTP, no clone | `no-web-framework`, `unsupported-framework` |
| clone and look | shallow clone; direct dependencies; a search of the source for the APIs the adapter has an oracle for; the disclosure channels | `intentionally-vulnerable`, `no-sink-apis`, `no-contact-channel` |
| scan | `scan --scan-runtime docker` | `no-candidates`, `no-drivable-candidates` |
| verify | `verify --fix` in Docker | `not-reproduced`, `not-buildable`, `not-startable` |
| review | one adversarial verdict per verified finding (`claude`, no tools) | `held`, `false-positive` |
| sync | one private Satori execution per repository, its issues confirmed | `synced` |

Only OSI-licensed repositories are analyzed: the CodeQL terms allow nothing else.

About 40,000 Rust repositories are pushed a day and a scan takes minutes, so the pass cannot
scan them all. The cheap stages run on everything; what passes them waits in a pool ranked
by how many of the driven APIs its source names beside request handlers, and the scan lane
always takes the best. The least promising leave the pool when it is full and are looked at
again by a later walk. When discovery has covered the window it waits and walks what was
pushed since, so a pass runs until it is stopped (`--once` ends it when the window is done).

**What a pass needs:** Docker, the CodeQL CLI and the built packs (`--packs`), a GitHub token
(`GITHUB_TOKENS`, `GITHUB_TOKEN`, or one per line in `~/.config/rustspector/github-tokens`),
the `claude` CLI for fixes and reviews, and for `--satori-sync` the `satori-v2` CLI with a
profile (`--satori-profile` or `SATORI_PROFILE`). Every pass runs the preflight first and
refuses to start when a check fails.

```sh
codeql-spector online --since 3d --packs DIR --satori-sync --satori-profile NAME --out STATE
codeql-spector online --watch  --out STATE     # the dashboard of that pass, from another terminal
codeql-spector online --status --out STATE     # the same numbers as text (--scope 1h, --json)
codeql-spector online --stop   --out STATE     # a graceful stop: work in flight drains
codeql-spector online --repo OWNER/NAME        # this repository instead of a search (repeatable)
codeql-spector online --repos FILE             # one per line
```

A named repository goes through the same stages as a discovered one, with the same filters
and the same opt-ins (`--verify-intentionally-vulnerable` for an application that is
vulnerable on purpose, `--analyze-uncontactable`); the only difference is that it is
analyzed again even when an earlier pass settled it. For an application without an
OSI-approved license, `--codeql-query-test` states that the run tests CodeQL's own queries
against an application that is vulnerable on purpose, which the CodeQL terms allow; the
report records the statement.

`--status` is written to answer one question, where findings are lost: which stage stopped
how many repositories and why, which classes CodeQL reports that the adapter has no oracle
for, which entry points were not recovered, and why builds fail. `--parallel-static` and
`--parallel-verify` set the lanes (a third of the processors by default, since the host is
usually shared), `--cpu-shares` the weight of every container, and `--min-free-gb` the free
disk below which the pass stops safely.

The state directory (`--out`) holds the events, the ledger of settled repositories and, under
`runs/`, the private evidence of each pass: checkouts, reports, logs and peer reviews. They
name third-party projects and their unfixed vulnerabilities; never commit or share it. The
controller is in [`online/`](online/) ([`DESIGN.md`](online/DESIGN.md) has the stages, the
state directory and the events), embedded in the binary and unpacked when a pass starts.

## Tests

```sh
cargo test --manifest-path rust/spector/Cargo.toml      # unit tests, no CodeQL or Docker needed
rust/spector/scripts/e2e.sh                             # the fixtures through a real runtime
(cd rust/spector/online && python3 -m unittest discover -s tests -p 'test_*.py')   # the controller
```

[`tests/fixtures/apps`](tests/fixtures/apps) holds two deliberately vulnerable services, one
route per class, plus a correct counterpart and a route that is reported statically but cannot
be exploited (it must come back `not-reproduced`). [`tests/fixtures/sarif`](tests/fixtures/sarif)
holds CodeQL's real output for them, so candidate building is tested against the analyzer's
actual shapes without running it.

## Updating from upstream

`main` mirrors `github/codeql`. `satori` is cut from an upstream release tag and adds new
paths plus one hunk in one upstream file (the taint step in
`rust/ql/lib/codeql/rust/dataflow/internal/TaintTrackingImpl.qll`), so an upstream merge can
conflict there at most:

```sh
rust/spector/scripts/sync-upstream.sh              # fast-forward main, list release tags
rust/spector/scripts/sync-upstream.sh 2.28.0       # merge codeql-cli/v2.28.0 into satori
```

Merge at release tags and bump `CODEQL_VERSION` and the bundle checksums in
[`src/codeql.rs`](src/codeql.rs) in the same commit: the query sources in the tree, the
pinned CLI and the database schema then stay in step.

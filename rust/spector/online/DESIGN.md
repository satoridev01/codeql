# The online controller (`rustspector online`)

`rsonline` is the Rust member of the controller family that JSSpector
(`scripts/online/`) and the PySpector fork (`src/pyspector/online/`) have. It discovers
public Rust repositories pushed recently, analyzes each in a sandbox, proves what it finds,
has every proof reviewed, and synchronizes the approved findings to Satori as private
executions. It never opens a public issue and never contacts a maintainer.

Standard library only, Python 3.9 or newer. The package is embedded in the `rustspector`
binary (`src/online.rs`) and unpacked when a pass starts.

## Pipeline of one repository

```
discovered   GitHub search, one license at a time,   skip: fork, archived, oversized, unlicensed,
             newest pushes first                           settled by an earlier pass, known to Satori
prechecked   Cargo.toml (Cargo.lock for a workspace) skip: no-web-framework, unsupported-framework
             over HTTP, no clone
cloned       shallow, pinned to one revision         skip: library, no-sink-apis, intentionally-vulnerable
reachable    a disclosure channel exists             skip: no-contact-channel
ranked       waits in the pool, best first           left: deferred (the pool was full)
static       rustspector scan, CodeQL in containers  end:  no-candidates, no-drivable-candidates
verified     rustspector verify --fix, in Docker     end:  not-reproduced, not-buildable, not-startable
reviewed     one adversarial model verdict each      end:  held, false-positive
synced       one private Satori execution            end:  synced
```

Only OSI-licensed repositories are analyzed: the CodeQL terms allow nothing else.

## State directory (`--out`)

```
online.lock      flock held by the running controller ({pid, host, run_id, started})
events.jsonl     append-only, one JSON object per line (below)
ledger.jsonl     one line per settled repository; later passes skip them
discovery*.json  pushed: windows already walked, one file per search
sync.json        Satori synchronizations: {"pending": {key: …}, "synced": {key: …}}
control.json     {"static": n|null, "verify": n|null, "request": k} written by the dashboard
sarif-cache/     CodeQL's log of each named repository, one per revision and packs version, reused
stop.flag        graceful stop requested
runs/<run id>/checkouts/<owner>__<repo>-<rev12>/
runs/<run id>/reports/<owner>__<repo>.{candidates,static,verified,spector}.json
runs/<run id>/logs/<owner>__<repo>.{static,verify}.log
runs/<run id>/peer-reviews/<owner>__<repo>/<fingerprint>/{evidence.json,prompt.md,verdict.json}
```

## Events

Every event has `ts` (epoch seconds), `type` and `run`. A dashboard shows the pass that
starts at the last `run_started`.

| type | fields |
|---|---|
| `run_started` | `version`, `build`, `pid`, `options` (object: `since`, `language`, `terms`, `licenses`, `sweep`, `slots` {`static`,`verify`}, `max_slots`, `peer_review`, `satori_sync`, `satori_profile`, `fix`, `models` {`fix`,`review`}, `run_minutes`, `min_severity`, `packs`, `reserve`) |
| `preflight` | `ok`, `checks` (list of {`name`, `ok`, `detail`, `required`}) |
| `discovery_window` | `since`, `until`, `total` (GitHub's count), `kept`, `terms`?, `license`? |
| `repo_skipped` | `repository`, `stage` (`discovery`, `precheck`, `clone`, `contact`), `reason`, `detail`? |
| `repo_queued` | `repository`, `frameworks`, `databases`, `families` (sink families its source names), `score`, `stars`, `size_kb`, `pushed_at`, `license` |
| `repo_deferred` | `repository`, `reason` (`pool-full`): it left the pool unscanned and is not settled |
| `stage_started` | `repository`, `stage` (`clone`, `static`, `verify`, `review`, `sync`), `lane`? |
| `stage_finished` | `repository`, `stage`, `ok`, `seconds`, `error`? and `detail`? when not ok, and per stage: clone → `size_kb`; static → `candidates`, `drivable`, `by_class` {class: n}, `by_severity` {sev: n}, `undrivable` {why: n}, `complete`; verify → `verified`, `not_reproduced`, `skipped`, `fixes_proven`, `fixes_unproven`, `reasons` {text: n}, `build` (`ok`, `failed`, `fetch`, `timeout`, `start`, `infrastructure`, `none`); review → `decisions` {decision: n}; sync → `success`, `issues`, `execution_id`?, `duplicate`?, `exploitability`? |
| `progress` | `repository`, `event` (the adapter's `@@SPECTOR_PROGRESS@@` event name), `fingerprint`?, `evidence`?. `waiting` (`evidence`: the pool and its slots in use, `deterministic 10/10`) and `waited` bracket a wait for one of the host's slots (README, "Slots"): a scan's or a verification's, which its stage's time limit does not count, or a clone's for the `downloads` slot, which it holds while it runs |
| `finding` | `repository`, `fingerprint`, `class`, `severity`, `outcome` (`verified`, `not-reproduced`, `skipped`), `reason`?, `tried`?, `oracle`?, `entry`? (`GET /route`), `fix`? (`proven`, `unproven`), `decision`?. A finding is emitted again when it is reviewed: the fingerprint identifies it. |
| `repo_finished` | `repository`, `outcome` (a ledger outcome), `seconds`, `verified`, `synced` |
| `resources` | `cpu` (0-1), `mem_used_gb`, `mem_total_gb`, `disk_free_gb`, `slots` {`static`,`verify`}, `running` {`clone`,`static`,`verify`,`review`}, `queued` {`fresh`,`clone`,`static`,`verify`,`review`}, `github` {`core`,`search`,`graphql` remaining}, `discovery` (what is being searched, `waiting for new pushes` or `finished`), `control_request`? (the last request of `control.json` applied), `containers` {`deterministic`,`ai`,`downloads`: [held, size]} (the host's slots, held by any process), `download_proxy` {`kbps` (the host's bandwidth budget, 0 unlimited), `running`, `listen`?, `open`?, `minute`? {`kbps`,`bytes`,`connections`,`refused`}} or {`off`: true} (README, "Download proxy"; the clones go through it with `git -c http.proxy`) |
| `log` | `level` (`info`, `warning`, `error`), `message` |
| `run_stopping` | `reason` |
| `run_finished` | `status` (`finished`, `stopped`, `failed`), `summary` (object of counters), `reason`? |

## Modules and what the controller calls

`util.py`, `state.py` exist and are the shared base (read them first).

### github.py
- `load_tokens(env=None) -> list[str]`: `GITHUB_TOKENS` (commas or spaces), else `GITHUB_TOKEN`,
  else the file named by `RUSTSPECTOR_GITHUB_TOKENS_FILE` or `~/.config/rustspector/github-tokens`
  (one per line, `#` comments). Never logged.
- `class GitHubError(RuntimeError)` with `.status: int`; `class RateLimited(GitHubError)` with `.wait: float`.
- `class GitHubClient(tokens, *, http=None, sleep=time.sleep, clock=time.time, max_wait=900.0)`
  - `get_json(path, params=None, *, bucket="core")`
  - `graphql(query, variables) -> (data: dict, errors: list[dict])`
  - `search_repositories(query, *, page=1, per_page=100, sort=None) -> dict`
  - `raw_file(repository, ref, path, *, limit=2_000_000) -> Optional[str]` (raw.githubusercontent.com; `None` on 404)
  - `rate_summary() -> dict` (`{"core": n, "search": n, "graphql": n}`: the most a token has left)
  - `.secrets` (the tokens, for `util.redact`)
  - Several tokens: each request uses the token with the most budget left in that bucket; a
    limit (403/429 with `x-ratelimit-remaining: 0` or `retry-after`) waits up to `max_wait`
    for the earliest reset, else raises `RateLimited(wait)`.
- `clone(repository, dest, *, token=None, timeout=120.0, stop=None) -> CloneResult(revision, seconds, size_kb)`;
  raises `CloneError(kind, message)`, `kind` in `timeout`, `not-found`, `failed`.
  Shallow (`--depth 1 --single-branch --no-tags`), no hooks, no LFS smudge, no submodules, no
  prompts; the token travels in git's environment configuration, never on the command line.

### discover.py
- `OSI_LICENSES` (SPDX ids GitHub reports for OSI-approved licenses), `license_ok(spdx) -> bool`.
- `@dataclass RepoCandidate`: `full_name`, `url`, `default_branch`, `pushed_at`, `stars`, `forks`,
  `size_kb`, `license`, `language`, `fork`, `archived`, `description`, `topics`, `web_hint`;
  `from_api_item(item)`, `to_dict()`.
- `@dataclass DiscoveryOptions`: `language="Rust"`, `since`, `until=None`, `min_stars=0`,
  `max_size_kb=102400`, `forks="exclude"`, `limit=0`, `max_raw=50000`, `min_window`,
  `terms=""` (one word searched in the name, description, readme and topics),
  `license=""` (one license keyword of the search).
- `reject_reason(candidate, options) -> Optional[str]`: `archived`, `fork`, `oversized`, `stars`, `unlicensed`.
- `class Coverage` (`load`, `save`, `gaps`, `add`) and
  `discover(client, options, *, now=None, should_stop, on_batch, coverage=None, on_covered=None, on_window=None, on_reject=None) -> DiscoveryResult`
  as in PySpector's `discover_github`: bisect `pushed:` windows over 1000 results, newest first.

### prefilter.py
- `SUPPORTED` (frameworks the adapter drives: `axum`, `actix-web`), `KNOWN_WEB` (every web framework recognized).
- `@dataclass Manifests`: `frameworks`, `supported`, `databases`, `source` (`lockfile`, `manifest`, `checkout`, `unknown`), `workspace`.
- `probe_remote(client, candidate) -> Manifests`, `probe_checkout(path) -> Manifests`, `skip_reason(manifests) -> Optional[str]`.

### screen.py
- `screen(root) -> Screen` (`families`, `with_handlers`, `binaries`, `score`), `skip_reason(found)`,
  `intentionally_vulnerable(root, repository, description)`.

### contacts.py
- `repository_contacts(repository, checkout, client=None, *, first_channel=False) -> RepositoryContacts`
  (`security_advisories`, `security_policy_url`, `emails`, `socials`, `errors`, `reachable`,
  `email_dicts()`, `social_dicts()`), `contact_skip_reason(found) -> Optional[str]`.

### claude.py
- `ClaudeCLI(binary="claude")` with `available()`, `ask_text(prompt, *, model, timeout_s)`,
  `ask_structured(prompt, schema, *, model, effort=None, timeout_s=600.0)`;
  `LLMError`, `LLMUnavailable`; a process-wide gate that pauses calls at a usage limit.

### peer_review.py
- `POLICY = "codeql-peer-review"`, `PUBLISHABLE`, `PeerReviewConfig(model, reasoning_effort, timeout_s)`,
  `prepare_review_bundle(*, subject, repository, revision, finding, config=None, root=None, precedents=None)`,
  `run_peer_review(bundle, config=None, cli=None) -> PeerReviewRun`, `validate_verdict`, `reviewed_finding(finding, verdict)`.

### satori.py
- `SatoriClient(cli="satori-v2", profile=None)`, `ReportedRepositories(client)`, `SyncState(path)`,
  `sync_key(repository, revision, findings)`,
  `synchronize(document, findings, *, repository, revision, client, state, extra_tags=(), …) -> SyncResult`.

### tui.py
- `DashboardState` (pure: `apply(event)`, text for every panel),
  `run_dashboard(state_dir, child_argv=None, *, watch=False) -> int` (curses) and
  `snapshot(state_dir) -> str` (the same panels as plain text).

### status.py
- `collect(state_dir, scope="last") -> dict`, `render(summary) -> str`, `report(state_dir, *, scope="last") -> str`:
  the hourly analysis.

### pipeline.py, controller.py, preflight.py, cli.py
- `pipeline.Options`, `pipeline.Job`, `pipeline.Pipeline` (one method per stage),
  `controller.Controller(options).run()`, `preflight.run(options, …) -> Report`, `cli.main(argv)`.

## Origin

The controller follows the two sibling controllers and reuses their designs: discovery
by bisected `pushed:` windows with a coverage file, the disclosure-contact policy, the
peer-review contract and its validation, and the Satori synchronization are ports of the
PySpector fork's `online` package (Apache-2.0, the same organisation), adapted to Rust and
to this adapter's report. The ranking pool, the source pre-screen, the sandboxed scan lane
and the status report are specific to this controller.

"""Synchronization of peer-reviewed findings to Satori.

Opt-in only (`--satori-sync`). For one repository it:

1. keeps only the findings an approved peer review allows to publish (`publish_fixed`,
   `publish_unfixed`) and refuses any other; checkout paths are made relative to the
   repository;
2. derives an idempotency key from the repository, the revision and the exact reviewed
   evidence, and looks for a Satori report already tagged with it, so a resumed pass never
   creates a second execution;
3. otherwise creates ONE private execution with `satori-v2 local --sync`. Nothing is run
   again and nothing is weakened: the playbook's only command replays the report that was
   already proven, and the name of that command makes Satori read it with its
   verification-aware parser (the exploit verdict, the reproduction and the proven fix);
4. waits until Satori has materialized every finding, sets each issue to `TP` (the
   dashboard's inbox lists true positives by default) and confirms the status with a fresh
   read before the synchronization is recorded.

The synchronization is recorded in a JSON state file: pending before the external change,
synced after the confirmation, so a crash between the two resumes instead of duplicating.
An account Satori refuses (HTTP 401, 402, 403) is reported as such, so the controller can
stop every later synchronization of the pass. Besides synchronizing, a pass lists the
repositories Satori already holds an issue or an advisory for (`ReportedRepositories`) and
does not analyze them again.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from . import util
from .peer_review import POLICY as PEER_REVIEW_POLICY, PUBLISHABLE, _relativize, checkout_prefixes

ACCOUNT_STATUSES = frozenset({401, 402, 403})
CAMPAIGN = "verified_research"
TOOL = "codeql"
_EMPTY_LISTING = re.compile(r"^No [A-Za-z ]+ found\.?$")
_BOX_ERROR = re.compile(r"╭─ Error ─+╮\n(.*?)╰", re.S)
_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$")
_REVISION = re.compile(r"^[0-9a-fA-F]{7,64}$")


class SatoriError(RuntimeError):
    """A Satori command failed. `status` is the HTTP status Satori reported, when it did."""

    def __init__(self, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status

    @property
    def account_refused(self) -> bool:
        """The account itself is refused (login, plan, permission): every later call fails
        the same way."""
        return self.status in ACCOUNT_STATUSES


def satori_error(stdout: str, stderr: str = "") -> Tuple[Optional[int], str]:
    """The HTTP status and the message `satori-v2` reported. It prints its JSON error
    (`status_code`, `detail`) on either stream; a usage error comes in a drawn box; anything
    else is the last line it printed. Token-shaped text is cut out of the message."""
    for text in (stdout or "", stderr or ""):
        text = text.strip()
        start = text.find("{")
        if start < 0:
            continue
        try:
            payload, _end = json.JSONDecoder().raw_decode(text, start)
        except ValueError:
            continue
        if isinstance(payload, dict) and ("detail" in payload or "status_code" in payload):
            status = payload.get("status_code")
            detail = util.redact(str(payload.get("detail") or "").strip())
            status = status if isinstance(status, int) and not isinstance(status, bool) else None
            if status and detail:
                return status, "HTTP %s: %s" % (status, detail)
            return status, detail or ("HTTP %s" % status if status else "")
    for text in (stderr or "", stdout or ""):
        boxed = _BOX_ERROR.search(text)
        if boxed:
            inner = " ".join(x.strip(" │|").strip() for x in boxed.group(1).splitlines() if x.strip(" │|").strip())
            if inner:
                return None, util.redact(inner)[:300]
        lines = [x.strip() for x in text.strip().splitlines()
                 if x.strip() and not set(x.strip()) <= set("─╰╯╭╮│ ")]
        if lines:
            return None, util.redact(lines[-1])[:300]
    return None, ""


def _first_json(text: str) -> Any:
    start = text.find("{")
    if start < 0:
        raise ValueError("no JSON object")
    value, _end = json.JSONDecoder().raw_decode(text, start)
    return value


#: `(argv, environment, time limit)` to the finished process.
Runner = Callable[[List[str], Dict[str, str], float], "subprocess.CompletedProcess[str]"]


def _run(argv: List[str], env: Dict[str, str], timeout_s: float) -> "subprocess.CompletedProcess[str]":
    """Run the CLI in its own process group, so what it starts (a clone, the playbook) dies
    with it at the time limit and when the controller stops every child."""
    done = util.run(argv, timeout=timeout_s, env=env)
    if done.timed_out:
        raise subprocess.TimeoutExpired(argv, timeout_s)
    if done.code is None:
        raise OSError(done.stderr or "it did not start")
    return subprocess.CompletedProcess(argv, done.code, done.stdout, done.stderr)


class SatoriClient:
    """The `satori-v2` commands the synchronization needs. `runner` replaces the process in
    tests."""

    def __init__(self, cli: str = "satori-v2", profile: Optional[str] = None, runner: Optional[Runner] = None,
                 env: Optional[Mapping[str, str]] = None) -> None:
        self.cli = cli
        self.profile = profile
        self._runner = runner or _run
        self._env = env

    def environment(self) -> Dict[str, str]:
        """The CLI's environment: this process's without the credentials of other services
        (GitHub tokens, model keys), with the CLI's own `SATORI_*` settings and the profile.
        An environment given to the constructor is used as it is."""
        if self._env is not None:
            env = dict(self._env)
        else:
            env = util.child_env()
            env.update({name: value for name, value in os.environ.items() if name.startswith("SATORI_")})
        if self.profile:
            env["SATORI_PROFILE"] = self.profile
        return env

    def _secrets(self) -> List[str]:
        token = (self.environment().get("SATORI_TOKEN") or "").strip()
        return [token] if token else []

    def _failure(self, what: str, done: "subprocess.CompletedProcess[str]") -> SatoriError:
        status, message = satori_error(done.stdout or "", done.stderr or "")
        message = util.redact(message, self._secrets())
        return SatoriError("%s: %s" % (what, message or "exit %d" % done.returncode), status)

    def run(self, args: Sequence[str], timeout_s: float = 120.0) -> "subprocess.CompletedProcess[str]":
        command = next((arg for arg in args if not arg.startswith("-")), "")
        try:
            return self._runner([self.cli] + list(args), self.environment(), timeout_s)
        except subprocess.TimeoutExpired:
            raise SatoriError("satori-v2 %s timed out" % command) from None
        except OSError as error:
            raise SatoriError("satori-v2 could not run: %s" % error) from None

    def query(self, args: Sequence[str]) -> Dict[str, Any]:
        """One read with `--json`: the object it printed. A listing with no item prints a
        sentence instead of JSON and is returned as an empty page."""
        done = self.run(["--json"] + list(args), timeout_s=90.0)
        if done.returncode:
            raise self._failure("satori query failed", done)
        if _EMPTY_LISTING.match((done.stdout or "").strip()):
            return {"total": 0, "items": []}
        try:
            payload = _first_json(done.stdout or "")
        except ValueError:
            raise SatoriError("satori query returned no JSON") from None
        if not isinstance(payload, dict):
            raise SatoriError("satori query returned a non-object JSON value")
        return payload

    def token(self) -> str:
        """The account token the CLI holds under the profile (`SATORI_TOKEN` wins), for a
        caller that must act on Satori's REST API as the same account. `""` when there is
        none. The value is returned to the caller only: it is never logged here."""
        env = self.environment()
        if (env.get("SATORI_TOKEN") or "").strip():
            return env["SATORI_TOKEN"].strip()
        done = self.run(["config", "token"], timeout_s=60.0)
        if done.returncode:
            return ""
        lines = [re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", line).strip() for line in (done.stdout or "").splitlines()]
        lines = [line for line in lines if line and not line.startswith("Satori CLI ")]
        return lines[-1] if lines and re.fullmatch(r"[A-Za-z0-9._~+/=-]{16,}", lines[-1]) else ""

    def whoami(self) -> str:
        """The account's name; raises when the CLI is not signed in."""
        done = self.run(["whoami"], timeout_s=45.0)
        name = re.search(r"^Name:\s*(.+)$", done.stdout or "", re.MULTILINE)
        if done.returncode or name is None:
            raise self._failure("not authenticated", done)
        return name.group(1).strip()

    def reports_for_key(self, key: str) -> List[Dict[str, Any]]:
        items = self.query(["reports", "search", "--tag", "sync_key:%s" % key, "--quantity", "10"]).get("items")
        if not isinstance(items, list):
            raise SatoriError("satori report search returned no items array")
        return [item for item in items if isinstance(item, dict)]

    def issues(self, execution_id: str) -> List[Dict[str, Any]]:
        items = self.query(["issues", execution_id, "--quantity", "100"]).get("items")
        if not isinstance(items, list):
            raise SatoriError("satori issues query returned no items array")
        return [item for item in items if isinstance(item, dict)]

    def set_status(self, issue_id: str, status: str) -> None:
        done = self.run(["issue", issue_id, "status", status], timeout_s=60.0)
        if done.returncode:
            raise self._failure("status update of %s failed" % issue_id, done)

    def local_sync(self, stage: Path, repository: str, tags: Sequence[Tuple[str, str]]) -> str:
        """Run the playbook staged in `stage` on this host and upload the result as one
        private execution of `repository`, carrying `tags`."""
        args = ["--json", "local", str(stage), "--repo", repository, "--visibility", "private"]
        for key, value in tags:
            args += ["--tag", key, value]
        args.append("--sync")
        done = self.run(args, timeout_s=600.0)
        if done.returncode:
            raise self._failure("satori local --sync failed", done)
        return (done.stdout or "") + (done.stderr or "")

    def listed_repositories(self, listing: str, quantity: int = 100, max_pages: int = 200) -> Set[str]:
        """The repositories every item of a paged listing (`issues` or `advisories`) names, as
        `repository_key` spells them. The paging options go after the subcommand: before it
        the CLI ignores them."""
        found: Set[str] = set()
        seen = 0
        for page in range(1, max_pages + 1):
            payload = self.query([listing, "--page", str(page), "--quantity", str(quantity)])
            items = payload.get("items")
            if not isinstance(items, list):
                raise SatoriError("satori %s listing returned no items array" % listing)
            for item in items:
                repository = item.get("repository") if isinstance(item, dict) else None
                if isinstance(repository, str) and repository.strip():
                    found.add(repository_key(repository))
            seen += len(items)
            total = payload.get("total")
            if len(items) < quantity or (isinstance(total, int) and seen >= total):
                break
        return found


def repository_key(name: str) -> str:
    """`owner/repo` in one spelling: without the GitHub URL around it or a `.git` suffix, in
    lower case (GitHub compares names without regard to case)."""
    value = re.sub(r"^(?:https?://)?(?:www\.)?github\.com/", "", (name or "").strip(), flags=re.I).rstrip("/")
    return re.sub(r"\.git$", "", value).lower()


class ReportedRepositories:
    """The repositories Satori already holds an issue or an advisory for: a pass does not
    analyze them again.

    `load` lists them (the controller does it before the first repository). `contains` lists
    them again once `refresh_s` has passed, in the thread that asks, while the other threads
    keep using the previous set. A listing that fails keeps the last set and is tried again
    after `retry_s`. `add` records a repository this pass synchronized.
    """

    LISTINGS = ("issues", "advisories")

    def __init__(self, client: "SatoriClient", refresh_s: float = 1800.0, retry_s: float = 300.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.client = client
        self.refresh_s = refresh_s
        self.retry_s = retry_s
        self.clock = clock
        self.error: Optional[str] = None
        self._names: Optional[Set[str]] = None
        self._added: Set[str] = set()
        self._next = 0.0
        self._lock = threading.Lock()

    def load(self) -> Optional[int]:
        """List the repositories now: how many Satori names, or `None` when the listing
        failed (`error` then says why)."""
        try:
            names: Set[str] = set()
            for listing in self.LISTINGS:
                names |= self.client.listed_repositories(listing)
        except SatoriError as error:
            self.error = str(error)
            self._next = self.clock() + self.retry_s
            return None
        self.error = None
        self._names = names
        self._next = self.clock() + self.refresh_s
        return len(names)

    def contains(self, name: str) -> bool:
        if self.clock() >= self._next and self._lock.acquire(blocking=False):
            try:
                if self.clock() >= self._next:
                    self.load()
            finally:
                self._lock.release()
        key = repository_key(name)
        names = self._names
        return key in self._added or (names is not None and key in names)

    def add(self, name: str) -> None:
        self._added.add(repository_key(name))

    def count(self) -> int:
        return len((self._names or set()) | self._added)


# ------------------------------------------------------------------------------ what is synchronized

def approved_findings(findings: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """A copy of each finding, all of them approved for publication by their peer review.
    Raises `SatoriError` when one is not, or carries the review of another finding."""
    out: List[Dict[str, Any]] = []
    for finding in findings:
        review = finding.get("peer_review") if isinstance(finding, Mapping) else None
        if not isinstance(review, Mapping) or review.get("decision") not in PUBLISHABLE:
            raise SatoriError("Satori synchronization refused a finding without an approved peer review")
        if review.get("finding_fingerprint") != finding.get("fingerprint"):
            raise SatoriError("Satori synchronization peer-review identity mismatch")
        out.append(dict(finding))
    return out


def outcome_of(finding: Mapping[str, Any]) -> str:
    """What Satori shows of a finding beyond the finding itself: its fix's outcome, and
    whether its PoC carries a demonstration (`proven+demo`)."""
    fix = finding.get("fix") if isinstance(finding.get("fix"), Mapping) else {}
    poc = ((finding.get("exploitation") or {}).get("poc") or {}) if isinstance(finding.get("exploitation"), Mapping) else {}
    demo = "+demo" if isinstance(poc, Mapping) and poc.get("demonstration") else ""
    return "%s%s" % (str(fix.get("outcome") or "none"), demo)


def covers(shown: str, outcome: str) -> bool:
    """Whether what Satori shows of a finding is at least as good as `outcome`: a proven fix
    where it has one, a demonstration where it has one."""
    shown_fix, _, shown_demo = shown.partition("+")
    fix, _, demo = outcome.partition("+")
    return (shown_fix == fix or shown_fix == "proven") and (bool(shown_demo) or not demo)


def sync_key(repository: str, revision: str, findings: Sequence[Mapping[str, Any]]) -> str:
    """The idempotency key of exactly this reviewed evidence: the repository (without regard
    to case), the revision, the review policy and, per finding, its fingerprint, the digest
    of the evidence its review saw, the decision and the hash of its fix diff. The order of
    the findings does not matter."""
    evidence = []
    for finding in sorted(findings, key=lambda item: str(item.get("fingerprint"))):
        review = finding.get("peer_review") if isinstance(finding.get("peer_review"), Mapping) else {}
        fix = finding.get("fix") if isinstance(finding.get("fix"), Mapping) else {}
        diff = fix.get("diff")
        evidence.append({
            "fingerprint": finding.get("fingerprint"),
            "artifact_sha256": review.get("artifact_sha256"),
            "decision": review.get("decision"),
            "diff_sha256": hashlib.sha256(diff.encode("utf-8")).hexdigest() if isinstance(diff, str) else None,
            "outcome": outcome_of(finding),
        })
    value = json.dumps({"repository": repository.casefold(), "revision": revision, "policy": PEER_REVIEW_POLICY,
                        "findings": evidence}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def rated_finding(finding: Mapping[str, Any]) -> Dict[str, Any]:
    """A copy of `finding` whose description ends with its CVSS 4.0 vector on a line of its
    own, after a blank line; an equal copy when the finding has no `cvss_vector`. Satori
    shows the description as written, and the vector is the rating a reader looks for."""
    rated = dict(finding)
    vector = finding.get("cvss_vector")
    if not isinstance(vector, str) or not vector.strip():
        return rated
    line = "**CVSS 4.0:** `%s`" % vector.strip()
    description = rated.get("description")
    if not isinstance(description, str) or not description.strip():
        rated["description"] = line
    elif not description.rstrip().endswith(line):
        rated["description"] = "%s\n\n%s" % (description.rstrip(), line)
    return rated


#: What a verify report carries for the engine's own books, never for Satori.
ENGINE_ONLY = ("started_build", "start_remedies", "request_shapes", "signin_flows")


def sync_report(document: Mapping[str, Any], findings: Sequence[Mapping[str, Any]],
                checkout: Optional[util.PathLike]) -> Dict[str, Any]:
    """The report Satori ingests: the scan's document with only the given findings, which
    must all be approved (`approved_findings`), each with its CVSS line, and with every
    checkout path made relative. The host's `scan_root` and `root`, and the plan the program
    was built with (`started_build`, for the engine's build book; and the remedies it listened
    with, the request shapes and the sign-in flows of the request book: `ENGINE_ONLY`), are left
    out; everything else, each finding's review included, is kept as it is. The arguments are
    not modified."""
    report: Dict[str, Any] = {key: value for key, value in document.items()
                              if key not in ("findings", "scan_root", "root") + ENGINE_ONLY}
    report["findings"] = [rated_finding(finding) for finding in approved_findings(findings)]
    if checkout is not None:
        report = _relativize(report, checkout_prefixes(checkout))
    return _without_nul(report)


def _without_nul(value: Any) -> Any:
    """`value` with every NUL character left out of its text: Satori's store refuses them, and a
    report that carries one (a program's log with a buffer's zero padding) cannot be read back."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, Mapping):
        return {_without_nul(key): _without_nul(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_without_nul(item) for item in value]
    return value


# ------------------------------------------------------------------------------ state

#: One lock per state file, shared by every `SyncState` of it: each worker makes its own
#: instance, and their read-modify-write updates must not overwrite one another.
_STATE_LOCKS: Dict[str, threading.Lock] = {}
_STATE_LOCKS_GUARD = threading.Lock()


def _state_lock(path: Path) -> threading.Lock:
    with _STATE_LOCKS_GUARD:
        return _STATE_LOCKS.setdefault(os.path.realpath(str(path)), threading.Lock())


class SyncState:
    """`{"pending": {key: entry}, "synced": {key: entry}}` in one JSON file, safe to use from
    several threads."""

    def __init__(self, path: util.PathLike) -> None:
        self.path = Path(path)
        self.lock = _state_lock(self.path)

    def load(self) -> Dict[str, Any]:
        data = util.read_json(self.path, {})
        if not isinstance(data, dict):
            data = {}
        for section in ("pending", "synced"):
            if not isinstance(data.get(section), dict):
                data[section] = {}
        return data

    def update(self, change: Callable[[Dict[str, Any]], None]) -> None:
        """Apply `change` to the state and write it, as one step."""
        with self.lock:
            data = self.load()
            change(data)
            util.write_json(self.path, data)

    def same_as_synced(self, repository: str, revision: str, outcomes: Mapping[str, str]) -> Optional[Dict[str, Any]]:
        """A confirmed synchronization of this repository at this revision that already shows
        everything these findings would, else `None`: every finding, each with a fix outcome
        as good (a proven fix is not replaced by none). Sending it again would repeat, or
        worsen, what Satori shows; a new finding or a newly proven fix is sent."""
        with self.lock:
            entries = list(self.load()["synced"].values())
        for entry in reversed(entries):
            if not (isinstance(entry, dict) and entry.get("confirmed_status") == "TP"
                    and repository_key(str(entry.get("repository") or "")) == repository_key(repository)
                    and entry.get("revision") == revision and isinstance(entry.get("outcomes"), dict)):
                continue
            shown = entry["outcomes"]
            if all(fingerprint in shown and covers(str(shown[fingerprint]), outcome)
                   for fingerprint, outcome in outcomes.items()):
                return entry
        return None

    def synced(self, key: str) -> Optional[Dict[str, Any]]:
        """The entry of a synchronization that was confirmed, else `None`."""
        with self.lock:
            entry = self.load()["synced"].get(key)
        return entry if isinstance(entry, dict) and entry.get("confirmed_status") == "TP" else None


@dataclass
class SyncResult:
    success: bool
    key: str = ""
    execution_id: Optional[str] = None
    issues: int = 0
    duplicate: bool = False
    resumed: bool = False
    error: Optional[str] = None
    account_refused: bool = False
    exploitability: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """The fields that say something (`success` always)."""
        return {key: value for key, value in self.__dict__.items()
                if value not in (None, {}, [], False, "") or key == "success"}


# ------------------------------------------------------------------------------ the synchronization

#: The name of the command that replays the report. Satori recognizes a spector report by its
#: content (a `tool` that names it, findings with a class and a sink) and reads it with its
#: verification-aware parser, whatever the command is called: the replay is the tool itself.
REPLAY_NAME = "codeql"
#: The name of the playbook of every execution: the tool, as the Satori catalog names it.
PLAYBOOK_NAME = "CodeQL"
#: Tags the synchronization sets itself; an extra tag may not replace one (the last
#: `--tag` of a name wins, and `sync_key` is what makes a resumed pass find its execution).
RESERVED_TAGS = frozenset({"campaign", "tool", "repo", "revision", "sync_key", "peer_review_policy",
                           "scanner_build"})


def playbook_commands(replay: util.PathLike) -> List[str]:
    """The playbook's commands: one, the replay of the proven report, spelled as a scan with
    `--json` so Satori picks the verification-aware parser (see `REPLAY_NAME`)."""
    return ["%s scan --json ." % shlex.quote(str(replay))]


def _stage(report: Mapping[str, Any], stage: Path, build: Optional[str] = None) -> None:
    """Write what `satori-v2 local` runs into `stage`: the report, a replay script that
    prints it, and a playbook named after the tool (CodeQL) whose only command is that
    script. The scanner build that produced the evidence is the execution's `scanner_build`
    tag, not part of the name."""
    report_path = stage / "report.json"
    report_path.write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf-8")
    replay = stage / REPLAY_NAME
    replay.write_text("#!/bin/sh\nexec cat -- %s\n" % shlex.quote(str(report_path)), encoding="utf-8")
    replay.chmod(0o700)
    del build  # recorded in the `scanner_build` tag
    name = PLAYBOOK_NAME
    commands = "".join("    - %s\n" % json.dumps(command) for command in playbook_commands(replay))
    # a JSON string is a YAML double-quoted scalar: nothing in a name or a path can end it
    (stage / ".satori.yml").write_text(
        "settings:\n  name: %s\ntest:\n  run:\n%s" % (json.dumps(name), commands), encoding="utf-8")


def _materialized(issues: Sequence[Mapping[str, Any]], repository: str, expected: int) -> bool:
    """Whether Satori holds exactly one tool-reported issue of `repository` per finding."""
    wanted = repository_key(repository)
    return len(issues) == expected and all(
        issue.get("source") == "TOOL" and repository_key(str(issue.get("repository") or "")) == wanted
        for issue in issues)


def synchronize(document: Mapping[str, Any], findings: Sequence[Mapping[str, Any]], *, repository: str,
                revision: str, client: SatoriClient, state: SyncState, checkout: Optional[util.PathLike] = None,
                build: Optional[str] = None, extra_tags: Sequence[Tuple[str, str]] = (),
                materialize_timeout_s: float = 180.0, confirm_timeout_s: float = 60.0, poll_s: float = 3.0,
                sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                cancelled: Callable[[], bool] = lambda: False) -> SyncResult:
    """Create (or resume) one private Satori execution for the approved findings and confirm
    its issues as `TP`.

    `document` is the scan's report and `findings` the findings to publish, each with its
    approved `peer_review`. `checkout` is the directory whose paths are made relative,
    `build` the scanner build named on the execution, `extra_tags` more `(name, value)` tags.
    Every failure comes back in the result: `account_refused` says that Satori refused the
    account itself, and a failure after the execution was created leaves it pending, to be
    resumed (not created again) by the next call with the same evidence.
    """
    try:
        approved = approved_findings(findings)
    except SatoriError as error:
        return SyncResult(success=False, error=str(error))
    if not approved:
        return SyncResult(success=True)
    if not _REPOSITORY.match(repository or "") or not _REVISION.match(revision or ""):
        return SyncResult(success=False, error="a repository (owner/name) and a pinned revision are required")
    more_tags = [(str(name), str(value)) for name, value in extra_tags]
    taken = sorted({name for name, _value in more_tags} & RESERVED_TAGS)
    if taken:
        return SyncResult(success=False, error="an extra tag may not replace %s" % ", ".join(taken))
    key = sync_key(repository, revision, approved)
    fingerprints = sorted(str(finding.get("fingerprint")) for finding in approved)
    outcomes = {str(finding.get("fingerprint")): outcome_of(finding) for finding in approved}
    earlier = state.synced(key) or state.same_as_synced(repository, revision, outcomes)
    if earlier is not None:
        execution = earlier.get("execution_id")
        return SyncResult(success=True, key=key, duplicate=True, issues=len(approved),
                          execution_id=execution if isinstance(execution, str) else None)
    report = sync_report(document, approved, checkout)
    tags = [("campaign", CAMPAIGN), ("tool", TOOL), ("repo", repository), ("revision", revision),
            ("sync_key", key), ("peer_review_policy", PEER_REVIEW_POLICY)]
    if build:
        tags.append(("scanner_build", build))
    tags += more_tags
    result = SyncResult(success=False, key=key)
    try:
        if client.reports_for_key(key):
            result.resumed = True
        else:
            def mark_pending(data: Dict[str, Any]) -> None:
                data["pending"][key] = {"repository": repository, "revision": revision, "fingerprints": fingerprints,
                                        "queued_at": util.iso()}
            state.update(mark_pending)
            with tempfile.TemporaryDirectory(prefix="codeql-satori-sync-") as temporary:
                _stage(report, Path(temporary), build)
                client.local_sync(Path(temporary), repository, tags)

        # wait until Satori has turned the report into one issue per finding
        deadline = clock() + materialize_timeout_s
        execution_id: Optional[str] = None
        issues: List[Dict[str, Any]] = []
        last_error = ""
        while execution_id is None:
            if cancelled():
                result.error = "cancelled"
                return result
            try:
                for entry in client.reports_for_key(key):
                    report_id = entry.get("id")
                    if isinstance(report_id, str) and report_id:
                        found = client.issues(report_id)
                        if _materialized(found, repository, len(approved)):
                            execution_id, issues = report_id, found
                            break
            except SatoriError as error:
                # the execution exists by now: a read that fails once is asked again, a
                # refused account is not
                if error.account_refused:
                    raise
                last_error = str(error)
            if execution_id is None:
                if clock() >= deadline:
                    result.error = "Satori did not materialize the %d finding(s) in time%s" % (
                        len(approved), " (%s)" % last_error if last_error else "")
                    return result
                sleep(poll_s)
        result.execution_id, result.issues = execution_id, len(issues)
        for issue in issues:
            level = str(issue.get("exploitability") or "UNKNOWN")
            result.exploitability[level] = result.exploitability.get(level, 0) + 1

        # every issue becomes a true positive, and a fresh read has to say so
        ids: Set[str] = set()
        for issue in issues:
            issue_id = issue.get("id")
            if not isinstance(issue_id, str) or not issue_id:
                raise SatoriError("a materialized Satori issue has no id")
            ids.add(issue_id)
        for issue in issues:
            if issue.get("status") != "TP":
                client.set_status(issue["id"], "TP")
        deadline = clock() + confirm_timeout_s
        while True:
            if cancelled():
                result.error = "cancelled"
                return result
            current = client.issues(execution_id)
            if {issue.get("id") for issue in current if issue.get("status") == "TP"} >= ids:
                break
            if clock() >= deadline:
                result.error = "Satori did not confirm the TP status in time"
                return result
            sleep(1.0)

        def mark_synced(data: Dict[str, Any]) -> None:
            data["pending"].pop(key, None)
            data["synced"][key] = {"repository": repository, "revision": revision, "execution_id": execution_id,
                                   "fingerprints": fingerprints, "outcomes": outcomes, "confirmed_status": "TP",
                                   "synced_at": util.iso()}
        state.update(mark_synced)
    except SatoriError as error:
        result.error = str(error)
        result.account_refused = error.account_refused
        return result
    except OSError as error:
        result.error = "the synchronization could not be staged or recorded: %s" % error
        return result
    result.success = True
    return result


__all__ = ["ACCOUNT_STATUSES", "REPLAY_NAME", "ReportedRepositories", "SatoriClient", "SatoriError", "SyncResult",
           "SyncState", "approved_findings", "playbook_commands", "rated_finding", "repository_key", "satori_error",
           "sync_key", "sync_report", "synchronize"]

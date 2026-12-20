"""The stages one repository goes through, each a call of the `rustspector` binary or of a
service of this package (see ../DESIGN.md).

A stage returns the outcome that ends the repository's analysis, or `None` when the next
stage should run. Every stage emits its start, its end and what it measured, because the
dashboard and the hourly report are derived from those events and nothing else.

Nothing here decides that a finding is real: the adapter's sandbox attests the exploit,
the reviewer's validated verdict allows the publication, and this module only moves
artifacts between them.
"""
from __future__ import annotations

import collections
import hashlib
import json
import math
import os
import re
import shutil
import statistics
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from . import contacts as contacts_module
from . import github, languages, peer_review, prefilter, recipes, resources, satori, screen, state, util
from . import claude as claude_module
from .claude import ClaudeCLI
from .discover import RepoCandidate

#: Classes the adapter has an oracle for; a candidate of another class is reported, not driven.
DRIVEN_CLASSES = frozenset({"path-traversal", "command-injection", "sql-injection", "ssrf", "log-injection", "xss",
                            "uncontrolled-allocation", "deserialization", "hardcoded-cryptographic-value",
                            "code-injection", "url-redirection", "header-injection", "stack-trace-exposure",
                            "cors-misconfiguration", "template-injection", "xxe", "xpath-injection", "jwt-unverified",
                            "redos", "regex-injection", "nosql-injection", "resource-exhaustion",
                            "insecure-cookie", "debug-exposure", "prototype-pollution",
                            # A native program's memory errors, judged by its sanitizers' report.
                            "memory-corruption", "format-string", "integer-overflow"})
#: Entry kinds the adapter drives: an HTTP route, an MCP tool at its endpoint, the program itself
#: for a hard-coded key or default password (no route of their own), and a request a model
#: recovers before the attack, in a language whose routes the adapter does not read itself.
ROUTED_ENTRIES = frozenset({"http", "mcp", "browser"})
UNROUTED_ENTRIES = frozenset({"credential", "default-password", "request", "exposure", "socket"})
SEVERITIES = ("low", "medium", "high", "critical")
PROGRESS_MARKER = "@@SPECTOR_PROGRESS@@"
#: How long a review waits for a model that reports a usage limit, and how often it asks again.
REVIEW_WAIT_S = 6 * 3600.0
REVIEW_POLL_S = 120.0
#: Adapter progress events worth a line in the events file (request activity is not). `waiting`
#: and `waited` bracket a wait for one of the host's slots, which no stage's time limit counts.
SHOWN_PROGRESS = frozenset({"runtime_started", "runtime_finished", "candidate_started", "candidate_finished",
                            "app_ready", "positive_evidence", "fix_started", "fix_finished", "waiting", "waited"})
#: The share of the verify time, counted from the engine's start, in which the engine's reserve
#: (`--reserve-until`) may start a candidate over the budget: in a day of the online pass, the
#: programs that started had 3,928 drivable candidates left over the budget against ~1,700
#: attacked, and most of them verified nothing.
RESERVE_SHARE = 0.5


#: Median seconds of a scan (CodeQL's database and queries) by language in the online pass,
#: before a pass has measured its own: what the scan lane spends on one repository.
SCAN_SECONDS: Dict[str, float] = {
    "Rust": 420.0, "Go": 190.0, "Java": 1800.0, "C#": 1300.0,
    "Python": 55.0, "JavaScript": 50.0, "TypeScript": 65.0, "Ruby": 35.0,
}
#: A typical scan: a language whose scans take this long keeps its repositories' ranking.
REFERENCE_SCAN_SECONDS = 300.0
#: A repository is not cloned while the pool is full and fewer than this share of the
#: repositories like it ranked above the pool's least promising job ...
CLONE_CHANCE_MIN = 0.05
#: ... once that many like it were cloned (of the last `PRIORITY_HISTORY`) ...
PRIORITY_SAMPLES = 30
PRIORITY_HISTORY = 400
#: ... except one in this many, which keeps measuring them.
CLONE_EXPLORE_EVERY = 10


# Days a cached CodeQL log is kept for a later pass over the same revision.
SARIF_CACHE_DAYS = 3

# Programs of a training repository (many labs) built in one verification; three otherwise.
TRAINING_PROGRAMS = 12

@dataclass
class Options:
    scanner: str
    out: Path
    #: The languages searched, comma-separated (`Rust,Go,Python`); a repository is analyzed in
    #: GitHub's language of it when the pass searches that one, else in the first.
    language: str = "Rust"
    since: str = "24h"
    until: Optional[str] = None
    #: Targeted searches walked before the general sweep (a word looked for in the name,
    #: description, readme and topics); `None` takes each language's own (`languages.TERMS`).
    terms: Optional[Tuple[str, ...]] = None
    sweep: bool = True
    #: License keywords searched one by one; empty asks for every repository and drops the
    #: unlicensed ones after downloading them.
    licenses: Tuple[str, ...] = ("mit", "apache-2.0", "gpl-3.0", "agpl-3.0", "bsd-3-clause", "mpl-2.0", "unlicense")
    once: bool = False
    min_stars: int = 0
    max_size_kb: int = 100 * 1024
    limit: int = 0
    repos_file: Optional[str] = None
    #: Repositories named with `--repo`.
    repos: Tuple[str, ...] = ()
    #: The operator's statement that the run tests CodeQL's own queries (`--codeql-query-test`).
    codeql_query_test: bool = False
    min_severity: str = "medium"
    static_slots: int = 2
    verify_slots: int = 2
    static_threads: int = 4
    static_ram_mb: int = 6000
    build_jobs: int = 4
    build_memory: str = "8g"
    cpu_shares: Optional[int] = 512
    #: The host's link is slow or shared with other downloads.
    slow_link: bool = False
    clone_workers: int = 2
    pool: int = 150
    clone_timeout: int = 300
    static_timeout: int = 1800
    verify_timeout: int = 2700
    build_timeout: int = 1500
    start_timeout: int = 120
    probe_budget: int = 180
    max_candidates: int = 6
    fix: bool = True
    fix_attempts: int = 3
    fix_timeout: int = 1800
    #: A program that verified none of the candidates the budget allowed is attacked with more of
    #: them, over the budget and without a model, during the first part of the verify time
    #: (`RESERVE_SHARE`); `--no-reserve`: not.
    reserve: bool = True
    #: The book of fix recipes the engine learns (shared by the passes on a host); by
    #: default `learned-recipes.json` in the state directory.
    recipe_book: Optional[str] = None
    fix_model: str = "claude-sonnet-5-5"
    peer_review: bool = True
    review_model: str = "claude-opus-5-5"
    review_effort: str = "medium"
    review_timeout: int = 600
    satori_sync: bool = False
    satori_profile: Optional[str] = None
    satori_cli: str = "satori-v2"
    analyze_uncontactable: bool = False
    analyze_reported: bool = False
    verify_intentionally_vulnerable: bool = False
    #: A model plans each program's build before a learned plan or a convention (`--plan-by-model`).
    plan_by_model: bool = False
    packs: Optional[str] = None
    min_free_gb: float = 40.0
    run_minutes: Optional[float] = None
    drain_minutes: float = 15.0
    skip_preflight: bool = False

    @property
    def languages(self) -> Tuple[str, ...]:
        return languages.parse(self.language)

    def terms_for(self, language: str) -> Tuple[str, ...]:
        return self.terms if self.terms is not None else languages.TERMS.get(language, ())

    def summary(self) -> Dict[str, Any]:
        return {
            "since": self.since, "language": self.language,
            "terms": sorted({term for language in self.languages for term in self.terms_for(language)}), "sweep": self.sweep,
            "licenses": list(self.licenses), "max_slots": 8,
            "slots": {"static": self.static_slots, "verify": self.verify_slots},
            "peer_review": self.peer_review, "satori_sync": self.satori_sync, "satori_profile": self.satori_profile,
            "fix": self.fix, "models": {"fix": self.fix_model, "review": self.review_model},
            "run_minutes": self.run_minutes, "min_severity": self.min_severity, "packs": bool(self.packs), "reserve": self.reserve,
            "named": len(self.repos) or (bool(self.repos_file) or None), "codeql_query_test": self.codeql_query_test or None,
        }


@dataclass
class Job:
    candidate: RepoCandidate
    slug: str = ""
    #: GitHub's name of the language the repository is analyzed in.
    language: str = "Rust"
    label: str = ""
    started: float = field(default_factory=time.monotonic)
    checkout: Optional[Path] = None
    revision: str = ""
    manifests: Optional[prefilter.Manifests] = None
    screened: Optional[screen.Screen] = None
    contacts: Optional[Any] = None
    priority: float = 0.0
    #: How promising its drivable findings are, once static analysis found them: the verify
    #: lane takes the most promising first.
    verify_priority: float = 0.0
    candidates_path: Optional[Path] = None
    verified_path: Optional[Path] = None
    drivable: List[str] = field(default_factory=list)
    document: Optional[Dict[str, Any]] = None
    verified: List[Dict[str, Any]] = field(default_factory=list)
    publishable: List[Dict[str, Any]] = field(default_factory=list)
    synced: int = 0

    @property
    def name(self) -> str:
        return self.candidate.full_name


def severity_at_least(severity: Any, minimum: str) -> bool:
    try:
        return SEVERITIES.index(str(severity).lower()) >= SEVERITIES.index(minimum)
    except ValueError:
        return False


def is_drivable(candidate: Mapping[str, Any], minimum: str) -> Optional[str]:
    """`None` when the adapter can drive the candidate; otherwise why not, as a short tag
    the hourly report counts."""
    family = str(candidate.get("class") or "unknown")
    if not severity_at_least(candidate.get("severity"), minimum):
        return "below-severity:%s" % family
    if family not in DRIVEN_CLASSES:
        return "no-oracle:%s" % family
    if candidate.get("undrivable"):
        # The adapter's own reason (an input that can only be a number, a sink in a
        # dependency, a source that is not a handler parameter).
        return "undrivable:%s:%s" % (family, reason_tag(candidate["undrivable"]))
    entry = candidate.get("entry")
    if isinstance(entry, Mapping) and entry.get("kind") in UNROUTED_ENTRIES:
        return None
    if not isinstance(entry, Mapping) or entry.get("kind") not in ROUTED_ENTRIES or not entry.get("route"):
        source = candidate.get("source") if isinstance(candidate.get("source"), Mapping) else {}
        return "no-entry-point:%s:%s" % (family, source.get("kind") or "unknown")
    return None


def reason_tag(text: Any) -> str:
    """A skip reason without the parts that differ per repository, so equal causes count
    together: the first sentence, with paths, numbers and quoted names blanked."""
    line = str(text or "").strip().splitlines()[0] if str(text or "").strip() else "no reason given"
    line = re.split(r"(?<=[a-z)])[:.] ", line, maxsplit=1)[0]
    line = re.sub(r"`[^`]{0,200}`", "`…`", line)
    line = re.sub(r"\b\d+(?:\.\d+)?\b", "N", line)
    return util.clip(line, 140)


def build_error(reason: Any) -> Optional[str]:
    """The compiler's first complaint in a "does not compile" reason, without the names that
    differ per project, so the same cause counts together across repositories."""
    text = str(reason or "")
    if "does not compile" not in text and "could not be downloaded" not in text:
        return None
    for line in text.splitlines()[1:]:
        line = line.strip()
        if line.startswith(("error", "the build was killed", "cargo ended")):
            line = re.sub(r"`[^`]{0,200}`", "`…`", line)
            line = re.sub(r"\bv?\d+(?:\.\d+)+\b", "N", line)
            return util.clip(line, 150)
    return "no compiler error in the output"


def build_state(findings: Sequence[Mapping[str, Any]]) -> str:
    """What happened to the build, read from the reasons the adapter gave: `ok`,
    `failed` (does not compile), `fetch` (dependencies), `timeout`, `start` (never
    listened) or `infrastructure`."""
    states = Counter()
    for finding in findings:
        exploitation = finding.get("exploitation") if isinstance(finding.get("exploitation"), Mapping) else {}
        if exploitation.get("outcome") != "skipped":
            if exploitation.get("outcome") in ("verified", "not-reproduced"):
                states["ok"] += 1
            continue
        reason = str(exploitation.get("reason") or "").lower()
        if "does not compile" in reason:
            states["failed"] += 1
        elif "could not be downloaded" in reason:
            states["fetch"] += 1
        elif "did not finish within" in reason:
            states["timeout"] += 1
        elif "before it listened" in reason or "did not listen" in reason or "did not answer http" in reason:
            states["start"] += 1
        elif "sandbox" in reason and "could not" in reason:
            states["infrastructure"] += 1
    for name in ("ok", "start", "failed", "fetch", "timeout", "infrastructure"):
        if states[name]:
            return name
    return "none"


class Pipeline:
    def __init__(self, options: Options, store: state.StateDir, client: Optional[github.GitHubClient], *,
                 stop: Callable[[], bool], hard_stop: Callable[[], bool], build: str = "",
                 satori_client: Optional[satori.SatoriClient] = None,
                 reported: Optional[satori.ReportedRepositories] = None,
                 claude: Optional[ClaudeCLI] = None, request_stop: Optional[Callable[[str], None]] = None) -> None:
        self.options = options
        self.store = store
        self.client = client
        self.stop = stop
        self.hard_stop = hard_stop
        self.build = build
        self.satori_client = satori_client
        self.reported = reported
        self.claude = claude or ClaudeCLI()
        self.request_stop = request_stop or (lambda reason: None)
        #: language -> the durations of its latest scans, for the cost of a scan in the ranking
        self._scan_seconds: Dict[str, Any] = {}
        self._scan_seconds_lock = threading.Lock()
        #: likeness (or language) -> the priorities its cloned repositories ranked at
        self._priorities: Dict[Tuple[Any, ...], Any] = {}
        self._unlikely = 0
        #: The priority a job needs to enter the scan lane's pool (None while it has room); the
        #: controller sets it to its pool's.
        self.pool_floor: Callable[[], Optional[float]] = lambda: None
        self.sync_state = satori.SyncState(store.path(state.SYNC_NAME))
        self.label_prefix = "rso-%s-" % hashlib.sha256(str(store.root).encode("utf-8")).hexdigest()[:8]
        self.secrets: List[str] = list(client.secrets) if client is not None else []
        #: Repositories the operator named (`--repo`, `--repos`), case-folded.
        self.named: set = set()
        self._callback_token: Optional[str] = None
        #: The host's download proxy, which the clones go through (the engine's containers do too).
        self.download_proxy = resources.DownloadProxy(options.scanner, warn=lambda message: self.log("warning", message))

    # -- helpers ----------------------------------------------------------------------
    def emit(self, kind: str, **fields: Any) -> None:
        self.store.emit(kind, **fields)

    def log(self, level: str, message: str) -> None:
        self.emit("log", level=level, message=util.redact(util.clip(message, 600), self.secrets))

    def new_job(self, candidate: RepoCandidate) -> Job:
        slug = state.repo_dirname(candidate.full_name)
        digest = hashlib.sha256(("%s %s" % (self.store.run_id, candidate.full_name)).encode("utf-8")).hexdigest()[:12]
        return Job(candidate=candidate, slug=slug, label=self.label_prefix + digest,
                   language=languages.of(candidate.language, self.options.languages))

    def callback_token(self) -> str:
        """The Satori account token for registering callbacks, read once from the CLI's
        profile when the pass publishes to Satori; `""` otherwise. Never logged: it joins the
        secrets every log line is redacted of."""
        if self._callback_token is None:
            self._callback_token = ""
            if self.options.satori_sync and self.satori_client is not None:
                try:
                    self._callback_token = self.satori_client.token() or ""
                except Exception:  # noqa: BLE001 - no callback service, the marker keeps its private name
                    self._callback_token = ""
                if self._callback_token:
                    self.secrets.append(self._callback_token)
        return self._callback_token

    @staticmethod
    def likeness(job: Job) -> Tuple[str, bool, int]:
        """What a repository's metadata says before it is cloned: its language, whether a
        framework search found it, and its stars (0, 1-9, 10+)."""
        stars = job.candidate.stars or 0
        return (job.language, bool(job.candidate.web_hint), 0 if stars == 0 else 1 if stars < 10 else 2)

    def note_priority(self, job: Job) -> None:
        """The priority a cloned repository ranked at, for the repositories like it."""
        group = self.likeness(job)
        with self._scan_seconds_lock:
            for key in (group, (group[0],)):
                self._priorities.setdefault(key, collections.deque(maxlen=PRIORITY_HISTORY)).append(job.priority)

    def entry_chance(self, job: Job, floor: float) -> Optional[float]:
        """The share of repositories like `job` that ranked above `floor`, once enough of them
        were cloned (its language's when its own group has too few); None until then."""
        group = self.likeness(job)
        with self._scan_seconds_lock:
            for key in (group, (group[0],)):
                seen = list(self._priorities.get(key, ()))
                if len(seen) >= PRIORITY_SAMPLES:
                    return sum(1 for priority in seen if priority > floor) / len(seen)
        return None

    def _explore(self, job: Job) -> bool:
        """One in `CLONE_EXPLORE_EVERY` repositories unlikely to rank is cloned all the same,
        so what repositories like it are worth keeps being measured."""
        with self._scan_seconds_lock:
            self._unlikely += 1
            return self._unlikely % CLONE_EXPLORE_EVERY == 0

    def scan_cost_factor(self, language: str) -> float:
        """How many scans of `language` fit in the time of a typical one, damped (the square
        root, between 0.5 and 2): the scan lane is the pass's bottleneck, and one C# or Java
        scan costs what ten Python or Ruby ones do. Learned from this pass's scans, from
        measured medians until it has its own."""
        with self._scan_seconds_lock:
            seen = list(self._scan_seconds.get(language, ()))
        expected = statistics.median(seen) if len(seen) >= 3 else SCAN_SECONDS.get(language, REFERENCE_SCAN_SECONDS)
        return max(0.5, min(2.0, math.sqrt(REFERENCE_SCAN_SECONDS / max(expected, 1.0))))

    def note_scan_seconds(self, language: str, seconds: float) -> None:
        with self._scan_seconds_lock:
            self._scan_seconds.setdefault(language, collections.deque(maxlen=50)).append(seconds)

    def class_yields(self) -> Dict[str, float]:
        """How often each class verified in this state's history, refreshed every half hour."""
        now = time.monotonic()
        cached = getattr(self, "_class_yields", None)
        if cached is None or now - cached[0] > 1800:
            try:
                from . import status as status_module
                events = status_module.read_events(self.store.root, "all")
            except Exception:  # noqa: BLE001 - what verifies is advice, never a reason to stop
                events = []
            cached = (now, recipes.class_yields(events))
            self._class_yields = cached
        return cached[1]

    def recipe_book(self) -> Path:
        return Path(self.options.recipe_book) if self.options.recipe_book else self.store.path("learned-recipes.json")

    def _learn_recipe(self, job: Job, fingerprint: str) -> None:
        """The recipe proposed from a fix that was proven and accepted by the review, into the
        learned book when it says something new."""
        proposal_path = self.store.run_dir / "staged-fixes" / job.slug / ("recipe-%s.json" % fingerprint)
        try:
            proposal = json.loads(proposal_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(proposal, dict):
            return
        def judge(candidate: Mapping[str, Any], known: Sequence[Mapping[str, Any]]) -> Tuple[Optional[bool], str, Optional[str]]:
            try:
                reply = self.claude.ask_structured(recipes.novelty_prompt(candidate, known), recipes.NOVELTY_SCHEMA,
                                                   model=self.options.review_model, timeout_s=300.0)
            except Exception as error:  # noqa: BLE001 - an unavailable model learns nothing
                return None, str(error)[:200], None
            value = reply.value if isinstance(reply.value, dict) else {}
            if not isinstance(value.get("new"), bool):
                return None, "the model gave no decision", None
            same = value.get("same_as") if isinstance(value.get("same_as"), str) else None
            return value["new"], str(value.get("reason") or "")[:300], same

        try:
            kept, why = recipes.learn(self.recipe_book(), proposal,
                                      {"repository": job.name, "fingerprint": fingerprint, "run": self.store.run_id},
                                      judge=judge)
        except OSError as error:
            self.log("warning", "the learned recipe book could not be updated: %s" % error)
            return
        kind = {"recipe": "recipe_learned", "example": "recipe_example_learned"}.get(str(kept), "recipe_not_learned")
        self.emit(kind, repository=job.name, fingerprint=fingerprint,
                  recipe=proposal.get("id"), **{"class": proposal.get("class")}, reason=why)

    def _learn_build(self, job: Job, build: Any) -> None:
        """The plan the verify report says the repository's program listened with, into the
        build book; a report without one (nothing started, or no plan was needed) changes nothing."""
        if not isinstance(build, dict):
            return
        try:
            findings = (job.document or {}).get("findings") if isinstance(job.document, dict) else None
            verified = sum(1 for item in findings or [] if isinstance(item, dict) and isinstance(item.get("exploitation"), dict)
                           and item["exploitation"].get("outcome") == "verified")
            change = recipes.record_build(recipes.build_book_path(self.recipe_book()), build, job.name, verified)
        except OSError as error:
            self.log("warning", "the learned build book could not be updated: %s" % error)
            return
        if change in ("learned", "replaced"):
            plan = build.get("plan") if isinstance(build.get("plan"), dict) else {}
            self.emit("build_learned", repository=job.name, **{"class": build.get("language")}, recipe=plan.get("stack"),
                      reason="%s: the %s plan started the program" % (change, build.get("source")))

    def _learn_starts(self, job: Job, starts: Any) -> None:
        """The remedies the verify report says the repository's programs listened with, into the
        build book beside their plans; a program that needed none (or did not start) changes nothing."""
        for started in starts if isinstance(starts, list) else []:
            if not isinstance(started, dict):
                continue
            try:
                change = recipes.record_start(recipes.build_book_path(self.recipe_book()), started, job.name)
            except OSError as error:
                self.log("warning", "the learned build book could not be updated: %s" % error)
                return
            if change in ("learned", "replaced", "dropped"):
                remedies = started.get("remedies") if isinstance(started.get("remedies"), dict) else {}
                self.emit("start_learned", repository=job.name, **{"class": started.get("language")}, recipe=started.get("program"),
                          reason="%s: the program listened with %s" % (change, ", ".join(sorted(remedies)) or "no remedy"))

    def _learn_requests(self, job: Job, document: Mapping[str, Any]) -> None:
        """The request shapes that verified the report's findings (only those it says verified),
        the lines that declared the routes a model found, and the sign-in flows that opened its
        sessions, into the request book."""
        verified = [str(item.get("fingerprint")) for item in document.get("findings") or []
                    if isinstance(item, dict) and isinstance(item.get("exploitation"), dict)
                    and item["exploitation"].get("outcome") == "verified"]
        book = recipes.request_book_path(self.recipe_book())
        try:
            shapes = recipes.record_requests(book, document.get("request_shapes") or [], job.name, verified)
            flows = recipes.record_signins(book, document.get("signin_flows") or [], job.name)
        except OSError as error:
            self.log("warning", "the learned request book could not be updated: %s" % error)
            return
        for change, item in shapes:
            shape = item.get("shape") if isinstance(item.get("shape"), dict) else {}
            if change == "route":
                declared = item.get("declared") if isinstance(item.get("declared"), dict) else {}
                self.emit("route_learned", repository=job.name, **{"class": item.get("language")}, recipe=declared.get("pattern"),
                          reason="the line that declared %s, which the convention missed" % shape.get("route"))
            elif change == "learned":
                self.emit("request_learned", repository=job.name, **{"class": item.get("class")},
                          recipe="%s %s" % (shape.get("method") or "ANY", shape.get("route") or "?"),
                          reason="verified through %s, for %s" % (item.get("via"), item.get("file")))
        for change, flow in flows:
            if change == "learned":
                login = flow.get("login") if isinstance(flow.get("login"), dict) else {}
                self.emit("signin_learned", repository=job.name, **{"class": flow.get("framework")}, recipe=flow.get("operator"),
                          reason="a session of the %s account%s" % (flow.get("account"), ", %s %s" % (login.get("method"), login.get("path")) if login else ""))

    def scanner_env(self, job: Job, extra: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
        env = util.child_env({
            "SPECTOR_RUN_LABEL": job.label,
            "SPECTOR_BUILD_JOBS": str(self.options.build_jobs),
            "SPECTOR_BUILD_MEMORY": self.options.build_memory,
            "NO_COLOR": "1",
            # Every request and what it showed (status, effect, sink): the log says why an
            # attack did not reach its sink, which is where most findings stop.
            "SPECTOR_DEBUG": "1",
        })
        if self.options.cpu_shares:
            env["SPECTOR_CPU_SHARES"] = str(self.options.cpu_shares)
        if self.options.slow_link:
            env["SPECTOR_SLOW_LINK"] = "1"
        # The recipes learned from earlier proven and reviewed fixes, shown after the built-in ones.
        env["SPECTOR_FIX_RECIPE_BOOK"] = str(self.recipe_book())
        # How often each class verified so far: the verifier tries the likelier ones first.
        yields = self.class_yields()
        if yields:
            env["SPECTOR_CLASS_YIELD"] = json.dumps(yields, sort_keys=True)
        # What verified findings of the same structure in other repositories teaches the verifier.
        env["SPECTOR_EXPLOIT_RECIPE_BOOK"] = str(recipes.exploit_book_path(self.recipe_book()))
        # The plans that built and started programs: a repository's own is tried first, and the
        # build agent is shown those of the same stack; and the remedies its program listened with.
        env["SPECTOR_BUILD_BOOK"] = str(recipes.build_book_path(self.recipe_book()))
        # The request shapes that verified findings of a repository's handlers, and the sign-in
        # flows that opened its sessions (and its framework's): tried before a model, and first.
        env["SPECTOR_REQUEST_BOOK"] = str(recipes.request_book_path(self.recipe_book()))
        # Satori's callback service names the SSRF marker (`src/callback.rs`): the adapter
        # registers callbacks as the account the findings are published with.
        token = self.callback_token()
        if token:
            env["SATORI_TOKEN"] = token
        # The fix stage of the adapter runs the model CLI itself, under the operator's login.
        for name in ("CLAUDE_CODE_OAUTH_TOKEN", "LLM_API_KEY", "LLM_BASE_URL", "RUSTSPECTOR_CODEQL"):
            if os.environ.get(name):
                env[name] = os.environ[name]
        if extra:
            env.update(extra)
        return env

    def _write_log(self, job: Job, stage: str, argv: Sequence[str], finished: util.Finished) -> None:
        text = "$ %s\n[exit %s, %.0f s%s]\n\n%s\n" % (
            " ".join(argv), finished.code, finished.seconds, ", time limit" if finished.timed_out else "",
            util.redact(util.tail(finished.stderr, 4000 if stage == "verify" else 400), self.secrets))
        util.write_text(self.store.run_path("logs", "%s.%s.log" % (job.slug, stage)), text)

    def release(self, job: Job) -> None:
        """Let go of everything a job holds on this host."""
        if job.checkout is not None:
            shutil.rmtree(str(job.checkout), ignore_errors=True)
            job.checkout = None
        resources.docker_cleanup(job.label)

    def finish(self, job: Job, outcome: str, **fields: Any) -> None:
        verified = len(job.verified)
        self.emit("repo_finished", repository=job.name, outcome=outcome, seconds=round(time.monotonic() - job.started, 1),
                  verified=verified, synced=job.synced, **fields)
        self.store.record(job.name, outcome, revision=job.revision or None, pushed_at=job.candidate.pushed_at,
                          verified=verified or None, synced=job.synced or None)
        self.release(job)

    def skip(self, job: Job, stage: str, reason: str, *, settle: bool = True, detail: Optional[str] = None) -> None:
        self.emit("repo_skipped", repository=job.name, stage=stage, reason=reason,
                  detail=util.clip(util.redact(detail or "", self.secrets), 300) or None)
        if settle:
            self.store.record(job.name, reason, revision=job.revision or None, pushed_at=job.candidate.pushed_at)
        self.release(job)

    # -- precheck: no clone yet -------------------------------------------------------
    def precheck(self, job: Job) -> bool:
        """False when the repository is settled without being cloned."""
        candidate = job.candidate
        # A repository the operator named is analyzed now, whatever an earlier pass decided.
        if job.name.casefold() not in self.named and self.store.completed(candidate.full_name, candidate.pushed_at):
            self.emit("repo_skipped", repository=job.name, stage="discovery", reason="settled")
            return False
        if self.reported is not None and not self.options.analyze_reported and self.reported.contains(job.name):
            self.skip(job, "discovery", "already-reported")
            return False
        # A repository the pool let go for better ones is not cloned again to be let go again:
        # only when it would now enter (the pool has room, or it outranks the least promising).
        deferred = self.store.deferred_priority(candidate.full_name, candidate.pushed_at)
        floor = self.pool_floor()
        if deferred is not None and floor is not None and deferred <= floor and job.name.casefold() not in self.named:
            self.emit("repo_skipped", repository=job.name, stage="discovery", reason="ranked-below-pool",
                      detail="%.2f <= %.2f" % (deferred, floor))
            return False
        # Ranked before it is cloned: what repositories like it (same language, found by a
        # framework search or not, as many stars) ranked once cloned says how likely it is to
        # enter a full pool; one that would most likely be let go is not downloaded for that.
        if floor is not None and job.name.casefold() not in self.named:
            chance = self.entry_chance(job, floor)
            if chance is not None and chance < CLONE_CHANCE_MIN and not self._explore(job):
                self.emit("repo_skipped", repository=job.name, stage="discovery", reason="unlikely-to-rank",
                          detail="%.0f%% of repositories like it beat %.2f" % (chance * 100, floor))
                return False
        if self.client is None or job.language != "Rust":
            # Cargo files say nothing of another language.
            return True
        try:
            job.manifests = prefilter.probe_remote(self.client, candidate)
        except github.RateLimited as limited:
            self.log("warning", "GitHub's budget is spent (%.0f s); %s is left for a later pass" % (limited.wait, job.name))
            self.emit("repo_skipped", repository=job.name, stage="precheck", reason="rate-limited")
            return False
        reason = prefilter.skip_reason(job.manifests, job.language)
        if reason:
            self.skip(job, "precheck", reason, detail=",".join(job.manifests.frameworks) or None)
            return False
        return True

    # -- clone, look, rank ------------------------------------------------------------
    def prepare(self, job: Job) -> bool:
        """Clone and decide whether the scan lane should see it. False when it is settled."""
        options = self.options
        started = time.monotonic()
        self.emit("stage_started", repository=job.name, stage="clone")
        destination = self.store.run_path("checkouts", job.slug)
        shutil.rmtree(str(destination), ignore_errors=True)
        token = self.secrets[0] if self.secrets else None
        try:
            # A clone downloads: it takes the host's download slot, which the engine's dependency
            # downloads take too, and its time limit starts once it has it.
            told: List[str] = []

            def waiting(busy: str) -> None:
                told.append(busy)
                self.emit("progress", repository=job.name, event="waiting", evidence=busy)

            slot = resources.acquire_slots("downloads", stop=self.hard_stop, on_wait=waiting)
            if slot is None:
                raise github.CloneError("failed", "stopped while waiting for a download slot")
            if told:
                self.emit("progress", repository=job.name, event="waited", evidence="downloads", seconds=round(slot.waited, 1))
            with slot:
                # Within the host's bandwidth budget, through its download proxy (directly when
                # there is none).
                cloned = github.clone(job.name, destination, token=token, timeout=float(options.clone_timeout), stop=self.hard_stop,
                                      proxy=self.download_proxy.url())
        except github.CloneError as error:
            self.emit("stage_finished", repository=job.name, stage="clone", ok=False, seconds=round(time.monotonic() - started, 1),
                      error=error.kind)
            # A repository that vanished is settled; anything else was this host or the network.
            self.skip(job, "clone", "not-found" if error.kind == "not-found" else "clone-failed",
                      settle=True, detail=str(error))
            return False
        job.checkout, job.revision = destination, cloned.revision
        self.emit("stage_finished", repository=job.name, stage="clone", ok=True, seconds=round(cloned.seconds, 1),
                  size_kb=cloned.size_kb)
        if cloned.size_kb > options.max_size_kb:
            self.skip(job, "clone", "oversized", detail="%d KiB" % cloned.size_kb)
            return False
        job.manifests = prefilter.probe_checkout(destination)
        detected = self._checkout_language(job, destination)
        if detected != job.language:
            self.log("info", "%s: analyzed in %s, the language of its program (GitHub reports %s)"
                     % (job.name, detected, job.candidate.language or "none"))
            job.language = detected
        reason = prefilter.skip_reason(job.manifests, job.language)
        if reason:
            self.skip(job, "clone", reason, detail=",".join(job.manifests.frameworks) or None)
            return False
        if not options.verify_intentionally_vulnerable:
            deliberate = screen.intentionally_vulnerable(destination, job.name, job.candidate.description or "")
            if deliberate:
                self.skip(job, "clone", "intentionally-vulnerable", detail=deliberate)
                return False
        job.screened = screen.screen(destination, languages.engine(job.language))
        reason = screen.skip_reason(job.screened)
        if reason == "library" and job.name.casefold() in self.named:
            # A repository named on purpose that starts no program of its own (a module or plugin
            # of a platform that hosts it: OpenMRS's modules, a Plone add-on) is analyzed all the
            # same: its findings are reported, and a plan may start the platform with it.
            self.log("info", "%s starts no program of its own; analyzed because it was named" % job.name)
            reason = None
        if reason:
            self.skip(job, "clone", reason)
            return False
        if not options.analyze_uncontactable:
            try:
                job.contacts = contacts_module.repository_contacts(job.name, destination, self.client, first_channel=True)
            except github.RateLimited:
                job.contacts = contacts_module.repository_contacts(job.name, destination, None, first_channel=True)
            reason = contacts_module.contact_skip_reason(job.contacts)
            if reason:
                self.skip(job, "contact", reason, detail="; ".join(job.contacts.errors) or None)
                return False
        stars = job.candidate.stars or 0
        # Repositories with classes that verify more often in this pass's history come first.
        learned = recipes.family_yield(sorted(job.screened.families), self.class_yields()) * 200
        job.priority = (job.screened.score * 10 + (job.candidate.web_hint or 0) * 2 + min(stars, 50) / 50.0 + learned) \
            * self.scan_cost_factor(job.language)
        self.note_priority(job)
        self.emit("repo_queued", repository=job.name, language=job.language, frameworks=list(job.manifests.supported), stars=stars,
                  size_kb=cloned.size_kb, pushed_at=job.candidate.pushed_at, license=job.candidate.license,
                  score=job.screened.score, families=sorted(job.screened.families), direct=list(job.screened.direct),
                  databases=list(job.manifests.databases))
        return True

    def _checkout_language(self, job: Job, destination: Path) -> str:
        """The language the checkout's program is in: of the searched languages whose manifests
        the tree holds, and GitHub's, the first the screen finds a program in, those with more
        source in the tree first (SENAITE is "JavaScript" on GitHub for its bundled scripts, its
        Plone add-on is Python), GitHub's unless another has more than twice its source (pygoat is "HTML" on GitHub, AspGoat
        "JavaScript"); GitHub's, or the pass's first, when none does."""
        searched = tuple(self.options.languages)
        reported = languages.canonical(job.candidate.language)
        order = [job.language] if reported in searched else []
        order += [language for language in languages.checkout_languages(destination, searched) if language not in order]
        written = languages.source_bytes(destination, searched)
        # GitHub's yields only to a language with more than twice its source; the sort is stable.
        github = job.language if reported in searched else None
        order.sort(key=lambda language: -written.get(language, 0) * (2 if language == github else 1))
        for language in order:
            if prefilter.skip_reason(job.manifests, language):
                continue
            if screen.skip_reason(screen.screen(destination, languages.engine(language))) is None:
                return language
        return job.language

    # -- static -----------------------------------------------------------------------
    def sarif_cache(self, job: Job) -> Optional[Path]:
        """Where CodeQL's log of a repository is kept for the next pass: one file per repository
        revision, version of the query packs (the directory the `packs` link points to) and
        revision of the adapter. A
        named repository is analyzed again on every revision of the adapter; a discovered one
        that a pass analyzed and did not verify before it ended is taken up again by the next
        (344 of 471 analyzed with drivable findings in one 8-hour pass), which then does not
        run CodeQL on it again. Logs older than `SARIF_CACHE_DAYS` are removed by `prune_sarif_cache`."""
        if not job.revision or not self.options.packs:
            return None
        packs = os.path.basename(os.path.realpath(self.options.packs))
        if not packs:
            return None
        # The adapter's revision too: its embedded model rows (a framework's sources), its C and C++
        # toolchain and native build change what CodeQL reports for the same checkout and packs.
        key = hashlib.sha256(("%s\0%s\0%s\0%s" % (job.name.casefold(), job.revision, packs, self.build)).encode("utf-8")).hexdigest()[:20]
        directory = self.store.path("sarif-cache")
        directory.mkdir(parents=True, exist_ok=True)
        return directory / ("%s-%s.sarif" % (job.slug, key))

    def prune_sarif_cache(self) -> int:
        """Removes the cached CodeQL logs older than `SARIF_CACHE_DAYS` (only this state's own
        cache directory). How many."""
        directory = self.store.path("sarif-cache")
        cutoff = time.time() - SARIF_CACHE_DAYS * 86400
        removed = 0
        for entry in directory.glob("*.sarif*") if directory.is_dir() else []:
            try:
                if entry.stat().st_mtime < cutoff:
                    entry.unlink()
                    removed += 1
            except OSError:
                continue
        return removed

    def verify_promise(self, job: Job, candidates: Sequence[Mapping[str, Any]]) -> float:
        """How likely verifying `job` gives a verified finding: the verification rates of the
        classes of its three most promising drivable findings, summed (this state's history),
        then its rank at discovery as a tie-break."""
        yields = self.class_yields()
        drivable = set(job.drivable)
        rates = sorted((yields.get(str(item.get("class") or ""), recipes.PRIOR_RATE)
                        for item in candidates if str(item.get("fingerprint")) in drivable), reverse=True)
        return round(sum(rates[:3]) * 100 + min(job.priority, 1000) / 1000.0, 4)

    def static(self, job: Job) -> Optional[str]:
        options = self.options
        assert job.checkout is not None
        started = time.monotonic()
        self.emit("stage_started", repository=job.name, stage="static", lane="static")
        job.candidates_path = self.store.run_path("reports", "%s.candidates.json" % job.slug)
        report = self.store.run_path("reports", "%s.static.json" % job.slug)
        argv = [options.scanner, "scan", str(job.checkout), "--language", languages.engine(job.language), "--scan-runtime", "docker", "--allow-incomplete",
                "--out", str(job.candidates_path), "--format", "json", "--output", str(report),
                "--min-severity", options.min_severity, "--threads", str(options.static_threads),
                "--ram", str(options.static_ram_mb), "--scan-timeout", str(options.static_timeout)]
        if options.packs:
            argv += ["--packs", options.packs]
        if options.codeql_query_test:
            # The operator's statement of what this run is; the adapter records it.
            argv.append("--codeql-query-test")
        # A named repository is analyzed again on every new revision of the adapter, mostly for
        # what changed in verification: CodeQL's log is reused while the repository's revision
        # and the query packs are the ones it was produced from.
        cached = self.sarif_cache(job)
        reused = cached is not None and cached.is_file()
        if reused:
            argv += ["--sarif", str(cached)]
        elif cached is not None:
            argv += ["--keep-sarif", str(cached) + ".partial"]
        # The scan's waits for the host's slots (its progress events) do not count against its time.
        waits = resources.SlotWaits()
        finished = util.run(argv, timeout=options.static_timeout + 300, env=self.scanner_env(job, {"SPECTOR_PROGRESS": "1"}),
                            stop=self.hard_stop, on_stderr_line=self._progress_lines(job, waits), paused=waits.seconds)
        if cached is not None and not reused:
            partial = Path(str(cached) + ".partial")
            # An analysis of a native build that did not complete is not kept: a later toolchain
            # may build what this one could not.
            written = util.read_json(job.candidates_path) if finished.ok else None
            incomplete_build = isinstance(written, dict) and any(
                isinstance(note, str) and note.startswith("the native build did not complete") for note in written.get("notes") or [])
            if finished.ok and partial.is_file() and not incomplete_build:
                os.replace(str(partial), str(cached))
            elif partial.exists():
                partial.unlink()
        self._write_log(job, "static", argv, finished)
        resources.docker_cleanup(job.label)
        seconds = round(time.monotonic() - started, 1)
        document = util.read_json(job.candidates_path) if finished.ok else None
        if not isinstance(document, dict) or not isinstance(document.get("candidates"), list):
            if finished.stopped:
                outcome = "interrupted"
            elif finished.timed_out or "time limit" in finished.stderr:
                outcome = "timeout"
            elif finished.code == 2 and "license" in finished.stderr.lower():
                outcome = "unlicensed"
            else:
                outcome = "static-failed"
            self.emit("stage_finished", repository=job.name, stage="static", ok=False, seconds=seconds,
                      error=outcome, detail=util.clip(util.redact(reason_tag(util.tail(finished.stderr, 60).replace(
                          "rustspector: ", "")), self.secrets), 200))
            return outcome
        candidates = [item for item in document["candidates"] if isinstance(item, dict)]
        by_class = Counter(str(item.get("class") or "unknown") for item in candidates)
        by_severity = Counter(str(item.get("severity") or "unknown") for item in candidates)
        undrivable: Counter = Counter()
        job.drivable = []
        for item in candidates:
            why = is_drivable(item, options.min_severity)
            if why is None:
                job.drivable.append(str(item.get("fingerprint")))
            else:
                undrivable[why] += 1
        # What the analysis lacked (dependencies that did not download, files that were not
        # extracted): a scan that found nothing for that reason is not a clean repository.
        lacking = [util.clip(str(note), 260) for note in document.get("notes") or []
                   if isinstance(note, str) and not note.startswith("license:")]
        self.note_scan_seconds(job.language, seconds)
        self.emit("stage_finished", repository=job.name, stage="static", ok=True, seconds=seconds,
                  reused_analysis=reused or None,
                  candidates=len(candidates), drivable=len(job.drivable), by_class=dict(by_class),
                  by_severity=dict(by_severity), undrivable=dict(undrivable), complete=bool(document.get("complete")),
                  dependencies_missing=any(note.startswith("the dependencies") for note in lacking) or None,
                  lacking=lacking[:3] or None)
        if not candidates:
            return "no-candidates"
        if not job.drivable:
            return "no-drivable-candidates"
        job.verify_priority = self.verify_promise(job, candidates)
        return None

    def _progress_lines(self, job: Job, waits: resources.SlotWaits) -> Callable[[str], None]:
        """What reads the adapter's progress events on its standard error: those worth a line go
        to the events file, and its waits for the host's slots to `waits`."""
        def on_line(line: str) -> None:
            if not line.startswith(PROGRESS_MARKER):
                return
            try:
                event = json.loads(line[len(PROGRESS_MARKER):])
            except ValueError:
                return
            if not isinstance(event, dict):
                return
            waits.on_event(event.get("event"))
            if event.get("event") in SHOWN_PROGRESS:
                if event.get("event") == "positive_evidence" and event.get("evidence") == "route_reachable":
                    return
                self.emit("progress", repository=job.name, event=event.get("event"),
                          fingerprint=event.get("fingerprint"), evidence=event.get("evidence"))
        return on_line

    # -- verify -----------------------------------------------------------------------
    def _verify_argv(self, job: Job, spector: Path, report: Path, only: Sequence[str]) -> List[str]:
        options = self.options
        argv = [options.scanner, "verify", str(job.checkout), "--language", languages.engine(job.language), "--candidates", str(job.candidates_path),
                "--out", str(spector), "--strict", "--runtime", "docker",
                "--max-candidates", str(options.max_candidates), "--build-timeout", str(options.build_timeout),
                "--start-timeout", str(options.start_timeout), "--format", "json", "--output", str(report),
                "--min-severity", options.min_severity]
        if options.plan_by_model:
            argv.append("--plan-by-model")
        if options.verify_intentionally_vulnerable:
            # A training repository is one app per lab (pygoat's `dockerized_labs/*`): every lab
            # a finding is in is built, not the first three.
            argv += ["--max-programs", str(TRAINING_PROGRAMS)]
        if options.fix:
            argv += ["--fix", "--fix-attempts", str(options.fix_attempts), "--fix-timeout", str(options.fix_timeout),
                     "--fix-model", options.fix_model,
                     "--stage-fixes", str(self.store.run_path("staged-fixes", job.slug, ".keep").parent)]
        if options.reserve:
            # The engine's reserve starts no candidate after this share of the verify time: the
            # rest is left for the fix of one that verifies (the fix budget below counts one for
            # every candidate of the budget, and the reserve runs only when none verified) and for
            # the teardown.
            argv += ["--reserve-until", str(int(options.verify_timeout * RESERVE_SHARE))]
        for fingerprint in only:
            argv += ["--verify-fingerprint", fingerprint]
        return argv

    def _run_verify(self, job: Job, suffix: str, only: Sequence[str], feedback: Optional[str]) -> Tuple[Optional[Dict[str, Any]], util.Finished]:
        options = self.options
        spector = self.store.run_path("reports", "%s.spector%s.json" % (job.slug, suffix))
        report = self.store.run_path("reports", "%s.verified%s.json" % (job.slug, suffix))
        argv = self._verify_argv(job, spector, report, only)
        extra = {"SPECTOR_PROGRESS": "1", "SPECTOR_PROBE_BUDGET_S": str(options.probe_budget)}
        if feedback:
            extra["SPECTOR_FIX_REVIEW_FEEDBACK"] = util.clip(feedback, 4000)
        budget = options.verify_timeout + (options.fix_timeout * max(1, len(only) or options.max_candidates) if options.fix else 0)
        # The verifier's waits for the host's slots do not count against its time.
        waits = resources.SlotWaits()
        finished = util.run(argv, timeout=min(budget, 4 * 3600), env=self.scanner_env(job, extra), stop=self.hard_stop,
                            on_stderr_line=self._progress_lines(job, waits), paused=waits.seconds)
        self._write_log(job, "verify" + suffix, argv, finished)
        resources.docker_cleanup(job.label)
        document = util.read_json(report)
        if not isinstance(document, dict) or not isinstance(document.get("findings"), list):
            return None, finished
        if suffix == "":
            job.verified_path = report
        return document, finished

    def verify(self, job: Job) -> Optional[str]:
        assert job.checkout is not None
        started = time.monotonic()
        self.emit("stage_started", repository=job.name, stage="verify", lane="verify")
        document, finished = self._run_verify(job, "", (), None)
        seconds = round(time.monotonic() - started, 1)
        if document is None:
            outcome = "interrupted" if finished.stopped else "timeout" if finished.timed_out else "infrastructure"
            self.emit("stage_finished", repository=job.name, stage="verify", ok=False, seconds=seconds, error=outcome,
                      detail=util.clip(util.redact(reason_tag(util.tail(finished.stderr, 20).replace("rustspector: ", "")),
                                                   self.secrets), 200))
            return outcome
        job.document = document
        self._learn_build(job, document.get("started_build"))
        self._learn_starts(job, document.get("start_remedies"))
        self._learn_requests(job, document)
        findings = [item for item in document["findings"] if isinstance(item, dict)]
        driven = [item for item in findings if str(item.get("fingerprint")) in set(job.drivable)]
        outcomes: Counter = Counter()
        reasons: Counter = Counter()
        fixes: Counter = Counter()
        build_errors = sorted({error for error in (
            build_error((item.get("exploitation") or {}).get("reason")) for item in driven if isinstance(item.get("exploitation"), dict))
            if error})
        for item in driven:
            exploitation = item.get("exploitation") if isinstance(item.get("exploitation"), dict) else {}
            outcome = str(exploitation.get("outcome") or "skipped")
            outcomes[outcome] += 1
            reason = None
            if outcome == "skipped":
                reason = reason_tag(exploitation.get("reason"))
                reasons[reason] += 1
            elif outcome == "not-reproduced":
                reason = "the requests sent did not reproduce it"
            fix = item.get("fix") if isinstance(item.get("fix"), dict) else None
            if outcome == "verified":
                try:
                    executable = recipes.record_exploit(recipes.exploit_book_path(self.recipe_book()), item, job.name)
                except OSError:
                    executable = None
                if executable:
                    self.emit("exploit_recipe_executable", repository=job.name, **{"class": item.get("class")},
                              recipe=executable, reason="seen verified in %d independent repositories" % recipes.EXECUTABLE_AFTER)
            if outcome == "verified" and fix is not None:
                fixes[str(fix.get("outcome"))] += 1
                shown = [str(recipe) for recipe in fix.get("recipes") or []]
                if shown:
                    try:
                        retired = recipes.record(self.recipe_book(), shown, fix.get("outcome") == "proven")
                    except OSError:
                        retired = []
                    for recipe in retired:
                        self.emit("recipe_retired", repository=job.name, recipe=recipe, **{"class": item.get("class")},
                                  reason="shown %d times without a proven fix" % recipes.RETIRE_AFTER_SHOWN)
            self.emit("finding", repository=job.name, fingerprint=item.get("fingerprint"), **{"class": item.get("class")},
                      severity=item.get("severity"), outcome=outcome, reason=reason, entry=item.get("entry"),
                      fix=(fix or {}).get("outcome") if outcome == "verified" else None,
                      recipes=list((fix or {}).get("recipes") or []) or None if outcome == "verified" else None,
                      oracle=exploitation.get("oracle"), tried=exploitation.get("tried"),
                      enabled_by=list(exploitation.get("enabled_by") or []) or None if outcome == "verified" else None,
                      tried_by=list(exploitation.get("tried_by") or []) or None,
                      spelling=exploitation.get("spelling") if outcome == "verified" else None,
                      auth=item.get("auth") if str(item.get("auth") or "").startswith("extractor:") else None)
        job.verified = [item for item in driven
                        if isinstance(item.get("exploitation"), dict) and item["exploitation"].get("outcome") == "verified"]
        build = build_state(driven)
        self.emit("stage_finished", repository=job.name, stage="verify", ok=True, seconds=seconds,
                  verified=outcomes["verified"], not_reproduced=outcomes["not-reproduced"], skipped=outcomes["skipped"],
                  fixes_proven=fixes["proven"], fixes_unproven=sum(fixes.values()) - fixes["proven"],
                  reasons=dict(reasons), build=build, build_errors=build_errors[:3] or None)
        if job.verified:
            return None
        # The model was at its usage limit during this verification: the plans, request shapes
        # and start hints a language other than Rust relies on were not there, so the repository
        # is not settled but taken up again later.
        if job.language != "Rust" and claude_module.shared_pause() > time.time() - seconds:
            return "model-paused"
        if build == "failed" or build == "fetch" or build == "timeout":
            return "not-buildable"
        if build == "start":
            return "not-startable"
        if build == "infrastructure":
            return "infrastructure"
        return "not-reproduced"

    # -- review -----------------------------------------------------------------------
    def _review_one(self, job: Job, finding: Dict[str, Any], attempt: int) -> "peer_review.PeerReviewRun":
        assert job.checkout is not None
        config = peer_review.PeerReviewConfig(model=self.options.review_model, reasoning_effort=self.options.review_effort,
                                              timeout_s=float(self.options.review_timeout))
        root = self.store.run_path("peer-reviews", job.slug, "%s-%d" % (finding.get("fingerprint"), attempt), ".keep").parent
        shutil.rmtree(str(root), ignore_errors=True)
        bundle = peer_review.prepare_review_bundle(subject=job.checkout, repository=job.name, revision=job.revision,
                                                   finding=finding, config=config, root=root)
        run = peer_review.run_peer_review(bundle, config, self.claude)
        # A usage limit is not a verdict: the proof took a scan and a build to get, so the
        # review waits for the model instead of sending the repository through them again.
        waited = 0.0
        while run.verdict is None and getattr(run, "unavailable", False) and waited < REVIEW_WAIT_S and not self.hard_stop():
            if waited == 0.0:
                self.log("warning", "the review model is unavailable (%s); the review of %s waits" % (run.error, job.name))
            time.sleep(REVIEW_POLL_S)
            waited += REVIEW_POLL_S
            run = peer_review.run_peer_review(bundle, config, self.claude)
        return run

    def review(self, job: Job) -> Optional[str]:
        """Have every verified finding reviewed. Fills `job.publishable`."""
        options = self.options
        started = time.monotonic()
        self.emit("stage_started", repository=job.name, stage="review", lane="review")
        decisions: Counter = Counter()
        errors = 0
        job.publishable = []
        for finding in job.verified:
            if self.hard_stop():
                break
            fingerprint = str(finding.get("fingerprint"))
            # A copy of a codebase the owner already heard about: the same finding is not
            # reviewed or published again for every repository it was copied into.
            copied_from = self.store.owner_finding(job.name, fingerprint)
            if copied_from is not None:
                decisions["same-as-%s" % copied_from] += 1
                self.emit("finding", repository=job.name, fingerprint=fingerprint, **{"class": finding.get("class")},
                          severity=finding.get("severity"), outcome="verified", entry=finding.get("entry"),
                          decision="duplicate", reason="the same finding was published for %s" % copied_from)
                continue
            if not options.peer_review:
                decisions["unreviewed"] += 1
                continue
            run = self._review_one(job, finding, 0)
            if run.verdict is not None and run.verdict.decision == "retry_fix" and options.fix:
                # One replacement: the adapter proposes another fix with the reviewer's
                # objection in hand, and the result is reviewed again.
                objection = "; ".join(list(run.verdict.dissent) + [
                    str(agent.get("conclusion")) for agent in run.verdict.raw.get("agents", []) if isinstance(agent, dict)])
                document, _finished = self._run_verify(job, ".refix-%s" % fingerprint[-8:], [fingerprint], objection)
                again = next((item for item in (document or {}).get("findings", [])
                              if isinstance(item, dict) and item.get("fingerprint") == fingerprint), None)
                proven = (isinstance(again, dict) and isinstance(again.get("fix"), dict)
                          and again["fix"].get("outcome") == "proven"
                          and (again.get("exploitation") or {}).get("outcome") == "verified"
                          and again["fix"].get("diff") != (finding.get("fix") or {}).get("diff"))
                if proven:
                    second = self._review_one(job, again, 1)
                    if second.verdict is not None:
                        finding, run = again, second
            if run.verdict is None:
                errors += 1
                decisions["error"] += 1
                self.log("warning", "peer review of %s %s failed: %s" % (job.name, fingerprint, run.error))
                self.emit("finding", repository=job.name, fingerprint=fingerprint, **{"class": finding.get("class")},
                          severity=finding.get("severity"), outcome="verified", entry=finding.get("entry"),
                          decision="error")
                continue
            verdict = run.verdict
            decision = verdict.decision
            published = peer_review.reviewed_finding(finding, verdict)
            if published is None and decision == "retry_fix":
                # The exploit is confirmed and no fix was accepted: the controller, not the
                # model, publishes it without one. A rejected diff is never published.
                published = dict(finding)
                published["peer_review"] = dict(
                    verdict.raw, decision="publish_unfixed", reviewer_decision="retry_fix",
                    controller_decision="no proposed fix was accepted; the confirmed exploit is published without a fix")
                published["fix"] = {"outcome": "unproven",
                                    "reason": "peer review rejected every proposed fix; the independently confirmed "
                                              "exploit remains reportable"}
                decision = "publish_unfixed"
            decisions[decision] += 1
            if decision == "publish_fixed":
                self._learn_recipe(job, fingerprint)
            if published is not None:
                job.publishable.append(published)
                self.store.claim_owner_finding(job.name, fingerprint)
            self.emit("finding", repository=job.name, fingerprint=fingerprint, **{"class": finding.get("class")},
                      severity=finding.get("severity"), outcome="verified", entry=finding.get("entry"),
                      fix=(published or finding).get("fix", {}).get("outcome") if isinstance((published or finding).get("fix"), dict) else None,
                      decision=decision)
        self.emit("stage_finished", repository=job.name, stage="review", ok=errors == 0,
                  seconds=round(time.monotonic() - started, 1), decisions=dict(decisions))
        if not options.peer_review:
            return "verified"
        if job.publishable:
            return None
        if errors:
            return "review-failed"
        if decisions and all(name.startswith("same-as-") for name in decisions):
            return "duplicate"
        if decisions.get("delete_false_positive") and not decisions.get("hold_inconclusive"):
            return "false-positive"
        return "held"

    # -- sync -------------------------------------------------------------------------
    def sync(self, job: Job) -> str:
        options = self.options
        started = time.monotonic()
        if options.satori_sync and self.satori_client is not None:
            self.emit("stage_started", repository=job.name, stage="sync", lane="review")
        found = job.contacts
        try:
            found = contacts_module.repository_contacts(job.name, job.checkout, self.client)
            if job.contacts is not None:
                found = found.merged_with(job.contacts)
        except Exception as error:  # noqa: BLE001 - the channels found earlier still stand
            self.log("warning", "contact lookup of %s failed: %s" % (job.name, error))
        document = dict(job.document or {})
        tags: List[Tuple[str, str]] = []
        if found is not None:
            emails, socials = found.email_dicts(), found.social_dicts()
            document["security_advisories"] = found.security_advisories
            document["security_policy_url"] = found.security_policy_url
            document["repository_contact_emails"] = emails
            document["repository_contact_socials"] = socials
            tags.append(("security_advisories", found.security_advisories))
            if found.security_policy_url:
                tags.append(("security_policy_url", found.security_policy_url))
            if emails:
                tags.append(("repository_contact_emails", json.dumps(emails, separators=(",", ":"))))
            if socials:
                tags.append(("repository_contact_socials", json.dumps(socials, separators=(",", ":"))))
        # What is published is written down first, exactly as it will be sent: a proof took a
        # scan, a build and a review to get, and a synchronization that fails must not cost
        # them again (`resync` sends what is still on disk).
        prepared = satori.sync_report(document, job.publishable, job.checkout)
        record = {"repository": job.name, "revision": job.revision, "build": self.build or None,
                  "tags": [list(tag) for tag in tags], "findings": prepared.get("findings", []),
                  "document": {key: value for key, value in prepared.items() if key != "findings"}}
        util.write_json(self.store.run_path("reports", "%s.publishable.json" % job.slug), record)
        if not options.satori_sync or self.satori_client is None:
            return "verified"
        result = send(record, self.satori_client, self.sync_state, cancelled=self.hard_stop)
        # Every proven finding is raised: a timeout or a dropped connection is tried again,
        # twice, a minute then three minutes later, before the repository is left for `resync`.
        for pause in SYNC_RETRY_PAUSES_S:
            if result.success or result.account_refused or not transient_sync_error(result.error) or self.hard_stop():
                break
            self.log("warning", "the synchronization of %s failed (%s); trying again in %d s"
                     % (job.name, util.clip(result.error or "", 160), pause))
            time.sleep(pause)
            result = send(record, self.satori_client, self.sync_state, cancelled=self.hard_stop)
        self.emit("stage_finished", repository=job.name, stage="sync", ok=result.success,
                  seconds=round(time.monotonic() - started, 1), success=result.success, issues=result.issues,
                  execution_id=result.execution_id, duplicate=result.duplicate or None,
                  error=util.clip(result.error or "", 300) or None, exploitability=result.exploitability or None)
        if result.success:
            job.synced = result.issues
            if self.reported is not None:
                self.reported.add(job.name)
            return "synced"
        if result.account_refused:
            self.request_stop("Satori refused the account (%s); fix it and run again" % result.error)
        return "sync-failed"


SYNC_RETRY_PAUSES_S = (60, 180)


def transient_sync_error(error: Optional[str]) -> bool:
    """Whether a failed synchronization is worth trying again: Satori or the network did not
    answer in time, not a refusal of what was sent."""
    text = (error or "").lower()
    return any(word in text for word in ("timed out", "timeout", "connection", "temporarily", " 502", " 503", " 504",
                                         "bad gateway", "service unavailable"))


def send(record: Mapping[str, Any], client: "satori.SatoriClient", sync_state: "satori.SyncState", *,
         cancelled: Callable[[], bool] = lambda: False) -> "satori.SyncResult":
    """Synchronize one written-down set of approved findings."""
    return satori.synchronize(
        record.get("document") or {}, record.get("findings") or [], repository=str(record.get("repository") or ""),
        revision=str(record.get("revision") or ""), client=client, state=sync_state, checkout=None,
        build=record.get("build") or None,
        extra_tags=[(str(tag[0]), str(tag[1])) for tag in record.get("tags") or [] if isinstance(tag, (list, tuple)) and len(tag) == 2],
        cancelled=cancelled)


def resync(store: state.StateDir, client: "satori.SatoriClient", say: Callable[[str], None]) -> Tuple[int, int]:
    """Send every set of approved findings on disk that Satori does not hold yet (a pass
    without `--satori-sync`, or a synchronization that failed). Returns `(sent, failed)`."""
    sync_state = satori.SyncState(store.path(state.SYNC_NAME))
    sent = failed = 0
    for path in sorted((store.root / state.RUNS_DIR).glob("*/reports/*.publishable.json")):
        record = util.read_json(path)
        if not isinstance(record, dict) or not record.get("findings") or not record.get("revision"):
            continue
        repository = str(record.get("repository"))
        key = satori.sync_key(repository, str(record["revision"]), record["findings"])
        if sync_state.synced(key) is not None:
            continue
        result = send(record, client, sync_state)
        if result.success:
            sent += 1
            store.record(repository, "synced", revision=record["revision"], synced=result.issues)
            say("synchronized %s: %d issue(s), execution %s" % (repository, result.issues, result.execution_id))
        else:
            failed += 1
            say("not synchronized %s: %s" % (repository, result.error))
            if result.account_refused:
                break
    return sent, failed

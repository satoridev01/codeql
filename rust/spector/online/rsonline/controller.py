"""The online pass: discovery feeding four lanes, until asked to stop.

    discovery ──> precheck ──> clone + look ──> [pool, best first] ──> static ──> verify ──> review + sync

Far more repositories are pushed than a pass can scan, so the pool between the cheap
stages and the scan lane is a ranking, not a queue: the scan lane always takes the most
promising repository, and the least promising leave when the pool is full (they are
looked at again by a later walk). Discovery keeps walking: when it has covered the
window it waits and walks what was pushed since.

A graceful stop (the stop flag, one signal, the run budget, low disk) starts nothing new
and lets what is in flight finish within the drain window; a second signal, or the end
of the window, kills the children. A repository that did not reach an outcome is not
recorded, so the next pass takes it again.
"""
from __future__ import annotations

import os
import queue
import shutil
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import VERSION, discover, github, languages, preflight, resources, satori, state, status, util
from .claude import ClaudeCLI
from .pipeline import SARIF_CACHE_DAYS, Job, Options, Pipeline

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_LOCKED = 3

PRECHECK_WORKERS = 4
#: Threads per lane; the gate decides how many of them work.
LANE_THREADS = 8
RESOURCE_PERIOD_S = 15.0
#: Wait between two walks of discovery once the window is covered.
REWALK_S = 600.0
#: Repositories an earlier pass handed over and did not settle that a pass takes up again, the most
#: promising first: the rest were passed over for better ones, and come back when pushed again.
REOFFER_LIMIT = 600
#: Analyzed repositories that may wait per verification slot before static analysis waits: one
#: 8-hour pass analyzed 471 with drivable findings and verified 127 at two slots.
VERIFY_BACKLOG_PER_SLOT = 8
#: Candidates one walk hands over in a pass of several languages before the next search's turn.
WALK_QUOTA = 60


def scanner_build(scanner: str) -> str:
    """The binary's version with the source revision its installer wrote beside it."""
    revision = ""
    try:
        revision = Path(scanner + ".rev").read_text(encoding="utf-8").strip()
    except OSError:
        pass
    if revision and all(character in "0123456789abcdef" for character in revision):
        return "%s+%s" % (VERSION, revision[:12])
    return VERSION


class LanguageQueues:
    """The repositories discovery hands over, one bounded queue per language, taken in turn:
    a language with a long backlog does not keep the others waiting behind it."""

    def __init__(self, names: List[str], maxsize: int) -> None:
        self._queues: Dict[str, "queue.Queue[Any]"] = {name: queue.Queue(maxsize=maxsize) for name in names}
        self._order = list(names)
        self._next = 0
        self._lock = threading.Lock()

    def queue_for(self, name: str) -> "queue.Queue[Any]":
        return self._queues.get(name) or self._queues[self._order[0]]

    def get(self, timeout: float) -> Any:
        """The next item, the languages in turn; `queue.Empty` when all stay empty."""
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                for step in range(len(self._order)):
                    name = self._order[(self._next + step) % len(self._order)]
                    try:
                        item = self._queues[name].get_nowait()
                    except queue.Empty:
                        continue
                    self._next = (self._next + step + 1) % len(self._order)
                    return item
            if time.monotonic() >= deadline:
                raise queue.Empty
            time.sleep(0.05)

    def qsize(self) -> int:
        return sum(each.qsize() for each in self._queues.values())

    def empty(self) -> bool:
        return all(each.empty() for each in self._queues.values())


class Controller:
    def __init__(self, options: Options, *, say: Optional[Callable[[str], None]] = None,
                 client: Optional[Any] = None, satori_client: Optional[Any] = None, claude: Optional[Any] = None) -> None:
        """`client`, `satori_client` and `claude` replace the real services (tests)."""
        self.options = options
        self.say = say or (lambda line: print(line, file=sys.stderr, flush=True))
        self.store = state.StateDir(options.out)
        reopened = set()
        if options.analyze_uncontactable:
            reopened.add("no-contact-channel")
        if options.verify_intentionally_vulnerable:
            reopened.add("intentionally-vulnerable")
        if options.analyze_reported:
            reopened.add("already-reported")
        self.store.reopened = frozenset(reopened)
        if client is None:
            tokens = github.load_tokens()
            # A wait for GitHub's budget ends when the pass is asked to stop.
            client = github.GitHubClient(tokens, should_stop=lambda: self._stopping.is_set()) if tokens else None
        self.client: Optional[Any] = client
        if satori_client is None and options.satori_sync:
            satori_client = satori.SatoriClient(cli=options.satori_cli, profile=options.satori_profile)
        self.satori_client = satori_client if options.satori_sync else None
        self.claude = claude or ClaudeCLI()
        self.build = scanner_build(options.scanner)
        self._stopping = threading.Event()
        self._hard = threading.Event()
        self._stop_reason = ""
        self._failed = False
        self.machine = resources.Machine(self.store.root if self.store.root.exists() else self.store.root.parent)
        self.static_gate = resources.Gate(options.static_slots)
        self.verify_gate = resources.Gate(options.verify_slots)
        self.pool = resources.Pool(options.pool)
        # One queue and one discovery thread per language searched.
        self.fresh = LanguageQueues(list(options.languages), maxsize=max(50, 400 // len(options.languages)))
        self._quota_cuts: Dict[str, bool] = {}
        self.to_clone: "queue.Queue[Job]" = queue.Queue(maxsize=40)
        self.to_verify = resources.Ranked(lambda job: job.verify_priority)
        self.to_review: "queue.Queue[Job]" = queue.Queue()
        self._active: Dict[str, int] = {"precheck": 0, "clone": 0, "static": 0, "verify": 0, "review": 0}
        self._active_lock = threading.Lock()
        self._discovery_done = threading.Event()
        #: language -> repositories offered since its last round began
        self._seen: Dict[str, set] = {}
        self._seen_lock = threading.Lock()
        self._control_request = -1
        self._discovering = "starting"
        self._discovering_by: Dict[str, str] = {}
        self._discoveries_left = 0
        self.pipeline: Optional[Pipeline] = None

    # -- stop -------------------------------------------------------------------------
    def stopping(self) -> bool:
        return self._stopping.is_set()

    def hard(self) -> bool:
        return self._hard.is_set()

    def request_stop(self, reason: str) -> None:
        if not self._stopping.is_set():
            self._stop_reason = reason
            self._stopping.set()
            self.store.emit("run_stopping", reason=reason)
            self.say("stopping: %s" % reason)

    def _on_signal(self, signum: int, _frame: Any) -> None:
        if self._stopping.is_set():
            self._hard.set()
            self.say("second signal: stopping the work in flight")
        else:
            self.request_stop("signal %d" % signum)

    # -- bookkeeping ------------------------------------------------------------------
    def _enter(self, lane: str) -> None:
        with self._active_lock:
            self._active[lane] += 1

    def _leave(self, lane: str) -> None:
        with self._active_lock:
            self._active[lane] -= 1

    def _busy(self, *lanes: str) -> int:
        with self._active_lock:
            return sum(self._active[lane] for lane in lanes)

    def _put(self, target: "queue.Queue[Any]", item: Any) -> bool:
        while not self.stopping():
            try:
                target.put(item, timeout=1.0)
                return True
            except queue.Full:
                continue
        return False

    def _guarded(self, lane: str, job: Job, work: Callable[[], None]) -> None:
        """Run one job's stage; a defect in a stage costs that repository, not the pass."""
        assert self.pipeline is not None
        self._enter(lane)
        try:
            work()
        except Exception as error:  # noqa: BLE001
            self.pipeline.log("error", "%s of %s failed: %s: %s" % (lane, job.name, type(error).__name__, error))
            try:
                self.pipeline.finish(job, "infrastructure", error=type(error).__name__)
            except Exception:  # noqa: BLE001
                self.pipeline.release(job)
        finally:
            self._leave(lane)

    # -- discovery --------------------------------------------------------------------
    def _offer(self, batch: List[discover.RepoCandidate], *, record: bool = True) -> None:
        for candidate in batch:
            key = candidate.full_name.casefold()
            language = languages.of(candidate.language, self.options.languages)
            with self._seen_lock:
                seen = self._seen.setdefault(language, set())
                if key in seen:
                    continue
                seen.add(key)
            if record:
                # Before it waits in a queue: a pass that ends now must not lose it.
                self.store.note_handed(candidate.to_dict())
            if not self._put(self.fresh.queue_for(language), candidate):
                return

    def _reoffer_guarded(self) -> None:
        try:
            self._reoffer()
        except Exception as error:  # noqa: BLE001
            if self.pipeline is not None:
                self.pipeline.log("warning", "taking up what an earlier pass left failed: %s: %s" % (type(error).__name__, error))

    def _reoffer(self) -> None:
        """Take up again what an earlier pass was handed and did not settle."""
        since = util.github_time(util.parse_since(self.options.since))
        known = set(discover.RepoCandidate.__dataclass_fields__)
        left: List[discover.RepoCandidate] = []
        for entry in self.store.unsettled(since):
            try:
                left.append(discover.RepoCandidate(**{key: value for key, value in entry.items() if key in known}))
            except (TypeError, ValueError):
                continue
        if left:
            ordered = discover.order_candidates(left)[:REOFFER_LIMIT]
            self.store.emit("log", level="info", message="%d repositories an earlier pass did not settle are taken up again (%d left for when they are pushed again)"
                            % (len(ordered), len(left) - len(ordered)))
            self._offer(ordered, record=False)

    def _walk(self, terms: str, license: str = "", language: str = "Rust") -> int:
        """One walk of the window for one search. Returns how many candidates it handed over.

        A pass of several languages hands at most `WALK_QUOTA` per walk (the window being
        walked is handed whole, so none is lost) and the next search goes on: every language
        gets its turn, and the coverage takes each walk up where it stopped."""
        assert self.client is not None and self.pipeline is not None
        options = self.options
        since = util.parse_since(options.since)
        until = util.parse_timestamp(options.until) if options.until else None
        found = discover.DiscoveryOptions(language=language, since=since, until=until, min_stars=options.min_stars,
                                          max_size_kb=options.max_size_kb, limit=options.limit, terms=terms,
                                          license=license)
        handed = [0]

        def on_batch(batch: List[discover.RepoCandidate]) -> None:
            handed[0] += len(batch)
            self._offer(batch)

        def on_reject(candidate: discover.RepoCandidate, reason: str) -> None:
            self.store.emit("repo_skipped", repository=candidate.full_name, stage="discovery", reason=reason)

        def on_window(a: Any, b: Any, total: int, kept: int) -> None:
            self.store.emit("discovery_window", since=util.github_time(a), until=util.github_time(b), total=total,
                            kept=kept, terms=terms or None, license=license or None,
                            language=language if len(options.languages) > 1 else None)

        coverage = None
        # Rust keeps the names its coverage had before passes searched several languages.
        name = "-".join(part for part in (languages.slug(language) if language != "Rust" else "", terms, license) if part)
        path = self.store.path("discovery-%s.json" % name) if name else self.store.path(state.DISCOVERY_NAME)
        if not options.limit:
            coverage = discover.Coverage.load(path, discover.discovery_query(found), since)
        shared = len(options.languages) > 1 and not options.once

        def should_stop() -> bool:
            if shared and handed[0] >= WALK_QUOTA:
                self._quota_cuts[language] = True
                return True
            return self.stopping()

        discover.discover(self.client, found, should_stop=should_stop, on_batch=on_batch, coverage=coverage,
                          on_covered=(lambda walked: walked.save(path)) if coverage is not None else None,
                          on_window=on_window, on_reject=on_reject)
        return handed[0]

    def _named(self) -> None:
        """The repositories given with `--repo` and `--repos`, as the repository API describes them."""
        assert self.client is not None and self.pipeline is not None
        named = discover.parse_repos_lines(self.options.repos)
        if self.options.repos_file:
            with open(str(self.options.repos_file), "r", encoding="utf-8") as handle:
                named += discover.parse_repos_lines(handle)
        self.pipeline.named.update(candidate.full_name.casefold() for candidate in named)
        for candidate in named:
            if self.stopping():
                return
            try:
                item = self.client.get_json("/repos/%s" % candidate.full_name)
                candidate = discover.RepoCandidate.from_api_item(item)
                self.pipeline.named.add(candidate.full_name.casefold())
            except github.GitHubError as error:
                self.store.emit("repo_skipped", repository=candidate.full_name, stage="discovery", reason="not-found",
                                detail=util.redact(str(error), self.client.secrets))
                continue
            self._offer([candidate])

    def _phases(self) -> List[Tuple[str, str, str]]:
        """The searches of one round, as (words, license, language): the targeted words under
        the two most used licenses first, then under the others, then every repository; the
        order in which a walk is likely to find a service. Each step goes through the
        languages in turn."""
        options = self.options
        searched = options.languages
        licenses = list(options.licenses) or [""]

        def words(language: str) -> List[str]:
            return [term for term in options.terms_for(language) if term]

        phases = [(term, license, language) for license in licenses[:2] for language in searched for term in words(language)]
        phases += [(term, license, language) for license in licenses[2:] for language in searched for term in words(language)]
        if options.sweep:
            phases += [("", license, language) for license in licenses for language in searched]
        return phases

    def _discovery(self) -> None:
        """Discovery: what the operator named, or one thread per language searched (each walks
        its own searches into its own queue), beside the leftovers of an earlier pass."""
        options = self.options
        if options.repos_file or options.repos:
            self._discoveries_left = 1
            self._discovery_loop(None)
            return
        # Beside the walks, not before them: a long backlog must not keep the searches waiting.
        threading.Thread(target=self._reoffer_guarded, name="reoffer", daemon=True).start()
        self._discoveries_left = len(options.languages)
        for language in options.languages[1:]:
            threading.Thread(target=self._discovery_loop, args=(language,), name="discovery-%s" % languages.slug(language),
                             daemon=True).start()
        self._discovery_loop(options.languages[0])

    def _discovery_loop(self, only: Optional[str]) -> None:
        assert self.pipeline is not None
        options = self.options
        searched = options.languages
        phases = [phase for phase in self._phases() if only is None or phase[2] == only]
        key = only or searched[0]
        try:
            while not self.stopping():
                handed = 0
                if options.repos_file or options.repos:
                    self._named()
                else:
                    self._quota_cuts[key] = False
                    for terms, license, language in phases:
                        if self.stopping():
                            break
                        self._discovering_by[key] = "%s%s %s" % ("" if len(searched) == 1 else language + ": ", terms or "every repository",
                                                                 license or "any license")
                        self._discovering = "; ".join(self._discovering_by.values())
                        try:
                            handed += self._walk(terms, license, language)
                        except github.RateLimited as limited:
                            self.pipeline.log("warning", "discovery waits %.0f s for GitHub's search budget" % limited.wait)
                            self._stopping.wait(min(max(limited.wait, 30.0), 900.0))
                        except (github.GitHubError, OSError) as error:
                            self.pipeline.log("warning", "discovery of %r (%s) failed: %s" % (terms or "all", license or "any license", error))
                            self._stopping.wait(60.0)
                if options.once or options.repos_file or options.repos or options.limit:
                    break
                if self._quota_cuts.get(key):
                    # A walk stopped at its quota: the round goes on where it stopped, and what
                    # is queued is not offered twice.
                    self._stopping.wait(5.0)
                    continue
                self._discovering_by[key] = "%swaiting for new pushes" % ("" if len(searched) == 1 else key + ": ")
                self._discovering = "; ".join(self._discovering_by.values())
                with self._seen_lock:
                    # A repository pushed again is offered again by a later walk.
                    self._seen.pop(key, None)
                self._stopping.wait(REWALK_S if handed == 0 else 60.0)
        except Exception as error:  # noqa: BLE001
            self.pipeline.log("error", "discovery of %s stopped: %s: %s" % (key, type(error).__name__, error))
        finally:
            self._discovering_by[key] = "%sfinished" % ("" if len(searched) == 1 else key + ": ")
            self._discovering = "; ".join(self._discovering_by.values())
            with self._seen_lock:
                self._discoveries_left -= 1
                done = self._discoveries_left <= 0
            if done:
                self._discovering = "finished"
                self._discovery_done.set()

    # -- lanes ------------------------------------------------------------------------
    def _precheck_loop(self) -> None:
        assert self.pipeline is not None
        while not self.stopping():
            try:
                candidate = self.fresh.get(timeout=1.0)
            except queue.Empty:
                continue
            job = self.pipeline.new_job(candidate)

            def work(job: Job = job) -> None:
                assert self.pipeline is not None
                if self.pipeline.precheck(job):
                    self._put(self.to_clone, job)

            self._guarded("precheck", job, work)

    def _clone_loop(self) -> None:
        assert self.pipeline is not None
        while not self.stopping():
            try:
                job = self.to_clone.get(timeout=1.0)
            except queue.Empty:
                continue

            def work(job: Job = job) -> None:
                assert self.pipeline is not None
                if not self.pipeline.prepare(job):
                    return
                evicted = self.pool.put(job.priority, job)
                if evicted is not None:
                    self.store.emit("repo_deferred", repository=evicted.name, reason="pool-full")
                    # Remembered with its priority, so a later walk does not clone it again only
                    # for the pool to let it go again.
                    self.store.record(evicted.name, state.DEFERRED, revision=evicted.revision or None,
                                      pushed_at=evicted.candidate.pushed_at, priority=round(evicted.priority, 3))
                    self.pipeline.release(evicted)

            self._guarded("clone", job, work)

    def _admit(self) -> bool:
        return not self.machine.busy()

    def verify_backlog(self) -> int:
        """How many analyzed repositories may wait for verification before static analysis
        waits too: analyzing more than verification attacks is lost when the pass ends."""
        return max(4, VERIFY_BACKLOG_PER_SLOT * max(1, getattr(self.options, "parallel_verify", 1)))

    def _wait_for_verify_room(self) -> None:
        said = False
        while not self.stopping() and self.to_verify.qsize() >= self.verify_backlog():
            if not said:
                self.store.emit("log", level="info", message="static analysis waits: %d analyzed repositories wait for verification"
                                % self.to_verify.qsize())
                said = True
            time.sleep(5.0)

    def _static_loop(self) -> None:
        assert self.pipeline is not None
        while self.static_gate.acquire(self.stopping, self._admit):
            try:
                self._wait_for_verify_room()
                job = self.pool.pop(self.stopping)
                if job is None:
                    return

                def work(job: Job = job) -> None:
                    assert self.pipeline is not None
                    outcome = self.pipeline.static(job)
                    if outcome is None:
                        self.to_verify.put(job)
                    else:
                        self.pipeline.finish(job, outcome)

                self._guarded("static", job, work)
            finally:
                self.static_gate.release()

    def _upstream_idle(self, *lanes: str) -> bool:
        return self.stopping() and self._busy(*lanes) == 0

    def _verify_loop(self) -> None:
        assert self.pipeline is not None

        def done() -> bool:
            return self.hard() or (self._upstream_idle("static") and self.to_verify.empty())

        while self.verify_gate.acquire(done, self._admit):
            try:
                try:
                    job = self.to_verify.get(timeout=1.0)
                except queue.Empty:
                    continue

                def work(job: Job = job) -> None:
                    assert self.pipeline is not None
                    outcome = self.pipeline.verify(job)
                    if outcome is None:
                        self.to_review.put(job)
                    else:
                        self.pipeline.finish(job, outcome)

                self._guarded("verify", job, work)
            finally:
                self.verify_gate.release()

    def _review_loop(self) -> None:
        assert self.pipeline is not None
        while not self.hard():
            try:
                job = self.to_review.get(timeout=1.0)
            except queue.Empty:
                if self._upstream_idle("static", "verify") and self.to_verify.empty():
                    return
                continue

            def work(job: Job = job) -> None:
                assert self.pipeline is not None
                outcome = self.pipeline.review(job)
                if outcome is None:
                    outcome = self.pipeline.sync(job)
                self.pipeline.finish(job, outcome)

            self._guarded("review", job, work)

    # -- supervision ------------------------------------------------------------------
    def _apply_control(self) -> None:
        control = self.store.control()
        request = control.get("request")
        if not isinstance(request, int) or request == self._control_request:
            return
        self._control_request = request
        for lane, gate, default in (("static", self.static_gate, self.options.static_slots),
                                    ("verify", self.verify_gate, self.options.verify_slots)):
            wanted = control.get(lane)
            limit = default if wanted is None else wanted
            if isinstance(limit, int) and 0 <= limit <= LANE_THREADS and limit != gate.limit:
                gate.set_limit(limit)
                self.store.emit("log", level="info", message="%s slots set to %d" % (lane, limit))

    def _resources_event(self) -> None:
        sample = self.machine.sample()
        self.store.emit(
            "resources", **sample,
            slots={"static": self.static_gate.limit, "verify": self.verify_gate.limit},
            running={"static": self._busy("static"), "verify": self._busy("verify"), "review": self._busy("review"),
                     "clone": self._busy("clone")},
            queued={"static": len(self.pool), "verify": self.to_verify.qsize(), "review": self.to_review.qsize(),
                    "clone": self.to_clone.qsize(), "fresh": self.fresh.qsize()},
            github=self.client.rate_summary() if self.client is not None else None,
            # The host's container and download slots in use, by every engine process and clone.
            containers=resources.slots_in_use(),
            # The host's bandwidth budget for every download and what went through in the last minute.
            download_proxy=resources.proxy_summary(),
            discovery=self._discovering, control_request=self._control_request if self._control_request >= 0 else None)

    def _idle(self) -> bool:
        return (self._discovery_done.is_set() and self.fresh.empty() and self.to_clone.empty() and len(self.pool) == 0
                and self.to_verify.empty() and self.to_review.empty()
                and self._busy("precheck", "clone", "static", "verify", "review") == 0)

    def _clean_stale(self) -> None:
        """Remove what dead passes of this state directory left: checkouts and Docker objects."""
        assert self.pipeline is not None
        runs = self.store.root / state.RUNS_DIR
        for run in runs.iterdir() if runs.is_dir() else []:
            if run.name != self.store.run_id:
                shutil.rmtree(str(run / "checkouts"), ignore_errors=True)
        removed = resources.docker_cleanup(self.pipeline.label_prefix)
        if removed:
            self.pipeline.log("info", "removed %d Docker object(s) an earlier pass left" % removed)

    # -- the pass ---------------------------------------------------------------------
    def preflight_report(self) -> preflight.Report:
        return preflight.run(self.options, client=self.client, satori_client=self.satori_client, claude=self.claude)

    def run(self) -> int:
        try:
            self.store.acquire()
        except state.LockHeld as held:
            self.say("error: %s" % held)
            return EXIT_LOCKED
        try:
            return self._run_locked()
        finally:
            self.store.release()
            unpacked = os.environ.get("RUSTSPECTOR_ONLINE_UNPACKED")
            if unpacked and Path(unpacked).name.startswith("rustspector-online-"):
                shutil.rmtree(unpacked, ignore_errors=True)

    def _run_locked(self) -> int:
        options = self.options
        started = time.monotonic()
        self.store.emit("run_started", version=VERSION, build=self.build, pid=os.getpid(), options=options.summary())
        self.say("run %s in %s" % (self.store.run_id, self.store.root))
        if not options.skip_preflight:
            report = self.preflight_report()
            self.store.emit("preflight", **report.to_dict())
            if not report.ok:
                self.say(report.render())
                self.store.emit("run_finished", status="failed", summary={"reason": "preflight"})
                return EXIT_FAILURE
        reported = None
        if self.satori_client is not None and not options.analyze_reported:
            reported = satori.ReportedRepositories(self.satori_client)
            count = reported.load()
            if count is None:
                self.say("error: Satori did not list its repositories: %s" % reported.error)
                self.store.emit("run_finished", status="failed", summary={"reason": "satori listing: %s" % reported.error})
                return EXIT_FAILURE
            self.store.emit("log", level="info", message="Satori already holds %d repositories; they are not analyzed again" % count)
        self.pipeline = Pipeline(options, self.store, self.client, stop=self.stopping, hard_stop=self.hard,
                                 build=self.build, satori_client=self.satori_client, reported=reported,
                                 claude=self.claude, request_stop=self.request_stop)
        self.pipeline.pool_floor = self.pool.floor
        self._clean_stale()
        pruned = self.pipeline.prune_sarif_cache()
        if pruned:
            self.store.emit("log", level="info", message="%d cached CodeQL logs older than %d days removed" % (pruned, SARIF_CACHE_DAYS))
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, self._on_signal)

        threads: List[threading.Thread] = []

        def start(target: Callable[[], None], name: str, count: int = 1) -> None:
            for index in range(count):
                thread = threading.Thread(target=target, name="%s-%d" % (name, index), daemon=True)
                thread.start()
                threads.append(thread)

        start(self._discovery, "discovery")
        start(self._precheck_loop, "precheck", PRECHECK_WORKERS)
        start(self._clone_loop, "clone", max(1, options.clone_workers))
        start(self._static_loop, "static", LANE_THREADS)
        start(self._verify_loop, "verify", LANE_THREADS)
        start(self._review_loop, "review")

        deadline = None if options.run_minutes is None else started + options.run_minutes * 60.0
        drain = options.drain_minutes * 60.0
        last_resources = 0.0
        hard_at: Optional[float] = None
        status_text = "finished"
        self.machine.sample()
        while True:
            now = time.monotonic()
            if now - last_resources >= RESOURCE_PERIOD_S:
                last_resources = now
                self._resources_event()
                self._apply_control()
                free = self.machine.latest.get("disk_free_gb")
                if free is not None and free < options.min_free_gb and not self.stopping():
                    self.request_stop("only %.0f GiB of disk are free (the pass stops below %.0f)" % (free, options.min_free_gb))
            if not self.stopping():
                if self.store.stop_requested():
                    self.request_stop("stop requested")
                elif deadline is not None and now >= deadline - drain:
                    self.request_stop("the run budget of %s minutes is used" % options.run_minutes)
                elif self._idle():
                    break
            else:
                status_text = "stopped"
                if hard_at is None:
                    hard_at = now + drain
                working = [thread for thread in threads if thread.is_alive() and not thread.name.startswith(
                    ("discovery", "precheck", "clone"))]
                if not working:
                    break
                if now >= hard_at and not self.hard():
                    self.say("the drain window is over: stopping the work in flight")
                    self._hard.set()
                if self.hard() and now >= (hard_at or now) + 120:
                    break
            time.sleep(1.0)

        self._stopping.set()
        if self.hard():
            util.kill_children()
        for thread in threads:
            thread.join(timeout=30)
        for job in self.pool.drain():
            self.pipeline.release(job)
        for waiting in (self.to_clone, self.to_verify, self.to_review):
            while True:
                try:
                    self.pipeline.release(waiting.get_nowait())
                except queue.Empty:
                    break
        resources.docker_cleanup(self.pipeline.label_prefix)
        summary = status.collect(self.store.root, scope="last")
        util.write_json(self.store.path("summary.json"), summary)
        self.store.emit("run_finished", status=status_text, summary=status.headline(summary),
                        reason=self._stop_reason or None)
        self.say(status.render(summary))
        return EXIT_OK

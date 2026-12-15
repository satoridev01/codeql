"""The terminal dashboard of an online pass.

The dashboard runs no repository work. It either starts the controller as a child process
or, in watch mode, attaches to a pass that is already going; in both cases everything it
shows is folded by `DashboardState` from the pass's `events.jsonl` (plus the child's own
output lines), so the curses view, the plain-text snapshot (`snapshot()`: what is printed
whenever standard output is not a terminal) and the tests share one model.

    header        run, version, state, elapsed time and budget, the options of the pass
    funnel        repositories from discovery to Satori, and the findings they yielded
    classes       per vulnerability class: candidates, verified, not reproduced, skipped,
                  fixes proven, published
    improve       the bottleneck, the machine, why findings ended unproven, build outcomes,
                  why repositories were skipped, time per stage, hourly rates
    active jobs   repository, stage, latest progress event, time in the stage
    findings      the latest verified findings
    activity      one line per notable event (skipped repositories only count)

Keys: `q` closes the view (watch) or asks the pass to stop safely and, once it has ended,
closes (child); `s` twice asks a watched pass to stop; `+`/`-` move the verify slots and `a`
hands them back to the controller (through `control.json`); `f` shows the findings alone;
the arrows, PgUp and PgDn scroll; `h` or `?` explains all of this on screen.

Standard library only; nothing here imports a module the controller is still growing.
"""
from __future__ import annotations

import locale
import queue
import signal
import subprocess
import sys
import threading
import time
import unicodedata
from collections import Counter, OrderedDict, deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterator, List, Optional, Sequence, Set, Tuple

try:
    import curses
except ImportError:  # a Python without curses still serves `snapshot`
    curses = None  # type: ignore[assignment]

from . import state as statedir
from . import util

__all__ = [
    "CLASS_COLUMNS", "Dashboard", "DashboardState", "FINDING_COLUMNS", "HELP", "KEEP", "TextCanvas", "View",
    "read_control", "render", "render_frame", "render_text", "request_stop", "run_dashboard", "snapshot",
    "stop_requested", "write_control",
]

#: Activity lines and findings kept in memory.
MAX_ACTIVITY = 500
MAX_FINDINGS = 50
#: Hourly rates are shown only after this long: one early finding would read as an absurd average.
RATE_WARMUP_S = 300.0
#: How often the events are read and the screen redrawn, and how often the lock is probed.
POLL_S = 0.5
PROBE_S = 2.0
MIN_WIDTH = 60
MIN_HEIGHT = 16
#: `s` must be pressed twice within this long to stop a watched pass.
STOP_CONFIRM_S = 3.0
#: A slot request is shown as pending until the controller reports it, at most this long.
PENDING_S = 20.0
MAX_SLOTS = 64
MAX_ACTIVE_ROWS = 10
TERMINATE_GRACE_S = 30.0

STAGES = ("clone", "static", "verify", "review", "sync")
#: Stages a repository can be skipped at before it is queued for the scan (it is cloned and
#: looked at first): those skipped there and the queued ones are what was "discovered".
PRE_QUEUE_STAGES = ("discovery", "precheck", "clone", "contact")
SKIP_STAGES = ("discovery", "precheck", "clone", "contact", "static")
LANES = ("static", "verify", "review")
SEVERITIES = ("critical", "high", "medium", "low")
OUTCOMES = ("verified", "not-reproduced", "skipped")
PUBLISH_DECISIONS = ("publish_fixed", "publish_unfixed")
BOTTLENECKS = ("discovery", "static", "verification", "review", "draining", "idle")
CLASS_COLUMNS = ("class", "cand", "ver", "norep", "skip", "fix", "pub")
FINDING_COLUMNS = ("class", "severity", "repository", "entry", "fix", "decision")
UNPROVEN_COLUMNS = ("class", "severity", "repository", "outcome", "reason")
STAGE_COLUMNS = ("stage", "runs", "mean", "max", "failed")
#: `write_control(..., static=KEEP)`: leave the static slot count as the control file has it.
KEEP = "keep"

#: Event types that show the pass is past its start-up.
_WORK = frozenset({"discovery_window", "repo_skipped", "repo_queued", "repo_deferred", "stage_started",
                   "stage_finished", "progress", "finding", "repo_finished", "resources"})

KEY_UP = getattr(curses, "KEY_UP", 259)
KEY_DOWN = getattr(curses, "KEY_DOWN", 258)
KEY_PPAGE = getattr(curses, "KEY_PPAGE", 339)
KEY_NPAGE = getattr(curses, "KEY_NPAGE", 338)
KEY_HOME = getattr(curses, "KEY_HOME", 262)
KEY_END = getattr(curses, "KEY_END", 360)
KEY_RESIZE = getattr(curses, "KEY_RESIZE", 410)
KEY_ESCAPE = 27
#: What Ctrl-C (or SIGTERM, SIGHUP) is to `Dashboard.key`.
KEY_INTERRUPT = -2

HELP = (
    "Keys",
    "  q         watching: close this view (the pass keeps running)",
    "            started here: ask the pass to stop safely; once it ended, close",
    "  s         watching: ask the running pass to stop (twice within 3 s)",
    "  + / -     one verify slot more / less (control.json, applied by the pass)",
    "  a         hand the static and verify slot counts back to the controller",
    "  f         the findings alone / findings and activity",
    "  arrows, PgUp, PgDn, Home, End    scroll the activity (or the findings)",
    "  h / ?     show or hide this help (the arrows scroll it)",
    "",
    "Panels",
    "  Funnel    repositories from discovery to Satori: discovered, skipped per",
    "            stage (top reasons), cloned, queued for the scan, deferred,",
    "            analyzed, with (drivable) candidates, verified; then findings",
    "            by outcome, proven fixes, review decisions, synchronizations",
    "  Classes   per vulnerability class: cand static candidates, ver verified,",
    "            norep not reproduced, skip never driven, fix fixes proven,",
    "            pub approved for publication by the review",
    "  Improve   the bottleneck: verification or static = every slot busy with",
    "            work queued (more slots help); review = verdicts pending;",
    "            discovery = nothing queued or running; draining = stopping;",
    "            idle = no stage is limiting. Then why findings ended unproven,",
    "            build outcomes, why repositories were skipped, time per stage",
    "            and the hourly rates (after 5 minutes)",
    "  machine   CPU, memory, free disk, running/slots and queue per lane, and",
    "            the GitHub requests left",
    "  Active    repository, stage, latest progress event, time in the stage",
    "  Findings  verified findings: class, severity, repository, entry point,",
    "            fix, review decision",
    "  Activity  one line per notable event; skipped repositories only count",
)

# ------------------------------------------------------------------------------ fields

#: Characters an event must never put on a terminal: controls (an escape sequence), line and
#: paragraph separators, zero-width and bidirectional marks.
_UNPRINTABLE: Dict[int, Optional[str]] = dict.fromkeys(list(range(32)) + list(range(127, 160)) + [0x2028, 0x2029], " ")
_UNPRINTABLE.update(dict.fromkeys(list(range(0x200B, 0x2010)) + list(range(0x202A, 0x202F))
                                  + list(range(0x2066, 0x206A)) + [0xFEFF], None))
#: What a terminal that is not UTF-8 gets instead.
_ASCII = {ord("─"): "-", ord("│"): "|", ord("┌"): "+", ord("┐"): "+", ord("└"): "+", ord("┘"): "+",
          ord("·"): "-", ord("…"): "~", ord("→"): ">", ord("×"): "x", ord("—"): "-", ord("↑"): "^", ord("↓"): "v"}


def _text(value: Any, limit: int = 240) -> str:
    """A field as one printable line: whatever a repository put in a route or a message,
    it never moves the cursor."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    return util.clip(text[: limit * 4].translate(_UNPRINTABLE).strip(), limit)


def _number(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        try:
            number = float(value)
        except OverflowError:
            return default
        return number if number == number and abs(number) != float("inf") else default
    return default


def _count(value: Any) -> int:
    return max(0, int(_number(value)))


def _mapping(value: Any) -> Dict[Any, Any]:
    return value if isinstance(value, dict) else {}


def _on_off(value: Any) -> str:
    return "on" if value else "off"


def _plural(count: int, noun: str) -> str:
    if count != 1:
        noun = noun[:-1] + "ies" if noun.endswith("y") else noun + ("es" if noun.endswith(("x", "s")) else "s")
    return "%d %s" % (count, noun)


def _top(counts: Dict[str, int], limit: int = 3, width: int = 80) -> str:
    """`fork 400, archived 200, +3 more`: the largest counts first, each name in `width` characters."""
    ranked = sorted(((count, key) for key, count in counts.items() if count > 0), key=lambda item: (-item[0], item[1]))
    text = ", ".join("%s %d" % (util.clip(key, width) or "unknown", count) for count, key in ranked[:limit])
    return text + (", +%d more" % (len(ranked) - limit) if len(ranked) > limit else "")


def _stamp(ts: Optional[float]) -> str:
    try:
        return time.strftime("%H:%M:%S", time.localtime(time.time() if ts is None else ts))
    except (OverflowError, OSError, ValueError):
        return "--:--:--"


class _Tally:
    """Counts the controller reports twice — once per finding and once in a stage summary —
    added up without counting anything twice: per repository and key, the larger of the two.
    Either source alone is enough, and a summary that covers more than the findings that
    were reported one by one (every skipped candidate, say) is not lost."""

    def __init__(self) -> None:
        self._seen: Dict[str, Counter] = {}
        self._told: Dict[str, Dict[str, int]] = {}
        self._totals: Optional[Counter] = None

    def add(self, repository: str, key: str, amount: int = 1) -> None:
        self._seen.setdefault(repository, Counter())[key] += amount
        self._totals = None

    def summary(self, repository: str, counts: Dict[str, int]) -> None:
        self._told[repository] = counts
        self._totals = None

    def of(self, repository: str, key: str) -> int:
        return max(self._seen.get(repository, {}).get(key, 0), self._told.get(repository, {}).get(key, 0))

    def repositories(self, key: str) -> Set[str]:
        return {repository for repository in set(self._seen) | set(self._told) if self.of(repository, key) > 0}

    def totals(self) -> Counter:
        if self._totals is None:
            totals: Counter = Counter()
            for repository in set(self._seen) | set(self._told):
                seen = self._seen.get(repository, {})
                told = self._told.get(repository, {})
                for key in set(seen) | set(told):
                    count = max(seen.get(key, 0), told.get(key, 0))
                    if count > 0:
                        totals[key] += count
            self._totals = totals
        return self._totals


# ------------------------------------------------------------------------------ the model

class DashboardState:
    """Everything the dashboard shows, folded from the events of one pass. No I/O, no curses:
    every panel is a method that returns plain strings or rows of strings."""

    def __init__(self) -> None:
        self._activity: Deque[Tuple[str, str, bool]] = deque(maxlen=MAX_ACTIVITY)
        self._reset()

    def _reset(self) -> None:
        self.events = 0                      # events of this pass folded in so far
        self.run_id = ""
        self.version = ""
        self.build = ""
        self.pid = ""
        self.options: Dict[str, Any] = {}
        self.started_ts: Optional[float] = None
        self.last_ts: Optional[float] = None
        self.end_ts: Optional[float] = None
        self.working = False                 # past start-up: discovery or a stage was seen
        self.stopping = False
        self.stop_reason = ""
        self.stop_requested = False          # set by the view: the stop flag is there
        self.end_status = ""                 # `run_finished.status`
        self.summary: Dict[str, Any] = {}
        self.orphaned = False                # set by the view: no controller, and no `run_finished`
        self.exit_text = ""
        self.preflight: Optional[bool] = None
        self.preflight_failed: List[str] = []
        self.windows = 0
        self.github_total = 0
        self.queued = 0
        self.families: Counter = Counter()
        self.deferred: Counter = Counter()   # by reason
        self.skipped: Dict[str, Counter] = {}  # stage -> reason -> repositories
        self.cloned = 0
        self.analyzed = 0
        self.incomplete = 0
        self.with_candidates = 0
        self.with_drivable = 0
        self.candidates = 0
        self.drivable = 0
        self.undrivable: Counter = Counter()  # why candidates cannot be driven, when the scan says
        self.builds: Counter = Counter()
        self.sync_executions = 0
        self.sync_issues = 0
        self.sync_duplicates = 0
        self.sync_failed = 0
        self.finished: Counter = Counter()   # `repo_finished` by outcome
        self.resources: Dict[str, Any] = {}
        self.logged: Counter = Counter()     # `log` events by level
        self.malformed = 0
        self.activity_total = 0              # lines ever added: a scrolled view stays where it is
        self._classes: Dict[str, Counter] = {}
        self._severity: Counter = Counter()
        self._stages: Dict[str, List[float]] = {}   # stage -> [runs, total seconds, max seconds, failed]
        self._outcomes = _Tally()
        self._reasons = _Tally()
        self._decisions = _Tally()
        self._findings: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._recent_verified: "OrderedDict[Tuple[str, str], Dict[str, Any]]" = OrderedDict()
        self._recent_unproven: "OrderedDict[Tuple[str, str], Dict[str, Any]]" = OrderedDict()
        self._verified_repositories: Set[str] = set()
        self._touched: Set[str] = set()      # repositories a stage ran for: their end is worth a line
        self._active: "OrderedDict[Tuple[str, str], Dict[str, Any]]" = OrderedDict()
        self._queue_burst = 0
        self._anonymous = 0
        # The child's own lines outlive a `run_started`: they may explain why it took so long.
        notes = [entry for entry in self._activity if entry[2]]
        self._activity.clear()
        self._activity.extend(notes)
        self.activity_total = len(notes)

    # -- feeding ----------------------------------------------------------------------
    def apply(self, event: Dict[str, Any]) -> None:
        """Fold one event in. An unknown type or a field of the wrong shape is not an error:
        the schema grows, and a dashboard that dies of it helps nobody."""
        if not isinstance(event, dict):
            return
        kind = event.get("type")
        if not isinstance(kind, str):
            return
        if kind == "run_started":
            self._reset()
        self.events += 1
        ts = event.get("ts")
        stamp = _number(ts, -1.0) if isinstance(ts, (int, float)) and not isinstance(ts, bool) else -1.0
        when = stamp if stamp >= 0 else None
        if when is not None:
            self.last_ts = when
            if self.started_ts is None:
                self.started_ts = when
        if kind in _WORK:
            self.working = True
        handler = getattr(self, "_on_" + kind, None) if kind.isidentifier() else None
        if handler is None:
            return
        try:
            handler(event, when)
        except Exception:  # noqa: BLE001 - one odd event never takes the view down
            self.malformed += 1

    def note(self, line: str, ts: Optional[float] = None) -> None:
        """A free-text activity line: the child controller's own output."""
        for part in str(line).splitlines():
            text = _text(part, 400)
            if text:
                self._queue_burst = 0
                self._activity.append(("%s %s" % (_stamp(ts), text), "", True))
                self.activity_total += 1

    def controller_exited(self, code: int) -> None:
        """The child controller ended. Without a `run_finished` the pass did not end well."""
        self._log(time.time(), "the controller exited with code %d" % code, "bad" if code else "")
        if not self.ended:
            self.orphaned = True
            self.exit_text = "the controller exited with code %d and no run_finished" % code

    def _log(self, ts: Optional[float], text: str, style: str = "") -> None:
        self._queue_burst = 0
        self._activity.append(("%s %s" % (_stamp(ts if ts is not None else self.last_ts), util.clip(text, 400)), style, False))
        self.activity_total += 1

    # -- events -----------------------------------------------------------------------
    def _on_run_started(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        self.run_id = _text(event.get("run"), 60)
        self.version = _text(event.get("version"), 40)
        self.build = _text(event.get("build"), 40)
        self.pid = _text(event.get("pid"), 12)
        self.options = dict(_mapping(event.get("options")))
        self.started_ts = ts
        detail = ", ".join(part for part in (
            "rustspector %s" % self.version if self.version else "", "build %s" % self.build if self.build else "",
            "pid %s" % self.pid if self.pid else "") if part)
        self._log(ts, "pass %s started%s" % (self.run_id or "?", " (%s)" % detail if detail else ""), "bold")

    def _on_preflight(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        checks = [check for check in (event.get("checks") if isinstance(event.get("checks"), list) else [])
                  if isinstance(check, dict)]
        failed, optional = [], []
        for check in checks:
            if "ok" in check and not check["ok"]:
                detail = _text(check.get("detail"), 80)
                missing = "%s%s" % (_text(check.get("name"), 40) or "check", " (%s)" % detail if detail else "")
                (optional if "required" in check and not check["required"] else failed).append(missing)
        self.preflight = bool(event.get("ok", not failed))
        self.preflight_failed = failed or ([] if self.preflight else optional)
        if self.preflight:
            self._log(ts, "preflight ok (%s)%s" % (_plural(len(checks), "check"),
                                                 "; optional and missing: %s" % "; ".join(optional) if optional else ""), "ok")
        else:
            self._log(ts, "preflight failed: %s" % ("; ".join(failed) or "no detail"), "bad")

    def _on_discovery_window(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        self.windows += 1
        self.github_total += _count(event.get("total"))
        self._log(ts, "discovery %s → %s: %d kept of %d" % (
            _text(event.get("since"), 25) or "?", _text(event.get("until"), 25) or "now",
            _count(event.get("kept")), _count(event.get("total"))))

    def _on_repo_skipped(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        stage = _text(event.get("stage"), 20) or "unknown"
        self.skipped.setdefault(stage, Counter())[_text(event.get("reason"), 60) or "unknown"] += 1

    def _on_repo_deferred(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        self.deferred[_text(event.get("reason"), 60) or "unknown"] += 1

    def _on_repo_queued(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        self.queued += 1
        families = [_text(name, 20) for name in (event.get("families") if isinstance(event.get("families"), list) else [])]
        for family in families:
            if family:
                self.families[family] += 1
        frameworks = [_text(name, 20) for name in (event.get("frameworks") if isinstance(event.get("frameworks"), list) else [])]
        detail = "; ".join(part for part in (
            ", ".join(name for name in frameworks if name),
            "sinks " + ", ".join(name for name in families if name) if any(families) else "",
            "score %d" % int(_number(event.get("score"))) if "score" in event else "",
            "%d stars" % _count(event.get("stars")) if "stars" in event else "") if part)
        latest = "%s%s" % (_text(event.get("repository"), 80) or "?", " (%s)" % detail if detail else "")
        # Discovery queues in bursts; a burst is one line that is rewritten, not a screenful.
        burst = self._queue_burst
        if burst and self._activity:
            self._activity.pop()
            self.activity_total -= 1
        self._log(ts, ("queued %d repositories, latest %s" % (burst + 1, latest)) if burst else "queued %s" % latest)
        self._queue_burst = burst + 1

    def _on_stage_started(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        repository = _text(event.get("repository"), 100)
        stage = _text(event.get("stage"), 20) or "?"
        self._touched.add(repository)
        self._active.pop((repository, stage), None)
        self._active[(repository, stage)] = {"repository": repository, "stage": stage, "since": ts, "progress": "",
                                            "lane": _text(event.get("lane"), 20)}

    def _on_progress(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        repository = _text(event.get("repository"), 100)
        name = _text(event.get("event"), 40)
        evidence = _text(event.get("evidence"), 40)
        if evidence:
            name = "%s: %s" % (name, evidence)
        for key in reversed(self._active):
            if key[0] == repository:
                self._active[key]["progress"] = name
                break

    def _on_stage_finished(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        repository = _text(event.get("repository"), 100)
        stage = _text(event.get("stage"), 20) or "?"
        ok = not ("ok" in event and not event["ok"])
        seconds = max(0.0, _number(event.get("seconds")))
        self._touched.add(repository)
        self._active.pop((repository, stage), None)
        timing = self._stages.setdefault(stage, [0, 0.0, 0.0, 0])
        timing[0] += 1
        timing[1] += seconds
        timing[2] = max(timing[2], seconds)
        if not ok:
            timing[3] += 1
        took = util.duration_text(seconds)
        error = ": ".join(part for part in (_text(event.get("error"), 160), _text(event.get("detail"), 160)) if part)
        if stage == "clone":
            if ok:
                self.cloned += 1
        elif stage == "static" and ok:
            self.analyzed += 1
            candidates = _count(event.get("candidates"))
            drivable = _count(event.get("drivable"))
            self.candidates += candidates
            self.drivable += drivable
            self.with_candidates += 1 if candidates else 0
            self.with_drivable += 1 if drivable else 0
            if "complete" in event and not event["complete"]:
                self.incomplete += 1
            for name, count in _mapping(event.get("by_class")).items():
                self._classes.setdefault(_text(name, 40) or "unknown", Counter())["candidates"] += _count(count)
            for why, count in _mapping(event.get("undrivable")).items():
                self.undrivable[_text(why, 80) or "unknown"] += _count(count)
            if candidates:
                self._log(ts, "static %s: %s, %d drivable (%s)" % (repository, _plural(candidates, "candidate"), drivable, took))
        elif stage == "verify":
            counts = {"verified": _count(event.get("verified")), "not-reproduced": _count(event.get("not_reproduced")),
                      "skipped": _count(event.get("skipped")), "fixes": _count(event.get("fixes_proven"))}
            self._outcomes.summary(repository, counts)
            self._reasons.summary(repository, {_text(reason, 80) or "unknown": _count(count)
                                               for reason, count in _mapping(event.get("reasons")).items()})
            build = event.get("build")
            if isinstance(build, dict):
                for name, count in build.items():
                    self.builds[_text(name, 20) or "unknown"] += _count(count)
            elif build is not None:
                self.builds[_text(build, 20) or "unknown"] += 1
            if ok:
                self._log(ts, "verify %s: %d verified, %d not-reproduced, %d skipped, %s proven%s (%s)" % (
                    repository, counts["verified"], counts["not-reproduced"], counts["skipped"],
                    _plural(counts["fixes"], "fix"),
                    ", build %s" % _text(build, 20) if isinstance(build, str) and build != "ok" else "", took),
                    "ok" if counts["verified"] else "")
        elif stage == "review":
            decisions = {_text(decision, 40) or "unknown": _count(count)
                         for decision, count in _mapping(event.get("decisions")).items()}
            self._decisions.summary(repository, decisions)
            if ok:
                self._log(ts, "review %s: %s (%s)" % (repository, _top(decisions, 4) or "no decision", took),
                          "ok" if any(decisions.get(name) for name in PUBLISH_DECISIONS) else "warn" if decisions else "")
        elif stage == "sync":
            succeeded = bool(event.get("success", ok)) and ok
            if event.get("duplicate"):
                self.sync_duplicates += 1
                self._log(ts, "sync %s: already on Satori (%s)" % (repository, took))
            elif succeeded:
                issues = _count(event.get("issues"))
                execution = _text(event.get("execution_id"), 40)
                self.sync_executions += 1
                self.sync_issues += issues
                self._log(ts, "synced %s: %s%s (%s)" % (repository, _plural(issues, "issue"),
                                                        ", execution %s" % execution if execution else "", took), "ok")
            else:
                self.sync_failed += 1
                self._log(ts, "sync failed: %s%s (%s)" % (repository, ": %s" % error if error else "", took), "bad")
                return
        if not ok:
            self._log(ts, "%s failed: %s%s (%s)" % (stage, repository, ": %s" % error if error else "", took), "bad")

    def _on_finding(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        repository = _text(event.get("repository"), 100)
        fingerprint = _text(event.get("fingerprint"), 80)
        if not fingerprint:
            self._anonymous += 1
            fingerprint = "#%d" % self._anonymous
        key = (repository, fingerprint)
        old = self._findings.get(key)
        record = dict(old) if old else {"repository": repository, "class": "unknown", "severity": "", "outcome": "",
                                        "reason": "", "entry": "", "fix": "", "decision": ""}
        # A later event about the same finding (its review decision, say) completes the earlier one.
        for name, limit in (("class", 40), ("severity", 12), ("outcome", 20), ("reason", 80), ("entry", 80),
                            ("fix", 12), ("decision", 40)):
            value = _text(event.get(name), limit)
            if value:
                record[name] = value.lower() if name in ("severity", "outcome") else value
        if old:
            self._count_finding(old, -1)
        self._findings[key] = record
        self._count_finding(record, 1)
        self._recent_verified.pop(key, None)
        self._recent_unproven.pop(key, None)
        recent = self._recent_verified if record["outcome"] == "verified" else self._recent_unproven
        recent[key] = record
        while len(recent) > MAX_FINDINGS:
            recent.popitem(last=False)
        where = "%s%s" % (repository, " " + record["entry"] if record["entry"] else "")
        label = "%s%s" % (record["class"], " (%s)" % record["severity"] if record["severity"] else "")
        if record["outcome"] == "verified" and (not old or old["outcome"] != "verified"):
            self._log(ts, "verified %s %s%s" % (label, where, ", fix %s" % record["fix"] if record["fix"] else ""), "ok")
        if record["decision"] and (not old or old["decision"] != record["decision"]) and record["outcome"] == "verified":
            self._log(ts, "decision %s: %s %s" % (record["decision"], label, where),
                      "ok" if record["decision"] in PUBLISH_DECISIONS else "warn")

    def _count_finding(self, record: Dict[str, Any], sign: int) -> None:
        repository = record["repository"]
        counts = self._classes.setdefault(record["class"], Counter())
        outcome = record["outcome"]
        if outcome:
            self._outcomes.add(repository, outcome, sign)
            if outcome in OUTCOMES:
                counts[outcome] += sign
        if record["fix"] == "proven":
            counts["fixes"] += sign
            self._outcomes.add(repository, "fixes", sign)
        if record["decision"]:
            self._decisions.add(repository, record["decision"], sign)
            if record["decision"] in PUBLISH_DECISIONS:
                counts["published"] += sign
        if outcome == "verified":
            self._severity[record["severity"] or "unknown"] += sign
        elif record["reason"]:
            self._reasons.add(repository, record["reason"], sign)

    def _on_repo_finished(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        repository = _text(event.get("repository"), 100)
        outcome = _text(event.get("outcome"), 40) or "unknown"
        self.finished[outcome] += 1
        for key in [key for key in self._active if key[0] == repository]:
            del self._active[key]
        verified = _count(event.get("verified"))
        if verified:
            self._verified_repositories.add(repository)
        if repository in self._touched:   # the end of a skipped repository only counts
            synced = event.get("synced")
            detail = ", ".join(part for part in ("%d verified" % verified if verified else "",
                                                 "synced" if synced else "") if part)
            self._log(ts, "%s finished: %s%s in %s" % (repository, outcome, " (%s)" % detail if detail else "",
                                                      util.duration_text(_number(event.get("seconds")))),
                      "ok" if verified else "")

    def _on_resources(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        self.resources = dict(event)

    def _on_log(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        level = _text(event.get("level"), 12).lower() or "info"
        self.logged[level] += 1
        self._log(ts, "%s: %s" % (level, _text(event.get("message"), 400)),
                  {"error": "bad", "warning": "warn"}.get(level, ""))

    def _on_run_stopping(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        self.stopping = True
        self.stop_reason = _text(event.get("reason"), 120)
        self._log(ts, "stopping%s: running jobs finish, nothing new starts" % (
            " (%s)" % self.stop_reason if self.stop_reason else ""), "warn")

    def _on_run_finished(self, event: Dict[str, Any], ts: Optional[float]) -> None:
        self.end_status = _text(event.get("status"), 20) or "finished"
        self.end_ts = ts if ts is not None else self.last_ts
        self.summary = dict(_mapping(event.get("summary")))
        self.stop_reason = _text(event.get("reason"), 120) or _text(self.summary.get("reason"), 120) or self.stop_reason
        self._active.clear()   # authoritative: nothing runs once the controller says it ended
        numbers = ", ".join("%s %s" % (_text(name, 30), _text(value, 20)) for name, value in sorted(self.summary.items())
                            if isinstance(value, (int, float, str)) and not isinstance(value, bool))
        self._log(ts, "pass %s%s" % (self.end_status, ": %s" % numbers if numbers else ""),
                  {"finished": "ok", "failed": "bad"}.get(self.end_status, "warn"))

    # -- derived ----------------------------------------------------------------------
    @property
    def ended(self) -> bool:
        return bool(self.end_status)

    @property
    def state(self) -> str:
        """starting, running, stopping, or how the pass ended: finished, stopped, failed."""
        if self.end_status:
            return self.end_status
        if self.orphaned:
            return "failed"
        if self.stopping or self.stop_requested:
            return "stopping"
        return "running" if self.working else "starting"

    def state_style(self) -> str:
        return {"running": "ok", "finished": "ok", "stopping": "warn", "stopped": "warn", "failed": "bad"}.get(self.state, "")

    def _clock(self, now: Optional[float]) -> float:
        if self.end_ts is not None:
            return self.end_ts
        if self.orphaned and self.last_ts is not None:
            return self.last_ts
        return time.time() if now is None else now

    def elapsed(self, now: Optional[float] = None) -> float:
        """Seconds since `run_started`; frozen once the pass has ended."""
        return 0.0 if self.started_ts is None else max(0.0, self._clock(now) - self.started_ts)

    def run_minutes(self) -> float:
        return max(0.0, _number(self.options.get("run_minutes")))

    def discovered(self) -> int:
        return self.queued + sum(sum(self.skipped.get(stage, {}).values()) for stage in PRE_QUEUE_STAGES)

    def skipped_total(self) -> int:
        return sum(sum(reasons.values()) for reasons in self.skipped.values())

    def finding_totals(self) -> Dict[str, int]:
        """Findings by outcome (`verified`, `not-reproduced`, `skipped`) and proven `fixes`."""
        totals = self._outcomes.totals()
        return {name: totals.get(name, 0) for name in OUTCOMES + ("fixes",)}

    def verified_repositories(self) -> int:
        return len(self._verified_repositories | self._outcomes.repositories("verified"))

    def decisions(self) -> Dict[str, int]:
        return dict(self._decisions.totals())

    def severity_counts(self) -> Dict[str, int]:
        """Verified findings per severity: the four known ones always, others when seen."""
        counts = {name: max(0, self._severity.get(name, 0)) for name in SEVERITIES}
        counts.update({name: count for name, count in sorted(self._severity.items()) if name not in counts and count > 0})
        return counts

    def severity_line(self) -> str:
        return " · ".join("%s %d" % item for item in self.severity_counts().items())

    def slots(self) -> Dict[str, int]:
        """Slots per lane: the latest `resources`, else the options of the pass."""
        slots = _mapping(self.resources.get("slots")) or _mapping(self.options.get("slots"))
        return {_text(lane, 20): _count(count) for lane, count in slots.items() if isinstance(count, (int, float))}

    def slot_ceiling(self, lane: str = "verify") -> int:
        """The most slots the pass takes for a lane, when its options say (`max_slots`)."""
        ceiling = self.options.get("max_slots")
        if isinstance(ceiling, dict):
            ceiling = ceiling.get(lane)
        return min(MAX_SLOTS, _count(ceiling)) or MAX_SLOTS

    def rates(self, now: Optional[float] = None) -> Optional[Tuple[float, float]]:
        """(repositories analyzed, verified findings) per hour; `None` during the warm-up."""
        elapsed = self.elapsed(now)
        if elapsed < RATE_WARMUP_S:
            return None
        return self.analyzed * 3600.0 / elapsed, self.finding_totals()["verified"] * 3600.0 / elapsed

    def rate_text(self, now: Optional[float] = None) -> str:
        rates = self.rates(now)
        return "" if rates is None else "%.1f repositories/h · %.2f verified findings/h" % rates

    def _lanes(self) -> Tuple[Dict[str, int], Dict[str, int], Dict[str, int]]:
        """(slots, running, queued) per lane. Before the first `resources`, what runs is what
        the stage events say."""
        slots = self.slots()
        if self.resources:
            running = {lane: _count(_mapping(self.resources.get("running")).get(lane)) for lane in LANES}
            queued = {lane: _count(_mapping(self.resources.get("queued")).get(lane)) for lane in LANES}
        else:
            busy = Counter(job["lane"] if job["lane"] in LANES else
                           {"verify": "verify", "review": "review", "sync": "review"}.get(job["stage"], "static")
                           for job in self._active.values())
            running = {lane: busy[lane] for lane in LANES}
            queued = dict.fromkeys(LANES, 0)
        return slots, running, queued

    def bottleneck(self) -> str:
        """One word for what limits the pass now: discovery, static, verification, review,
        draining or idle."""
        if self.ended or self.orphaned:
            return "idle"
        if self.stopping or self.stop_requested:
            return "draining"
        slots, running, queued = self._lanes()

        def full(lane: str) -> bool:
            return queued[lane] > 0 and (running[lane] >= slots[lane] if slots.get(lane) else running[lane] > 0)

        if full("verify"):       # the stage furthest down the pipeline that is full holds the rest back
            return "verification"
        if full("static"):
            return "static"
        if queued["review"]:
            return "review"
        if not any(running.values()) and not any(queued.values()):
            return "discovery"
        return "idle"

    def bottleneck_text(self) -> str:
        word = self.bottleneck()
        slots, running, queued = self._lanes()
        if word == "verification":
            detail = "verify %d/%d busy, %d queued: more verify slots (+) help" % (
                running["verify"], slots.get("verify", 0), queued["verify"])
        elif word == "static":
            detail = "static %d/%d busy, %d queued" % (running["static"], slots.get("static", 0), queued["static"])
        elif word == "review":
            detail = "%d waiting for a verdict" % queued["review"]
        elif word == "discovery":
            others = [_mapping(self.resources.get(name)) for name in ("running", "queued")]
            coming = sum(_count(count) for lanes in others for lane, count in lanes.items() if lane not in LANES)
            detail = "nothing to analyze yet: %s on the way in" % _plural(coming, "repository") if coming \
                else "nothing queued, nothing running: waiting for GitHub search"
        elif word == "draining":
            detail = "%s finishing, nothing new starts" % _plural(sum(running.values()), "job")
        elif self.ended or self.orphaned:
            detail = "the pass has ended"
        else:
            detail = "no stage is full"
        return "%s (%s)" % (word, detail)

    # -- panels -----------------------------------------------------------------------
    def state_text(self) -> str:
        state = self.state
        if self.orphaned and not self.ended:
            return "failed (%s)" % (self.exit_text or "the controller is gone: no run_finished")
        if self.stop_reason and state != "finished":
            return "%s (%s)" % (state, self.stop_reason)   # stopping, stopped or failed: say why
        return state

    def options_line(self) -> str:
        """since, language, Satori profile, sync, peer review, fixes, models, slots."""
        options = self.options
        parts: List[str] = []
        if options.get("since") not in (None, ""):
            parts.append("since %s" % _text(options["since"], 30))
        if options.get("language"):
            parts.append("language %s" % _text(options["language"], 20))
        if "satori_profile" in options or "satori_sync" in options:
            parts.append("Satori profile %s" % (_text(options.get("satori_profile"), 30) or "default"))
            parts.append("sync %s" % _on_off(options.get("satori_sync")))
        if "peer_review" in options:
            parts.append("peer review %s" % _on_off(options.get("peer_review")))
        if "fix" in options:
            parts.append("fixes %s" % _on_off(options.get("fix")))
        models = _mapping(options.get("models"))
        if models:
            parts.append("models " + ", ".join("%s %s" % (_text(role, 12), _text(model, 40) or "-")
                                               for role, model in sorted(models.items())))
        slots = _mapping(options.get("slots"))
        if slots:
            parts.append("slots " + ", ".join("%s %s" % (_text(lane, 12), _text(count, 6)) for lane, count in sorted(slots.items())))
        return " · ".join(parts) or "options: not reported"

    def header_lines(self, now: Optional[float] = None) -> List[str]:
        """Two lines (the pass, its options) and a third when something needs saying."""
        if not self.events:
            return ["rustspector online · waiting for a pass", "no events yet"]
        name = "rustspector online%s" % (" " + self.version if self.version else "")
        elapsed = self.elapsed(now)
        clock = "elapsed %s" % util.duration_text(elapsed)
        budget = self.run_minutes() * 60.0
        if budget:
            clock += " of %s" % util.duration_text(budget)
            if not self.ended and not self.orphaned:
                clock += " (%s left)" % util.duration_text(budget - elapsed)
        lines = [" · ".join(part for part in (name, self.state_text(), clock, "run %s" % (self.run_id or "unknown"),
                                              "build %s" % self.build if self.build else "") if part),
                 self.options_line()]
        alerts = []
        if self.preflight is False:
            alerts.append("preflight failed: %s" % ("; ".join(self.preflight_failed) or "no detail"))
        if self.logged.get("error"):
            alerts.append(_plural(self.logged["error"], "error") + " logged")
        if alerts:
            lines.append(" · ".join(alerts))
        return lines

    def _skip_rows(self, stages: Sequence[str]) -> List[Tuple[str, str, str]]:
        return [("  skipped at %s" % stage, str(sum(self.skipped[stage].values())), _top(self.skipped[stage]))
                for stage in stages if sum(self.skipped.get(stage, {}).values())]

    def funnel_rows(self) -> List[Tuple[str, str, str]]:
        """The funnel as (label, count, detail), in pipeline order."""
        totals = self.finding_totals()
        decisions = self.decisions()
        failed = {stage: int(timing[3]) for stage, timing in self._stages.items()}

        def failures(stage: str, *more: str) -> str:
            return ", ".join(part for part in (("%d failed" % failed[stage] if failed.get(stage) else ""),) + more if part)

        rows: List[Tuple[str, str, str]] = [("discovered", str(self.discovered()), "GitHub lists %d in %s" % (
            self.github_total, _plural(self.windows, "window")) if self.windows else "")]
        rows += self._skip_rows(("discovery", "precheck"))
        rows.append(("cloned", str(self.cloned), failures("clone")))
        rows += self._skip_rows(("clone", "contact"))
        rows.append(("queued", str(self.queued), "sinks: %s" % _top(self.families, 4) if self.families else ""))
        if self.deferred:
            rows.append(("  deferred", str(sum(self.deferred.values())), _top(self.deferred)))
        rows.append(("statically analyzed", str(self.analyzed), failures(
            "static", "%d incomplete" % self.incomplete if self.incomplete else "")))
        rows += self._skip_rows(("static",) + tuple(sorted(stage for stage in self.skipped if stage not in SKIP_STAGES)))
        rows.append(("with candidates", str(self.with_candidates), _plural(self.candidates, "candidate") if self.candidates else ""))
        rows.append(("with drivable candidates", str(self.with_drivable), "%d drivable" % self.drivable if self.drivable else ""))
        rows.append(("verified repositories", str(self.verified_repositories()), failures("verify")))
        rows.append(("findings verified", str(totals["verified"]), self.severity_line() if totals["verified"] else ""))
        rows.append(("findings not-reproduced", str(totals["not-reproduced"]), ""))
        rows.append(("findings skipped", str(totals["skipped"]), ""))
        rows.append(("fixes proven", str(totals["fixes"]), "of %d verified" % totals["verified"] if totals["verified"] else ""))
        rows.append(("review decisions", str(sum(decisions.values())), failures("review", _top(decisions, 4))))
        rows.append(("synced executions", str(self.sync_executions), ", ".join(part for part in (
            "%d failed" % self.sync_failed if self.sync_failed else "",
            "%d already on Satori" % self.sync_duplicates if self.sync_duplicates else "") if part)))
        rows.append(("synced issues", str(self.sync_issues), ""))
        return rows

    def funnel_compact(self) -> List[str]:
        """The funnel in six short lines, for a terminal with no room for the table."""
        totals = self.finding_totals()
        decisions = self.decisions()
        published = sum(decisions.get(name, 0) for name in PUBLISH_DECISIONS)
        return [
            "discovered %d · skipped %d" % (self.discovered(), self.skipped_total()),
            "cloned %d · queued %d · deferred %d" % (self.cloned, self.queued, sum(self.deferred.values())),
            "analyzed %d · with candidates %d" % (self.analyzed, self.with_candidates),
            "drivable %d · verified repositories %d" % (self.with_drivable, self.verified_repositories()),
            "verified %d · unproven %d · fixes %d" % (totals["verified"], totals["not-reproduced"] + totals["skipped"],
                                                     totals["fixes"]),
            "published %d · synced %d (%s)" % (published, self.sync_executions, _plural(self.sync_issues, "issue")),
        ]

    def class_rows(self) -> List[List[str]]:
        """One row per vulnerability class, as `CLASS_COLUMNS`; the most verified first."""
        ranked = sorted(self._classes.items(), key=lambda item: (-item[1]["verified"], -item[1]["candidates"], item[0]))
        return [[name] + [str(max(0, counts[column])) for column in ("candidates", "verified", "not-reproduced",
                                                                    "skipped", "fixes", "published")]
                for name, counts in ranked]

    def stage_rows(self) -> List[List[str]]:
        """Runs, mean and longest time and failures per stage, as `STAGE_COLUMNS`."""
        names = [stage for stage in STAGES if stage in self._stages] + sorted(set(self._stages) - set(STAGES))
        return [[stage, "%d" % self._stages[stage][0], util.duration_text(self._stages[stage][1] / max(1, self._stages[stage][0])),
                 util.duration_text(self._stages[stage][2]), "%d" % self._stages[stage][3]] for stage in names]

    def improve_lines(self, now: Optional[float] = None) -> List[str]:
        """Where to improve: the bottleneck first, then what was lost and where time went."""
        lines = ["bottleneck: %s" % self.bottleneck_text()]
        totals = self.finding_totals()
        unproven = totals["not-reproduced"] + totals["skipped"]
        reasons = self._reasons.totals()
        if unproven or reasons:
            lines.append("unproven findings: %d%s" % (max(unproven, 0), " — %s" % _top(reasons, 5, 56) if reasons else ""))
        if self.undrivable:
            lines.append("candidates not drivable: %d — %s" % (sum(self.undrivable.values()), _top(self.undrivable, 5, 56)))
        if self.builds:
            known = [name for name in ("ok", "failed", "timeout") if name in self.builds]
            lines.append("builds: " + " · ".join("%s %d" % (name, self.builds[name])
                                                 for name in known + sorted(set(self.builds) - set(known))))
        if self.skipped:
            merged: Counter = Counter()
            for reasons_of_stage in self.skipped.values():
                merged.update(reasons_of_stage)
            lines.append("repositories skipped: %d — %s" % (self.skipped_total(), _top(merged, 5)))
        if self.finished:
            lines.append("repositories finished: %d — %s" % (sum(self.finished.values()), _top(self.finished, 5)))
        if self._stages:
            lines.append("stages: " + " · ".join(
                "%s %s× mean %s max %s%s" % (stage, runs, mean, longest, ", %s failed" % failed if failed != "0" else "")
                for stage, runs, mean, longest, failed in self.stage_rows()))
        rate = self.rate_text(now)
        if rate:
            lines.append("rates: %s" % rate)
        return lines

    def machine_line(self) -> str:
        """`machine: cpu 41% · mem 6.2/15.6 GB · disk 151 GB free · verify 4/4 running, 7 queued · …`"""
        sample = self.resources
        if not sample:
            return ""
        parts: List[str] = []
        if "cpu" in sample:
            parts.append("cpu %.0f%%" % (100.0 * _number(sample.get("cpu"))))
        if "mem_used_gb" in sample or "mem_total_gb" in sample:
            total = _number(sample.get("mem_total_gb"))
            used = _number(sample.get("mem_used_gb"))
            parts.append("mem %.1f/%.1f GB" % (used, total) if total else "mem %.1f GB used" % used)
        if "disk_free_gb" in sample:
            parts.append("disk %.0f GB free" % _number(sample.get("disk_free_gb")))
        slots, running, queued = (_mapping(sample.get(name)) for name in ("slots", "running", "queued"))
        named = set(slots) | set(running) | set(queued)
        for lane in [lane for lane in LANES if lane in named] + sorted(lane for lane in named - set(LANES) if isinstance(lane, str)):
            counts = []
            if lane in slots:
                counts.append("%d/%d running" % (_count(running.get(lane)), _count(slots.get(lane))))
            elif lane in running:
                counts.append("%d running" % _count(running.get(lane)))
            if lane in queued:
                counts.append("%d queued" % _count(queued.get(lane)))
            parts.append("%s %s" % (_text(lane, 12), ", ".join(counts)))
        github = _mapping(sample.get("github"))
        if github:
            known = [name for name in ("core", "search", "graphql") if name in github]
            parts.append("GitHub left: " + ", ".join("%s %d" % (_text(name, 12), _count(github[name]))
                                                     for name in known + sorted(set(github) - set(known), key=str)))
        return "machine: " + " · ".join(parts) if parts else ""

    def active_rows(self, now: Optional[float] = None) -> List[List[str]]:
        """The running jobs as [repository, stage, latest progress, time], the oldest first."""
        if self.ended or self.orphaned:
            return []
        clock = self._clock(now)
        jobs = sorted(self._active.values(), key=lambda job: clock if job["since"] is None else job["since"])
        return [[job["repository"], job["stage"], job["progress"] or "-",
                 "?" if job["since"] is None else util.duration_text(clock - job["since"])] for job in jobs]

    def finding_rows(self) -> List[List[str]]:
        """The latest verified findings as `FINDING_COLUMNS`, the newest first."""
        return [[record["class"], record["severity"] or "-", record["repository"], record["entry"] or "-",
                 record["fix"] or "-", record["decision"] or "-"]
                for record in reversed(list(self._recent_verified.values()))]

    def unproven_rows(self) -> List[List[str]]:
        """The latest findings that were not verified, as `UNPROVEN_COLUMNS`, the newest first."""
        return [[record["class"], record["severity"] or "-", record["repository"], record["outcome"] or "-",
                 record["reason"] or "-"] for record in reversed(list(self._recent_unproven.values()))]

    def activity_lines(self) -> List[str]:
        return [text for text, _style, _note in self._activity]

    def activity_entries(self) -> List[Tuple[str, str]]:
        """The activity as (line, style); the style is one of "", bold, ok, warn, bad."""
        return [(text, style) for text, style, _note in self._activity]


# ------------------------------------------------------------------------------ plain text

def _grid(rows: Sequence[Sequence[str]], width: Optional[int] = None, *, header: Optional[Sequence[str]] = None,
          flex: Sequence[int] = (0,), right: Sequence[int] = (), gap: int = 2, narrowest: int = 8) -> List[str]:
    """Rows as aligned columns. Wider than `width`, the `flex` columns shrink (the widest
    first) and their cells are clipped; a line is never wrapped."""
    table = ([list(header)] if header else []) + [list(row) for row in rows]
    if not table:
        return []
    columns = max(len(row) for row in table)
    widths = [max(len(row[index]) for row in table if index < len(row)) for index in range(columns)]
    if width is not None:
        over = sum(widths) + gap * (columns - 1) - width
        while over > 0:
            shrinkable = [index for index in flex if index < columns and widths[index] > narrowest]
            if not shrinkable:
                break
            widths[max(shrinkable, key=lambda index: widths[index])] -= 1
            over -= 1
    lines = []
    for row in table:
        cells = []
        for index in range(columns):
            cell = util.clip(row[index] if index < len(row) else "", widths[index])
            cells.append(cell.rjust(widths[index]) if index in right else cell.ljust(widths[index]))
        lines.append((" " * gap).join(cells).rstrip())
    return lines


def render_text(dash: DashboardState, now: Optional[float] = None, *, running: Optional[bool] = None,
                source: str = "", activity: int = 20) -> str:
    """Every panel as plain text: what `--status` prints and what a pipe gets instead of curses.
    `running` is whether a controller holds the lock (`None`: not known, say nothing)."""
    lines = dash.header_lines(now)
    if not dash.events:
        lines = [lines[0], "no events in %s yet" % source if source else lines[1]]
    if running is False:
        lines.append("no pass is running")
    if not dash.events:
        return "\n".join(lines) + "\n"

    def section(title: str, body: Sequence[str], empty: str = "") -> None:
        lines.append("")
        lines.append(title)
        lines.extend("  " + line for line in (body or ([empty] if empty else [])))

    section("Funnel", [("%-25s%8s  %s" % row).rstrip() for row in dash.funnel_rows()])
    section("Classes", _grid(dash.class_rows(), header=CLASS_COLUMNS, right=range(1, 7)) if dash.class_rows() else [],
            "(no candidates yet)")
    section("Verified findings by severity", [dash.severity_line()])
    section("Stages", _grid(dash.stage_rows(), header=STAGE_COLUMNS, right=range(1, 5)) if dash.stage_rows() else [],
            "(no stage has finished)")
    section("Where to improve", dash.improve_lines(now) + [line for line in (dash.machine_line(),) if line])
    jobs = dash.active_rows(now)
    section("Active jobs (%d)" % len(jobs), _grid(jobs, header=("repository", "stage", "progress", "time")) if jobs else [],
            "(none)")
    found = dash.finding_rows()
    section("Verified findings (latest %d)" % len(found), _grid(found, header=FINDING_COLUMNS) if found else [], "(none yet)")
    log = dash.activity_lines()
    shown = log[-activity:] if activity > 0 else []
    section("Activity (last %d of %d)" % (len(shown), dash.activity_total), shown, "(nothing yet)")
    return "\n".join(lines) + "\n"


def _pass_running(root: Path) -> bool:
    try:
        return bool(statedir.StateDir(root).holder())
    except OSError:
        return False


def snapshot(state_dir: util.PathLike) -> str:
    """The panels of the latest pass in `state_dir`, as plain text, read from its events file."""
    root = Path(state_dir).expanduser()
    # Asked before reading: whatever a controller wrote before it let go of the lock is then in the file.
    running = _pass_running(root)
    dash = DashboardState()
    events = root / statedir.EVENTS_NAME
    for event in next(statedir.follow_events(events)):
        dash.apply(event)
    dash.orphaned = bool(dash.events) and not running and not dash.ended
    dash.stop_requested = running and stop_requested(root)
    return render_text(dash, running=running, source=str(events))


# ------------------------------------------------------------------------------ stop and control

def read_control(state_dir: util.PathLike) -> Dict[str, Any]:
    value = util.read_json(Path(state_dir).expanduser() / statedir.CONTROL_NAME, {})
    return value if isinstance(value, dict) else {}


def write_control(state_dir: util.PathLike, verify: Optional[int], static: Any = KEEP) -> Dict[str, Any]:
    """Ask the controller for slot counts through `control.json`; returns what was written.

    `None` hands a lane back to the controller (automatic). `static=KEEP` leaves the static
    count as the file has it (`null` when it has none). `request` is one more than the
    file's: the controller applies a request it has not seen yet.
    """
    root = Path(state_dir).expanduser()
    before = read_control(root)

    def whole(value: Any) -> Optional[int]:
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    def slots(value: Optional[int]) -> Optional[int]:
        return None if value is None else max(1, min(MAX_SLOTS, int(value)))

    value = {"verify": slots(verify), "static": whole(before.get("static")) if static == KEEP else slots(static),
             "request": max(0, whole(before.get("request")) or 0) + 1}
    util.write_json(root / statedir.CONTROL_NAME, value)
    return value


def request_stop(state_dir: util.PathLike) -> Path:
    """Ask the pass in `state_dir` to stop safely (its stop flag); returns the flag's path."""
    root = Path(state_dir).expanduser()
    statedir.StateDir(root).request_stop()
    return root / statedir.STOP_NAME


def stop_requested(state_dir: util.PathLike) -> bool:
    return (Path(state_dir).expanduser() / statedir.STOP_NAME).exists()


# ------------------------------------------------------------------------------ drawing

class View:
    """What the operator toggled and what the view knows beyond the events. `render` clamps
    the scroll positions to what is on screen."""

    def __init__(self, watch: bool = True) -> None:
        self.watch = watch
        self.running: Optional[bool] = None   # a controller holds the lock (watch) / the child lives
        self.source = ""                      # the events file, named while it is still empty
        self.help = False
        self.help_scroll = 0
        self.findings_full = False
        self.findings_scroll = 0              # rows down from the newest finding
        self.scroll = 0                       # activity lines back from the newest
        self.page = 5                         # rows of the scrolled panel, as last drawn
        self.message = ""                     # a transient footer text (a prompt, an answer)
        self.notice = ""                      # a standing one: how a pass started here ended
        self.requested = ""                   # a slot request the controller has not confirmed
        self.now: Optional[float] = None      # a fixed clock, for tests


class TextCanvas:
    """A canvas of plain characters: what `render` draws when there is no terminal (tests,
    `render_frame`). A curses window is the other one."""

    def __init__(self, width: int, height: int) -> None:
        self.width = max(0, int(width))
        self.height = max(0, int(height))
        self.cells = [[" "] * self.width for _ in range(self.height)]
        self.styles: Dict[Tuple[int, int], str] = {}

    def put(self, y: int, x: int, text: str, style: str = "") -> None:
        if not (0 <= y < self.height and 0 <= x < self.width):
            return
        column = x
        for char in _fit(text.translate(_UNPRINTABLE), self.width - x):
            wide = _char_width(char)
            if wide == 0:
                continue
            self.cells[y][column] = char
            if wide == 2 and column + 1 < self.width:
                self.cells[y][column + 1] = ""
            column += wide
        if style:
            self.styles[(y, x)] = style

    def lines(self) -> List[str]:
        return ["".join(row).rstrip() for row in self.cells]

    def text(self) -> str:
        return "\n".join(self.lines())


def _char_width(char: str) -> int:
    if unicodedata.combining(char):
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def _fit(text: str, width: int) -> str:
    """The start of `text` that fits `width` terminal columns."""
    if width <= 0:
        return ""
    if text.isascii():
        return text[:width]
    out = []
    used = 0
    for char in text:
        used += _char_width(char)
        if used > width:
            break
        out.append(char)
    return "".join(out)


def _flow(line: str, width: int) -> List[str]:
    """A long `a · b · c` (or `a, b, c`) line on as few rows as its separators allow; a part
    is never split (drawing clips it)."""
    if len(line) <= width or width < 24:
        return [line]
    separator = " · " if " · " in line else ", "
    rows: List[str] = []
    current = ""
    for part in line.split(separator):
        if current and len(current) + len(separator) + len(part) > width:
            rows.append(current)
            current = "  " + part
        else:
            current = part if not current else current + separator + part
    rows.append(current)
    return rows


def _allocate(available: int, floors: Sequence[int], comfort: Sequence[int], wants: Sequence[int]) -> List[int]:
    """Heights for the stacked panels: their floors first, then towards what is comfortable,
    then towards what each wants, a row at a time in turn; the last panel takes what is left."""
    available = max(0, available)
    heights = list(floors)
    while sum(heights) > available:
        heights[heights.index(max(heights))] -= 1
    free = available - sum(heights)
    for targets in (comfort, wants):
        grew = True
        while free > 0 and grew:
            grew = False
            for index, target in enumerate(targets):
                if free > 0 and heights[index] < target:
                    heights[index] += 1
                    free -= 1
                    grew = True
    heights[-1] += free
    return heights


def _put(canvas: Any, y: int, x: int, text: str, width: int, style: str = "") -> None:
    """Draw `text` in `width` columns; cut short, it ends in an ellipsis, so half a number is
    never read as the number."""
    if width <= 0:
        return
    fitted = _fit(text, width)
    if len(fitted) < len(text) and width > 1:
        fitted = _fit(text, width - 1) + "…"
    canvas.put(y, x, fitted, style)


def _title(canvas: Any, y: int, x: int, width: int, text: str, note: str = "") -> None:
    """A panel title: bold, then a note or a rule to the panel's edge."""
    _put(canvas, y, x, text, width, "bold")
    rest = width - len(text) - 1
    if rest > 0:
        _put(canvas, y, x + len(text) + 1, note or "─" * rest, rest, "dim")


def _funnel_style(text: str) -> str:
    head = text.strip()
    if head.startswith(("skipped", "deferred")):
        return "warn"
    if head.startswith(("verified", "findings verified", "fixes", "synced", "published")):
        return "ok"
    return ""


def _finding_style(decision: str) -> str:
    """Green for a verified finding, yellow once the review holds or rejects it."""
    return "ok" if decision in PUBLISH_DECISIONS or decision == "-" else "warn"


def _class_table(rows: Sequence[Sequence[str]], width: int) -> Tuple[str, List[Tuple[str, str]]]:
    """The class table for `width` columns: its header and (line, style) rows. Too narrow for
    every column, it keeps candidates, verified, fixes and published, then the first two."""
    keep = list(range(7)) if width >= 44 else [0, 1, 2, 5, 6] if width >= 30 else [0, 1, 2]
    table = [[row[index] for index in keep] for row in rows]
    header = ["Classes"] + [CLASS_COLUMNS[index] for index in keep[1:]]
    lines = _grid(table, width, header=header, right=range(1, len(keep)), gap=1, narrowest=7)
    return lines[0], [(line, "ok" if row[2] != "0" else "") for line, row in zip(lines[1:], rows)]


def render(canvas: Any, dash: DashboardState, view: View) -> None:
    """Draw the whole dashboard on `canvas` (anything with `width`, `height` and
    `put(y, x, text, style)`). Lines are clipped, never wrapped; any size is safe."""
    width, height = canvas.width, canvas.height
    if width < MIN_WIDTH or height < MIN_HEIGHT:
        _put(canvas, 0, 0, "terminal too small (%dx%d, needs %dx%d)" % (width, height, MIN_WIDTH, MIN_HEIGHT), width, "warn")
        return
    now = view.now
    short = height < 30   # every row counts: two header lines, no title over the improve lines
    header = dash.header_lines(now)
    alert = len(header) > 2
    if not dash.events and view.source:
        header[1:] = ["waiting for a pass: no events in %s yet" % view.source]
    elif alert and short:
        del header[1]     # no room for both: what needs saying goes before the options
    elif not alert:
        header[1:] = _flow(header[1], width)   # the options take a third line when nothing else needs it
    header = header[: 2 if short else 3]
    for row, line in enumerate(header):
        _put(canvas, row, 0, line, width, (dash.state_style() + " bold").strip() if row == 0
             else "bad" if alert and row == len(header) - 1 else "dim")
    top = len(header)
    available = height - 1 - top

    funnel = dash.funnel_rows()
    compact = dash.funnel_compact()
    classes = dash.class_rows()
    block: List[str] = []
    improve = dash.improve_lines(now)
    for line in improve[:1] + [text for text in (dash.machine_line(), view.requested) if text] + improve[1:]:
        block.extend(_flow(line, width))
    jobs = dash.active_rows(now)
    titled = 0 if short else 1
    want_improve = titled + len(block)
    want_jobs = 1 + max(1, min(len(jobs), MAX_ACTIVE_ROWS))
    roomy = 1 + len(funnel) + want_improve + want_jobs + 10 <= available
    left = min(84, max(34, width // 2 - 1, width - 48)) if roomy else max(33, min(44, width // 2 - 1))
    if not roomy:
        compact = [row for line in compact for row in _flow(line, left)]
    funnel_height = len(funnel) if roomy else len(compact)
    want_top = 1 + max(funnel_height, min(max(1, len(classes)), funnel_height + 4))
    heights = _allocate(available, (4, 2, 2, 4), (min(want_top, 7), min(want_improve, 4), min(want_jobs, 4), 6),
                        (want_top, want_improve, want_jobs, max(6, available // 3)))

    # -- the funnel beside the classes
    y, rows = top, heights[0] - 1
    right_x = left + 2
    right = min(width - right_x, 72)
    if heights[0] > 0:
        _title(canvas, y, 0, left, "Funnel")
        if roomy:
            for index, (label, count, detail) in enumerate(funnel[:rows]):
                _put(canvas, y + 1 + index, 0, "%-25s%7s" % (label, count), left, _funnel_style(label))
                _put(canvas, y + 1 + index, 34, detail, left - 34, "dim")
        else:
            for index, line in enumerate(compact[:rows]):
                _put(canvas, y + 1 + index, 0, line, left, _funnel_style(line))
        if classes:
            head, body = _class_table(classes, right)
            _put(canvas, y, right_x, head, right, "bold")
            hidden = len(body) - rows
            for index, (line, style) in enumerate(body[:rows]):
                if hidden > 0 and index == rows - 1:
                    line, style = "… %d more classes" % (hidden + 1), "dim"
                _put(canvas, y + 1 + index, right_x, line, right, style)
        else:
            _title(canvas, y, right_x, right, "Classes")
            if rows > 0:
                _put(canvas, y + 1, right_x, "(no candidates yet)", right, "dim")

    # -- where to improve, and the machine
    y, rows = y + heights[0], heights[1] - titled
    if heights[1] > 0:
        if titled:
            _title(canvas, y, 0, width, "Where to improve")
        word = dash.bottleneck()
        for index, line in enumerate(block[:rows]):
            style = ""
            if line.startswith("bottleneck:"):
                style = "warn" if word in ("verification", "static", "review", "draining") else ""
            elif line.startswith("requested:"):
                style = "warn"
            _put(canvas, y + titled + index, 0, line, width, style)

    # -- active jobs
    y, rows = y + heights[1], heights[2] - 1
    if heights[2] > 0:
        shown = jobs[: max(0, rows)]
        _title(canvas, y, 0, width, "Active jobs (%d)" % len(jobs),
               "the %d longest-running shown" % len(shown) if len(shown) < len(jobs) else "")
        if not jobs and rows > 0:
            _put(canvas, y + 1, 0, "(none)", width, "dim")
        for index, line in enumerate(_grid(shown, width, flex=(0, 2), right=(3,), narrowest=12)):
            _put(canvas, y + 1 + index, 0, line, width)

    # -- findings and activity share what is left
    y, rows = y + heights[2], heights[3]
    found = dash.finding_rows()
    if view.findings_full:
        _draw_findings(canvas, y, rows, width, dash, view)
    else:
        share = 1 if not found else 1 + min(len(found), max(1, rows // 4))
        share = max(0, min(share, rows - 2))
        if share > 0:
            _title(canvas, y, 0, width, "Findings (%d verified)" % dash.finding_totals()["verified"],
                   " · ".join(FINDING_COLUMNS) if found else "none verified yet")
            for index, (line, row) in enumerate(zip(_grid(found[: share - 1], width, flex=(2, 3), narrowest=12), found)):
                _put(canvas, y + 1 + index, 0, line, width, _finding_style(row[5]))
        _draw_activity(canvas, y + share, rows - share, width, dash, view)

    _draw_footer(canvas, height - 1, width, view)
    if view.help:
        _draw_help(canvas, width, height, view)


def _draw_findings(canvas: Any, y: int, rows: int, width: int, dash: DashboardState, view: View) -> None:
    """The lower area as one list: every recent verified finding, then the unproven ones."""
    if rows <= 0:
        return
    found = dash.finding_rows()
    unproven = dash.unproven_rows()
    body: List[Tuple[str, str]] = []
    if found:
        table = _grid(found, width, header=FINDING_COLUMNS, flex=(2, 3), narrowest=12)
        body.append((table[0], "dim"))
        body.extend((line, _finding_style(row[5])) for line, row in zip(table[1:], found))
    else:
        body.append(("(none verified yet)", "dim"))
    if unproven:
        table = _grid(unproven, width, header=UNPROVEN_COLUMNS, flex=(2, 4), narrowest=12)
        body.append(("", ""))
        body.append(("Not proven (latest %d)" % len(unproven), "bold"))
        body.append((table[0], "dim"))
        body.extend((line, "warn" if row[3] == "skipped" else "") for line, row in zip(table[1:], unproven))
    visible = rows - 1
    view.page = max(1, visible)
    view.findings_scroll = max(0, min(view.findings_scroll, len(body) - visible))
    _title(canvas, y, 0, width, "Findings (%d verified)" % dash.finding_totals()["verified"],
           "f: back to findings and activity%s" % (" · row %d" % (view.findings_scroll + 1) if view.findings_scroll else ""))
    for index, (line, style) in enumerate(body[view.findings_scroll: view.findings_scroll + visible]):
        _put(canvas, y + 1 + index, 0, line, width, style)


def _draw_activity(canvas: Any, y: int, rows: int, width: int, dash: DashboardState, view: View) -> None:
    if rows <= 0:
        return
    entries = dash.activity_entries()
    visible = rows - 1
    view.page = max(1, visible)
    view.scroll = max(0, min(view.scroll, len(entries) - visible))
    _title(canvas, y, 0, width, "Activity", "%d lines back · End: newest" % view.scroll if view.scroll else "")
    last = len(entries) - view.scroll
    for index, (line, style) in enumerate(entries[max(0, last - visible): last]):
        _put(canvas, y + 1 + index, 0, line, width, style)


def _draw_footer(canvas: Any, y: int, width: int, view: View) -> None:
    x = 0
    notice = view.message or view.notice or ("no pass is running" if view.watch and view.running is False else "")
    if notice:
        _put(canvas, y, 0, notice, width, "warn bold")
        x = len(notice) + 3
    keys = "h help · %s · +/- verify slots · a auto · f findings · ↑↓ scroll" % (
        "q close · s stop" if view.watch else "q close" if view.running is False else "q stop, then close")
    _put(canvas, y, x, keys, width - x, "dim")


def _draw_help(canvas: Any, width: int, height: int, view: View) -> None:
    inner = min(width - 4, max(len(line) for line in HELP) + 2)
    visible = min(len(HELP), height - 2)
    view.page = max(1, visible)
    view.help_scroll = max(0, min(view.help_scroll, len(HELP) - visible))
    x = (width - inner - 2) // 2
    y = (height - visible - 2) // 2
    more = " Help · arrows scroll · h closes " if visible < len(HELP) else " Help · h closes "
    margin = min(2, x)
    for row in range(y, y + visible + 2):   # a blank margin sets the box off from what it covers
        _put(canvas, row, x - margin, " " * (inner + 2 + 2 * margin), inner + 2 + 2 * margin)
    _put(canvas, y, x, ("┌─" + more + "─" * inner)[: inner + 1] + "┐", inner + 2, "bold")
    for index, line in enumerate(HELP[view.help_scroll: view.help_scroll + visible]):
        _put(canvas, y + 1 + index, x, "│", 1, "bold")
        _put(canvas, y + 1 + index, x + 1, (" " + line).ljust(inner)[:inner], inner, "" if line.startswith(" ") else "bold")
        _put(canvas, y + 1 + index, x + 1 + inner, "│", 1, "bold")
    _put(canvas, y + 1 + visible, x, "└" + "─" * inner + "┘", inner + 2, "bold")


def render_frame(dash: DashboardState, width: int = 80, height: int = 24, view: Optional[View] = None) -> str:
    """The dashboard as it would be drawn on a `width` × `height` terminal, as text."""
    canvas = TextCanvas(width, height)
    render(canvas, dash, view or View())
    return canvas.text()


class _CursesCanvas:
    """A curses window as a canvas. Colour when the terminal has it, plain otherwise."""

    def __init__(self, window: Any) -> None:
        self.window = window
        self.height, self.width = window.getmaxyx()
        # What curses itself will encode with: the C library's locale, not Python's preference.
        self.utf8 = "utf" in str(getattr(window, "encoding", "") or "").lower()
        self.attributes: Dict[str, int] = {"": 0, "bold": curses.A_BOLD, "dim": curses.A_DIM}
        colours = (("ok", curses.COLOR_GREEN), ("warn", curses.COLOR_YELLOW), ("bad", curses.COLOR_RED))
        try:
            if curses.has_colors():
                try:
                    curses.use_default_colors()
                    background = -1
                except curses.error:
                    background = curses.COLOR_BLACK
                for pair, (name, colour) in enumerate(colours, 1):
                    curses.init_pair(pair, colour, background)
                    self.attributes[name] = curses.color_pair(pair)
        except curses.error:
            pass
        self.attributes.setdefault("ok", 0)
        self.attributes.setdefault("warn", 0)
        self.attributes.setdefault("bad", curses.A_BOLD)

    def begin(self) -> None:
        self.height, self.width = self.window.getmaxyx()
        self.window.erase()

    def resized(self) -> None:
        try:
            curses.update_lines_cols()
        except (AttributeError, curses.error):
            pass
        self.window.clear()   # a resize leaves stale cells behind: repaint everything, once

    def put(self, y: int, x: int, text: str, style: str = "") -> None:
        if not (0 <= y < self.height and 0 <= x < self.width):
            return
        text = _fit(text.translate(_UNPRINTABLE), self.width - x)
        if not text:
            return
        if not self.utf8:
            text = text.translate(_ASCII).encode("ascii", "replace").decode("ascii")
        attribute = 0
        for part in style.split():
            attribute |= self.attributes.get(part, 0)
        try:
            self.window.addstr(y, x, text, attribute)
        except curses.error:
            pass   # the bottom-right cell: it is written, then the cursor has nowhere to go
        except (UnicodeError, ValueError):
            try:
                self.window.addstr(y, x, text.encode("ascii", "replace").decode("ascii"), attribute)
            except (curses.error, ValueError):
                pass

    def end(self) -> None:
        self.window.noutrefresh()
        curses.doupdate()


# ------------------------------------------------------------------------------ the view's controller

class _Child:
    """The controller as a child in its own process group; its output arrives line by line."""

    def __init__(self, argv: Sequence[str]) -> None:
        self.process = subprocess.Popen(
            list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            encoding="utf-8", errors="replace", bufsize=1, start_new_session=True)
        self._lines: "queue.Queue[str]" = queue.Queue()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        try:
            assert self.process.stdout is not None
            for line in self.process.stdout:
                self._lines.put(line.rstrip("\r\n"))
        except (OSError, ValueError):
            pass

    def drain(self) -> List[str]:
        lines = []
        while True:
            try:
                lines.append(self._lines.get_nowait())
            except queue.Empty:
                return lines

    def poll(self) -> Optional[int]:
        return self.process.poll()

    def wait(self, timeout: Optional[float] = None) -> int:
        return self.process.wait(timeout=timeout)

    def signal(self, number: int) -> None:
        util.kill_group(self.process, number)

    def close(self) -> None:
        """After the child ended: its last lines are read, then the pipe is closed. A
        grandchild that still writes to the pipe keeps it (and the reader) until it ends."""
        self._reader.join(timeout=2.0)
        if not self._reader.is_alive() and self.process.stdout is not None:
            self.process.stdout.close()


class Dashboard:
    """What the view does besides drawing: follow the events, keep what the operator toggled
    and act on keys. It needs no terminal, so tests drive it with `poll`, `key` and `frame`."""

    def __init__(self, state_dir: util.PathLike, *, watch: bool = True, from_start: bool = True,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.root = Path(state_dir).expanduser()
        self.watch = watch
        self.dash = DashboardState()
        self.view = View(watch=watch)
        self.view.source = str(self.root / statedir.EVENTS_NAME)
        self.child: Optional[_Child] = None
        self.exit_code: Optional[int] = None
        self.stop_asked = False
        self.on_line: Optional[Callable[[str], None]] = None
        self._clock = clock
        self._events: Iterator[List[Dict[str, Any]]] = statedir.follow_events(self.root / statedir.EVENTS_NAME,
                                                                              from_start=from_start)
        if not from_start:
            next(self._events)   # pin the end of the file now: only what comes later is this pass
        self._probed: Optional[float] = None
        self._armed: Optional[float] = None
        self._message_until = 0.0
        self._pending: Optional[Tuple[Optional[int], float]] = None
        self._seen_activity = 0

    def attach(self, child: _Child) -> None:
        self.child = child
        self.view.running = True

    def live(self) -> bool:
        """Whether a pass is there to stop or to give slots to."""
        return self.exit_code is None if self.child is not None else bool(self.view.running)

    def say(self, message: str, seconds: float = 4.0) -> None:
        self.view.message = message
        self._message_until = self._clock() + seconds

    # -- reading ----------------------------------------------------------------------
    def poll(self) -> None:
        """Fold in what the pass wrote since the last call."""
        now = self._clock()
        probe = self._probed is None or now - self._probed >= PROBE_S
        if probe and self.child is None:
            # Before the read: what a controller wrote before it let go of the lock is then seen.
            self.view.running = _pass_running(self.root)
        self._read()
        if self.child is not None and self.exit_code is None:
            code = self.child.poll()
            if code is not None:
                time.sleep(0.05)   # its last lines and events
                self._read()
                self.exit_code = code
                self.view.running = False
                self.view.notice = "the pass has ended (exit code %d)" % code
                self.view.message = ""   # whatever was being said about a pass that still ran
                self.dash.controller_exited(code)
        if probe:
            self._probed = now
            flagged = stop_requested(self.root)
            if self.child is None:
                self.dash.orphaned = bool(self.dash.events) and not self.view.running and not self.dash.ended
                self.stop_asked = self.stop_asked and flagged   # a later pass starts without the flag
            self.dash.stop_requested = self.live() and (self.stop_asked or flagged)
        if self.view.message and now >= self._message_until:
            self.view.message = ""
        if self._pending is not None:
            wanted, since = self._pending
            applied = wanted is not None and self.dash.slots().get("verify") == wanted
            if applied or now - since > PENDING_S or not self.live():
                if wanted is not None and not applied and self.live():
                    self.say("the pass has not applied the request for %s" % _plural(wanted, "verify slot"), 8.0)
                self._pending = None
                self.view.requested = ""
        added = self.dash.activity_total - self._seen_activity
        if added > 0 and self.view.scroll > 0:
            self.view.scroll += added   # scrolled back, the lines on screen stay where they are
        self._seen_activity = self.dash.activity_total

    def _read(self) -> None:
        for event in next(self._events):
            self.dash.apply(event)
        if self.child is not None:
            for line in self.child.drain():
                self.dash.note(line)
                if self.on_line is not None:
                    self.on_line(line)

    def frame(self, canvas: Any) -> None:
        render(canvas, self.dash, self.view)

    # -- keys -------------------------------------------------------------------------
    def key(self, code: int) -> bool:
        """Act on one key; true when the view should close."""
        view = self.view
        if code in (ord("h"), ord("?")):
            view.help = not view.help
            view.help_scroll = 0
        elif view.help and code in (KEY_ESCAPE, ord("q")):
            view.help = False   # q with the help open closes the help, not the pass
        elif view.help and code not in (KEY_INTERRUPT, KEY_UP, KEY_DOWN, KEY_PPAGE, KEY_NPAGE, KEY_HOME, KEY_END):
            pass                # nothing happens to a pass behind the help
        elif code in (ord("q"), KEY_INTERRUPT):
            return self._quit(code == KEY_INTERRUPT)
        elif code == ord("s"):
            self._stop_key()
        elif code in (ord("+"), ord("=")):
            self._slots(1)
        elif code in (ord("-"), ord("_")):
            self._slots(-1)
        elif code == ord("a"):
            self._automatic()
        elif code == ord("f"):
            view.findings_full = not view.findings_full
            view.findings_scroll = 0
        elif code in (KEY_UP, ord("k")):
            self._scroll(1)
        elif code in (KEY_DOWN, ord("j")):
            self._scroll(-1)
        elif code == KEY_PPAGE:
            self._scroll(view.page)
        elif code == KEY_NPAGE:
            self._scroll(-view.page)
        elif code == KEY_HOME:
            self._scroll(MAX_ACTIVITY)
        elif code == KEY_END:
            self._scroll(-MAX_ACTIVITY)
        return False

    def _scroll(self, back: int) -> None:
        """`back` rows towards the older end; `render` clamps to what there is."""
        view = self.view
        if view.help:
            view.help_scroll = max(0, view.help_scroll - back)
        elif view.findings_full:
            view.findings_scroll = max(0, view.findings_scroll - back)   # the newest finding is on top
        else:
            view.scroll = max(0, view.scroll + back)

    def _quit(self, interrupted: bool) -> bool:
        if self.child is None or self.exit_code is not None:
            return True
        if not self.stop_asked:
            self._ask_stop()
            self.say("stopping safely: running jobs finish first; q closes once the pass has ended", 8.0)
            return False
        if interrupted:
            return True   # Ctrl-C again leaves the view; `run_dashboard` then waits for the pass
        self.say("the pass is still draining; q closes once it has ended")
        return False

    def _ask_stop(self) -> None:
        try:
            request_stop(self.root)
        except OSError as error:
            self.say("could not write the stop flag: %s" % error)
            return
        self.stop_asked = True
        self.dash.stop_requested = True
        self.dash.note("stop requested from the dashboard: running jobs finish, nothing new starts")

    def _stop_key(self) -> None:
        if not self.watch:
            self.say("q stops the pass safely")
        elif not self.live():
            self.say("no pass is running")
        elif self.stop_asked or self.dash.stop_requested or self.dash.stopping:
            self.say("the pass is already stopping")
        elif self._armed is not None and self._clock() - self._armed <= STOP_CONFIRM_S:
            self._armed = None
            self._ask_stop()
            if self.stop_asked:
                self.say("stop requested: the pass drains its running jobs")
        else:
            self._armed = self._clock()
            self.say("press s again within %d s to stop the running pass" % STOP_CONFIRM_S, STOP_CONFIRM_S)

    def _slots(self, change: int) -> None:
        if not self.live():
            self.say("no pass is running")
            return
        current = self._pending[0] if self._pending is not None and self._pending[0] is not None \
            else self.dash.slots().get("verify")
        if not current:
            self.say("the verify slot count is not known yet")
            return
        wanted = max(1, min(self.dash.slot_ceiling("verify"), current + change))
        if wanted == current:
            self.say("verify slots are already at %s (%d)" % ("the fewest" if change < 0 else "the most the pass takes", current))
            return
        self._control(wanted, KEEP)

    def _automatic(self) -> None:
        if not self.live():
            self.say("no pass is running")
            return
        self._control(None, None)

    def _control(self, verify: Optional[int], static: Any) -> None:
        try:
            written = write_control(self.root, verify, static)
        except OSError as error:
            self.say("could not write %s: %s" % (statedir.CONTROL_NAME, error))
            return
        self._pending = (written["verify"], self._clock())
        if written["verify"] is None:
            self.view.requested = "requested: slots back to the controller (request %d)" % written["request"]
        else:
            self.view.requested = "requested: %s (request %d), waiting for the pass to apply it" % (
                _plural(written["verify"], "verify slot"), written["request"])
        self.say(self.view.requested.replace("requested: ", "asked for "))


# ------------------------------------------------------------------------------ running it

def _interactive() -> bool:
    """Whether standard output is a terminal curses can draw on (one that can move its cursor)."""
    if curses is None:
        return False
    try:
        if not sys.stdout.isatty():
            return False
        curses.setupterm(fd=sys.stdout.fileno())
        return curses.tigetstr("cup") is not None
    except (AttributeError, OSError, ValueError, curses.error):
        return False


def _emit(text: str, stream: Any = None) -> None:
    """Print, unless the terminal is gone."""
    try:
        target = stream if stream is not None else sys.stdout
        target.write(text if text.endswith("\n") else text + "\n")
        target.flush()
    except (OSError, ValueError):
        pass


def _loop(window: Any, board: Dashboard) -> None:
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    try:
        curses.set_escdelay(25)
    except (AttributeError, curses.error):
        pass
    window.keypad(True)
    window.timeout(100)
    canvas = _CursesCanvas(window)
    due = 0.0
    dirty = True
    while True:
        try:
            now = time.monotonic()
            if now >= due:
                board.poll()
                due = now + POLL_S
                dirty = True
            if dirty:
                canvas.begin()
                board.frame(canvas)
                canvas.end()
                dirty = False
            asked = time.monotonic()
            code = window.getch()
            if code == -1:
                if time.monotonic() - asked < 0.05:
                    time.sleep(0.1)   # input that is closed answers at once: do not spin
                continue
            if code == KEY_RESIZE:
                canvas.resized()
            elif board.key(code):
                return
        except KeyboardInterrupt:   # wherever it lands, Ctrl-C is a key
            if board.key(KEY_INTERRUPT):
                return
        dirty = True


def _show(board: Dashboard) -> bool:
    """Run the curses view until it closes; false when this terminal cannot show it."""
    try:
        locale.setlocale(locale.LC_CTYPE, "")   # curses encodes with the C library's locale
    except locale.Error:
        pass
    try:
        curses.wrapper(_loop, board)   # the wrapper restores the terminal whatever happens inside
    except curses.error:
        return False
    return True


def _relay(board: Dashboard) -> None:
    """No terminal: pass the controller's lines on until it ends."""
    board.on_line = lambda line: _emit(line, sys.stderr)
    while board.exit_code is None:
        try:
            board.poll()
            if board.exit_code is None:
                time.sleep(POLL_S)
        except KeyboardInterrupt:
            if board.key(KEY_INTERRUPT):
                return


def _finish(board: Dashboard) -> int:
    """The child's exit code. A view that closed first asks the pass to stop safely and waits
    for it: closing a window never kills work half-way. Ctrl-C while waiting terminates it."""
    child = board.child
    if child is None:
        return 0
    if child.poll() is None:
        if not board.stop_asked:
            try:
                request_stop(board.root)
            except OSError:
                pass
        _emit("rsonline: waiting for the pass to stop safely (Ctrl-C terminates it)", sys.stderr)
        try:
            child.wait()
        except KeyboardInterrupt:
            child.signal(signal.SIGTERM)
            try:
                child.wait(timeout=TERMINATE_GRACE_S)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                child.signal(signal.SIGKILL)
                child.wait()
    code = child.wait()
    child.close()
    try:
        board.poll()   # its last lines and events
    except Exception:  # noqa: BLE001 - the exit code matters more than the last frame
        pass
    return 128 - code if code < 0 else code


class _Signals:
    """SIGTERM and SIGHUP as Ctrl-C while the view is up: the terminal is restored and a
    child pass is stopped safely instead of being orphaned."""

    def __enter__(self) -> "_Signals":
        self.previous: Dict[int, Any] = {}
        if threading.current_thread() is threading.main_thread():
            for name in ("SIGTERM", "SIGHUP"):
                number = getattr(signal, name, None)
                if number is not None:
                    try:
                        self.previous[number] = signal.signal(number, self._raise)
                    except (OSError, ValueError):
                        pass
        return self

    @staticmethod
    def _raise(number: int, frame: Any) -> None:
        raise KeyboardInterrupt

    def __exit__(self, *exc: Any) -> None:
        for number, handler in self.previous.items():
            try:
                signal.signal(number, handler)
            except (OSError, ValueError):
                pass


def run_dashboard(state_dir: util.PathLike, child_argv: Optional[Sequence[str]] = None, *, watch: bool = False) -> int:
    """Show the pass in `state_dir` until the view closes.

    `watch=True` (or no `child_argv`) attaches to the events file and starts nothing;
    returns 0. With `child_argv`, that command is started as the controller and its exit
    code is returned. When standard output is not a terminal there is no curses: watching
    prints one plain-text snapshot, and a child's lines are passed on to standard error and
    the snapshot is printed when it has ended.
    """
    root = Path(state_dir).expanduser()
    if watch or not child_argv:
        if _interactive():
            try:
                with _Signals():
                    if _show(Dashboard(root, watch=True)):
                        return 0
            except KeyboardInterrupt:
                return 0
        _emit(snapshot(root))
        return 0

    board = Dashboard(root, watch=False, from_start=not (root / statedir.EVENTS_NAME).exists())
    try:
        board.attach(_Child([str(part) for part in child_argv]))
    except OSError as error:
        _emit("rsonline: could not start %s: %s" % (child_argv[0], error), sys.stderr)
        return 127
    shown = False
    with _Signals():
        try:
            shown = _interactive() and _show(board)
            if not shown:
                _relay(board)
        except KeyboardInterrupt:
            pass   # the view is gone; the pass is stopped below
        finally:
            code = _finish(board)
    if shown:
        _emit("\n".join(board.dash.header_lines() + board.dash.funnel_compact()))
    else:
        _emit(render_text(board.dash, running=None, source=board.view.source))
    return code

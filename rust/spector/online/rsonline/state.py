"""The durable state of an online pass, in one directory (`--out`).

    online.lock        held (flock) by the running controller
    events.jsonl       one JSON object per line: everything the dashboard and the status
                       report show is derived from these
    ledger.jsonl       one line per repository that reached a final outcome; a later pass
                       skips those it lists
    handed.jsonl       one line per repository discovery handed over; those that never
                       reached an outcome are taken up again by the next pass
    discovery.json     the `pushed:` windows already walked
    sync.json          Satori synchronizations (pending, then confirmed)
    control.json       live changes asked by the dashboard (slot counts)
    stop.flag          a graceful stop was asked for
    runs/<run id>/     checkouts, reports, logs and peer reviews of one pass (private)

Events are appended under a lock and flushed line by line, so a reader that follows the
file sees whole lines only.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import secrets
import socket
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from . import util

LOCK_NAME = "online.lock"
EVENTS_NAME = "events.jsonl"
LEDGER_NAME = "ledger.jsonl"
STOP_NAME = "stop.flag"
CONTROL_NAME = "control.json"
DISCOVERY_NAME = "discovery.json"
HANDED_NAME = "handed.jsonl"
SYNC_NAME = "sync.json"
RUNS_DIR = "runs"

#: Outcomes that were this host's fault or a budget's: the repository is tried again.
RETRY_OUTCOMES = frozenset({"clone-failed", "infrastructure", "interrupted", "sync-failed", "review-failed", "model-paused",
                            "contactability-unknown", "timeout", "rate-limited"})
#: Outcomes decided without a scan: cheap to decide again when the repository is pushed again.
CHEAP_OUTCOMES = frozenset({"no-web-framework", "unsupported-framework", "no-sink-apis", "empty", "oversized", "library",
                            "unlicensed", "no-contact-channel", "intentionally-vulnerable"})
#: Outcomes that are never revisited: Satori holds the result.
CLOSED_OUTCOMES = frozenset({"synced", "already-reported"})
#: A repository that was scanned is scanned again only after this long, and only when it
#: was pushed since: active repositories are pushed many times a day.
RESCAN_AFTER_S = 7 * 86400.0
#: A repository that left the pool for more promising ones: cloned again only to enter it.
DEFERRED = "deferred"
#: owner|finding fingerprint -> the repository that finding was published for.
OWNER_FINDINGS_NAME = "owner-findings.json"


class LockHeld(RuntimeError):
    def __init__(self, path: Path, holder: Dict[str, Any]) -> None:
        self.holder = holder
        super().__init__("another online pass (pid %s, run %s) uses %s" % (holder.get("pid"), holder.get("run_id"), path))


def repo_dirname(full_name: str, revision: str = "") -> str:
    """A directory name for `owner/repo` that cannot leave its parent or collide."""
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", full_name.replace("/", "__")).lstrip(".") or "repo"
    if safe != full_name.replace("/", "__"):
        safe += "-" + hashlib.sha256(full_name.encode("utf-8")).hexdigest()[:8]
    return "%s-%s" % (safe[:120], revision[:12]) if revision else safe[:120]


class StateDir:
    def __init__(self, root: util.PathLike) -> None:
        self.root = Path(root).expanduser().resolve()
        self.run_id = ""
        self._lock_handle: Optional[Any] = None
        self._events_lock = threading.Lock()
        self._events_handle: Optional[Any] = None
        self._ledger_lock = threading.Lock()
        self._done: Optional[Dict[str, Dict[str, Any]]] = None
        #: Outcomes that no longer settle a repository, because the pass was told not to stop
        #: for them (it analyzes repositories without a contact channel, say). What an earlier
        #: pass settled that way is analyzed now.
        self.reopened: frozenset = frozenset()

    # -- paths ------------------------------------------------------------------------
    def path(self, name: str) -> Path:
        return self.root / name

    @property
    def run_dir(self) -> Path:
        return self.root / RUNS_DIR / self.run_id

    def run_path(self, *parts: str) -> Path:
        target = self.run_dir.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    # -- lock -------------------------------------------------------------------------
    def acquire(self) -> str:
        """Take the instance lock and start a run. Raises `LockHeld`."""
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        handle = open(self.path(LOCK_NAME), "a+", encoding="utf-8")
        try:
            # A dashboard probing the lock (`holder`) holds it for an instant: ask a few times.
            for attempt in range(6):
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if attempt == 5:
                        raise
                    time.sleep(0.2)
        except OSError:
            handle.seek(0)
            try:
                holder = json.loads(handle.read() or "{}")
            except ValueError:
                holder = {}
            handle.close()
            raise LockHeld(self.path(LOCK_NAME), holder) from None
        self.run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(3)
        handle.seek(0)
        handle.truncate()
        json.dump({"pid": os.getpid(), "host": socket.gethostname(), "run_id": self.run_id, "started": util.iso()}, handle)
        handle.flush()
        self._lock_handle = handle
        self.run_dir.mkdir(parents=True, exist_ok=True)
        # What an earlier pass was asked (to stop, to change its slots) is not asked of this one.
        for stale in (STOP_NAME, CONTROL_NAME):
            try:
                self.path(stale).unlink()
            except OSError:
                pass
        return self.run_id

    def release(self) -> None:
        if self._events_handle is not None:
            self._events_handle.close()
            self._events_handle = None
        if self._lock_handle is not None:
            try:
                fcntl.flock(self._lock_handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            self._lock_handle.close()
            self._lock_handle = None

    def holder(self) -> Dict[str, Any]:
        """Who holds the lock right now ({} when nobody does)."""
        try:
            handle = open(self.path(LOCK_NAME), "r", encoding="utf-8")
        except OSError:
            return {}
        with handle:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                try:
                    return json.loads(handle.read() or "{}")
                except ValueError:
                    return {"pid": "?"}
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return {}

    # -- events -----------------------------------------------------------------------
    def emit(self, kind: str, **fields: Any) -> Dict[str, Any]:
        event = {"ts": round(time.time(), 3), "type": kind, "run": self.run_id}
        event.update({key: value for key, value in fields.items() if value is not None})
        line = json.dumps(event, sort_keys=True, default=str)
        with self._events_lock:
            if self._events_handle is None:
                self._events_handle = open(self.path(EVENTS_NAME), "a", encoding="utf-8")
            self._events_handle.write(line + "\n")
            self._events_handle.flush()
        return event

    # -- stop and control -------------------------------------------------------------
    def stop_requested(self) -> bool:
        return self.path(STOP_NAME).exists()

    def request_stop(self) -> None:
        util.write_text(self.path(STOP_NAME), util.iso() + "\n")

    def control(self) -> Dict[str, Any]:
        value = util.read_json(self.path(CONTROL_NAME), {})
        return value if isinstance(value, dict) else {}

    # -- ledger -----------------------------------------------------------------------
    def _load_ledger(self) -> Dict[str, Dict[str, Any]]:
        done: Dict[str, Dict[str, Any]] = {}
        try:
            with open(self.path(LEDGER_NAME), "r", encoding="utf-8") as handle:
                for line in handle:
                    try:
                        entry = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(entry, dict) and isinstance(entry.get("repository"), str):
                        done[entry["repository"].casefold()] = entry
        except OSError:
            pass
        return done

    def completed(self, repository: str, pushed_at: Optional[str] = None, *, at: Optional[float] = None) -> bool:
        """Whether an earlier pass settled `repository`.

        An outcome that was this host's fault is retried. One decided without a scan is
        decided again when the repository was pushed since. One that took a scan waits
        `RESCAN_AFTER_S` as well. What Satori holds is never analyzed again."""
        with self._ledger_lock:
            if self._done is None:
                self._done = self._load_ledger()
            entry = self._done.get(repository.casefold())
        if entry is None or entry.get("outcome") in RETRY_OUTCOMES or entry.get("outcome") in self.reopened:
            return False
        outcome = entry.get("outcome")
        if outcome == DEFERRED:
            # Left the pool for better ones: whether to clone it again is the pool's to say.
            return False
        if outcome in CLOSED_OUTCOMES:
            return True
        pushed_since = bool(pushed_at and isinstance(entry.get("pushed_at"), str) and pushed_at > entry["pushed_at"])
        if not pushed_since:
            return True
        if outcome in CHEAP_OUTCOMES:
            return False
        try:
            settled = util.parse_timestamp(str(entry.get("at"))).timestamp()
        except ValueError:
            return False
        return (time.time() if at is None else at) - settled < RESCAN_AFTER_S

    def owner_finding(self, repository: str, fingerprint: str) -> Optional[str]:
        """Another repository of the same owner the same finding was already published for
        (the fingerprint does not depend on the repository: copies of one codebase share it)."""
        owner = repository.partition("/")[0].casefold()
        with self._ledger_lock:
            data = util.read_json(self.path(OWNER_FINDINGS_NAME), {})
        holder = data.get("%s|%s" % (owner, fingerprint)) if isinstance(data, dict) else None
        return holder if isinstance(holder, str) and holder.casefold() != repository.casefold() else None

    def claim_owner_finding(self, repository: str, fingerprint: str) -> None:
        """Record that `fingerprint` is published for `repository`, for its owner's other ones."""
        owner = repository.partition("/")[0].casefold()
        with self._ledger_lock:
            data = util.read_json(self.path(OWNER_FINDINGS_NAME), {})
            if not isinstance(data, dict):
                data = {}
            data.setdefault("%s|%s" % (owner, fingerprint), repository)
            util.write_json(self.path(OWNER_FINDINGS_NAME), data)

    def deferred_priority(self, repository: str, pushed_at: Optional[str] = None) -> Optional[float]:
        """The priority `repository` had when it left the pool for better ones, when that is its
        latest outcome and it was not pushed since; None otherwise."""
        with self._ledger_lock:
            if self._done is None:
                self._done = self._load_ledger()
            entry = self._done.get(repository.casefold())
        if entry is None or entry.get("outcome") != DEFERRED:
            return None
        if pushed_at and isinstance(entry.get("pushed_at"), str) and pushed_at > entry["pushed_at"]:
            return None
        priority = entry.get("priority")
        return float(priority) if isinstance(priority, (int, float)) and not isinstance(priority, bool) else None

    def record(self, repository: str, outcome: str, **fields: Any) -> None:
        entry = {"repository": repository, "outcome": outcome, "at": util.iso(), "run": self.run_id}
        entry.update({key: value for key, value in fields.items() if value is not None})
        with self._ledger_lock:
            if self._done is None:
                self._done = self._load_ledger()
            self._done[repository.casefold()] = entry
            with open(self.path(LEDGER_NAME), "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, sort_keys=True) + "\n")

    # -- handed over, not settled ----------------------------------------------------
    def note_handed(self, candidate: Dict[str, Any]) -> None:
        """Remember a repository discovery handed over. Its `pushed:` window counts as walked
        from then on, so this record is what brings it back when the pass ends before the
        repository reaches an outcome."""
        with self._ledger_lock:
            with open(self.path(HANDED_NAME), "a", encoding="utf-8") as handle:
                handle.write(json.dumps(candidate, sort_keys=True) + "\n")

    def unsettled(self, since: Optional[str] = None) -> List[Dict[str, Any]]:
        """The repositories handed over that no pass settled, each once (its latest record),
        leaving out those last pushed before `since`. The file is rewritten to hold only
        these, so it does not grow with what is done."""
        latest: Dict[str, Dict[str, Any]] = {}
        try:
            with open(self.path(HANDED_NAME), "r", encoding="utf-8") as handle:
                for line in handle:
                    try:
                        entry = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(entry, dict) and isinstance(entry.get("full_name"), str):
                        latest[entry["full_name"].casefold()] = entry
        except OSError:
            return []
        kept = [entry for entry in latest.values()
                if not self.completed(entry["full_name"], entry.get("pushed_at"))
                and not (since and isinstance(entry.get("pushed_at"), str) and entry["pushed_at"] < since)]
        with self._ledger_lock:
            temporary = self.path(HANDED_NAME + ".tmp")
            with open(temporary, "w", encoding="utf-8") as handle:
                for entry in kept:
                    handle.write(json.dumps(entry, sort_keys=True) + "\n")
            os.replace(temporary, self.path(HANDED_NAME))
        return kept

    def ledger_size(self) -> int:
        with self._ledger_lock:
            if self._done is None:
                self._done = self._load_ledger()
            return len(self._done)


def follow_events(path: util.PathLike, *, from_start: bool = True) -> Iterator[List[Dict[str, Any]]]:
    """Yield the new whole lines of an events file each time it is asked (a generator a
    dashboard polls). A file that was replaced or truncated is read again from its start."""
    position = 0
    inode = None
    buffer = ""
    first = True
    while True:
        batch: List[Dict[str, Any]] = []
        try:
            status = os.stat(path)
            if inode is not None and (status.st_ino != inode or status.st_size < position):
                position, buffer = 0, ""
            inode = status.st_ino
            if first and not from_start:
                position = status.st_size
            first = False
            if status.st_size > position:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    handle.seek(position)
                    chunk = handle.read()
                    position = handle.tell()
                buffer += chunk
                lines = buffer.split("\n")
                buffer = lines.pop()
                for line in lines:
                    if not line.strip():
                        continue
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(event, dict):
                        batch.append(event)
        except OSError:
            pass
        yield batch

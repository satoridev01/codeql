"""What the host has, and what this pass may take of it.

The pass shares its host with other work, so it measures before it starts something
heavy (`Machine.busy`) instead of assuming its slots are free, and it removes from Docker
what its own children left behind, found by the label every container, network and volume
of a job carries. It never prunes anything it did not create.
"""
from __future__ import annotations

import fcntl
import heapq
import queue
import json
import os
import random
import shutil
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from . import util

RUN_LABEL = "ci.satori.spector.verify-run"
SCAN_LABEL = "ci.satori.rustspector.run"


class Gate:
    """A limit on concurrent work that can change while workers wait for it."""

    def __init__(self, limit: int) -> None:
        self._limit = max(0, limit)
        self._running = 0
        self._condition = threading.Condition()

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def running(self) -> int:
        return self._running

    def set_limit(self, limit: int) -> None:
        with self._condition:
            self._limit = max(0, limit)
            self._condition.notify_all()

    def acquire(self, stop: Callable[[], bool], admit: Optional[Callable[[], bool]] = None) -> bool:
        """Wait for a slot (and for `admit()`, when given). False when `stop()` turned true."""
        with self._condition:
            while True:
                if stop():
                    return False
                if self._running < self._limit and (admit is None or admit()):
                    self._running += 1
                    return True
                self._condition.wait(timeout=1.0)

    def release(self) -> None:
        with self._condition:
            self._running = max(0, self._running - 1)
            self._condition.notify_all()


class Ranked:
    """Jobs waiting for a lane, the most promising first (`queue.Queue`'s `put`, `get`,
    `get_nowait`, `empty`, `qsize`): what a pass verifies when static analysis finds more than
    verification can attack."""

    def __init__(self, rank: Callable[[Any], float]) -> None:
        self._rank = rank
        self._heap: List[Tuple[float, int, Any]] = []
        self._count = 0
        self._condition = threading.Condition()

    def put(self, job: Any) -> None:
        with self._condition:
            self._count += 1
            heapq.heappush(self._heap, (-float(self._rank(job)), self._count, job))
            self._condition.notify()

    def get(self, timeout: Optional[float] = None) -> Any:
        with self._condition:
            if not self._heap:
                self._condition.wait(timeout=timeout)
            if not self._heap:
                raise queue.Empty
            return heapq.heappop(self._heap)[2]

    def get_nowait(self) -> Any:
        with self._condition:
            if not self._heap:
                raise queue.Empty
            return heapq.heappop(self._heap)[2]

    def empty(self) -> bool:
        with self._condition:
            return not self._heap

    def qsize(self) -> int:
        with self._condition:
            return len(self._heap)


class Pool:
    """Jobs waiting for the scan lane, best first. Over its capacity the least promising
    job leaves: `put` returns it, so the caller can let go of its checkout."""

    def __init__(self, capacity: int) -> None:
        self.capacity = max(1, capacity)
        self._heap: List[Tuple[float, int, Any]] = []
        self._count = 0
        self._condition = threading.Condition()

    def __len__(self) -> int:
        with self._condition:
            return len(self._heap)

    def put(self, priority: float, job: Any) -> Optional[Any]:
        with self._condition:
            self._count += 1
            heapq.heappush(self._heap, (-priority, self._count, job))
            evicted = None
            if len(self._heap) > self.capacity:
                worst = max(self._heap)
                self._heap.remove(worst)
                heapq.heapify(self._heap)
                evicted = worst[2]
            self._condition.notify()
            return evicted

    def floor(self) -> Optional[float]:
        """The priority a job needs to enter the pool: the least promising one's, when the pool
        is full; None while there is room."""
        with self._condition:
            if len(self._heap) < self.capacity:
                return None
            return -max(self._heap)[0]

    def pop(self, stop: Callable[[], bool]) -> Optional[Any]:
        with self._condition:
            while not self._heap:
                if stop():
                    return None
                self._condition.wait(timeout=1.0)
            if stop():
                return None
            return heapq.heappop(self._heap)[2]

    def drain(self) -> List[Any]:
        with self._condition:
            jobs = [entry[2] for entry in self._heap]
            self._heap = []
            return jobs


class Machine:
    """CPU, memory and disk of this host, sampled without any dependency."""

    def __init__(self, path: util.PathLike) -> None:
        self.path = str(path)
        self._last: Optional[Tuple[float, float]] = None
        self._lock = threading.Lock()
        self.latest: Dict[str, Any] = {}

    @staticmethod
    def _cpu_times() -> Optional[Tuple[float, float]]:
        try:
            with open("/proc/stat", "r", encoding="ascii") as handle:
                fields = handle.readline().split()[1:]
        except OSError:
            return None
        values = [float(value) for value in fields[:8]]
        idle = values[3] + (values[4] if len(values) > 4 else 0.0)
        return sum(values), idle

    @staticmethod
    def _memory() -> Tuple[Optional[float], Optional[float]]:
        try:
            with open("/proc/meminfo", "r", encoding="ascii") as handle:
                table = {line.split(":")[0]: float(line.split()[1]) for line in handle if ":" in line}
        except (OSError, ValueError, IndexError):
            return None, None
        total = table.get("MemTotal")
        available = table.get("MemAvailable")
        if total is None or available is None:
            return None, None
        return (total - available) / 1048576.0, total / 1048576.0

    def sample(self) -> Dict[str, Any]:
        with self._lock:
            cpu = None
            times = self._cpu_times()
            if times is not None and self._last is not None:
                total, idle = times[0] - self._last[0], times[1] - self._last[1]
                if total > 0:
                    cpu = max(0.0, min(1.0, 1.0 - idle / total))
            elif times is None:
                try:
                    cpu = min(1.0, os.getloadavg()[0] / float(os.cpu_count() or 1))
                except OSError:
                    cpu = None
            self._last = times
            used, total_memory = self._memory()
            try:
                free = shutil.disk_usage(self.path).free / float(2 ** 30)
            except OSError:
                free = None
            self.latest = {
                "cpu": None if cpu is None else round(cpu, 3),
                "mem_used_gb": None if used is None else round(used, 1),
                "mem_total_gb": None if total_memory is None else round(total_memory, 1),
                "disk_free_gb": None if free is None else round(free, 1),
            }
            return dict(self.latest)

    def busy(self, *, cpu: float = 0.92, memory_free_gb: float = 12.0) -> bool:
        """Whether something heavy should wait: the host is saturated right now."""
        latest = self.latest
        if latest.get("cpu") is not None and latest["cpu"] >= cpu:
            return True
        used, total = latest.get("mem_used_gb"), latest.get("mem_total_gb")
        return used is not None and total is not None and total - used < memory_free_gb


def default_slots() -> Dict[str, int]:
    """Slots for a host this pass does not own: about a third of its processors."""
    cpus = os.cpu_count() or 4
    lanes = max(1, min(3, cpus // 10))
    return {"static": lanes, "verify": lanes}


# ------------------------------------------------------------------------------ Docker

def _docker(args: List[str], timeout: float = 60.0) -> util.Finished:
    return util.run(["docker"] + args, timeout=timeout)


def _labelled(kind: List[str], label: str) -> List[Tuple[str, str]]:
    """`(id, label value)` of every object of one kind that carries `label`."""
    listed = _docker(kind + ["--filter", "label=" + label, "--format", '{{.ID}}\t{{.Label "%s"}}' % label])
    rows = []
    for line in listed.stdout.splitlines():
        identifier, _, value = line.partition("\t")
        if identifier.strip():
            rows.append((identifier.strip(), value.strip()))
    return rows


def docker_cleanup(prefix: str) -> int:
    """Remove the containers, networks and volumes whose run label starts with `prefix`
    (one job's label, or the common start of every label of one state directory)."""
    if not prefix:
        return 0
    removed = 0
    for identifier, value in _labelled(["ps", "-a"], RUN_LABEL):
        if value.startswith(prefix):
            removed += _docker(["rm", "-f", "-v", identifier]).ok
    for identifier, value in _labelled(["network", "ls"], RUN_LABEL):
        if value.startswith(prefix):
            removed += _docker(["network", "rm", identifier]).ok
    volumes = _docker(["volume", "ls", "--filter", "label=" + RUN_LABEL, "--format", '{{.Name}}\t{{.Label "%s"}}' % RUN_LABEL])
    for line in volumes.stdout.splitlines():
        name, _, value = line.partition("\t")
        if name.strip() and value.strip().startswith(prefix):
            removed += _docker(["volume", "rm", "-f", name.strip()]).ok
    return removed


def docker_available() -> bool:
    return _docker(["info", "--format", "{{.ServerVersion}}"], timeout=30.0).ok


# ------------------------------------------------------------------------------ host slots
#
# The engine limits how many of its containers run at once on the host, across every process,
# and how many download at once (`src/sandbox/slots.rs`): counting semaphores made of lock files,
# `<cache>/codeql-spector/slots/<pool>/<n>.lock`, a slot held while its file is locked (flock),
# let go of when the file closes or its process dies. A clone downloads too: it takes the same
# `downloads` slot, so a clone and a dependency download never share the link.

SLOT_POOLS = ("deterministic", "ai", "downloads")


def slot_sizes(env: Optional[Mapping[str, str]] = None) -> Dict[str, int]:
    """Slots per pool, read as the engine reads them: `SPECTOR_CONTAINERS` (12) split into
    `SPECTOR_AI_CONTAINERS` (2) and the rest, and `SPECTOR_DOWNLOADS` (1); one of each at least."""
    env = os.environ if env is None else env

    def number(name: str, default: int) -> int:
        try:
            value = int(str(env.get(name, "")).strip())
        except ValueError:
            return default
        return value if value >= 0 else default

    total = max(2, number("SPECTOR_CONTAINERS", 12))
    ai = min(max(1, number("SPECTOR_AI_CONTAINERS", 2)), total - 1)
    return {"deterministic": total - ai, "ai": ai, "downloads": max(1, number("SPECTOR_DOWNLOADS", 1))}


def slots_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    """The host's slots: `$XDG_CACHE_HOME/codeql-spector/slots`, else `~/.cache/codeql-spector/slots`."""
    env = os.environ if env is None else env
    xdg = env.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path(env.get("HOME") or os.path.expanduser("~")) / ".cache"
    return base / "codeql-spector" / "slots"


def _locked(path: Path) -> Optional[int]:
    """The descriptor of the slot's file, locked; None when another open of it holds the lock."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(descriptor)
        return None
    except OSError:
        os.close(descriptor)
        raise
    return descriptor


class HostSlots:
    """Slots of one pool, held until `release` (or the end of a `with`)."""

    def __init__(self, pool: str, descriptors: List[int], waited: float = 0.0) -> None:
        self.pool = pool
        self._descriptors = descriptors
        self.waited = waited

    @property
    def count(self) -> int:
        return len(self._descriptors)

    def release(self) -> None:
        descriptors, self._descriptors = self._descriptors, []
        for descriptor in descriptors:
            try:
                os.close(descriptor)
            except OSError:
                pass

    def __enter__(self) -> "HostSlots":
        return self

    def __exit__(self, *_: Any) -> None:
        self.release()


def try_slots(pool: str, weight: int = 1, *, root: Optional[Path] = None,
              sizes: Optional[Mapping[str, int]] = None) -> Tuple[Optional[HostSlots], int]:
    """`weight` slots of `pool` (one at least, the pool at most) when that many are free, else
    none and how many others hold: the slots are tried in ascending order, and every one taken is
    let go again when not all of them could be."""
    sizes = slot_sizes() if sizes is None else sizes
    directory = (slots_dir() if root is None else Path(root)) / pool
    size = sizes[pool]
    wanted = min(max(1, weight), size)
    taken: List[int] = []
    busy = 0
    try:
        for slot in range(size):
            descriptor = _locked(directory / ("%d.lock" % slot))
            if descriptor is None:
                busy += 1
                continue
            taken.append(descriptor)
            if len(taken) == wanted:
                return HostSlots(pool, taken), busy
    except OSError:
        HostSlots(pool, taken).release()
        raise
    HostSlots(pool, taken).release()
    return None, busy


def acquire_slots(pool: str, weight: int = 1, *, stop: Optional[Callable[[], bool]] = None,
                  on_wait: Optional[Callable[[str], None]] = None, root: Optional[Path] = None,
                  sizes: Optional[Mapping[str, int]] = None) -> Optional[HostSlots]:
    """`weight` slots of `pool`, waiting until that many are free at once; None when `stop()`
    turned true first. Units take the pool's slots in turn (its `turn.lock`), as the engine's do.
    `on_wait` is told once what the wait is for (`downloads 1/1`). Slots that cannot be used at
    all (no writable cache directory) limit nothing: the result holds none."""
    sizes = slot_sizes() if sizes is None else sizes
    base = slots_dir() if root is None else Path(root)
    started = time.monotonic()
    told: List[bool] = []

    def tell(busy: int) -> None:
        if not told and on_wait is not None:
            told.append(True)
            on_wait("%s %d/%d" % (pool, busy, sizes[pool]))

    def pause(seconds: float) -> bool:
        """False when `stop()` turned true while it paused."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if stop is not None and stop():
                return False
            time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))
        return not (stop is not None and stop())

    try:
        turn = _locked(base / pool / "turn.lock")
        while turn is None:
            tell(slots_in_use(root=base, sizes=sizes)[pool][0])
            if not pause(0.5):
                return None
            turn = _locked(base / pool / "turn.lock")
    except OSError:
        return HostSlots(pool, [], time.monotonic() - started)
    try:
        wait = 0.5
        while True:
            try:
                held, busy = try_slots(pool, weight, root=base, sizes=sizes)
            except OSError:
                return HostSlots(pool, [], time.monotonic() - started)
            if held is not None:
                held.waited = time.monotonic() - started
                return held
            tell(busy)
            if not pause(wait + random.uniform(0.0, 0.75)):
                return None
            wait = min(10.0, wait * 1.5)
    finally:
        os.close(turn)


def slots_in_use(*, root: Optional[Path] = None, sizes: Optional[Mapping[str, int]] = None) -> Dict[str, List[int]]:
    """`{pool: [held, size]}` for every pool, held by any process of the host."""
    sizes = slot_sizes() if sizes is None else sizes
    base = slots_dir() if root is None else Path(root)
    table: Dict[str, List[int]] = {}
    for pool in SLOT_POOLS:
        held = 0
        for slot in range(sizes[pool]):
            try:
                descriptor = _locked(base / pool / ("%d.lock" % slot))
            except OSError:
                continue
            if descriptor is None:
                held += 1
            else:
                os.close(descriptor)
        table[pool] = [held, sizes[pool]]
    return table


class SlotWaits:
    """How long a child of the engine has waited for the host's slots, from its progress events
    (`waiting` ... `waited`): a stage's time limit leaves that time out."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._total = 0.0
        self._since: Optional[float] = None

    def on_event(self, name: Any) -> None:
        with self._lock:
            if name == "waiting" and self._since is None:
                self._since = time.monotonic()
            elif name == "waited" and self._since is not None:
                self._total += time.monotonic() - self._since
                self._since = None

    def seconds(self) -> float:
        with self._lock:
            return self._total + (time.monotonic() - self._since if self._since is not None else 0.0)


# ------------------------------------------------------------------------------ download proxy
#
# Every download of the host goes through one proxy within one bandwidth budget (the engine's
# `download-proxy`, `src/sandbox/proxy.rs`): `<cache>/codeql-spector/proxy/` holds its lock
# (`proxy.lock`, held while it serves), where it listens (`state.json`), its last minute
# (`stats.json`) and the budget an operator set (`kbps`). The clones go through it too; when none
# runs, the engine starts one (`codeql-spector download-proxy --ensure`).

DEFAULT_KBPS = 300


def proxy_dir(env: Optional[Mapping[str, str]] = None) -> Path:
    return slots_dir(env).parent / "proxy"


def proxy_disabled(env: Optional[Mapping[str, str]] = None) -> bool:
    """`SPECTOR_DOWNLOAD_PROXY=0`: downloads go out directly."""
    env = os.environ if env is None else env
    return str(env.get("SPECTOR_DOWNLOAD_PROXY", "")).strip().lower() in ("0", "off", "false", "no")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def proxy_state(root: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Where the host's proxy listens, when one runs: its lock is held and its process lives."""
    directory = proxy_dir() if root is None else Path(root)
    try:
        descriptor = _locked(directory / "proxy.lock")
    except OSError:
        return None
    if descriptor is not None:
        # Nobody held it: none runs.
        os.close(descriptor)
        return None
    try:
        state = json.loads((directory / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    pid = state.get("pid") if isinstance(state, dict) else None
    if not isinstance(pid, int) or pid <= 0 or not _alive(pid):
        return None
    return state


def proxy_budget(root: Optional[Path] = None, env: Optional[Mapping[str, str]] = None) -> int:
    """KB/s for all downloads of the host, read as the engine reads it: the `kbps` file an operator
    wrote (`download-proxy --set-kbps`), else `SPECTOR_DOWNLOAD_KBPS`, else 300; 0 is no limit."""
    env = os.environ if env is None else env
    directory = proxy_dir() if root is None else Path(root)
    for text in (_read_text(directory / "kbps"), env.get("SPECTOR_DOWNLOAD_KBPS")):
        try:
            value = int(str(text).strip())
        except (TypeError, ValueError):
            continue
        if value >= 0:
            return value
    return DEFAULT_KBPS


def _read_text(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def proxy_summary(root: Optional[Path] = None, now: Optional[float] = None) -> Dict[str, Any]:
    """The budget and the proxy's last minute, for the resources event: `kbps` (the budget),
    `running`, and while it runs `listen`, `open` and `minute` {`kbps`, `bytes`, `connections`,
    `refused`} (none when its last minute is older than three minutes)."""
    if proxy_disabled():
        return {"off": True}
    directory = proxy_dir() if root is None else Path(root)
    state = proxy_state(directory)
    summary: Dict[str, Any] = {"kbps": proxy_budget(directory), "running": state is not None}
    if state is None:
        return summary
    summary["listen"] = state.get("listen")
    try:
        stats = json.loads((directory / "stats.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        stats = None
    now = time.time() if now is None else now
    if isinstance(stats, dict) and stats.get("pid") == state.get("pid") and now - float(stats.get("ts") or 0) < 180:
        minute = stats.get("minute") or {}
        summary["open"] = stats.get("open")
        summary["minute"] = {key: minute.get(key) for key in ("kbps", "bytes", "connections", "refused")}
    return summary


class DownloadProxy:
    """The host's proxy as the clones use it: `url()` is `http://127.0.0.1:<port>`, or None when
    it is off or cannot be started (the clone then goes out directly). Looked up at most every
    `ttl` seconds; `warn` is told when it stops being available."""

    def __init__(self, scanner: str, *, root: Optional[Path] = None, ttl: float = 60.0,
                 warn: Optional[Callable[[str], None]] = None,
                 run: Callable[..., util.Finished] = util.run, clock: Callable[[], float] = time.monotonic) -> None:
        self.scanner = scanner
        self.root = root
        self.ttl = ttl
        self.warn = warn
        self._run = run
        self._clock = clock
        self._lock = threading.Lock()
        self._url: Optional[str] = None
        self._at: Optional[float] = None
        self._failed = False

    def url(self) -> Optional[str]:
        with self._lock:
            if self._at is not None and self._clock() - self._at < self.ttl:
                return self._url
            url, why = self._look_up()
            self._url, self._at = url, self._clock()
            if url is None and why and not self._failed and self.warn is not None:
                self.warn("the download proxy is not available (%s); clones go out directly, outside the budget" % why)
            self._failed = url is None and bool(why)
            return url

    def _look_up(self) -> Tuple[Optional[str], Optional[str]]:
        if proxy_disabled():
            return None, None
        state = proxy_state(self.root)
        if state is None:
            finished = self._run([self.scanner, "download-proxy", "--ensure"], timeout=60.0)
            if not finished.ok:
                return None, util.clip(util.tail(finished.stderr, 2).strip() or "the engine could not start it", 300)
            state = None
            for line in reversed(finished.stdout.splitlines()):
                try:
                    state = json.loads(line)
                    break
                except ValueError:
                    continue
        url = state.get("host_url") if isinstance(state, dict) else None
        if not isinstance(url, str) or not url.startswith("http://127.0.0.1:"):
            return None, "the engine named no address on this host"
        return url, None


def wait_until(predicate: Callable[[], bool], stop: Callable[[], bool], poll: float = 1.0) -> bool:
    """True once `predicate()` holds; False when `stop()` came first."""
    while not predicate():
        if stop():
            return False
        time.sleep(poll)
    return True

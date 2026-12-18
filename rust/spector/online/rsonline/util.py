"""Small helpers every module of the online controller shares.

Atomic JSON files (a reader never sees a torn file), strict durations and timestamps,
child processes that die with their whole process group, and redaction of credentials
from anything that is logged.
"""
from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Union

PathLike = Union[str, "os.PathLike[str]"]

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}
_GROUP = re.compile(r"(\d{1,9})([smhdw])", re.I)
_FULL = re.compile(r"^(?:\d{1,9}[smhdw])+$", re.I)
_TOKEN = re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sat_[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_-]{20,})")


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: Optional[datetime] = None) -> str:
    return (moment or now()).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_duration(text: str) -> timedelta:
    """`24h`, `7d`, `90m`, `1h30m` as a strictly positive duration."""
    raw = (text or "").strip()
    if not _FULL.match(raw):
        raise ValueError("invalid duration %r (expected e.g. 24h, 7d, 90m, 1h30m)" % (text,))
    total = sum(int(number) * _UNITS[unit.lower()] for number, unit in _GROUP.findall(raw))
    if total <= 0:
        raise ValueError("a duration must be positive: %r" % (text,))
    return timedelta(seconds=total)


def parse_timestamp(text: str) -> datetime:
    """An ISO-8601 date or time as an aware UTC time (a naive one is UTC)."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("invalid timestamp %r" % (text,))
    if raw[-1] in "zZ":
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        raise ValueError("invalid timestamp %r (expected ISO-8601)" % (text,)) from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_since(text: str, at: Optional[datetime] = None) -> datetime:
    """A duration before `at`, or an absolute time."""
    if _FULL.match((text or "").strip()):
        return (at or now()) - parse_duration(text)
    return parse_timestamp(text)


def github_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def duration_text(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return "%ds" % seconds
    if seconds < 3600:
        return "%dm%02ds" % (seconds // 60, seconds % 60)
    return "%dh%02dm" % (seconds // 3600, seconds % 3600 // 60)


def redact(text: str, secrets: Sequence[str] = ()) -> str:
    """`text` without the given secrets or anything shaped like a token."""
    out = text or ""
    for secret in secrets:
        if secret and len(secret) >= 8:
            out = out.replace(secret, "[redacted]")
    return _TOKEN.sub("[redacted]", out)


def clip(text: str, limit: int) -> str:
    text = text or ""
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def tail(text: str, lines: int) -> str:
    return "\n".join((text or "").rstrip().splitlines()[-lines:])


# ------------------------------------------------------------------------------ JSON files

def read_json(path: PathLike, default: Any = None) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def write_json(path: PathLike, value: Any, *, indent: Optional[int] = 1) -> None:
    """Write through a temporary file and a rename, so a reader never sees half a file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name("%s.tmp-%d-%d" % (target.name, os.getpid(), threading.get_ident()))
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=indent, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, target)


def write_text(path: PathLike, text: str, mode: int = 0o600) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name("%s.tmp-%d-%d" % (target.name, os.getpid(), threading.get_ident()))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(temporary, target)


# ------------------------------------------------------------------------------ processes

class Finished:
    """What a child process left behind."""

    def __init__(self, code: Optional[int], stdout: str, stderr: str, timed_out: bool, seconds: float,
                 stopped: bool = False) -> None:
        self.code = code
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out
        self.seconds = seconds
        self.stopped = stopped

    @property
    def ok(self) -> bool:
        return self.code == 0 and not self.timed_out and not self.stopped


_CHILDREN: "set[subprocess.Popen[Any]]" = set()
_CHILDREN_LOCK = threading.Lock()


def kill_group(process: "subprocess.Popen[Any]", sig: int = signal.SIGKILL) -> None:
    try:
        os.killpg(process.pid, sig)
    except (OSError, ProcessLookupError):
        try:
            process.send_signal(sig)
        except (OSError, ProcessLookupError):
            pass


def kill_children() -> None:
    """Stop every child still running (a hard stop of the controller)."""
    with _CHILDREN_LOCK:
        children = list(_CHILDREN)
    for child in children:
        kill_group(child, signal.SIGTERM)
    time.sleep(2)
    for child in children:
        if child.poll() is None:
            kill_group(child)


#: The most a child's waits for the host move its time limit: slots that never come free (a
#: process that hangs while it holds them) must not hold a lane forever.
MAX_PAUSE_S = 4 * 3600.0


def run(argv: Sequence[str], *, timeout: float, env: Optional[Mapping[str, str]] = None, cwd: Optional[PathLike] = None,
        stdin: Optional[str] = None, on_stderr_line: Optional[Callable[[str], None]] = None,
        stop: Optional[Callable[[], bool]] = None, stderr_limit: int = 2_000_000,
        paused: Optional[Callable[[], float]] = None) -> Finished:
    """Run a child in its own process group and wait for it.

    At the time limit, or when `stop()` turns true, the whole group gets SIGTERM and, ten
    seconds later, SIGKILL: a child's own children (git helpers, `docker run` clients, a
    model CLI) never outlive it. `on_stderr_line` sees every line of standard error as it
    is printed. `paused()` says how many seconds the child has spent waiting for the host
    (its slots): the time limit is moved by that much, up to `MAX_PAUSE_S`.
    """
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            list(argv), stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=dict(env) if env is not None else None, cwd=str(cwd) if cwd else None,
            text=True, encoding="utf-8", errors="replace", start_new_session=True)
    except OSError as error:
        return Finished(None, "", "could not start %s: %s" % (argv[0], error), False, 0.0)
    with _CHILDREN_LOCK:
        _CHILDREN.add(process)
    out: List[str] = []
    err: List[str] = []
    err_size = [0]

    def read_out() -> None:
        assert process.stdout is not None
        out.append(process.stdout.read())

    def read_err() -> None:
        assert process.stderr is not None
        for line in process.stderr:
            if on_stderr_line is not None:
                try:
                    on_stderr_line(line.rstrip("\n"))
                except Exception:  # noqa: BLE001 - a display callback never stops the child
                    pass
            if err_size[0] < stderr_limit:
                err.append(line)
                err_size[0] += len(line)

    readers = [threading.Thread(target=read_out, daemon=True), threading.Thread(target=read_err, daemon=True)]
    for reader in readers:
        reader.start()
    if stdin is not None:
        def feed() -> None:
            try:
                assert process.stdin is not None
                process.stdin.write(stdin)
                process.stdin.close()
            except (OSError, ValueError):
                pass
        threading.Thread(target=feed, daemon=True).start()
    timed_out = stopped = False
    deadline = started + timeout
    while True:
        try:
            process.wait(timeout=0.5)
            break
        except subprocess.TimeoutExpired:
            pass
        moved = 0.0
        if paused is not None:
            try:
                moved = min(MAX_PAUSE_S, max(0.0, float(paused())))
            except Exception:  # noqa: BLE001 - a broken count never stops the child early
                moved = 0.0
        timed_out = time.monotonic() >= deadline + moved
        stopped = bool(stop and stop())
        if timed_out or stopped:
            kill_group(process, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                kill_group(process)
                process.wait()
            break
    for reader in readers:
        reader.join(timeout=5)
    for pipe in (process.stdout, process.stderr):
        try:
            if pipe is not None:
                pipe.close()
        except OSError:
            pass
    with _CHILDREN_LOCK:
        _CHILDREN.discard(process)
    return Finished(process.returncode, "".join(out), "".join(err), timed_out, time.monotonic() - started, stopped)


def child_env(extra: Optional[Mapping[str, str]] = None, *, drop: Sequence[str] = ()) -> Dict[str, str]:
    """This process's environment without the credentials a child has no use for."""
    secret = re.compile(r"(TOKEN|SECRET|PASSWORD|API_KEY|CREDENTIAL)", re.I)
    env = {key: value for key, value in os.environ.items() if not secret.search(key) and key not in drop}
    if extra:
        env.update(extra)
    return env

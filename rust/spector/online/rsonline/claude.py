"""A locked-down `claude -p` client.

Every call runs the model CLI in print mode with no tools, no MCP servers, no settings, no
slash commands and no session persistence, from an empty temporary working directory. The
prompt goes on standard input; the reply comes back as text, as one decoded JSON value, or as
an object the CLI validated against a JSON schema. Nothing the model returns is executed.

Credentials: `LLM_API_KEY` / `LLM_BASE_URL` (any Anthropic-compatible endpoint) reach the CLI
as its `ANTHROPIC_*` variables. Without them every inherited `ANTHROPIC_*` variable is
dropped, so the operator's own login is used: a stale key in the environment would otherwise
take precedence over it. The child sees only an allowlist of variables, and no key is ever
logged or put in an error message.

Failures: a usage limit pauses every caller of this process until the limit resets (a caller
gets `LLMUnavailable` at once, nobody waits), and an HTTP 402 (no budget) switches model
calls off for the rest of the process. Any other failure raises `LLMError`, and the caller
keeps whatever it had without the model.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from . import util

DEFAULT_MODEL = "claude-sonnet-5-5"
RESCUE_MODEL = "claude-opus-5-5"
MAX_PROMPT_CHARS = 400_000

#: Print mode with every capability switched off: the model can only answer.
_LOCKDOWN = ["--output-format", "json", "--tools", "", "--allowedTools", "", "--permission-mode", "dontAsk",
             "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands",
             "--no-session-persistence"]
_STRIPPED_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL")
_USAGE_LIMIT_RE = re.compile(r"(usage limit|rate limit|limit reached|hit your (?:[\w-]+ )?limit|out of extra usage)", re.I)
_RESET_RE = re.compile(r"resets?\s+(?:at\s+)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)?", re.I)
_BUDGET_RE = re.compile(r"(API Error: 402|\"budget_exhausted\"|api_error_status\"?:\s*402)")
#: The variables of the child that hold a credential; their values are cut out of messages.
_CREDENTIAL_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")

#: The only variables the model process inherits: what the CLI's own login needs (the home
#: and configuration directories, the account names its credential lookup reads), locale,
#: temporary directories and proxies. Every operational credential (GitHub, Satori, Docker,
#: clouds, registries) stays out of the model process.
SAFE_ENV_NAMES = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "TERM", "NO_PROXY",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "CLAUDE_CONFIG_DIR",
    "CLAUDE_CODE_OAUTH_TOKEN", "LLM_API_KEY", "LLM_BASE_URL",
})


class LLMError(Exception):
    """A model call failed; the caller keeps the result it had without the model."""


class LLMUnavailable(LLMError):
    """Model calls are switched off for now (CLI missing, usage limit, budget exhausted)."""


@dataclass
class LLMReply:
    value: Any                       # text, a decoded JSON value or the structured object
    model: str
    duration_s: float
    cost_usd: Optional[float] = None
    session_id: Optional[str] = None


@dataclass
class _Gate:
    """One switch for the whole process, shared by every client."""

    paused_until: float = 0.0
    budget_exhausted: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)

    def check(self) -> None:
        with self.lock:
            if self.budget_exhausted:
                raise LLMUnavailable("the AI budget is exhausted")
            # The pause another process on this host recorded (the engine's fixes and plans
            # share the account).
            self.paused_until = max(self.paused_until, shared_pause())
            if time.time() < self.paused_until:
                raise LLMUnavailable("the model usage limit is reached until %s"
                                     % datetime.fromtimestamp(self.paused_until, timezone.utc).isoformat())

    def pause(self, until: float) -> None:
        with self.lock:
            self.paused_until = max(self.paused_until, until)
            record_shared_pause(self.paused_until)

    def exhaust(self) -> None:
        with self.lock:
            self.budget_exhausted = True


GATE = _Gate()


def pause_file() -> str:
    """The file in which every pass on this host records until when the model account is at its
    usage limit (the engine reads and writes the same one, `util::model_pause_file`)."""
    base = os.environ.get("RUSTSPECTOR_CACHE")
    if not base:
        xdg = os.environ.get("XDG_CACHE_HOME")
        base = os.path.join(xdg, "rustspector") if xdg else os.path.join(os.path.expanduser("~"), ".cache", "rustspector")
    return os.path.join(base, "model-paused-until")


def shared_pause() -> float:
    try:
        with open(pause_file(), "r", encoding="utf-8") as handle:
            return float(handle.read().strip() or 0)
    except (OSError, ValueError):
        return 0.0


def record_shared_pause(until: float) -> None:
    if until <= shared_pause():
        return
    try:
        os.makedirs(os.path.dirname(pause_file()), exist_ok=True)
        temporary = pause_file() + ".%d" % os.getpid()
        with open(temporary, "w", encoding="utf-8") as handle:
            handle.write("%.0f\n" % until)
        os.replace(temporary, pause_file())
    except OSError:
        pass


def reset_gate() -> None:
    """Re-enable model calls. For tests: a real limit ends when its reset time passes."""
    with GATE.lock:
        GATE.paused_until = 0.0
        GATE.budget_exhausted = False
    try:
        os.remove(pause_file())
    except OSError:
        pass


def usage_limit_reset(text: str, now: Optional[datetime] = None) -> Optional[float]:
    """Epoch seconds at which the usage limit named in `text` resets, or `None` when `text` is
    not a usage-limit message. One minute is added to the time the message names; a message
    without a usable time means five hours from `now`."""
    if not _USAGE_LIMIT_RE.search(text or ""):
        return None
    # A time the message gives in UTC (`resets 10:40am (UTC)`) is read in UTC.
    if now is None:
        now = datetime.now(timezone.utc) if re.search(r"\(UTC\)|\bUTC\b", text) else datetime.now(timezone.utc).astimezone()
    match = _RESET_RE.search(text)
    if not match:
        return (now + timedelta(hours=5)).timestamp()
    hour, minute, ampm = int(match.group(1)), int(match.group(2) or 0), (match.group(3) or "").lower()
    if ampm == "pm" and hour < 12:
        hour += 12
    elif ampm == "am" and hour == 12:
        hour = 0
    if hour > 23 or minute > 59:
        return (now + timedelta(hours=5)).timestamp()
    reset = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if reset <= now:
        reset += timedelta(days=1)
    return (reset + timedelta(minutes=1)).timestamp()


def decode_json_reply(text: str) -> Any:
    """The first JSON object or array of a model reply. A code fence and prose around the
    value are ignored."""
    body = (text or "").strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", body, re.S)
    if fence:
        body = fence.group(1).strip()
    decoder = json.JSONDecoder()
    for index, character in enumerate(body):
        if character in "{[":
            try:
                value, _end = decoder.raw_decode(body[index:])
                return value
            except ValueError:
                continue
    raise LLMError("the reply holds no JSON value")


def child_environment(env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """The environment of the model process: only `SAFE_ENV_NAMES`, with `LLM_API_KEY` and
    `LLM_BASE_URL` renamed to the CLI's `ANTHROPIC_*` variables. An inherited `ANTHROPIC_*`
    variable is never passed on: a stale key would take precedence over the operator's login."""
    source = dict(os.environ if env is None else env)
    key, base = source.get("LLM_API_KEY"), source.get("LLM_BASE_URL")
    out = {name: value for name, value in source.items()
           if name in SAFE_ENV_NAMES and name not in _STRIPPED_ENV and not name.startswith("LLM_")}
    if key:
        out["ANTHROPIC_API_KEY"] = key
        out["ANTHROPIC_AUTH_TOKEN"] = key
    if base:
        out["ANTHROPIC_BASE_URL"] = base
    return out


#: `(argv, prompt, environment, working directory, time limit)` to the finished process.
Runner = Callable[[List[str], str, Dict[str, str], str, float], "subprocess.CompletedProcess[str]"]


def _run(argv: List[str], prompt: str, env: Dict[str, str], cwd: str, timeout_s: float
         ) -> "subprocess.CompletedProcess[str]":
    """Run the CLI in its own process group, so its helpers die with it at the time limit and
    when the controller stops every child."""
    done = util.run(argv, timeout=timeout_s, env=env, cwd=cwd, stdin=prompt)
    if done.timed_out:
        raise LLMError("the model call timed out after %ds" % timeout_s)
    if done.code is None:
        raise OSError(done.stderr or "it did not start")
    return subprocess.CompletedProcess(argv, done.code, done.stdout, done.stderr)


class ClaudeCLI:
    """`claude -p` with the lockdown flags. `runner` replaces the process in tests."""

    def __init__(self, binary: str = "claude", *, env: Optional[Mapping[str, str]] = None,
                 runner: Optional[Runner] = None) -> None:
        self.binary = binary
        self._env = env
        self._runner = runner or _run

    def available(self) -> bool:
        return self._runner is not _run or shutil.which(self.binary) is not None

    def ask_json(self, prompt: str, *, model: str = DEFAULT_MODEL, timeout_s: float = 90.0,
                 system: Optional[str] = None) -> LLMReply:
        """The reply decoded as one JSON value."""
        reply = self.ask_text(prompt, model=model, timeout_s=timeout_s, system=system)
        reply.value = decode_json_reply(reply.value)
        return reply

    def ask_text(self, prompt: str, *, model: str = DEFAULT_MODEL, timeout_s: float = 90.0,
                 system: Optional[str] = None) -> LLMReply:
        """The reply as text (`LLMReply.value` is a `str`)."""
        envelope, reply = self._invoke(prompt, model, timeout_s, system, [])
        reply.value = str(envelope.get("result") or "")
        return reply

    def ask_structured(self, prompt: str, schema: Mapping[str, Any], *, model: str = DEFAULT_MODEL,
                       effort: Optional[str] = None, timeout_s: float = 600.0,
                       system: Optional[str] = None) -> LLMReply:
        """The reply as an object the CLI validated against `schema` (`--json-schema`), in
        restricted mode with no permission prompts. `LLMReply.value` is the CLI's
        `structured_output`, or the JSON value of the text reply when the CLI gave none. A
        reply produced with subagents is refused: one reviewer was asked for."""
        extra = ["--json-schema", json.dumps(dict(schema), separators=(",", ":")), "--restricted",
                 "--permission-prompts", "none"]
        if effort:
            extra = ["--effort", effort] + extra
        envelope, reply = self._invoke(prompt, model, timeout_s, system, extra)
        if envelope.get("subagent_stats") and (envelope["subagent_stats"] or {}).get("spawned") not in (None, 0):
            raise LLMError("the reviewer spawned subagents")
        value = envelope.get("structured_output")
        if value is None:
            value = decode_json_reply(str(envelope.get("result") or ""))
        reply.value = value
        return reply

    def _invoke(self, prompt: str, model: str, timeout_s: float, system: Optional[str],
                extra: List[str]) -> Tuple[Dict[str, Any], LLMReply]:
        GATE.check()
        if not self.available():
            raise LLMUnavailable("the claude CLI is not installed")
        if len(prompt) > MAX_PROMPT_CHARS:
            raise LLMError("the prompt is larger than %d characters" % MAX_PROMPT_CHARS)
        argv = [self.binary, "-p", "--model", model] + list(_LOCKDOWN) + list(extra)
        if system:
            argv += ["--system-prompt", system]
        env = child_environment(self._env)
        secrets = [env[name] for name in _CREDENTIAL_ENV if env.get(name)]
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="rustspector-llm-") as cwd:
            try:
                res = self._runner(argv, prompt, env, cwd, timeout_s)
            except OSError as error:
                raise LLMError("the claude CLI could not run: %s" % util.redact(str(error), secrets)) from None
        duration = time.monotonic() - started
        text = (res.stdout or "") + "\n" + (res.stderr or "")
        if _BUDGET_RE.search(text):
            GATE.exhaust()
            raise LLMUnavailable("the AI budget is exhausted")
        try:
            envelope = json.loads(res.stdout or "")
        except ValueError:
            envelope = None
        if not isinstance(envelope, dict) or envelope.get("is_error") or res.returncode != 0:
            said = str(envelope.get("result")) if isinstance(envelope, dict) else (res.stderr or res.stdout or "")
            reset = usage_limit_reset(said[:300] if isinstance(envelope, dict) else text)
            if reset is not None:
                GATE.pause(reset)
                raise LLMUnavailable("the model usage limit is reached")
            if isinstance(envelope, dict) and envelope.get("api_error_status") == 402:
                GATE.exhaust()
                raise LLMUnavailable("the AI budget is exhausted")
            # the CLI's own words, without any credential it may have echoed
            raise LLMError("the model call failed: %s" % util.redact(said, secrets)[:300].strip())
        cost = envelope.get("total_cost_usd")
        return envelope, LLMReply(value=None, model=model, duration_s=round(duration, 3),
                                  cost_usd=float(cost) if isinstance(cost, (int, float)) else None,
                                  session_id=envelope.get("session_id"))

"""GitHub access of the online controller: tokens, a client that respects rate limits, a hardened clone.

Tokens are secrets. One travels only in the `Authorization` header of a request to GitHub, or in the
environment configuration of the git process that clones; it is never part of a URL, of a command
line, of a log line or of an exception message. `GitHubClient.secrets` lists them so that a caller
can redact whatever it logs.

GitHub counts requests per token and per resource (`core`, `search`, `graphql`), so several tokens
multiply the budget. The client remembers what each token has left in each resource and gives every
request to the token with the most. A token that reaches a limit rests until GitHub says it may be
used again; when every token rests, the client waits for the first of them, or raises `RateLimited`
when that is further away than `max_wait`.

Every request goes through a transport (`get`, `post`), which tests replace with a fake.

A clone downloads content its author controls, so nothing of that content may run or steer git: no
hooks, no filters, no submodules, no credential helper, no prompt, no configuration of this user or
host, and https as the only protocol.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import shutil
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from . import util

API_URL = "https://api.github.com"
RAW_URL = "https://raw.githubusercontent.com"
USER_AGENT = "rustspector-online"
#: The resources GitHub keeps a separate budget for, per token.
BUCKETS = ("core", "search", "graphql")
#: Raw file requests have a budget of their own, which GitHub reports in no header.
RAW = "raw"
TOKENS_FILE = ".config/rustspector/github-tokens"
#: Seconds between two searches of one token: GitHub allows 30 a minute with a token, 10 without.
SEARCH_INTERVAL = 2.1
ANONYMOUS_SEARCH_INTERVAL = 6.1
CORE_INTERVAL = 0.05
#: A wait is slept in steps of this many seconds, so that a stop is noticed during a long one.
STOP_POLL = 5.0
#: Limit answers one request accepts per token before it gives up: a server that keeps answering
#: "limited, retry now" must not hold a request forever.
LIMIT_ANSWERS_PER_TOKEN = 3

_NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}"
_REPOSITORY = re.compile(r"^%s/%s\Z" % (_NAME, _NAME))


def validate_repository(full_name: Any) -> str:
    """`owner/repo` when it is a name GitHub can have and a path cannot abuse, else `ValueError`."""
    if not isinstance(full_name, str) or not _REPOSITORY.match(full_name) or ".." in full_name \
            or full_name.endswith(".git"):
        raise ValueError("invalid repository name %r" % (full_name,))
    return full_name


# ------------------------------------------------------------------------------ tokens

def _unique(values: Sequence[str]) -> List[str]:
    out: List[str] = []
    for value in values:
        value = value.strip()
        if value and value not in out:
            out.append(value)
    return out


def _file_tokens(env: Mapping[str, str]) -> List[str]:
    named = (env.get("RUSTSPECTOR_GITHUB_TOKENS_FILE") or "").strip()
    home = env.get("HOME") or os.path.expanduser("~")
    path = Path(named).expanduser() if named else Path(home) / TOKENS_FILE
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [line.split("#", 1)[0] for line in text.splitlines()]


def load_tokens(env: Optional[Mapping[str, str]] = None) -> List[str]:
    """The GitHub tokens of this run, in the order given and without repetition: `GITHUB_TOKENS`
    (separated by commas or spaces), else `GITHUB_TOKEN`, else the lines of the file named by
    `RUSTSPECTOR_GITHUB_TOKENS_FILE` or of `~/.config/rustspector/github-tokens` (`#` starts a
    comment). An empty list means anonymous access."""
    source = os.environ if env is None else env
    found = _unique(re.split(r"[,\s]+", source.get("GITHUB_TOKENS") or ""))
    if not found:
        found = _unique([source.get("GITHUB_TOKEN") or ""])
    if not found:
        found = _unique(_file_tokens(source))
    return found


# ------------------------------------------------------------------------------ transport

@dataclass
class HttpResponse:
    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        wanted = name.lower()
        for key, value in self.headers.items():
            if key.lower() == wanted:
                return value
        return default

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8")) if self.body else None


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https, and without credentials when it leaves the host: the
    standard handler copies every header, which would hand the token to another server."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not newurl.lower().startswith("https://"):
            return None
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc.lower() != urllib.parse.urlsplit(
                req.full_url).netloc.lower():
            for held in (new.headers, new.unredirected_hdrs):
                for name in list(held):
                    if name.lower() in ("authorization", "cookie", "proxy-authorization"):
                        del held[name]
        return new


_OPENER = urllib.request.build_opener(_SafeRedirect)
#: The most a compressed answer may expand to when the caller set no limit of its own.
MAX_BODY_BYTES = 64 * 1024 * 1024


def _inflate(body: bytes, limit: int) -> Tuple[bytes, bool]:
    """`body` decompressed, cut at `limit` bytes so a small answer cannot expand without bound,
    and whether that is the whole answer (false when the body was itself cut short by the
    caller's read limit, or expands beyond `limit`)."""
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        data = decoder.decompress(body, limit)
    except zlib.error as error:
        raise OSError("the answer's compression is damaged: %s" % error) from None
    return data, decoder.eof


class UrllibTransport:
    """The transport of a real run. A transport answers every HTTP status with an `HttpResponse`
    and raises `OSError` when no answer came:

        get(url, headers, timeout, limit=None)    `limit`: read at most `limit + 1` bytes of the body
        post(url, headers, body, timeout)
    """

    def get(self, url: str, headers: Mapping[str, str], timeout: float, limit: Optional[int] = None) -> HttpResponse:
        return self._send(urllib.request.Request(url, headers=dict(headers)), timeout, limit)

    def post(self, url: str, headers: Mapping[str, str], body: bytes, timeout: float) -> HttpResponse:
        return self._send(urllib.request.Request(url, data=body, headers=dict(headers), method="POST"), timeout, None)

    @staticmethod
    def _send(request: urllib.request.Request, timeout: float, limit: Optional[int]) -> HttpResponse:
        if not request.full_url.startswith("https://"):
            raise OSError("refusing a URL that is not https")
        # A page of search results is 650 kB of JSON and 65 kB compressed: on a link shared
        # with other downloads that is the difference between a minute and a few seconds.
        if not request.has_header("Accept-encoding"):
            request.add_header("Accept-Encoding", "gzip")
        try:
            with _OPENER.open(request, timeout=timeout) as answer:  # noqa: S310 - https only, see above
                body = answer.read() if limit is None else answer.read(limit + 1)
                headers = dict(answer.headers.items())
                if (answer.headers.get("Content-Encoding") or "").strip().lower() == "gzip":
                    body, whole = _inflate(body, MAX_BODY_BYTES if limit is None else limit + 1)
                    if not whole and limit is not None:
                        # More than `limit` bytes, compressed or expanded: the caller tells
                        # by the length, so a cut file is never taken for a whole one.
                        body = body.ljust(limit + 1, b" ")
                return HttpResponse(answer.status, headers, body)
        except urllib.error.HTTPError as error:
            try:
                body = error.read(65536) or b""
            except (http.client.HTTPException, OSError):
                body = b""
            return HttpResponse(error.code, dict(error.headers.items()) if error.headers else {}, body)
        except (urllib.error.URLError, TimeoutError) as error:
            raise OSError(str(error)) from None
        except http.client.HTTPException as error:
            # A connection cut in the middle of a body is as transient as one that never opened;
            # it is not an OSError, so without this it would not be retried.
            raise OSError("%s: %s" % (type(error).__name__, error)) from None


# ------------------------------------------------------------------------------ client

class GitHubError(RuntimeError):
    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


class RateLimited(GitHubError):
    """Every token rests for longer than the client may wait; `wait` is the seconds until the first."""

    def __init__(self, wait: float) -> None:
        super().__init__("GitHub rate limit: the next request is allowed in %.0f s" % wait, 429)
        self.wait = wait


def _integer(text: Optional[str]) -> Optional[int]:
    text = (text or "").strip()
    return int(text) if text.isdigit() else None


class _Budget:
    """What one token has left in one resource, as GitHub last reported it."""

    __slots__ = ("limit", "remaining", "reset", "resting_until", "next_ok")

    def __init__(self) -> None:
        self.limit: Optional[int] = None
        self.remaining: Optional[int] = None
        self.reset = 0.0            # epoch seconds at which `remaining` becomes `limit` again
        self.resting_until = 0.0    # a limit answer forbids this token until then
        self.next_ok = 0.0          # pacing: the earliest start of its next request

    def left(self, now: float) -> Optional[int]:
        """The requests known to be left; `None` when nothing is known (never asked, or the count
        is from before a reset and GitHub never told the limit)."""
        if self.remaining is None:
            return None
        if self.reset and now >= self.reset:
            return self.limit
        return self.remaining

    def ready_at(self, now: float) -> float:
        """When this token may be used: now, after its rest, or after the reset of a spent budget
        (asking earlier would only earn a limit answer)."""
        spent = self.remaining == 0 and self.reset > now
        return max(self.resting_until, self.reset + 1.0 if spent else 0.0)


class _Slot:
    def __init__(self, token: Optional[str]) -> None:
        self.token = token
        self.rejected = False       # GitHub answered 401 to it: it is not used again
        self.budgets = {name: _Budget() for name in BUCKETS + (RAW,)}


#: The error types with which GraphQL reports a spent budget, in an answer with status 200.
_GRAPHQL_LIMITS = ("RATE_LIMITED", "RATE_LIMIT")


def _graphql_limited(response: HttpResponse) -> bool:
    try:
        answer = response.json()
    except ValueError:
        return False
    return isinstance(answer, dict) and any(isinstance(error, dict) and error.get("type") in _GRAPHQL_LIMITS
                                            for error in answer.get("errors") or [])


def _url_path(value: Any, what: str) -> str:
    """`value` (a ref or a file path) as URL path segments; `ValueError` when it could address
    anything but a file below the repository."""
    if (not isinstance(value, str) or not value or len(value) > 400 or value.startswith("/") or value.endswith("/")
            or ".." in value or "\\" in value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
        raise ValueError("invalid %s %r" % (what, value))
    parts = value.split("/")
    if any(part in ("", ".") for part in parts):
        raise ValueError("invalid %s %r" % (what, value))
    return "/".join(urllib.parse.quote(part, safe="") for part in parts)


class GitHubClient:
    """Read-only access to GitHub's REST and GraphQL APIs and to raw files.

    `tokens` may be empty (anonymous access). `http`, `sleep` and `clock` are replaceable; a `sleep`
    is never longer than `STOP_POLL` seconds, and `should_stop` turning true between two of them
    ends the request with a `GitHubError`.
    """

    def __init__(self, tokens: Optional[Sequence[str]], *, http: Any = None,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.time,
                 max_wait: float = 900.0, api_url: str = API_URL, raw_url: str = RAW_URL, attempts: int = 4,
                 timeout: float = 20.0, search_interval: Optional[float] = None,
                 core_interval: float = CORE_INTERVAL, should_stop: Callable[[], bool] = lambda: False) -> None:
        self._tokens = tuple(_unique([tokens] if isinstance(tokens, str) else list(tokens or ())))
        self._slots = [_Slot(token) for token in self._tokens] or [_Slot(None)]
        self._lock = threading.Lock()
        self.http = http if http is not None else UrllibTransport()
        self.sleep = sleep
        self.clock = clock
        self.max_wait = max_wait
        self.api_url = api_url.rstrip("/")
        self.raw_url = raw_url.rstrip("/")
        self.attempts = max(1, attempts)
        self.timeout = timeout
        if search_interval is None:
            search_interval = SEARCH_INTERVAL if self._tokens else ANONYMOUS_SEARCH_INTERVAL
        self._intervals = {"core": core_interval, "search": search_interval, "graphql": core_interval, RAW: core_interval}
        self.should_stop = should_stop
        self.requests = 0
        self.waited = 0.0

    def __repr__(self) -> str:
        return "GitHubClient(api_url=%r, tokens=%d)" % (self.api_url, len(self._tokens))

    @property
    def secrets(self) -> Tuple[str, ...]:
        """The tokens, for `util.redact`."""
        return self._tokens

    @property
    def authenticated(self) -> bool:
        return bool(self._tokens)

    @property
    def rejected_tokens(self) -> int:
        """How many of the tokens GitHub refused as credentials during this run."""
        with self._lock:
            return sum(1 for slot in self._slots if slot.rejected)

    # -- requests ---------------------------------------------------------------------
    def get_json(self, path: str, params: Optional[Mapping[str, Any]] = None, *, bucket: str = "core") -> Any:
        """GET an API path (`/repos/o/r`) and parse the JSON it answers. Any status that a retry
        cannot change raises `GitHubError` with that status, 404 included."""
        if bucket not in BUCKETS:
            raise ValueError("unknown rate limit bucket %r" % (bucket,))
        url = self.api_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        response = self._exchange(bucket, lambda token: self.http.get(url, self._headers(token), self.timeout), path)
        return self._parsed(response, path)

    def graphql(self, query: str, variables: Mapping[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """POST a GraphQL query; `(data, errors)`. GitHub answers a query of which a part failed (a
        repository that does not exist) with the data of the other parts and one error per failed
        part. An answer without data (an invalid query, no token) raises `GitHubError`."""
        body = json.dumps({"query": query, "variables": dict(variables)}).encode("utf-8")
        url = self.api_url + "/graphql"
        response = self._exchange("graphql", lambda token: self.http.post(url, self._headers(token), body, self.timeout),
                                  "/graphql", said_limited=_graphql_limited)
        answer = self._parsed(response, "/graphql")
        data = answer.get("data") if isinstance(answer, dict) else None
        errors = [e for e in (answer.get("errors") or []) if isinstance(e, dict)] if isinstance(answer, dict) else []
        if not isinstance(data, dict):
            raise GitHubError("GitHub GraphQL answered no data (%s)" % "; ".join(
                self._clean(str(e.get("message") or e.get("type") or "")) for e in errors[:3]))
        return data, errors

    def search_repositories(self, query: str, *, page: int = 1, per_page: int = 100, sort: Optional[str] = None,
                            order: str = "desc") -> Dict[str, Any]:
        params: Dict[str, Any] = {"q": query, "per_page": per_page, "page": page}
        if sort:
            params["sort"] = sort
            params["order"] = order
        data = self.get_json("/search/repositories", params, bucket="search")
        if not isinstance(data, dict):
            raise GitHubError("GitHub answered a search with something that is not an object")
        return data

    def raw_file(self, repository: str, ref: str, path: str, *, limit: int = 2_000_000) -> Optional[str]:
        """The text of one file of a repository at a ref (`HEAD` is its default branch), read from
        the raw file host: it costs nothing of the API budgets. `None` when the file does not exist
        or is larger than `limit` bytes. `ValueError` for a repository, ref or path that is not one."""
        url = "%s/%s/%s/%s" % (self.raw_url, validate_repository(repository), _url_path(ref, "ref"),
                               _url_path(path, "path"))
        response = self._exchange(
            RAW, lambda token: self.http.get(url, self._headers(token, api=False), self.timeout, limit=limit),
            "a raw file")
        if response.status == 404:
            return None
        if not 200 <= response.status < 300:
            raise GitHubError("GitHub answered %d for a raw file of %s" % (response.status, repository),
                              response.status)
        if len(response.body) > limit:
            return None
        return response.body.decode("utf-8", "replace")

    def rate_summary(self) -> Dict[str, int]:
        """Per resource, the most requests a token is known to have left. A resource no token has
        been told anything about is left out."""
        out: Dict[str, int] = {}
        with self._lock:
            now = self.clock()
            for bucket in BUCKETS:
                known = [left for left in (slot.budgets[bucket].left(now) for slot in self._slots if not slot.rejected)
                         if left is not None]
                if known:
                    out[bucket] = max(known)
        return out

    # -- internals --------------------------------------------------------------------
    def _headers(self, token: Optional[str], *, api: bool = True) -> Dict[str, str]:
        headers = {"User-Agent": USER_AGENT}
        if api:
            headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
        if token:
            headers["Authorization"] = "Bearer " + token
        return headers

    def _clean(self, text: str) -> str:
        return util.clip(util.redact(text, self._tokens), 200)

    def _parsed(self, response: HttpResponse, what: str) -> Any:
        if not 200 <= response.status < 300:
            said = ""
            try:
                answer = response.json()
                if isinstance(answer, dict) and isinstance(answer.get("message"), str):
                    said = ": " + self._clean(answer["message"])
            except ValueError:
                pass
            raise GitHubError("GitHub answered %d for %s%s" % (response.status, what, said), response.status)
        try:
            return response.json()
        except ValueError:
            raise GitHubError("GitHub answered %s with invalid JSON" % what, response.status) from None

    def _pause(self, seconds: float) -> None:
        left = seconds
        while left > 0:
            if self.should_stop():
                raise GitHubError("stopped")
            step = min(left, STOP_POLL)
            self.sleep(step)
            self.waited += step
            left -= step

    def _take(self, bucket: str) -> _Slot:
        """The token for the next request of `bucket`: the one with the most left among those that
        do not rest (a token nothing is known about counts as full). When every token rests it is
        the first that may be used again, after the wait, or `RateLimited` when that wait is longer
        than allowed. Also waits for the pacing of the token chosen."""
        if self.should_stop():
            raise GitHubError("stopped")
        with self._lock:
            now = self.clock()
            usable = [slot for slot in self._slots if not slot.rejected]
            best: Optional[_Slot] = None
            most = -1.0
            for slot in usable:
                budget = slot.budgets[bucket]
                if budget.ready_at(now) > now:
                    continue
                left = budget.left(now)
                amount = float("inf") if left is None else float(left)
                if amount > most:
                    best, most = slot, amount
            start = now
            if best is None:
                best = min(usable, key=lambda slot: slot.budgets[bucket].ready_at(now))
                start = best.budgets[bucket].ready_at(now)
                if start - now > self.max_wait:
                    raise RateLimited(start - now)
            budget = best.budgets[bucket]
            start = max(start, budget.next_ok)
            budget.next_ok = start + self._intervals[bucket]
        # The wait is taken as served once it was slept: the token is not checked against the
        # clock again, so a request ends even where the clock does not follow the sleep.
        self._pause(start - now)
        self.requests += 1
        return best

    def _limit_pause(self, response: HttpResponse, said: bool, now: float) -> Optional[float]:
        """The seconds a token must rest when `response` is a limit answer, else `None`. GitHub
        tells a secondary limit with `retry-after`, a spent budget with `x-ratelimit-remaining: 0`
        and its reset, and asks for a minute when it gives neither. A 429 is always a limit; a 403
        is one only when a header or its text says so, since 403 also means "forbidden"."""
        if response.status not in (403, 429) and not said:
            return None
        retry_after = _integer(response.header("retry-after"))
        if retry_after is not None:
            return retry_after + 1.0
        if _integer(response.header("x-ratelimit-remaining")) == 0:
            return max(1.0, (_integer(response.header("x-ratelimit-reset")) or 0) - now + 1.0)
        if said or response.status == 429 or b"rate limit" in (response.body or b"")[:4000].lower():
            return 60.0
        return None

    def _note(self, slot: _Slot, bucket: str, response: HttpResponse, said: bool) -> Optional[float]:
        """Remember what `response` says about the budget of its token; the rest it imposes, if any."""
        remaining = _integer(response.header("x-ratelimit-remaining"))
        named = (response.header("x-ratelimit-resource") or "").strip().lower()
        target = bucket if bucket == RAW or not named else named
        with self._lock:
            now = self.clock()
            if remaining is not None and target in slot.budgets:
                budget = slot.budgets[target]
                budget.remaining = remaining
                budget.reset = float(_integer(response.header("x-ratelimit-reset")) or 0)
                limit = _integer(response.header("x-ratelimit-limit"))
                if limit is not None:
                    budget.limit = limit
            pause = self._limit_pause(response, said, now)
            if pause is not None:
                own = slot.budgets[bucket]
                own.resting_until = max(own.resting_until, now + pause)
        return pause

    def _reject(self, slot: _Slot) -> bool:
        """Set aside a token GitHub does not accept (expired, revoked, mistyped) when another one
        is left; whether the request can go on with another. Sending it again would fail again,
        and GitHub answers repeated failed authentications by refusing the valid ones too."""
        with self._lock:
            if not slot.rejected:
                if slot.token is None or not any(other is not slot and not other.rejected for other in self._slots):
                    return False
                slot.rejected = True
            return True

    def _exchange(self, bucket: str, send: Callable[[Optional[str]], HttpResponse], what: str, *,
                  said_limited: Optional[Callable[[HttpResponse], bool]] = None) -> HttpResponse:
        """Send one request until it is answered: with another token after a limit answer or
        after a 401 to this one, again after a server error or a transport error (a few times,
        each wait twice the last)."""
        failures = limits = status = 0
        last = ""
        while True:
            slot = self._take(bucket)
            try:
                response: Optional[HttpResponse] = send(slot.token)
            except OSError as error:
                response, status = None, 0
                last = "transport error: %s" % self._clean(str(error))
            if response is not None:
                said = bool(said_limited is not None and 200 <= response.status < 300 and said_limited(response))
                pause = self._note(slot, bucket, response, said)
                if pause is not None:
                    limits += 1
                    if limits > LIMIT_ANSWERS_PER_TOKEN * len(self._slots):
                        raise RateLimited(pause)
                    continue
                if response.status == 401 and self._reject(slot):
                    continue
                if response.status < 500:
                    return response
                status, last = response.status, "server error %d" % response.status
            failures += 1
            if failures >= self.attempts:
                raise GitHubError("GitHub did not answer %s after %d attempts (%s)" % (what, failures, last), status)
            self._pause(min(2.0 ** (failures - 1), 30.0))


# ------------------------------------------------------------------------------ clone

class CloneError(RuntimeError):
    """`kind` is `timeout`, `not-found` (GitHub says there is no such repository) or `failed`."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__("%s: %s" % (kind, message))
        self.kind = kind
        self.message = message


@dataclass
class CloneResult:
    revision: str
    seconds: float
    size_kb: int


#: The only variables of this process a git child receives: where programs and temporary files
#: are, the locale, the proxy and the certificates. No token, no agent socket, no askpass program.
_ENV_KEEP = ("PATH", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY",
             "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "GIT_SSL_CAINFO")


def git_env(base: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """The environment of a git process that handles a repository nobody here wrote: no
    configuration of the host or of the user (their aliases, helpers and credentials), no prompt,
    no LFS download, https only."""
    source = os.environ if base is None else base
    env = {key: source[key] for key in _ENV_KEEP if key in source}
    env.update({
        "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "HOME": os.devnull,
        "GIT_LFS_SKIP_SMUDGE": "1", "GIT_ALLOW_PROTOCOL": "https", "GCM_INTERACTIVE": "never", "GIT_ASKPASS": "",
    })
    return env


def git_command(*args: str, allow_file: bool = False, proxy: Optional[str] = None) -> List[str]:
    """`git` with the configuration that keeps a foreign repository passive: its hooks are not
    found, its LFS filters are empty, its submodules stay where they are, no helper stores or
    supplies a credential, and a symbolic link is checked out as a plain file. With `proxy`, its
    HTTP(S) traffic goes through that proxy (the host's download proxy: an HTTPS clone is a CONNECT
    tunnel, so the proxy never sees the token's header)."""
    settings = (
        "core.hooksPath=%s" % os.devnull,
        "protocol.file.allow=%s" % ("always" if allow_file else "never"),
        "protocol.ext.allow=never",
        "core.symlinks=false",
        "core.fsmonitor=false",
        "submodule.recurse=false",
        "filter.lfs.required=false", "filter.lfs.smudge=", "filter.lfs.process=", "filter.lfs.clean=",
        "credential.helper=",
        "core.askPass=",
        "advice.detachedHead=false",
    )
    if proxy:
        settings += ("http.proxy=%s" % proxy,)
    argv = ["git"]
    for setting in settings:
        argv += ["-c", setting]
    return argv + list(args)


# The longest a clone waits for its submodules: past it the checkout goes on without the rest of
# them (OHIF's took longer than the whole clone's 600 s and the repository was lost).
SUBMODULE_SECONDS = 240.0


def _concurrency() -> int:
    try:
        return max(1, int(os.environ.get("RUSTSPECTOR_CLONE_CONCURRENCY") or 8))
    except ValueError:
        return 8


#: Clones that download at the same time. GitHub throttles a host that opens many at once, and
#: a throttled clone fails like one of a repository that does not exist.
_CLONE_SLOTS = threading.BoundedSemaphore(_concurrency())

_NOT_FOUND = re.compile(r"repository not found|repository '[^']*' not found|returned error: 404|"
                        r"does not appear to be a git repository", re.I)
_REVISION = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


def dir_size_kb(path: util.PathLike, *, skip_git: bool = True) -> int:
    """The size of the files below `path` in KiB; a symbolic link counts as itself."""
    total = 0
    for root, dirs, files in os.walk(str(path)):
        if skip_git and ".git" in dirs:
            dirs.remove(".git")
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return (total + 1023) // 1024


#: What git says when an HTTP/2 stream was reset midway through a clone.
_HTTP2_RESET = re.compile(r"HTTP/2 stream \d+ was not closed cleanly|curl 92|early EOF|unexpected disconnect while reading sideband")


def clone(repository: str, dest: util.PathLike, *, token: Optional[str] = None, timeout: float = 120.0,
          stop: Optional[Callable[[], bool]] = None, proxy: Optional[str] = None,
          _source: Optional[util.PathLike] = None) -> CloneResult:
    """Clone the default branch of the GitHub repository `owner/repo` into `dest` (absent or
    empty), one commit deep, without tags; its submodules one level deep, at the commits it pins,
    over HTTPS only. The result names the commit checked out
    and the size of its files. `token` authenticates the download: it reaches git as environment
    configuration, an `Authorization` header git sends to github.com only. `proxy` is the HTTP
    proxy the download goes through (the host's download proxy, `resources.DownloadProxy`). A
    failure leaves no checkout behind. `_source` clones a local repository instead (tests)."""
    try:
        name = validate_repository(repository)
    except ValueError as error:
        raise CloneError("failed", str(error)) from None
    target = Path(dest)
    local = _source is not None
    if local:
        origin = Path(_source).expanduser()  # type: ignore[arg-type]
        if not origin.exists():
            raise CloneError("not-found", "there is no repository at the local source")
        source = origin.resolve().as_uri()
    else:
        source = "https://github.com/%s.git" % name
    if target.is_symlink() or (target.exists() and (not target.is_dir() or any(target.iterdir()))):
        raise CloneError("failed", "the destination exists and is not empty")
    target.parent.mkdir(parents=True, exist_ok=True)

    env = git_env()
    secrets: List[str] = []
    if local:
        env["GIT_ALLOW_PROTOCOL"] = "file"
    elif token:
        basic = base64.b64encode(("x-access-token:%s" % token).encode("utf-8")).decode("ascii")
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
                    "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic %s" % basic})
        secrets = [token, basic]
    started = time.monotonic()

    def git(step: str, *args: str, budget: float) -> util.Finished:
        finished = util.run(git_command(*args, allow_file=local, proxy=proxy), timeout=max(1.0, budget), env=env, stop=stop)
        if finished.timed_out:
            raise CloneError("timeout", "git %s took longer than %.0f s" % (step, timeout))
        if finished.stopped:
            raise CloneError("failed", "stopped during git %s" % step)
        if finished.code is None:
            raise CloneError("failed", "git could not be started")
        return finished

    def said(finished: util.Finished) -> str:
        return util.clip(util.redact(util.tail(finished.stderr, 6), secrets), 600)

    def left() -> float:
        return max(10.0, timeout - (time.monotonic() - started))

    try:
        if not local:
            while not _CLONE_SLOTS.acquire(timeout=0.5):
                if stop is not None and stop():
                    raise CloneError("failed", "stopped before the clone started")
            started = time.monotonic()
        try:
            cloned = git("clone", "clone", "-q", "--depth", "1", "--single-branch", "--no-tags",
                         "--no-recurse-submodules", "--", source, str(target), budget=timeout)
            if cloned.code != 0 and not local and _HTTP2_RESET.search(cloned.stderr) and left() > 60:
                # An HTTP/2 stream the link dropped midway ("curl 92 … not closed cleanly"): once
                # more over HTTP/1.1, which a slow or lossy link keeps open.
                shutil.rmtree(str(target), ignore_errors=True)
                cloned = git("clone", "-c", "http.version=HTTP/1.1", "clone", "-q", "--depth", "1", "--single-branch",
                             "--no-tags", "--no-recurse-submodules", "--", source, str(target), budget=left())
        finally:
            if not local:
                _CLONE_SLOTS.release()
        if cloned.code != 0:
            kind = "not-found" if _NOT_FOUND.search(cloned.stderr) else "failed"
            raise CloneError(kind, "git clone failed: %s" % said(cloned))
        # The same protection for whoever runs git in this checkout later.
        for key, value in (("core.hooksPath", os.devnull), ("core.symlinks", "false"),
                           ("protocol.file.allow", "never"), ("submodule.recurse", "false")):
            git("config", "-C", str(target), "config", "--local", key, value, budget=left())
        if not local and (target / ".gitmodules").is_file():
            # Submodules a build needs (OpenELIS's `dataexport`): one level deep, at the commits the
            # repository pins, over HTTPS only (no file, ssh or other transport), without hooks; one
            # that cannot be fetched leaves its directory empty, as before. They are a help, not the
            # repository: past their own budget, or when the clone is stopped, the checkout goes on
            # without the rest of them.
            fetched = util.run(git_command("-C", str(target), "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
                                           "-c", "core.hooksPath=%s" % os.devnull, "submodule", "update", "--init",
                                           "--depth", "1", "--jobs", "2", allow_file=local, proxy=proxy),
                               timeout=max(1.0, min(left(), SUBMODULE_SECONDS)), env=env, stop=stop)
            if fetched.stopped:
                raise CloneError("failed", "stopped during git submodule")
        head = git("rev-parse", "-C", str(target), "rev-parse", "HEAD", budget=left())
        revision = head.stdout.strip()
        if head.code != 0 or not _REVISION.match(revision):
            raise CloneError("failed", "the clone has no commit: %s" % said(head))
        size_kb = dir_size_kb(target)
    except BaseException:
        shutil.rmtree(str(target), ignore_errors=True)
        raise
    return CloneResult(revision, time.monotonic() - started, size_kb)

"""Repository discovery: which public Rust repositories were pushed in a window of time.

GitHub's search answers at most 1000 results for one query. A window of `pushed:` time that holds
more is split in two halves until every part fits, and the newer half is walked first, so the most
recent pushes are found first. A pass that asks for at most 1000 repositories uses one query sorted
by stars instead.

One pass rarely reaches the end of its window (`max_raw`, a stop). A `Coverage` keeps the windows
already walked in the state directory, so the next pass walks what is left: the pushes since the
last pass first, then older ones. The window that reaches the present is never recorded, because the
pushes of its last moments may not be searchable yet.

Search queries are built from validated parts only; nothing a user typed reaches one as free text.
A candidate is rejected here when its metadata already settles it (archived, a fork, too large, too
few stars, no license that permits the analysis); metadata GitHub did not give never rejects.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import util
from .github import validate_repository

DEFAULT_MAX_SIZE_KB = 100 * 1024
SEARCH_CAP = 1000
PER_PAGE = 100
MIN_WINDOW = timedelta(minutes=2)
FORK_MODES = ("exclude", "include", "only")
_LANGUAGE = re.compile(r"^[A-Za-z][A-Za-z0-9 +#.\-]{0,40}\Z")
_TERMS = re.compile(r"^[a-z0-9-]{2,30}\Z")
_LICENSE_KEYWORD = re.compile(r"^[a-z0-9][a-z0-9.+-]{1,30}\Z")
#: The license keywords of the search that name an OSI-approved license, most used first.
SEARCH_LICENSES = ("mit", "apache-2.0", "gpl-3.0", "agpl-3.0", "bsd-3-clause", "mpl-2.0", "unlicense",
                   "bsd-2-clause", "isc", "lgpl-3.0", "gpl-2.0", "0bsd", "bsl-1.0", "zlib")
_SECOND = timedelta(seconds=1)

#: The SPDX identifiers GitHub reports for licenses the Open Source Initiative approved. The
#: analysis tools may be used on software under such a license only, so a repository with any
#: other license, or with none GitHub recognizes, is not analyzed.
OSI_LICENSES = frozenset({
    "MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "0BSD", "ISC", "MPL-2.0",
    "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later",
    "LGPL-2.1", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later",
    "Unlicense", "Zlib", "BSL-1.0", "EPL-1.0", "EPL-2.0", "EUPL-1.1", "EUPL-1.2", "Artistic-2.0", "MS-PL", "MS-RL",
    "OSL-3.0", "AFL-3.0", "ECL-2.0", "PostgreSQL", "NCSA", "UPL-1.0", "MulanPSL-2.0", "BlueOak-1.0.0", "CECILL-2.1",
    "OFL-1.1", "LPPL-1.3c", "Python-2.0",
})
_OSI_FOLDED = frozenset(name.casefold() for name in OSI_LICENSES)


def license_ok(spdx: Optional[str]) -> bool:
    """Whether `spdx` names a license under which the repository may be analyzed."""
    return isinstance(spdx, str) and spdx.strip().casefold() in _OSI_FOLDED


# ------------------------------------------------------------------------------ candidates

_WEB_FRAMEWORK = re.compile(r"\b(?:axum|actix|rocket|warp|poem|salvo|tide)\b", re.I)
_WEB_WORD = re.compile(r"\b(?:api|server|backend|web|rest|http|service|microservice|dashboard|cms|blog|auth|webhook|"
                       r"gateway)s?\b|\bprox(?:y|ies)\b", re.I)
_NOT_WEB = re.compile(r"\b(?:cli|crate|bindings|embedded|kernel|compiler|game|tui|firmware|leetcode|advent|tutorial|"
                      r"learning)s?\b|\blibrar(?:y|ies)\b|\bno[ _-]?std\b", re.I)
_URL = re.compile(r"https?://\S+", re.I)


def web_hint(name: Any, description: Any, topics: Any) -> int:
    """0 to 3: how much a repository presents itself as a web application. A web framework in its
    name, description or topics counts two, a word of the web one, and a word that says it is
    something else (a library, a command line tool, firmware, an exercise) takes one away. Only the
    order of the queue uses it."""
    words = [str(name or "").replace("-", " ").replace("_", " "), _URL.sub(" ", str(description or ""))]
    words += [topic.replace("-", " ") for topic in (topics or []) if isinstance(topic, str)]
    text = " ".join(words)
    score = (2 if _WEB_FRAMEWORK.search(text) else 0) + (1 if _WEB_WORD.search(text) else 0)
    if _NOT_WEB.search(text):
        score -= 1
    return max(0, min(3, score))


def _whole(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _text(value: Any, limit: int) -> Optional[str]:
    return value[:limit] if isinstance(value, str) and value else None


@dataclass
class RepoCandidate:
    full_name: str
    url: str = ""
    default_branch: Optional[str] = None
    pushed_at: Optional[str] = None
    stars: Optional[int] = None
    forks: Optional[int] = None
    size_kb: Optional[int] = None
    license: Optional[str] = None           # SPDX identifier, None when GitHub recognizes no license
    language: Optional[str] = None
    fork: bool = False
    archived: bool = False
    description: Optional[str] = None
    topics: List[str] = field(default_factory=list)
    web_hint: int = 0

    @property
    def key(self) -> str:
        return self.full_name.casefold()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_api_item(cls, item: Dict[str, Any]) -> "RepoCandidate":
        """One repository as the search or the repository API describes it; `ValueError` when its
        name is not usable."""
        full_name = validate_repository(item.get("full_name"))
        held = item.get("license")
        spdx = held.get("spdx_id") if isinstance(held, dict) else None
        listed = item.get("topics") if isinstance(item.get("topics"), list) else []
        topics = [topic[:60] for topic in listed if isinstance(topic, str)][:30]
        description = _text(item.get("description"), 500)
        return cls(
            full_name=full_name, url="https://github.com/%s" % full_name,
            default_branch=_text(item.get("default_branch"), 255), pushed_at=_text(item.get("pushed_at"), 40),
            stars=_whole(item.get("stargazers_count")), forks=_whole(item.get("forks_count")),
            size_kb=_whole(item.get("size")),
            license=spdx if isinstance(spdx, str) and spdx and spdx.upper() != "NOASSERTION" else None,
            language=_text(item.get("language"), 60), fork=bool(item.get("fork")), archived=bool(item.get("archived")),
            description=description, topics=topics, web_hint=web_hint(full_name, description, topics))


def order_candidates(items: Iterable[RepoCandidate]) -> List[RepoCandidate]:
    """Without repetition (the first of a name wins) and in the order of the queue: likely web
    applications first, since only they can hold what the analysis looks for, then by stars
    (unknown last), then by name."""
    first: Dict[str, RepoCandidate] = {}
    for candidate in items:
        first.setdefault(candidate.key, candidate)
    return sorted(first.values(), key=lambda c: (-int(c.web_hint or 0), -(c.stars if c.stars is not None else -1),
                                                 c.key, c.full_name))


# ------------------------------------------------------------------------------ options and filter

@dataclass
class DiscoveryOptions:
    language: str = "Rust"
    since: Optional[datetime] = None
    until: Optional[datetime] = None
    min_stars: int = 0
    max_size_kb: Optional[int] = DEFAULT_MAX_SIZE_KB
    forks: str = "exclude"
    limit: int = 0
    max_raw: int = 50000
    min_window: timedelta = MIN_WINDOW
    terms: str = ""                         # one word the name, description, readme or topics must contain
    license: str = ""                       # a license keyword of the search (`mit`, `apache-2.0`): only such repositories


def reject_reason(candidate: RepoCandidate, options: DiscoveryOptions) -> Optional[str]:
    """Why discovery drops `candidate`, or `None`. A size or a star count GitHub did not give never
    rejects; a missing license does, because only a known license permits the analysis."""
    if candidate.archived:
        return "archived"
    if options.forks == "exclude" and candidate.fork:
        return "fork"
    if options.max_size_kb is not None and candidate.size_kb is not None and candidate.size_kb > options.max_size_kb:
        return "oversized"
    if candidate.stars is not None and candidate.stars < options.min_stars:
        return "stars"
    if not license_ok(candidate.license):
        return "unlicensed"
    return None


def build_query(*, language: str = "Rust", since: Optional[datetime] = None, until: Optional[datetime] = None,
                min_stars: int = 0, max_size_kb: Optional[int] = DEFAULT_MAX_SIZE_KB, forks: str = "exclude",
                archived: bool = False, terms: str = "", license: str = "") -> str:
    """The `q` of a repository search; `since` and `until` bound `pushed:`, both included.
    `license` asks GitHub for the repositories of one license only: most recently pushed
    repositories have none, and a page of them is downloaded to be thrown away."""
    if not _LANGUAGE.match(language or ""):
        raise ValueError("invalid language %r" % (language,))
    if forks not in FORK_MODES:
        raise ValueError("forks must be one of %s" % (FORK_MODES,))
    if min_stars < 0:
        raise ValueError("min_stars must not be negative")
    parts: List[str] = []
    if terms:
        if not isinstance(terms, str) or not _TERMS.match(terms):
            raise ValueError("invalid search terms %r (one lowercase word of 2 to 30 letters, digits or dashes)"
                             % (terms,))
        parts.append("%s in:name,description,readme,topics" % terms)
    parts.append("language:%s" % ('"%s"' % language if " " in language else language))
    if license:
        if not isinstance(license, str) or not _LICENSE_KEYWORD.match(license):
            raise ValueError("invalid license keyword %r" % (license,))
        parts.append("license:%s" % license)
    if min_stars:
        parts.append("stars:>=%d" % min_stars)
    if max_size_kb is not None:
        if max_size_kb < 1:
            raise ValueError("max_size_kb must be at least 1")
        parts.append("size:<=%d" % max_size_kb)
    if not archived:
        parts.append("archived:false")
    parts.append({"exclude": "fork:false", "include": "fork:true", "only": "fork:only"}[forks])
    if since is not None and until is not None:
        parts.append("pushed:%s..%s" % (util.github_time(since), util.github_time(until)))
    elif since is not None:
        parts.append("pushed:>=%s" % util.github_time(since))
    elif until is not None:
        parts.append("pushed:<=%s" % util.github_time(until))
    return " ".join(parts)


def discovery_query(options: DiscoveryOptions) -> str:
    """The query of `options` without its `pushed:` bounds: what a `Coverage` belongs to."""
    return build_query(language=options.language, min_stars=options.min_stars, max_size_kb=options.max_size_kb,
                       forks=options.forks, terms=options.terms, license=options.license)


# ------------------------------------------------------------------------------ coverage

@dataclass
class Coverage:
    """The `pushed:` windows walked for one query (`discovery.json` of the state directory):
    whole seconds, both ends included, disjoint, oldest first."""

    query: str
    spans: List[Tuple[datetime, datetime]] = field(default_factory=list)

    def gaps(self, since: datetime, until: datetime) -> List[Tuple[datetime, datetime]]:
        """The parts of `[since, until]` no pass has walked, newest first."""
        out: List[Tuple[datetime, datetime]] = []
        top = until
        for a, b in sorted(self.spans, reverse=True):
            if top < since:
                break
            if a > top:
                continue
            if b < top:
                out.append((max(b + _SECOND, since), top))
            top = min(top, a - _SECOND)
        if top >= since:
            out.append((since, top))
        return [(a, b) for a, b in out if a <= b]

    def add(self, a: datetime, b: datetime) -> None:
        merged: List[Tuple[datetime, datetime]] = []
        for low, high in sorted(self.spans + [(a, b)]):
            if merged and low <= merged[-1][1] + _SECOND:
                merged[-1] = (merged[-1][0], max(merged[-1][1], high))
            else:
                merged.append((low, high))
        self.spans = merged

    def walked_within(self, since: datetime, until: datetime) -> timedelta:
        total = timedelta(0)
        for a, b in self.spans:
            low, high = max(a, since), min(b, until)
            if low <= high:
                total += high - low + _SECOND
        return total

    @classmethod
    def load(cls, path: util.PathLike, query: str, since: datetime) -> "Coverage":
        """The coverage kept at `path` for `query`, without what is older than `since`. An empty
        one when there is none, when it cannot be read or when it belongs to another query."""
        data = util.read_json(path)
        found = cls(query=query)
        since = _utc(since)
        if not isinstance(data, dict) or data.get("query") != query or not isinstance(data.get("spans"), list):
            return found
        for span in data["spans"]:
            try:
                a, b = util.parse_timestamp(span[0]), util.parse_timestamp(span[1])
            except (TypeError, ValueError, IndexError, KeyError):
                return cls(query=query)
            if b >= since and a <= b:
                found.add(max(a, since), b)
        return found

    def save(self, path: util.PathLike) -> None:
        util.write_json(path, {"query": self.query,
                               "spans": [[util.github_time(a), util.github_time(b)] for a, b in self.spans]})


# ------------------------------------------------------------------------------ discovery

@dataclass
class DiscoveryResult:
    candidates: List[RepoCandidate] = field(default_factory=list)   # kept, in the order of the queue
    queries: int = 0
    raw: int = 0                                                    # results GitHub answered
    duplicates: int = 0
    rejected: Dict[str, int] = field(default_factory=dict)          # reason -> repositories
    truncated: bool = False                                         # part of the window was not walked
    parse_errors: int = 0
    notes: List[str] = field(default_factory=list)


def _utc(moment: datetime) -> datetime:
    """`moment` in UTC (a time without a zone is UTC) and in whole seconds, the unit of a search."""
    aware = moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)
    return aware.astimezone(timezone.utc).replace(microsecond=0)


def discover(client: Any, options: DiscoveryOptions, *, now: Optional[datetime] = None,
             should_stop: Callable[[], bool] = lambda: False,
             on_batch: Optional[Callable[[List[RepoCandidate]], None]] = None,
             coverage: Optional[Coverage] = None, on_covered: Optional[Callable[[Coverage], None]] = None,
             on_window: Optional[Callable[[datetime, datetime, int, int], None]] = None,
             on_reject: Optional[Callable[[RepoCandidate, str], None]] = None) -> DiscoveryResult:
    """Search GitHub for the repositories `options` describe.

    Each window's repositories are handed to `on_batch` as soon as they are fetched: those not seen
    in an earlier window, not rejected (`reject_reason`; `on_reject` receives the others with the
    reason) and within `limit`, in the order of the queue. So work starts before discovery ends.
    `on_window(since, until, total, kept)` follows every window walked to its end, with GitHub's
    count and the number handed over.

    `coverage` needs `on_batch` and no `limit`, since a window counts as walked once its
    repositories were handed over. Windows it lists are skipped, each window walked now is added
    and `on_covered` is called, except for the window that reaches the present.
    """
    now = _utc(now or util.now())
    until = _utc(options.until) if options.until is not None else now
    since = _utc(options.since) if options.since is not None else until - timedelta(days=1)
    if since > until:
        raise ValueError("since is after until")
    if coverage is not None and (on_batch is None or options.limit):
        raise ValueError("a discovery coverage needs streamed batches and no limit")
    result = DiscoveryResult()
    kept_all: List[RepoCandidate] = []
    seen: Set[str] = set()
    fetched: List[RepoCandidate] = []        # the results of the window being walked

    def query_for(a: datetime, b: datetime) -> str:
        return build_query(language=options.language, since=a, until=b, min_stars=options.min_stars,
                           max_size_kb=options.max_size_kb, forks=options.forks, terms=options.terms,
                           license=options.license)

    def search(query: str, page: int, sort: Optional[str]) -> Dict[str, Any]:
        result.queries += 1
        return client.search_repositories(query, page=page, per_page=PER_PAGE, sort=sort)

    def take(items: Sequence[Any]) -> None:
        for item in items:
            result.raw += 1
            try:
                if not isinstance(item, dict):
                    raise ValueError("not an object")
                fetched.append(RepoCandidate.from_api_item(item))
            except ValueError:
                result.parse_errors += 1

    def full() -> bool:
        return bool(options.limit) and len(kept_all) >= options.limit

    def flush() -> int:
        """Hand over what was fetched since the last time; how many were kept."""
        ordered = order_candidates(fetched)
        result.duplicates += len(fetched) - len(ordered)
        del fetched[:]
        kept: List[RepoCandidate] = []
        for candidate in ordered:
            if candidate.key in seen:
                result.duplicates += 1
                continue
            if options.limit and len(kept_all) + len(kept) >= options.limit:
                break
            seen.add(candidate.key)
            reason = reject_reason(candidate, options)
            if reason is None:
                kept.append(candidate)
                continue
            result.rejected[reason] = result.rejected.get(reason, 0) + 1
            if on_reject is not None:
                on_reject(candidate, reason)
        kept_all.extend(kept)
        if kept and on_batch is not None:
            on_batch(kept)
        return len(kept)

    def count(data: Dict[str, Any]) -> int:
        total = data.get("total_count")
        return total if isinstance(total, int) and total > 0 else 0

    if 0 < options.limit <= SEARCH_CAP:
        # Few are wanted: the most starred of the whole window, page by page until there are enough.
        query, page, got, kept, total = query_for(since, until), 1, 0, 0, 0
        while True:
            data = search(query, page, "stars")
            items = data.get("items") or []
            total = count(data)
            take(items)
            got += len(items)
            kept += flush()
            if full() or len(items) < PER_PAGE or got >= min(total, SEARCH_CAP):
                break
            if should_stop():
                result.truncated = True
                result.notes.append("stopped before the last page")
                break
            page += 1
        if on_window is not None and not result.truncated:
            on_window(since, until, total, kept)
        result.candidates = order_candidates(kept_all)
        return result

    live = options.until is None
    gaps = coverage.gaps(since, until) if coverage is not None else [(since, until)]
    stack: List[Tuple[datetime, datetime]] = list(reversed(gaps))      # the newest gap is popped first
    cut = False
    while stack and result.raw < options.max_raw and not full() and not should_stop():
        a, b = stack.pop()
        query = query_for(a, b)
        data = search(query, 1, None)
        total = count(data)
        if total > SEARCH_CAP and (b - a) > options.min_window:
            # Both ends of a window are included, so the halves are [a, mid] and [mid + 1 s, b].
            # The newer half goes on top: it is walked first.
            middle = (a + (b - a) / 2).replace(microsecond=0)
            stack.append((a, middle))
            stack.append((middle + _SECOND, b))
            continue
        if total > SEARCH_CAP:
            result.truncated = True
            result.notes.append("window %s..%s has %d results; only the first %d can be reached"
                                % (util.github_time(a), util.github_time(b), total, SEARCH_CAP))
        page, got = 1, 0
        while total:
            items = data.get("items") or []
            take(items)
            got += len(items)
            if len(items) < PER_PAGE or got >= min(total, SEARCH_CAP):
                break
            if should_stop():
                cut = True
                break
            page += 1
            data = search(query, page, None)
        kept = flush()
        if cut:
            stack.append((a, b))             # its last pages were not read: it is still to walk
            break
        if coverage is not None and not (live and b >= until):
            coverage.add(a, b)
            if on_covered is not None:
                on_covered(coverage)
        if on_window is not None:
            on_window(a, b, total, kept)
    if stack:
        result.truncated = True
        result.notes.append("stopped before every window was walked")
    result.candidates = order_candidates(kept_all)
    return result


# ------------------------------------------------------------------------------ a given list

_LISTED = re.compile(r"^(?:https://github\.com/)?([^/\s]+/[^/\s]+?)(?:\.git)?/?\Z")


def parse_repos_lines(lines: Iterable[str]) -> List[RepoCandidate]:
    """The repositories of a list: one `owner/repo` or `https://github.com/owner/repo[.git]` per
    line, `#` starts a comment, a repetition is dropped. Nothing but the name is known of them.
    `ValueError` names the first line that is neither."""
    found: Dict[str, RepoCandidate] = {}
    for number, line in enumerate(lines, 1):
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        match = _LISTED.match(text)
        try:
            if match is None:
                raise ValueError(text)
            name = validate_repository(match.group(1))
        except ValueError:
            raise ValueError("line %d: %r is not a GitHub repository (owner/repo)" % (number, util.clip(text, 120))) \
                from None
        candidate = RepoCandidate(full_name=name, url="https://github.com/%s" % name)
        found.setdefault(candidate.key, candidate)
    return list(found.values())

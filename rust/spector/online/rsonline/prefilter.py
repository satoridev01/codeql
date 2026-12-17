"""Whether a repository can contain something the adapter can drive, decided from its Cargo files.

The adapter starts and attacks applications built on the frameworks in `SUPPORTED`. A repository
that depends on none of them cannot yield a proven finding, so it is skipped: before the clone when
one file read over HTTP already tells (`probe_remote`), after it with every manifest of the tree
(`probe_checkout`).

What each source can prove differs. A `Cargo.lock` lists every package of the build, direct or not:
a framework found there may be a dependency of a dependency, so only its absence is conclusive. A
`Cargo.toml` lists what its crate uses directly, but the manifest at the root of a workspace may
declare nothing itself. Whenever the remote files leave the question open the answer is `unknown`,
which skips nothing.

The manifests are read by a small TOML reader of this module. It understands what a dependency
declaration can look like (tables, sub-tables, inline tables, dotted keys, values over several
lines) and is the same on every supported Python version.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import util
from .github import GitHubError, RateLimited

#: The web frameworks the adapter can start and drive.
SUPPORTED = ("axum", "actix-web")
#: Every server-side web framework or HTTP server crate recognized. One that is not in `SUPPORTED`
#: tells that the repository is a web application of a kind the adapter cannot drive yet.
KNOWN_WEB = SUPPORTED + (
    "rocket", "warp", "poem", "tide", "salvo", "ntex", "gotham", "rouille", "tiny_http", "hyper", "tonic", "loco-rs",
    "leptos", "dioxus", "yew", "pavex", "viz", "trillium", "xitca-web", "may_minihttp", "thruster", "iron", "nickel",
)
DATABASES = ("sqlx", "diesel", "sea-orm", "rusqlite", "tokio-postgres", "postgres", "mysql", "mysql_async", "mongodb",
             "redis", "deadpool-postgres", "surrealdb", "sled")

MAX_MANIFESTS = 400
MAX_DEPTH = 8
MAX_MANIFEST_BYTES = 1024 * 1024
_SKIPPED_DIRECTORIES = frozenset({"target", "vendor", "node_modules"})


@dataclass
class Manifests:
    """What the Cargo files of a repository declare. `source` tells which files were read:
    `lockfile` (every package of the build), `manifest` (the root `Cargo.toml`), `checkout` (every
    `Cargo.toml` of the tree) or `unknown` (nothing that settles the question)."""

    frameworks: List[str] = field(default_factory=list)     # of KNOWN_WEB
    supported: List[str] = field(default_factory=list)      # of SUPPORTED
    databases: List[str] = field(default_factory=list)      # of DATABASES
    source: str = "unknown"
    workspace: bool = False


def _normal(name: str) -> str:
    """Cargo treats `_` and `-` in a package name as the same character."""
    return name.strip().lower().replace("_", "-")


def _among(names: Set[str], known: Sequence[str]) -> List[str]:
    return [name for name in known if _normal(name) in names]


def _manifests(names: Iterable[str], source: str, workspace: bool = False) -> Manifests:
    normal = {_normal(name) for name in names}
    return Manifests(frameworks=_among(normal, KNOWN_WEB), supported=_among(normal, SUPPORTED),
                     databases=_among(normal, DATABASES), source=source, workspace=workspace)


# ------------------------------------------------------------------------------ Cargo.lock

_LOCK_NAME = re.compile(r'^name\s*=\s*"([^"]+)"\s*\Z')


def lockfile_packages(text: str) -> Set[str]:
    """The names of the packages a `Cargo.lock` lists (its `[[package]]` blocks)."""
    names: Set[str] = set()
    inside = False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            inside = line == "[[package]]"
        elif inside:
            match = _LOCK_NAME.match(line)
            if match:
                names.add(match.group(1))
    return names


# ------------------------------------------------------------------------------ TOML

def _string_end(text: str, start: int) -> int:
    """The index after the string that starts at `text[start]` (a quote). A string that is not
    closed ends with its line, or with the text when it has three quotes."""
    quote = text[start]
    size = len(text)
    if text.startswith(quote * 3, start):
        index = start + 3
        while index < size:
            if quote == '"' and text[index] == "\\":
                index += 2
            elif text.startswith(quote * 3, index):
                index += 3
                while index < size and text[index] == quote:    # quotes that belong to the content
                    index += 1
                return index
            else:
                index += 1
        return size
    index = start + 1
    while index < size and text[index] != "\n":
        if quote == '"' and text[index] == "\\":
            index += 2
        elif text[index] == quote:
            return index + 1
        else:
            index += 1
    return min(index, size)


def _statements(text: str) -> List[str]:
    """The table headers and the `key = value` pairs of a TOML text, one each, without comments.
    A value that spans lines (an array, a string with three quotes) is one statement."""
    out: List[str] = []
    current: List[str] = []
    depth = 0
    index = 0
    size = len(text)
    while index < size:
        char = text[index]
        if char in "\"'":
            end = _string_end(text, index)
            current.append(text[index:end])
            index = end
            continue
        if char == "#":
            while index < size and text[index] != "\n":
                index += 1
            continue
        if char == "\n" and depth == 0:
            out.append("".join(current).strip())
            current = []
        else:
            if char in "[{":
                depth += 1
            elif char in "]}":
                depth = max(0, depth - 1)
            current.append(" " if char in "\r\n" else char)
        index += 1
    out.append("".join(current).strip())
    return [statement for statement in out if statement]


def _unquoted(token: str) -> str:
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        inner = token[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\") if token[0] == '"' else inner
    return token


def _key_path(text: str) -> Tuple[str, ...]:
    """The parts of a dotted key; a quoted part may contain dots."""
    parts: List[str] = []
    current: List[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char in "\"'":
            end = _string_end(text, index)
            current.append(_unquoted(text[index:end]))
            index = end
            continue
        if char == ".":
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        index += 1
    parts.append("".join(current).strip())
    return tuple(part for part in parts if part)


def _assignment(statement: str) -> Optional[Tuple[str, str]]:
    index = 0
    while index < len(statement):
        char = statement[index]
        if char in "\"'":
            index = _string_end(statement, index)
        elif char == "=":
            return statement[:index], statement[index + 1:].strip()
        else:
            index += 1
    return None


def toml_entries(text: str) -> List[Tuple[Tuple[str, ...], Optional[str]]]:
    """Every table header and every key of a TOML text, in order, as (the whole path of the key,
    the text of its value). A header has no value (`None`). Values are not interpreted: an inline
    table or an array is returned as written."""
    out: List[Tuple[Tuple[str, ...], Optional[str]]] = []
    table: Tuple[str, ...] = ()
    for statement in _statements(text):
        if statement.startswith("["):
            table = _key_path(statement.strip("[] \t"))
            out.append((table, None))
            continue
        pair = _assignment(statement)
        if pair is not None:
            out.append((table + _key_path(pair[0]), pair[1]))
    return out


# ------------------------------------------------------------------------------ Cargo.toml

_INLINE_PACKAGE = re.compile(r"""[{,]\s*package\s*=\s*(?:"([^"\\]+)"|'([^']+)')""")


def _dependency(path: Tuple[str, ...]) -> Tuple[str, ...]:
    """What follows the dependency table in `path`: the name of a dependency and, after it, a key
    of its declaration. Empty when `path` is not inside `[dependencies]`, `[workspace.dependencies]`
    or `[target.<cfg>.dependencies]` (build and development dependencies are not part of what the
    crate ships)."""
    if path[:1] == ("dependencies",):
        return path[1:]
    if path[:2] == ("workspace", "dependencies"):
        return path[2:]
    if len(path) > 3 and path[0] == "target" and path[2] == "dependencies":
        return path[3:]
    return ()


def _manifest(text: str) -> Tuple[Set[str], bool, bool]:
    """`manifest_dependencies`, and whether the text declares a package: a manifest declares a
    package, a workspace or both, so a text with neither is not one."""
    packages: Dict[Tuple[str, ...], Optional[str]] = {}
    workspace = package = False
    for path, value in toml_entries(text):
        if path[:1] == ("workspace",):
            workspace = True
        elif path[:1] == ("package",):
            package = True
        rest = _dependency(path)
        if not rest:
            continue
        declared = path[:len(path) - len(rest) + 1]         # the table and the name in it
        packages.setdefault(declared, None)
        if value is None:
            continue
        if len(rest) == 1:
            match = _INLINE_PACKAGE.search(value) if value.startswith("{") else None
            if match:
                packages[declared] = match.group(1) or match.group(2)
        elif rest[1:] == ("package",) and value[:1] in ("\"", "'"):
            packages[declared] = _unquoted(value) or None
    return {real or declared[-1] for declared, real in packages.items()}, workspace, package


def manifest_dependencies(text: str) -> Tuple[Set[str], bool]:
    """The packages one `Cargo.toml` depends on directly, and whether it declares a workspace.
    A dependency declared under another name (`web = { package = "actix-web" }`) is returned by
    the name of its package."""
    names, workspace, _ = _manifest(text)
    return names, workspace


# ------------------------------------------------------------------------------ probes

def probe_remote(client: Any, candidate: Any) -> Manifests:
    """What the root Cargo files of `candidate` tell, read over HTTP at its default branch.

    `Cargo.toml` first: it is a kilobyte or two, where a lockfile is hundreds, and for a
    repository that is one package it settles the question. For the root of a workspace that
    names no supported framework itself, the members may: `Cargo.lock` lists every package of
    the build, so its silence is conclusive, and without one the answer is `unknown`, as it is
    when no manifest can be read. An answer that is not such a file (a manifest without a
    package or a workspace: an error page, say) proves nothing either, since a skip decided
    here is final. Only a spent rate limit raises (`RateLimited`).
    """
    name = candidate.full_name
    ref = getattr(candidate, "default_branch", None) or "HEAD"
    try:
        manifest = client.raw_file(name, ref, "Cargo.toml")
        if manifest is None:
            return Manifests()
        names, workspace, package = _manifest(manifest)
        if not (workspace or package):
            return Manifests()
        found = _manifests(names, "manifest", workspace)
        if not workspace or found.supported:
            return found
        lock = client.raw_file(name, ref, "Cargo.lock")
        packages = lockfile_packages(lock) if lock is not None else set()
        if packages:
            return _manifests(packages | names, "lockfile", workspace)
    except RateLimited:
        raise
    except (GitHubError, OSError, ValueError):
        return Manifests()
    found.source = "unknown"
    return found


def _manifest_files(root: Path) -> List[Path]:
    found: List[Path] = []
    base = str(root)
    for directory, subdirectories, files in os.walk(base):
        depth = 0 if directory == base else os.path.relpath(directory, base).count(os.sep) + 1
        subdirectories[:] = sorted(name for name in subdirectories
                                   if depth < MAX_DEPTH and not name.startswith(".") and name not in _SKIPPED_DIRECTORIES)
        if "Cargo.toml" in files:
            found.append(Path(directory) / "Cargo.toml")
            if len(found) >= MAX_MANIFESTS:
                break
    return found


def _read(path: Path) -> Optional[str]:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_MANIFEST_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def probe_checkout(path: util.PathLike) -> Manifests:
    """What the crates of a checkout depend on directly: every `Cargo.toml` of the tree, except
    below build output, vendored code and hidden directories, which are not the repository's own
    crates. Bounded in number and depth, so a tree made to be slow costs little."""
    names: Set[str] = set()
    workspace = False
    for manifest in _manifest_files(Path(path)):
        text = _read(manifest)
        if text is None:
            continue
        direct, declares = manifest_dependencies(text)
        names |= direct
        workspace = workspace or declares
    return _manifests(names, "checkout", workspace)


def skip_reason(manifests: Manifests, language: str = "Rust") -> Optional[str]:
    """Why the repository is not analyzed, or `None`.

        supported framework found            None (also in a lockfile: it may be direct)
        source unknown                       None (nothing was proven)
        another web framework found          unsupported-framework
        no web framework found               no-web-framework

    In a lockfile the last two are conclusive although it lists indirect packages too: what is
    absent from every package of the build is not used.
    """
    if language.lower() != "rust":
        # Another language: Cargo files say nothing of it; its scan's candidates decide.
        return None
    if manifests.supported or manifests.source == "unknown":
        return None
    return "unsupported-framework" if manifests.frameworks else "no-web-framework"

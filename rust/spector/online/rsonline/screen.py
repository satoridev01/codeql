"""A cheap look at a checkout before CodeQL is spent on it.

A scan costs minutes of extraction per repository, and far more repositories are pushed
than a pass can scan. The adapter can only prove a flow that ends in an API it has an
oracle for, so a tree in which none of those APIs is ever named cannot yield a proof,
whatever the analysis says: it is skipped. The others are ranked, so the scan lane takes
the most promising first. The patterns over-approximate on purpose (a name is enough):
this prunes and orders, it never decides that something is vulnerable.

It also recognizes a project that is vulnerable on purpose (a training application, a
CTF): its findings are the point, and nobody is to be told about them.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

#: Directories that hold no code of the deployed program.
SKIPPED_DIRECTORIES = frozenset({
    "target", "vendor", "node_modules", "tests", "benches", "examples", "fuzz", "dist", "build", "docs",
    "third_party", "third-party",
})
MAX_FILES = 6000
MAX_FILE_BYTES = 1_500_000

#: One pattern per exploit family the adapter has an oracle for: the APIs whose arguments
#: CodeQL's Rust queries treat as that family's sinks, named loosely.
FAMILIES: Dict[str, "re.Pattern[str]"] = {
    "path": re.compile(
        r"\bfs::(?:read|read_to_string|write|remove_file|remove_dir|remove_dir_all|create_dir|create_dir_all|copy|"
        r"rename|read_dir|metadata|File|OpenOptions|hard_link|symlink)\b|\bFile::(?:open|create|options)\b|"
        r"\bOpenOptions::new\b|\bNamedFile::open\b"),
    "command": re.compile(r"\bCommand::new\b"),
    "sql": re.compile(
        r"\bsqlx::(?:query|query_as|query_scalar|raw_sql)\b|\bsql_query\s*\(|\bquery_as\s*(?:::<[^>]{0,80}>)?\s*\(|"
        r"\.(?:execute|prepare|query_row|query_one|query_opt|query_map|batch_execute|execute_batch|query_raw|"
        r"fetch_all|fetch_one|fetch_optional)\s*\("),
    "ssrf": re.compile(
        r"\breqwest::(?:get|Client|blocking|ClientBuilder)\b|\bhyper::Client\b|\bhyper_util::client\b|\bureq::|"
        r"\bawc::Client\b|\bsurf::|\bisahc::"),
    # HTML written by the handler itself, not by a template engine that escapes.
    "xss": re.compile(r"\bHtml\s*\(\s*format!|\bHtml\s*\(\s*\w+\s*\)|content_type\(\s*\"text/html|\"text/html"),
    "allocation": re.compile(r"\bwith_capacity\s*\(|\bvec!\s*\[[^\]\n]{1,80};|\.reserve\s*\(|\.resize\s*\(|\.repeat\s*\("),
}
#: A statement text assembled with `format!`: the shape an injectable query has.
SQL_FORMAT = re.compile(
    r"format!\s*\(\s*r?#*\"[^\"]{0,400}?\b(?:SELECT\s|INSERT\s+INTO|UPDATE\s|DELETE\s+FROM|WHERE\s)", re.I | re.S)
#: A shell given one string to interpret.
SHELL_STRING = re.compile(r"Command::new\s*\(\s*\"(?:sh|bash|/bin/sh|/bin/bash|cmd|powershell)\"\s*\)", re.S)
#: Evidence that a file serves requests: an extractor type, a route attribute or a registration.
HANDLER = re.compile(
    r"\b(?:Query|Path|Json|Form|Multipart|RawQuery)\s*<|\bweb::(?:Query|Path|Json|Form|Bytes|Payload)\b|"
    r"\bHttpRequest\b|#\[\s*(?:get|post|put|delete|patch|route)\s*\(|\.route\s*\(")

_DELIBERATE = re.compile(
    r"intentionally (?:vulnerable|insecure)|deliberately (?:vulnerable|insecure)|purposely vulnerable|"
    r"vulnerable by design|(?:contains|includes|has) (?:intentional|deliberate) vulnerabilit|"
    r"intentional(?:ly)? (?:security )?(?:flaws|vulnerabilities|bugs)|damn vulnerable|"
    r"vulnerable (?:web )?app(?:lication)? for (?:training|learning|practice|education)|"
    r"for educational purposes only|security training (?:lab|app)|intentionally (?:\w+ ){0,3}insecure|"
    r"\bCTF_FLAG\b|capture the flag challenge|vulnerable (?:rust )?(?:demo|example|playground|lab)\b|"
    r"security (?:scanner|sast|tool) (?:test|benchmark) (?:fixture|target|corpus)",
    re.I)
_DELIBERATE_NAME = re.compile(
    r"(?:^|[-_.])(?:sql[-_]?injection|vuln(?:erable)?|vulnapp|ctf|dvwa|goat|insecure|exploit(?:s|ation)?|"
    r"pentest[-_]?lab|hack[-_]?me)(?:$|[-_.])", re.I)


@dataclass
class Screen:
    files: int = 0
    #: family -> number of files that name one of its APIs
    families: Dict[str, int] = field(default_factory=dict)
    #: families named in a file that also serves requests
    with_handlers: Tuple[str, ...] = ()
    handler_files: int = 0
    sql_format: int = 0
    shell_string: int = 0
    #: `main.rs` files and files of a `src/bin` directory: programs that can be started.
    binaries: int = 0
    #: families named in the body of a function that takes a request extractor: the shape
    #: of the flows the adapter proves (a parameter of a handler reaching the API directly)
    direct: Tuple[str, ...] = ()

    @property
    def score(self) -> int:
        """How promising the tree is; 0 means no API of any driven family is named."""
        if not self.families:
            return 0
        near = set(self.with_handlers)
        total = sum(3 if family in near else 1 for family in self.families)
        total += 4 * len(self.direct)
        if self.sql_format and "sql" in self.families:
            total += 2
        if self.shell_string and "command" in self.families:
            total += 2
        return total

    def to_dict(self) -> Dict[str, object]:
        return {"files": self.files, "families": dict(self.families), "with_handlers": list(self.with_handlers),
                "handler_files": self.handler_files, "sql_format": self.sql_format,
                "shell_string": self.shell_string, "binaries": self.binaries, "direct": list(self.direct),
                "score": self.score}


def source_files(root: Path) -> List[Path]:
    """The `.rs` files of the deployed program, bounded."""
    found: List[Path] = []
    for directory, names, files in os.walk(str(root)):
        names[:] = sorted(name for name in names if name not in SKIPPED_DIRECTORIES and not name.startswith("."))
        for name in sorted(files):
            if name.endswith(".rs"):
                found.append(Path(directory) / name)
                if len(found) >= MAX_FILES:
                    return found
    return found


_FUNCTION = re.compile(r"\bfn\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^(){};]{0,300}>)?\s*\(")
#: A parameter that is a request extractor.
_EXTRACTOR = re.compile(
    r"\b(?:Query|Path|Json|Form|Multipart|RawQuery)\s*<|\bMultipart\b|\bweb::(?:Query|Path|Json|Form|Bytes|Payload)\b|"
    r"\bHttpRequest\b")
MAX_BODY_CHARS = 20000


def _closing(text: str, start: int, opening: str, closing: str, limit: int) -> int:
    """The index of the bracket that closes the one at `start`, or -1 within `limit` characters.
    Brackets inside strings and comments are counted too: this ranks, it does not parse."""
    depth = 0
    for index in range(start, min(len(text), start + limit)):
        character = text[index]
        if character == opening:
            depth += 1
        elif character == closing:
            depth -= 1
            if depth == 0:
                return index
    return -1


def handler_bodies(text: str) -> List[str]:
    """The bodies of the functions whose parameters include a request extractor."""
    bodies: List[str] = []
    for found in _FUNCTION.finditer(text):
        parameters_end = _closing(text, found.end() - 1, "(", ")", 4000)
        if parameters_end < 0 or not _EXTRACTOR.search(text, found.end(), parameters_end):
            continue
        brace = text.find("{", parameters_end)
        semicolon = text.find(";", parameters_end)
        if brace < 0 or (0 <= semicolon < brace):
            continue
        body_end = _closing(text, brace, "{", "}", MAX_BODY_CHARS)
        bodies.append(text[brace:body_end + 1] if body_end > 0 else text[brace:brace + MAX_BODY_CHARS])
    return bodies


def screen(root: Path) -> Screen:
    result = Screen()
    near: set = set()
    direct: set = set()
    for path in source_files(root):
        try:
            if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        result.files += 1
        if path.name == "main.rs" or path.parent.name == "bin":
            result.binaries += 1
        serves = bool(HANDLER.search(text))
        result.handler_files += serves
        named = [family for family, pattern in FAMILIES.items() if pattern.search(text)]
        for family in named:
            result.families[family] = result.families.get(family, 0) + 1
            if serves:
                near.add(family)
        if serves and named and len(direct) < len(FAMILIES):
            for body in handler_bodies(text):
                direct.update(family for family in named if FAMILIES[family].search(body))
        result.sql_format += bool(SQL_FORMAT.search(text))
        result.shell_string += bool(SHELL_STRING.search(text))
    result.with_handlers = tuple(sorted(near))
    result.direct = tuple(sorted(direct))
    return result


def skip_reason(found: Screen) -> Optional[str]:
    if found.files == 0:
        return "empty"
    if found.binaries == 0:
        # A library has no program to start: nothing can be driven, whatever a scan reports.
        return "library"
    if not found.families:
        return "no-sink-apis"
    return None


def intentionally_vulnerable(root: Path, repository: str = "", description: str = "") -> Optional[str]:
    """Why the project is vulnerable on purpose: its name, its description, or what its
    root README or security policy says. `None` otherwise."""
    name = repository.rsplit("/", 1)[-1]
    if name and _DELIBERATE_NAME.search(name):
        return "its name %r presents it as a vulnerable target" % name
    said = _DELIBERATE.search(description or "")
    if said:
        return "its description says %r" % said.group(0)
    try:
        entries = sorted(os.listdir(str(root)))
    except OSError:
        return None
    for entry in entries:
        if not entry.casefold().startswith(("readme", "security")):
            continue
        path = root / entry
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 512 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        said = _DELIBERATE.search(text)
        if said:
            return "%s says %r" % (entry, said.group(0))
    return None

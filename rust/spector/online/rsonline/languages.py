"""The languages a pass searches: GitHub's name of each, the adapter's, and the words its
targeted searches look for first.

A repository is analyzed in the language GitHub reports for it (its primary language, which
is what a `language:` search matches); a named repository whose language the pass does not
search is analyzed in the pass's first language, as before passes searched several.
"""
from __future__ import annotations

from typing import Dict, Optional, Tuple

#: GitHub's name -> the adapter's (`--language` of `codeql-spector`).
ENGINE: Dict[str, str] = {
    "Rust": "rust",
    "Go": "go",
    "Java": "java",
    "C#": "csharp",
    "Ruby": "ruby",
    "Python": "python",
    "JavaScript": "javascript",
    "TypeScript": "javascript",
}

#: The words searched first in each language: its usual web frameworks, whose programs serve
#: requests the adapter can drive.
TERMS: Dict[str, Tuple[str, ...]] = {
    "Rust": ("axum", "actix"),
    "Go": ("gin", "echo", "fiber"),
    "Java": ("spring-boot",),
    "C#": ("aspnetcore", "webapi"),
    "Ruby": ("rails", "sinatra"),
    "Python": ("fastapi", "flask", "django"),
    "JavaScript": ("express", "fastify", "koa"),
    "TypeScript": ("express", "nestjs", "fastify"),
}

_ALIASES: Dict[str, str] = {name.casefold(): name for name in ENGINE}
_ALIASES.update({"csharp": "C#", "cs": "C#", "js": "JavaScript", "ts": "TypeScript", "golang": "Go", "py": "Python"})


def canonical(name: Optional[str]) -> Optional[str]:
    """GitHub's name of the language `name` names, or `None` when the adapter has none."""
    if not name:
        return None
    return _ALIASES.get(name.strip().casefold())


def parse(text: str) -> Tuple[str, ...]:
    """The languages of a comma-separated list, in its order and without repetitions."""
    found = []
    for part in (text or "").replace(";", ",").split(","):
        if not part.strip():
            continue
        name = canonical(part)
        if name is None:
            raise ValueError("no analysis for the language %r (known: %s)" % (part.strip(), ", ".join(ENGINE)))
        if name not in found:
            found.append(name)
    if not found:
        raise ValueError("no language given")
    return tuple(found)


def of(reported: Optional[str], searched: Tuple[str, ...]) -> str:
    """The language a repository is analyzed in: GitHub's when the pass searches it, else the
    pass's first."""
    name = canonical(reported)
    return name if name in searched else searched[0]


def engine(name: str) -> str:
    return ENGINE.get(canonical(name) or name, name.lower())


def slug(name: str) -> str:
    """A name for files: `c-sharp`, `typescript`."""
    return {"C#": "c-sharp"}.get(name, name.lower())

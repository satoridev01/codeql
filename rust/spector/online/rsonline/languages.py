"""The languages a pass searches: GitHub's name of each, the adapter's, and the words its
targeted searches look for first.

A repository is analyzed in the language GitHub reports for it (its primary language, which
is what a `language:` search matches); a named repository whose language the pass does not
search is analyzed in the pass's first language, as before passes searched several.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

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
    "C++": "cpp",
    "C": "cpp",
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
    "C++": ("civetweb", "drogon", "crow", "pistache"),
    "C": ("libmicrohttpd", "mongoose", "civetweb"),
}

_ALIASES: Dict[str, str] = {name.casefold(): name for name in ENGINE}
_ALIASES.update({"csharp": "C#", "cs": "C#", "js": "JavaScript", "ts": "TypeScript", "golang": "Go", "py": "Python",
                 "cpp": "C++", "cxx": "C++", "c++": "C++"})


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


#: The manifests that say a tree holds a program of a language (a server's, not a page's).
MANIFESTS: Dict[str, Tuple[str, ...]] = {
    "Rust": ("Cargo.toml",),
    "Go": ("go.mod",),
    "Java": ("pom.xml", "build.gradle", "build.gradle.kts"),
    "C#": (".csproj",),
    "Ruby": ("Gemfile",),
    "Python": ("manage.py", "requirements.txt", "pyproject.toml", "Pipfile", "setup.py"),
    "JavaScript": ("package.json",),
    "TypeScript": ("tsconfig.json",),
}
_NOT_THE_SERVER = frozenset({".git", "node_modules", "vendor", "static", "public", "wwwroot", "dist", "build", "target",
                             "docs", "test", "tests", "examples", "example", "samples", "sample", "fixtures"})


#: The extensions of a language's source files.
SOURCES: Dict[str, Tuple[str, ...]] = {
    "Rust": (".rs",),
    "Go": (".go",),
    "Java": (".java", ".kt"),
    "C#": (".cs",),
    "Ruby": (".rb",),
    "Python": (".py",),
    "JavaScript": (".js", ".jsx", ".mjs", ".cjs"),
    "TypeScript": (".ts", ".tsx"),
    "C++": (".cpp", ".cc", ".cxx", ".hpp", ".hh"),
    "C": (".c", ".h"),
}
# A file this large is a bundle or generated, not the program's source.
_LARGEST_SOURCE = 256 * 1024
_NOT_SOURCE_DIRECTORIES = _NOT_THE_SERVER | {"bower_components", "third_party", "thirdparty", "3rdparty", "__pycache__", "coverage"}


def source_bytes(root: Path, searched: Tuple[str, ...], max_depth: int = 8, max_files: int = 100_000) -> Dict[str, int]:
    """How many bytes of source the checkout holds in each searched language, without output,
    vendored, static and test directories, minified files and bundles: what its program is
    written in, where GitHub's count (SENAITE's is JavaScript, its Plone add-on's bundled
    scripts) says otherwise."""
    counted = {language: 0 for language in searched if language in SOURCES}
    by_extension = {extension: language for language, extensions in SOURCES.items() if language in counted for extension in extensions}
    root = Path(root)
    seen = 0
    for directory, names, files in os.walk(str(root)):
        depth = len(Path(directory).relative_to(root).parts)
        names[:] = [name for name in names if name.lower() not in _NOT_SOURCE_DIRECTORIES and not name.startswith(".")] if depth < max_depth else []
        for name in files:
            seen += 1
            if seen > max_files:
                return counted
            lower = name.lower()
            if lower.endswith((".min.js", ".d.ts", ".bundle.js")):
                continue
            language = by_extension.get(os.path.splitext(lower)[1])
            if language is None:
                continue
            try:
                size = os.lstat(os.path.join(directory, name)).st_size
            except OSError:
                continue
            if size <= _LARGEST_SOURCE:
                counted[language] += size
    return counted


def checkout_languages(root: Path, searched: Tuple[str, ...], max_depth: int = 3) -> List[str]:
    """The searched languages whose manifests the checkout holds, in the pass's order: what a
    repository may be analyzed in when GitHub's language (its largest, often a page's: HTML,
    SCSS, JavaScript) is not its server's. Bounded in depth; output, vendored, static and test
    directories say nothing of the program."""
    found = set()
    root = Path(root)
    for directory, names, files in os.walk(str(root)):
        depth = len(Path(directory).relative_to(root).parts)
        names[:] = [name for name in names if name.lower() not in _NOT_THE_SERVER and not name.startswith(".")] if depth < max_depth else []
        for language, manifests in MANIFESTS.items():
            if language in found or language not in searched:
                continue
            if any(name in files or (name.startswith(".") and any(file.endswith(name) for file in files)) for name in manifests):
                found.add(language)
    return [language for language in searched if language in found]

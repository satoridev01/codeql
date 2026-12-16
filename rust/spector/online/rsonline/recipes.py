"""The fix recipes the engine learns by itself.

The adapter proposes a recipe from every fix it proves (`staged-fixes/<repo>/recipe-<fp>.json`):
the strategy of the change, written to apply beyond the file it was proven on. A proposal
becomes part of the *learned book* when the fix it came from was also accepted by the peer
review (`publish_fixed`) and it says something the built-in book and the learned book do not
already say. The adapter shows the learned recipes after the built-in ones
(`SPECTOR_FIX_RECIPE_BOOK`). Each learned recipe counts the fixes it was shown for and the
ones that were proven; one shown often without a single proven fix is retired. Everything is
generic by construction: the adapter drops a proposal that names the code it came from.

One book is shared by every pass on the host; updates hold an exclusive lock on it.
"""

import contextlib
import fcntl
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Generator, List, Mapping, Optional, Sequence, Tuple

FIELDS = ("id", "class", "when", "not_when", "change", "example")
#: Learned recipes shown for one class at most: the prompt stays focused.
MAX_PER_CLASS = 4
#: A learned recipe shown this many times without one proven fix is retired.
RETIRE_AFTER_SHOWN = 6
#: Word overlap (Jaccard) above which a proposal says what a known recipe says.
SIMILAR = 0.5
MAX_FIELD = 4000


def builtin_path() -> Path:
    """The built-in book: beside the package when the binary unpacked it, else in the checkout."""
    here = Path(__file__).resolve().parent
    unpacked = here / "builtin-recipes.json"
    return unpacked if unpacked.exists() else here.parents[1] / "recipes" / "fix.json"


def builtin_recipes(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    try:
        book = json.loads((path or builtin_path()).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [recipe for recipe in book.get("recipes", []) if isinstance(recipe, dict)]


def words(recipe: Mapping[str, Any]) -> set:
    text = "%s %s" % (recipe.get("change") or "", recipe.get("when") or "")
    return {word for word in re.findall(r"[a-z0-9_]+", text.lower()) if len(word) >= 3}


def similarity(left: Mapping[str, Any], right: Mapping[str, Any]) -> float:
    a, b = words(left), words(right)
    return len(a & b) / float(len(a | b)) if a and b else 0.0


def valid(proposal: Mapping[str, Any]) -> Optional[str]:
    """Why a proposal cannot be a recipe, else `None`."""
    for field in FIELDS:
        value = proposal.get(field)
        if not isinstance(value, str) or not value.strip():
            return "the proposal has no `%s`" % field
        if len(value) > MAX_FIELD:
            return "the proposal's `%s` is too long" % field
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,80}", str(proposal["id"])):
        return "the proposal's id is not a recipe id"
    return None


@contextlib.contextmanager
def _locked(path: Path) -> Generator[Dict[str, Any], None, None]:
    """The book at `path`, held exclusively and written back when the block ends."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path) + ".lock", "a+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            book = load(path)
            yield book
            temporary = path.with_suffix(".tmp")
            temporary.write_text(json.dumps(book, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(str(temporary), str(path))
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def load(path: Path) -> Dict[str, Any]:
    try:
        book = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        book = {}
    if not isinstance(book, dict):
        book = {}
    book.setdefault("recipes", [])
    book.setdefault("retired", [])
    return book


def learn(path: Path, proposal: Mapping[str, Any], provenance: Mapping[str, Any],
          builtin: Optional[Sequence[Mapping[str, Any]]] = None) -> Tuple[bool, str]:
    """Adds `proposal` to the learned book at `path` when it is new. (learned, why)."""
    problem = valid(proposal)
    if problem:
        return False, problem
    builtin = list(builtin_recipes() if builtin is None else builtin)
    with _locked(path) as book:
        known = builtin + book["recipes"] + book["retired"]
        same_class = [recipe for recipe in known if recipe.get("class") == proposal["class"]]
        for recipe in known:
            if recipe.get("id") == proposal["id"]:
                return False, "a recipe with the id `%s` exists" % proposal["id"]
        for recipe in same_class:
            if similarity(recipe, proposal) >= SIMILAR:
                return False, "it says what `%s` says" % recipe.get("id")
        if sum(1 for recipe in book["recipes"] if recipe.get("class") == proposal["class"]) >= MAX_PER_CLASS:
            return False, "the learned book already has %d recipes for %s" % (MAX_PER_CLASS, proposal["class"])
        recipe: Dict[str, Any] = {field: str(proposal[field]) for field in FIELDS}
        recipe["learned"] = dict(provenance, at=round(time.time(), 1))
        recipe["shown"] = 0
        recipe["proven"] = 0
        book["recipes"].append(recipe)
    return True, "learned `%s`" % proposal["id"]


def record(path: Path, shown: Sequence[str], proven: bool) -> List[str]:
    """Counts a fix attempt that showed the recipes `shown`; retires a learned recipe shown
    `RETIRE_AFTER_SHOWN` times without a proven fix. The ids retired now."""
    if not Path(path).exists():
        return []
    ids = set(shown)
    retired: List[str] = []
    with _locked(Path(path)) as book:
        if not any(recipe.get("id") in ids for recipe in book["recipes"]):
            return []
        kept = []
        for recipe in book["recipes"]:
            if recipe.get("id") in ids:
                recipe["shown"] = int(recipe.get("shown") or 0) + 1
                recipe["proven"] = int(recipe.get("proven") or 0) + (1 if proven else 0)
            if int(recipe.get("shown") or 0) >= RETIRE_AFTER_SHOWN and not int(recipe.get("proven") or 0):
                recipe["retired_at"] = round(time.time(), 1)
                book["retired"].append(recipe)
                retired.append(str(recipe.get("id")))
            else:
                kept.append(recipe)
        book["recipes"] = kept
    return retired

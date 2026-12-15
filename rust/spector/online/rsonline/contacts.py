"""How the maintainers of a repository can be told privately about a verified vulnerability.

A repository is analyzed only when somebody can be told what was found (`contact_skip_reason`),
and every channel of a repository with verified findings is kept with them. Nothing here contacts
anyone: the channels are recorded so that a person can decide. Sources, from the most to the least
specific:

* GitHub's private vulnerability reporting (`security_advisories`: `enabled`, `disabled`, `unknown`);
* the security policy GitHub shows for the repository (its URL) and the default `SECURITY.md` of the
  owner's `.github` repository;
* the repository's own files: `SECURITY.md` and `security.txt`, the `authors` of its `Cargo.toml`
  files, `CONTACT`, `MAINTAINERS` and `AUTHORS` files, and the lines of the root README and
  CONTRIBUTING that mention security or contact. Vendored and generated directories are left out,
  since they name somebody other than the owner;
* the owner's public GitHub email and the contact lines of the owner's profile README;
* the LinkedIn profile the owner published among the social accounts of their GitHub profile. It is
  never inferred from a name, an email or a search, and it is brought to one canonical form, which
  the receiving side checks again.

Each email keeps where it was found and a confidence: `security` when a security source declared
it, else `general`. Placeholder and no-reply addresses are dropped.
"""
from __future__ import annotations

import json
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import util
from .github import GitHubError, RateLimited, git_command, git_env
from .prefilter import toml_entries

Contact = Tuple[str, str, str]          # (email, source, confidence)
Social = Tuple[str, str, str]           # (provider, canonical URL, source)

EMAIL_RE = re.compile(r"(?<![A-Z0-9._%+-])([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63})(?![A-Z0-9._%+-])",
                      re.IGNORECASE)
MAX_CONTACTS = 20
MAX_NESTED_MANIFESTS = 20
_SECURITY_WORDS = ("security", "vulnerability", "vulnerabilities", "disclosure")
_GENERAL_WORDS = ("contact", "maintainer", "maintainers", "email")
_PROFILE_WORDS = ("connect", "contact", "email", "maintainer", "maintainers", "reach", "security")
VENDORED_DIRECTORIES = frozenset({
    "target", "vendor", "vendors", "third_party", "third-party", "_vendor", "deps", "dist", "build", "out",
    "node_modules", "bower_components", "site-packages", "dist-packages", ".venv", "venv", "env", ".tox", ".nox",
    ".eggs",
})
_SECURITY_FILES = ("security.txt", ".well-known/security.txt", "security.md", ".github/security.md",
                   "docs/security.md")
_EXPLICIT_STEMS = frozenset({"contact", "contacts", "maintainers", "authors"})
_EXPLICIT_SUFFIXES = frozenset({"", ".md", ".txt", ".rst"})
_AUTHOR_KEYS = frozenset({("package", "authors"), ("workspace", "package", "authors")})
#: The limits the receiving platform puts on social contacts: at most four, a provenance of at most
#: 80 characters, 8 KiB for all of them as compact JSON. LinkedIn is the only provider.
MAX_SOCIALS = 4
MAX_SOCIAL_TAG_BYTES = 8 * 1024
OWNER_SOCIAL_SOURCE = "GitHub owner social account"
_LINKEDIN_HOSTS = frozenset({"linkedin.com", "www.linkedin.com"})
_LINKEDIN_KINDS = frozenset({"in", "company", "school", "showcase"})
#: The fallback walk of a checkout that git cannot list stops at this depth and this many files.
_WALK_DEPTH = 6
_WALK_FILES = 50000


def usable_email(email: str) -> bool:
    """False for an address nobody reads: a no-reply one, a documentation example, a placeholder
    of a template, or an image name that only looks like an address (`logo@2x.png`)."""
    folded = email.casefold()
    local = re.sub(r"[^a-z0-9]", "", folded.rsplit("@", 1)[0])
    return not (
        folded.endswith(("@users.noreply.github.com", "@example.com", "@example.org", "@example.net", "@localhost"))
        or ".invalid" in folded or "placeholder" in folded
        or local.startswith(("noreply", "donotreply", "youremail", "yourname"))
        or local in ("email", "user", "name", "you", "me", "test", "someone", "foo", "john", "johndoe", "jane")
        or folded.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp")))


def emails_in(value: Any) -> Tuple[str, ...]:
    if isinstance(value, str):
        return tuple(m.group(1) for m in EMAIL_RE.finditer(value) if usable_email(m.group(1)))
    if isinstance(value, dict):
        return tuple(e for item in value.values() for e in emails_in(item))
    if isinstance(value, (list, tuple)):
        return tuple(e for item in value for e in emails_in(item))
    return ()


def merge(contacts: Iterable[Contact]) -> Tuple[Contact, ...]:
    """Each address once (whatever its case) with all its sources; a security source makes it a
    security contact, and those come first."""
    merged: Dict[str, Tuple[str, List[str], str]] = {}
    for email, source, confidence in contacts:
        key = email.casefold()
        if key not in merged:
            merged[key] = (email, [source], confidence)
            continue
        display, sources, old = merged[key]
        if source not in sources:
            sources.append(source)
        merged[key] = (display, sources, "security" if "security" in (old, confidence) else "general")
    ranked = sorted(merged.values(), key=lambda item: (item[2] != "security", item[0].casefold()))
    return tuple((email, ", ".join(sources)[:80], confidence) for email, sources, confidence in ranked[:MAX_CONTACTS])


# ------------------------------------------------------------------------------ the checkout

def _read(path: Path, limit: int) -> Optional[str]:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _own(paths: Iterable[Path]) -> List[Path]:
    return [path for path in paths if not any(part.casefold() in VENDORED_DIRECTORIES for part in path.parts[:-1])]


def _tracked(checkout: Path) -> Optional[List[Path]]:
    """The files git tracks in `checkout`; `None` when it is not a git repository or git fails."""
    if not (checkout / ".git").exists():
        return None
    listed = util.run(git_command("-C", str(checkout), "ls-files", "-z"), timeout=15, env=git_env())
    if not listed.ok:
        return None
    return [Path(name) for name in listed.stdout.split("\0") if name]


def _walked(checkout: Path) -> List[Path]:
    found: List[Path] = []
    base = str(checkout)
    for directory, subdirectories, files in os.walk(base):
        relative = Path(os.path.relpath(directory, base)) if directory != base else Path()
        subdirectories[:] = sorted(name for name in subdirectories
                                   if name != ".git" and name.casefold() not in VENDORED_DIRECTORIES
                                   and len(relative.parts) + 1 < _WALK_DEPTH)
        found.extend(relative / name for name in sorted(files))
        if len(found) >= _WALK_FILES:
            break
    return found


def repository_files(checkout: Path) -> List[Path]:
    """The repository's own files, relative to `checkout`: what git tracks (so no build output),
    or every file of a tree that is not a git repository; vendored directories left out."""
    tracked = _tracked(checkout)
    return _own(tracked if tracked is not None else _walked(checkout))


def _lines_with_context(text: str, source: str, words: Sequence[str], *, need_words: bool) -> List[Contact]:
    """The addresses of the lines that, with the heading above them, mention security (a security
    contact) or one of `words` (a general one)."""
    out: List[Contact] = []
    heading = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            heading = stripped.lstrip("#").strip()
        found = emails_in(line)
        if not found:
            continue
        context = ("%s %s" % (heading, line)).casefold()
        if any(word in context for word in _SECURITY_WORDS):
            confidence = "security"
        elif not need_words or any(word in context for word in words):
            confidence = "general"
        else:
            continue
        out.extend((e, source if not heading else "%s: %s" % (source, heading[:40]), confidence) for e in found)
    return out


def cargo_authors(text: str) -> Tuple[str, ...]:
    """The addresses among the `authors` of a `Cargo.toml` (`[package]` and `[workspace.package]`)."""
    return tuple(email for path, value in toml_entries(text) if path in _AUTHOR_KEYS and value
                 for email in emails_in(value))


def _explicit(path: Path) -> bool:
    stem, dot, suffix = path.name.casefold().partition(".")
    return stem in _EXPLICIT_STEMS and (dot + suffix) in _EXPLICIT_SUFFIXES


def contacts_from_checkout(checkout: util.PathLike) -> Tuple[Contact, ...]:
    """The contacts the repository's own files declare. Each file is read up to a size limit and
    never through a symbolic link."""
    root = Path(checkout)
    paths = repository_files(root)
    contacts: List[Contact] = []
    by_place = {path.as_posix().casefold(): path for path in reversed(paths)}
    for place in _SECURITY_FILES:
        relative = by_place.get(place)
        text = _read(root / relative, 256 * 1024) if relative is not None else None
        if text:
            contacts.extend((e, relative.as_posix(), "security") for e in emails_in(text))
    manifests = sorted((path for path in paths if path.name == "Cargo.toml"),
                       key=lambda path: (len(path.parts), path.as_posix()))
    nested = [path for path in manifests if len(path.parts) > 1][:MAX_NESTED_MANIFESTS]
    for relative in [path for path in manifests if len(path.parts) == 1] + nested:
        text = _read(root / relative, 256 * 1024)
        if text:
            contacts.extend((e, "%s authors" % relative.as_posix(), "general") for e in cargo_authors(text))
    for relative in sorted(paths, key=lambda path: (len(path.parts), path.as_posix().casefold())):
        if len(relative.parts) > 3 or not _explicit(relative):
            continue
        text = _read(root / relative, 128 * 1024)
        if text:
            contacts.extend((e, relative.as_posix(), "general") for e in emails_in(text))
    # Only the root documentation: a nested README belongs to an example or an embedded component.
    documents = sorted((path for path in paths
                        if len(path.parts) == 1 and path.name.casefold().startswith(("readme", "contributing"))),
                       key=lambda path: path.name.casefold())
    for relative in documents[:10]:
        text = _read(root / relative, 256 * 1024)
        if text:
            contacts.extend(_lines_with_context(text, relative.as_posix(), _GENERAL_WORDS, need_words=True))
    return merge(contacts)


def contacts_from_profile(content: str) -> Tuple[Contact, ...]:
    """The contacts a GitHub owner presents as such in their profile README."""
    return merge(_lines_with_context(content, "GitHub owner profile README", _PROFILE_WORDS, need_words=True))


# ------------------------------------------------------------------------------ social contacts

def public_linkedin_url(value: Any) -> Optional[str]:
    """`https://www.linkedin.com/<in|company|school|showcase>/<name>` for a published LinkedIn
    profile URL, else `None`. Accepted: https, the LinkedIn host itself (no look-alike, no
    credentials, no port), at least two path segments of which none decodes to a traversal, a
    separator, whitespace or a control character. Query and fragment are dropped."""
    if not isinstance(value, str) or not value or len(value) > 2048:
        return None
    try:
        parsed = urllib.parse.urlsplit(value.strip())
        port = parsed.port
    except (TypeError, ValueError):
        return None
    if (parsed.scheme != "https" or (parsed.hostname or "").casefold() not in _LINKEDIN_HOSTS
            or parsed.username is not None or parsed.password is not None or port is not None):
        return None
    segments = [segment for segment in parsed.path.split("/") if segment]
    decoded = [urllib.parse.unquote(segment) for segment in segments]
    if (len(segments) < 2 or segments[0].casefold() not in _LINKEDIN_KINDS
            or any(not part or part in (".", "..") or "/" in part or "\\" in part
                   or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in part) for part in decoded)):
        return None
    return urllib.parse.urlunsplit(("https", "www.linkedin.com", "/" + "/".join(segments), "", ""))


def merge_socials(socials: Iterable[Tuple[Any, Any, Any]]) -> Tuple[Social, ...]:
    """Canonical social contacts, each once whatever its case, with a bounded provenance; at most four."""
    merged: Dict[Tuple[str, str], Social] = {}
    for provider, url, source in socials:
        provider = str(provider or "").casefold().strip()
        canonical = public_linkedin_url(url) if provider == "linkedin" else None
        if canonical is None or not isinstance(source, str) or not source:
            continue
        merged.setdefault((provider, canonical.casefold()), (provider, canonical, source[:80]))
    return tuple(merged[key] for key in sorted(merged)[:MAX_SOCIALS])


def stored_socials(value: Any) -> Tuple[Social, ...]:
    """The social contacts of a stored list (a report, a resumed result), validated again as they
    were when found: a stored file is not trusted more than GitHub's answer was."""
    items = value if isinstance(value, list) else []
    return merge_socials((item.get("provider"), item.get("url"), item.get("source"))
                         for item in items if isinstance(item, dict))


def socials_for_satori(value: Any) -> List[Dict[str, str]]:
    """The social contacts as the report and its tag carry them: validated again, and the last
    ones left out while their compact JSON would exceed the size a tag may have."""
    out = [{"provider": p, "url": u, "source": s} for p, u, s in stored_socials(value)]
    while out and len(json.dumps(out, separators=(",", ":")).encode("utf-8")) > MAX_SOCIAL_TAG_BYTES:
        out.pop()
    return out


# ------------------------------------------------------------------------------ GitHub lookups

def _get(client: Any, path: str, params: Optional[Dict[str, Any]] = None) -> Tuple[int, Any]:
    """`(status, payload)`; status 0 when GitHub did not answer. A spent budget is not an answer
    about the repository, so `RateLimited` is raised, not returned."""
    try:
        return 200, (client.get_json(path, params) if params else client.get_json(path))
    except RateLimited:
        raise
    except GitHubError as error:
        return int(error.status or 0), None
    except OSError:
        return 0, None


def has_pvr(client: Any, repository: str) -> Optional[bool]:
    """Whether the repository takes private vulnerability reports; `None` when GitHub did not
    answer. GitHub answers 422 for a repository that is archived or not public: it takes none, and
    asking again would get the same answer."""
    status, payload = _get(client, "/repos/%s/private-vulnerability-reporting" % repository)
    if status == 200:
        return bool((payload or {}).get("enabled")) if isinstance(payload, dict) else None
    return False if status in (403, 404, 422, 451) else None


#: Every owner and policy source in one GraphQL query, which costs one point of the GraphQL budget
#: where the REST lookups took up to six requests of the core budget: whether GitHub shows a
#: security policy for the repository, the owner's public email and the social accounts of their
#: profile, their profile README, and the default SECURITY.md of their `.github` repository in each
#: place GitHub reads it. Private vulnerability reporting has no GraphQL field.
OWNER_QUERY = """query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    isSecurityPolicyEnabled
    securityPolicyUrl
    owner {
      __typename
      ... on User { email socialAccounts(first: 100) { nodes { provider url } } }
      ... on Organization { email }
    }
  }
  profile: repository(owner: $owner, name: $owner) {
    readme: object(expression: "HEAD:README.md") { ... on Blob { text isTruncated } }
  }
  policies: repository(owner: $owner, name: ".github") {
    github: object(expression: "HEAD:.github/SECURITY.md") { ... on Blob { text isTruncated } }
    root: object(expression: "HEAD:SECURITY.md") { ... on Blob { text isTruncated } }
    docs: object(expression: "HEAD:docs/SECURITY.md") { ... on Blob { text isTruncated } }
  }
}"""
_ABSENT_PARTS = frozenset({"profile", "policies"})       # an owner may have no profile or `.github` repository


def _blob_text(blob: Any) -> Optional[str]:
    if not isinstance(blob, dict) or blob.get("isTruncated") or not isinstance(blob.get("text"), str):
        return None
    return blob["text"] if len(blob["text"]) <= 256 * 1024 else None


def _policy_url(value: Any, repository: str) -> Optional[str]:
    """The policy URL when it is a page of this repository on github.com, else `None`."""
    if not isinstance(value, str):
        return None
    parsed = urllib.parse.urlparse(value)
    owner, _, name = repository.partition("/")
    parts = [p for p in parsed.path.split("/") if p]
    if (parsed.scheme != "https" or parsed.hostname != "github.com" or len(parts) < 2
            or parts[0].casefold() != owner.casefold() or parts[1].casefold() != name.casefold()):
        return None
    return value


def owner_contacts(client: Any, repository: str, found: "RepositoryContacts") -> List[Contact]:
    """The owner and policy contacts of `repository` (`OWNER_QUERY`). The emails are returned; the
    LinkedIn profiles and the security policy URL go to `found`, and so does a lookup GitHub did
    not answer (`found.errors`)."""
    owner, _, name = repository.partition("/")
    try:
        data, errors = client.graphql(OWNER_QUERY, {"owner": owner, "name": name})
    except (GitHubError, OSError) as error:
        if isinstance(error, RateLimited):
            found.retry_after = max(found.retry_after, error.wait)
        found.errors.append("owner and policy lookup: %s" % str(error)[:200])
        return []
    for error in errors:
        path = error.get("path") if isinstance(error.get("path"), list) else []
        if not (error.get("type") == "NOT_FOUND" and path and path[0] in _ABSENT_PARTS):
            found.errors.append("owner and policy lookup: %s" % str(error.get("message") or error.get("type"))[:200])
    repo = data.get("repository")
    if not isinstance(repo, dict) or not isinstance(repo.get("owner"), dict):
        if not found.errors:
            found.errors.append("owner and policy lookup: GitHub returned no repository")
        return []
    contacts: List[Contact] = []
    if repo.get("isSecurityPolicyEnabled"):
        found.security_policy_url = _policy_url(repo.get("securityPolicyUrl"), repository)
    policies = data.get("policies") if isinstance(data.get("policies"), dict) else {}
    for place in ("github", "root", "docs"):
        text = _blob_text(policies.get(place))
        if text:
            contacts.extend((e, "owner's default SECURITY.md (.github)", "security") for e in emails_in(text))
    holder = repo["owner"]
    email = emails_in(holder.get("email"))
    if email:
        contacts.append((email[0], "GitHub owner/org public email", "general"))
    profile = data.get("profile") if isinstance(data.get("profile"), dict) else {}
    readme = _blob_text(profile.get("readme"))
    if readme:
        contacts.extend(contacts_from_profile(readme))
    accounts = holder.get("socialAccounts") if isinstance(holder.get("socialAccounts"), dict) else {}
    found.socials = merge_socials((item.get("provider"), item.get("url"), OWNER_SOCIAL_SOURCE)
                                  for item in accounts.get("nodes") or [] if isinstance(item, dict))
    return contacts


@dataclass
class RepositoryContacts:
    security_advisories: str = "unknown"          # private vulnerability reporting: enabled, disabled, unknown
    security_policy_url: Optional[str] = None
    emails: Tuple[Contact, ...] = ()
    socials: Tuple[Social, ...] = ()
    errors: List[str] = field(default_factory=list)  # the lookups GitHub did not answer
    retry_after: float = 0.0                         # seconds until GitHub answers again, when its budget is spent

    @property
    def reachable(self) -> bool:
        return self.security_advisories == "enabled" or bool(self.emails) or bool(self.socials)

    def email_dicts(self) -> List[Dict[str, str]]:
        return [{"email": e, "source": s, "confidence": c} for e, s, c in self.emails]

    def social_dicts(self) -> List[Dict[str, str]]:
        return [{"provider": p, "url": u, "source": s} for p, u, s in self.socials]

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"security_advisories": self.security_advisories, "reachable": self.reachable,
                               "contact_emails": self.email_dicts(), "contact_socials": self.social_dicts()}
        if self.security_policy_url:
            out["security_policy_url"] = self.security_policy_url
        return out

    def merged_with(self, earlier: "RepositoryContacts") -> "RepositoryContacts":
        """These channels together with those an earlier lookup of the same repository found: a
        channel stays known when GitHub did not answer this time, and a definite answer on private
        vulnerability reporting wins over `unknown`."""
        return RepositoryContacts(
            security_advisories=(self.security_advisories if self.security_advisories != "unknown"
                                 else earlier.security_advisories),
            security_policy_url=self.security_policy_url or earlier.security_policy_url,
            emails=merge(list(self.emails) + list(earlier.emails)),
            socials=merge_socials(list(self.socials) + list(earlier.socials)),
            errors=list(self.errors))


def repository_contacts(repository: str, checkout: Optional[util.PathLike], client: Any = None, *,
                        first_channel: bool = False) -> RepositoryContacts:
    """Every channel to the maintainers of `repository`; GitHub is asked only when `client` is
    given. With `first_channel` the search ends at the first channel found, which is enough to
    know that they can be reached and spends no request on the rest: the checkout first, then
    `OWNER_QUERY`, then private vulnerability reporting."""
    found = RepositoryContacts()
    contacts: List[Contact] = list(contacts_from_checkout(checkout)) if checkout is not None else []
    if client is not None and not (first_channel and contacts):
        contacts.extend(owner_contacts(client, repository, found))
        if not (first_channel and (contacts or found.socials)):
            try:
                pvr = has_pvr(client, repository)
            except RateLimited as limited:
                pvr, found.retry_after = None, max(found.retry_after, limited.wait)
            found.security_advisories = "enabled" if pvr is True else "disabled" if pvr is False else "unknown"
            if pvr is None:
                found.errors.append("private vulnerability reporting: GitHub did not answer")
    found.emails = merge(contacts)
    return found


def contact_skip_reason(found: RepositoryContacts) -> Optional[str]:
    """Why a repository is not analyzed: `None` when its maintainers can be reached (an email, a
    LinkedIn profile or private vulnerability reporting); `contactability-unknown` when a lookup
    GitHub did not answer might have found a channel; else `no-contact-channel`."""
    if found.reachable:
        return None
    return "contactability-unknown" if found.errors else "no-contact-channel"


__all__ = ["OWNER_QUERY", "RepositoryContacts", "cargo_authors", "contact_skip_reason", "contacts_from_checkout",
           "contacts_from_profile", "emails_in", "has_pvr", "merge", "merge_socials", "owner_contacts",
           "public_linkedin_url", "repository_contacts", "repository_files", "socials_for_satori", "stored_socials",
           "usable_email"]

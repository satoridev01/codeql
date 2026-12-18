"""What a pass needs, checked before it starts and printed with how to fix what is missing.

A pass that discovers the missing piece after hours of verification has wasted them, so
every account and tool is exercised here: the binary and its engine, Docker and the
sandbox image, the built query packs, GitHub, the model CLI and the Satori account.
"""
from __future__ import annotations

import os
import time
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import github, resources, satori, util
from .claude import ClaudeCLI


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    #: A failed check that does not stop a pass (a missing optional piece).
    required: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail, "required": self.required}


@dataclass
class Report:
    checks: List[Check] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(check.ok or not check.required for check in self.checks)

    def add(self, name: str, ok: bool, detail: str, required: bool = True) -> None:
        self.checks.append(Check(name, bool(ok), detail, required))

    def render(self) -> str:
        lines = []
        for check in self.checks:
            mark = "ok     " if check.ok else ("MISSING" if check.required else "absent ")
            lines.append("%s  %-18s %s" % (mark, check.name, check.detail))
        lines.append("ready" if self.ok else "not ready: fix the MISSING lines above")
        return "\n".join(lines)

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "checks": [check.to_dict() for check in self.checks]}


def built_packs(directory: str) -> Optional[str]:
    """`None` when `directory` holds the built suite and fact queries; otherwise what is missing."""
    root = Path(directory)
    suites = list(root.glob("codeql/rust-queries/*/codeql-suites/rust-security-extended.qls"))
    facts = list(root.glob("satori/rust-spector-facts/*/SinkFacts.ql"))
    if not suites:
        return "no built codeql/rust-queries pack in %s (scripts/build-packs.sh)" % directory
    if not facts:
        return "no built satori/rust-spector-facts pack in %s (scripts/build-packs.sh)" % directory
    return None


#: How many times the Satori account is asked for before the pass is not ready, and the wait
#: between two asks (growing).
SATORI_ATTEMPTS = 3
SATORI_RETRY_S = 20.0


def satori_account(client: Any, *, wait: Optional[float] = None) -> str:
    """The Satori account's name. A request that timed out is asked again: Satori answers
    slowly now and then, and a pass that does not start waits for the next revision."""
    for attempt in range(SATORI_ATTEMPTS):
        try:
            return client.whoami()
        except satori.SatoriError as error:
            if "timed out" not in str(error).lower() or attempt + 1 == SATORI_ATTEMPTS:
                raise
            time.sleep((SATORI_RETRY_S if wait is None else wait) * (attempt + 1))
    raise satori.SatoriError("Satori did not answer")


def run(options: Any, *, client: Optional[github.GitHubClient], satori_client: Optional[satori.SatoriClient],
        claude: Optional[ClaudeCLI] = None, build_image: bool = True) -> Report:
    """Every check of a pass with `options` (a `pipeline.Options`)."""
    report = Report()
    scanner = util.run([options.scanner, "--version"], timeout=30)
    report.add("codeql-spector", scanner.ok, scanner.stdout.strip() or util.tail(scanner.stderr, 1) or "does not run")
    doctor = util.run([options.scanner, "doctor"], timeout=180)
    engine = next((line for line in doctor.stdout.splitlines() if " codeql:" in line), "")
    report.add("codeql", engine.startswith("ok"), engine.split("codeql:", 1)[-1].strip()
               or "not found: set RUSTSPECTOR_CODEQL or run `rustspector install-codeql`")
    for tool in ("git", "tar", "docker"):
        report.add(tool, shutil.which(tool) is not None, shutil.which(tool) or "not on PATH")
    daemon = resources.docker_available()
    report.add("docker daemon", daemon, "answers" if daemon else "no daemon answers")
    if daemon and build_image:
        image = util.run([options.scanner, "base-image"], timeout=3 * 3600)
        report.add("sandbox image", image.ok, image.stdout.strip() or util.tail(image.stderr, 2))
    if options.packs:
        missing = built_packs(options.packs)
        report.add("query packs", missing is None, missing or options.packs)
    else:
        report.add("query packs", True, "the bundle's own pack (the fork's query changes need --packs)", required=False)
    free = shutil.disk_usage(str(options.out if Path(options.out).exists() else Path(options.out).parent)).free / 2 ** 30
    report.add("disk", free >= options.min_free_gb, "%.0f GiB free, the pass stops below %.0f" % (free, options.min_free_gb))
    if client is None:
        report.add("github", False, "no token: set GITHUB_TOKENS or write ~/.config/rustspector/github-tokens")
    else:
        try:
            who = client.get_json("/user") if client.secrets else None
            left = client.rate_summary()
            report.add("github", True, "%s; budget %s" % (
                "as %s" % who.get("login") if isinstance(who, dict) else "unauthenticated",
                ", ".join("%s %s" % (bucket, left[bucket]) for bucket in sorted(left)) or "unknown"))
        except github.GitHubError as error:
            report.add("github", False, util.redact(str(error), client.secrets))
    needs_model = options.peer_review or options.fix
    cli = claude or ClaudeCLI()
    if needs_model:
        available = cli.available()
        report.add("claude", available, "on PATH (fix: %s, review: %s)" % (
            options.fix_model if options.fix else "off", options.review_model if options.peer_review else "off")
            if available else "not on PATH: fixes and peer review need the claude CLI", required=options.peer_review)
    if options.satori_sync:
        if not options.peer_review:
            report.add("satori", False, "--satori-sync needs the peer review: nothing unreviewed is published")
        elif satori_client is None:
            report.add("satori", False, "no Satori client")
        else:
            try:
                name = satori_account(satori_client)
                report.add("satori", True, "profile %s (%s)" % (options.satori_profile or os.environ.get("SATORI_PROFILE") or "default", name))
            except satori.SatoriError as error:
                report.add("satori", False, str(error))
    else:
        report.add("satori", True, "off: approved findings stay on disk", required=False)
    return report

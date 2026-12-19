"""`rustspector online`: the command line of the online controller.

    rustspector online                         a pass with the dashboard (on a terminal)
    rustspector online --no-tui                the same, printing plain lines
    rustspector online --preflight             check every account and tool, and exit
    rustspector online --watch                 the dashboard of the pass that uses --out
    rustspector online --status                what that pass has done so far, as text
    rustspector online --stop                  ask that pass to stop gracefully

Exit codes: 0 finished or stopped, 1 a check failed or the pass failed, 2 usage,
3 another pass holds the state directory.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from . import VERSION, discover, languages, resources, state, status, util
from .pipeline import SEVERITIES, Options

DEFAULT_OUT = "runs/rustspector-online"


def parser() -> argparse.ArgumentParser:
    slots = resources.default_slots()
    p = argparse.ArgumentParser(
        prog="rustspector online",
        description="Discover public Rust repositories pushed recently, scan them with CodeQL in a sandbox, prove "
                    "what is found by exploiting it in Docker, prove a fix, have every proof reviewed, and "
                    "synchronize the approved findings to Satori as private executions.",
        epilog="GitHub tokens come from GITHUB_TOKENS (several, separated by commas or spaces), GITHUB_TOKEN, or "
               "~/.config/rustspector/github-tokens (one per line). Nothing is published without --satori-sync, "
               "and nothing unreviewed is ever published.")
    actions = p.add_argument_group("actions (default: run a pass)")
    actions.add_argument("--preflight", action="store_true", help="check every account and tool, print how to fix what is missing, and exit")
    actions.add_argument("--watch", action="store_true", help="open the dashboard on the pass that already uses --out (starts no work)")
    actions.add_argument("--status", action="store_true", help="print what the pass in --out has done so far")
    actions.add_argument("--stop", action="store_true", help="ask the pass that uses --out to stop gracefully")
    actions.add_argument("--resync", action="store_true", help="synchronize the approved findings in --out that Satori does not hold yet (no pass may be running)")
    actions.add_argument("--version", action="version", version="rustspector online %s" % VERSION)

    p.add_argument("--out", default=DEFAULT_OUT, help="state directory: lock, events, ledger, reports and logs (default %(default)s)")
    p.add_argument("--scanner", default=os.environ.get("RUSTSPECTOR_BINARY") or "codeql-spector", help=argparse.SUPPRESS)
    p.add_argument("--no-tui", action="store_true", help="print plain lines instead of the dashboard")
    p.add_argument("--json", action="store_true", help="with --status or --preflight: print JSON")
    p.add_argument("--scope", default="last", help="with --status: last (pass), all, or a number of hours such as 1h (default %(default)s)")

    found = p.add_argument_group("discovery")
    found.add_argument("--since", default="24h", help="repositories pushed since this long ago (24h, 7d) or since an ISO-8601 time (default %(default)s)")
    found.add_argument("--until", default=None, help="repositories pushed before this ISO-8601 time")
    found.add_argument("--language", default="Rust",
                       help="languages searched, comma-separated, walked in turn: Rust, Go, Java, C#, Ruby, Python, JavaScript, TypeScript (default %(default)s)")
    found.add_argument("--terms", default=None, help="words searched first, in the name, description, readme and topics (default: each language's web frameworks, such as axum,actix for Rust; empty for none)")
    found.add_argument("--licenses", default="mit,apache-2.0,gpl-3.0,agpl-3.0,bsd-3-clause,mpl-2.0,unlicense",
                       help="license keywords searched one by one (default %(default)s); empty searches every repository and drops the unlicensed after downloading them")
    found.add_argument("--no-sweep", action="store_true", help="only the targeted searches: do not walk every Rust repository afterwards")
    found.add_argument("--once", action="store_true", help="walk the window once and end when everything found is settled")
    found.add_argument("--min-stars", type=int, default=0)
    found.add_argument("--max-repo-size-mb", type=int, default=100, help="skip larger repositories (default %(default)s)")
    found.add_argument("--limit", type=int, default=0, help="stop discovery after this many repositories (0: no limit)")
    found.add_argument("--repo", action="append", default=[], metavar="OWNER/NAME",
                       help="analyze this repository instead of searching (repeatable); it goes through the same stages as a discovered one, but is analyzed again even when an earlier pass settled it")
    found.add_argument("--repos", default=None, metavar="FILE", help="the same for every line of FILE: one owner/repo or GitHub URL per line")
    found.add_argument("--analyze-uncontactable", action="store_true", help="also analyze repositories whose maintainers publish no contact channel")
    found.add_argument("--analyze-reported", action="store_true", help="also analyze repositories Satori already holds an issue or advisory for")
    found.add_argument("--verify-intentionally-vulnerable", action="store_true", help="also analyze training applications and CTFs")
    found.add_argument("--plan-by-model", action="store_true",
                       help="a model plans each program's build first, before learned plans and conventions (a first pass)")

    lanes = p.add_argument_group("capacity")
    lanes.add_argument("--parallel-static", type=int, default=slots["static"], help="CodeQL scans at once (default %(default)s)")
    lanes.add_argument("--parallel-verify", type=int, default=slots["verify"], help="Docker verifications at once (default %(default)s)")
    lanes.add_argument("--static-threads", type=int, default=4, help="threads of one scan (default %(default)s)")
    lanes.add_argument("--static-ram-mb", type=int, default=6000, help="memory of one scan's evaluator (default %(default)s)")
    lanes.add_argument("--build-jobs", type=int, default=4, help="processors of one build (default %(default)s)")
    lanes.add_argument("--build-memory", default="8g", help="memory of one build (default %(default)s)")
    lanes.add_argument("--cpu-shares", type=int, default=512, help="CPU weight of every container; Docker's own default is 1024 (default %(default)s; 0 for Docker's)")
    lanes.add_argument("--slow-link", action="store_true", help="the link is slow or shared: dependency downloads use parallel plain connections and retry more")
    lanes.add_argument("--parallel-clone", type=int, default=2, help="clones at once (default %(default)s)")
    lanes.add_argument("--pool", type=int, default=150, help="repositories kept ranked for the scan lane (default %(default)s)")
    lanes.add_argument("--min-free-gb", type=float, default=40.0, help="stop safely below this much free disk (default %(default)s)")
    lanes.add_argument("--run-minutes", type=float, default=None, help="wall-clock budget of the pass (default: none)")
    lanes.add_argument("--run-drain-minutes", type=float, default=15.0, help="time left to work in flight at a stop (default %(default)s)")

    stages = p.add_argument_group("stages")
    stages.add_argument("--packs", default=os.environ.get("RUSTSPECTOR_PACKS"), help="query packs built with scripts/build-packs.sh (RUSTSPECTOR_PACKS)")
    stages.add_argument("--min-severity", default="medium", choices=SEVERITIES, help="leave out findings below this (default %(default)s)")
    stages.add_argument("--max-candidates", type=int, default=6, help="findings driven per repository (default %(default)s)")
    stages.add_argument("--no-reserve", action="store_true",
                        help="do not attack a program that verified none of the findings driven with more of them, over the budget "
                             "and without a model, in the first half of the verify time")
    stages.add_argument("--codeql-query-test", action="store_true",
                        help="state that this run tests CodeQL's OSI-licensed queries against applications that are vulnerable on purpose, "
                             "which the CodeQL terms allow on a codebase without an OSI-approved license; the reports record the statement")
    stages.add_argument("--clone-timeout", type=int, default=300)
    stages.add_argument("--static-timeout", type=int, default=1800)
    stages.add_argument("--verify-timeout", type=int, default=2700)
    stages.add_argument("--build-timeout", type=int, default=1500)
    stages.add_argument("--verify-startup-timeout", type=int, default=120)
    stages.add_argument("--probe-budget", type=int, default=180, help="seconds one finding may probe without a sink signal (default %(default)s)")
    stages.add_argument("--no-fix", action="store_true", help="do not propose and prove fixes")
    stages.add_argument("--fix-attempts", type=int, default=3)
    stages.add_argument("--fix-timeout", type=int, default=1800)
    stages.add_argument("--recipe-book", default=None,
                        help="the book of fix recipes the engine learns from proven and reviewed fixes, shared by "
                             "the passes on a host (default: learned-recipes.json in the state directory); the "
                             "exploit, build and request books it learns are kept beside it (learned-exploits.json, "
                             "learned-builds.json, learned-requests.json)")
    stages.add_argument("--fix-model", default="claude-sonnet-5-5")
    stages.add_argument("--no-peer-review", action="store_true", help="do not review; nothing can then be synchronized")
    stages.add_argument("--peer-review-model", default="claude-opus-5-5")
    stages.add_argument("--peer-review-reasoning", default="medium")
    stages.add_argument("--peer-review-timeout", type=int, default=600)
    stages.add_argument("--satori-sync", action="store_true", help="synchronize peer-approved findings to Satori as private executions")
    stages.add_argument("--satori-profile", default=os.environ.get("SATORI_PROFILE"), help="Satori credential profile (SATORI_PROFILE)")
    stages.add_argument("--satori-cli", default="satori-v2", help=argparse.SUPPRESS)
    stages.add_argument("--skip-preflight", action="store_true", help=argparse.SUPPRESS)
    return p


def options_from(args: argparse.Namespace) -> Options:
    terms = None if args.terms is None else tuple(word.strip().lower() for word in args.terms.replace(",", " ").split() if word.strip())
    searched = languages.parse(args.language)
    licenses = tuple(word.strip().lower() for word in (args.licenses or "").replace(",", " ").split() if word.strip())
    if args.satori_sync and args.no_peer_review:
        raise ValueError("--satori-sync needs the peer review: nothing unreviewed is published")
    for name in ("parallel_static", "parallel_verify", "static_threads", "build_jobs", "max_candidates", "pool"):
        if getattr(args, name) < 1:
            raise ValueError("--%s must be at least 1" % name.replace("_", "-"))
    util.parse_since(args.since)
    if args.until:
        util.parse_timestamp(args.until)
    # A word GitHub's search would misread, or a line of the file that names no repository,
    # is refused here and not after the pass has started.
    for language in searched:
        for term in (terms if terms is not None else languages.TERMS.get(language, ())) or ("",):
            for license in licenses or ("",):
                discover.build_query(language=language, terms=term, license=license)
    if args.repos:
        with open(args.repos, "r", encoding="utf-8") as handle:
            if not discover.parse_repos_lines(handle):
                raise ValueError("%s names no repository" % args.repos)
    discover.parse_repos_lines(args.repo)
    return Options(
        scanner=args.scanner, out=Path(args.out).expanduser(), language=args.language, since=args.since, until=args.until,
        terms=terms, licenses=licenses, sweep=not args.no_sweep, once=args.once, min_stars=max(0, args.min_stars),
        max_size_kb=max(1, args.max_repo_size_mb) * 1024, limit=max(0, args.limit), repos_file=args.repos, repos=tuple(args.repo), codeql_query_test=args.codeql_query_test,
        min_severity=args.min_severity, static_slots=args.parallel_static, verify_slots=args.parallel_verify,
        static_threads=args.static_threads, static_ram_mb=args.static_ram_mb, build_jobs=args.build_jobs,
        build_memory=args.build_memory, cpu_shares=args.cpu_shares or None, slow_link=args.slow_link,
        clone_workers=max(1, args.parallel_clone), pool=args.pool,
        clone_timeout=args.clone_timeout, static_timeout=args.static_timeout, verify_timeout=args.verify_timeout,
        build_timeout=args.build_timeout, start_timeout=args.verify_startup_timeout, probe_budget=args.probe_budget,
        max_candidates=args.max_candidates, reserve=not args.no_reserve, fix=not args.no_fix, fix_attempts=args.fix_attempts,
        fix_timeout=args.fix_timeout, fix_model=args.fix_model, peer_review=not args.no_peer_review,
        recipe_book=args.recipe_book,
        review_model=args.peer_review_model, review_effort=args.peer_review_reasoning,
        review_timeout=args.peer_review_timeout, satori_sync=args.satori_sync, satori_profile=args.satori_profile,
        satori_cli=args.satori_cli, analyze_uncontactable=args.analyze_uncontactable,
        analyze_reported=args.analyze_reported, verify_intentionally_vulnerable=args.verify_intentionally_vulnerable,
        plan_by_model=args.plan_by_model,
        packs=str(Path(args.packs).expanduser().absolute()) if args.packs else None, min_free_gb=args.min_free_gb,
        run_minutes=args.run_minutes, drain_minutes=args.run_drain_minutes, skip_preflight=args.skip_preflight)


def main(argv: Optional[Sequence[str]] = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    args = parser().parse_args(arguments)
    out = Path(args.out).expanduser()
    if args.status:
        summary = status.collect(out, args.scope)
        print(json.dumps(summary, indent=1, sort_keys=True) if args.json else status.render(summary), end="" if not args.json else "\n")
        return 0
    if args.stop:
        holder = state.StateDir(out).holder()
        if not holder:
            print("no pass is running in %s" % out, file=sys.stderr)
            return 1
        state.StateDir(out).request_stop()
        print("asked pass %s (pid %s) to stop; it drains the work in flight" % (holder.get("run_id"), holder.get("pid")))
        return 0
    if args.watch:
        from . import tui

        return tui.run_dashboard(out, watch=True)
    if args.resync:
        from . import pipeline, satori

        store = state.StateDir(out)
        if store.holder():
            print("a pass is running in %s; stop it first" % out, file=sys.stderr)
            return 3
        client = satori.SatoriClient(cli=args.satori_cli, profile=args.satori_profile)
        try:
            print("Satori account: %s" % client.whoami())
        except satori.SatoriError as error:
            print("rustspector online: %s" % error, file=sys.stderr)
            return 1
        sent, failed = pipeline.resync(store, client, print)
        print("%d synchronized, %d failed" % (sent, failed))
        return 1 if failed else 0
    try:
        options = options_from(args)
    except (ValueError, OSError) as error:
        print("rustspector online: %s" % error, file=sys.stderr)
        return 2

    from .controller import Controller

    if args.preflight:
        report = Controller(options).preflight_report()
        print(json.dumps(report.to_dict(), indent=1) if args.json else report.render())
        return 0 if report.ok else 1
    interactive = not args.no_tui and sys.stdout.isatty() and sys.stdin.isatty()
    if interactive:
        from . import tui

        child: List[str] = [sys.executable, "-m", "rsonline"] + arguments + ["--no-tui"]
        return tui.run_dashboard(out, child)
    return Controller(options).run()

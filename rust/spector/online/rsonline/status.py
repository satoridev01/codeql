"""What a pass has done so far, as numbers that say where it loses findings.

The same events the dashboard follows, folded into one report: how many repositories
each stage let through and why the others stopped there, which classes CodeQL reports
and which of those the adapter can drive, why driven findings were not proven, and how
long each stage takes. It is read every hour to decide what to change next: a class
with many candidates and no oracle, an entry point that is not recovered, builds that
fail for one common reason.
"""
from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import state, util


def read_events(root: util.PathLike, scope: str = "last") -> List[Dict[str, Any]]:
    """The events of the last pass (`last`), of every pass (`all`), or since a number of
    hours ago (`<n>h`)."""
    path = Path(root) / state.EVENTS_NAME
    events: List[Dict[str, Any]] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if isinstance(event, dict):
                    events.append(event)
    except OSError:
        return []
    if scope == "all":
        return events
    if scope.endswith("h") and scope[:-1].replace(".", "", 1).isdigit():
        since = time.time() - float(scope[:-1]) * 3600.0
        return [event for event in events if float(event.get("ts") or 0) >= since]
    last = max((index for index, event in enumerate(events) if event.get("type") == "run_started"), default=0)
    return events[last:]


_ATTACK_LINE = re.compile(r"\[verify\] [A-Z]+ \S+ -> HTTP (\d+) effect=(true|false) bound=(true|false)")


def attack_requests(root: util.PathLike, events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """What the attack requests of the scope's verifications were answered (from the verify
    logs' debug lines): how many per HTTP status, how many ran the planned sink, how many
    had their effect. Where attacks stop before the code they aim at."""
    runs = {str(event.get("run")) for event in events if event.get("run")}
    since = min((float(event.get("ts") or 0) for event in events), default=0.0)
    statuses: Counter = Counter()
    bound = effect = total = 0
    for run in runs:
        for log in sorted((Path(root) / state.RUNS_DIR / run / "logs").glob("*.verify.log")):
            try:
                if log.stat().st_mtime < since:
                    continue
                text = log.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for found in _ATTACK_LINE.finditer(text):
                total += 1
                statuses[found.group(1)] += 1
                bound += found.group(3) == "true"
                effect += found.group(2) == "true"
    return {"requests": total, "statuses": dict(statuses.most_common(10)), "sink_ran": bound, "effect": effect}


def pipeline_reason(note: str) -> str:
    """A note without its numbers and names, so equal causes count together."""
    import re

    text = re.sub(r"\(first: .*", "", note)
    text = re.sub(r"`[^`]{0,200}`", "`…`", text)
    return util.clip(re.sub(r"\b\d+\b", "N", text).strip(), 150)


def _stats(values: List[float]) -> Dict[str, Any]:
    if not values:
        return {"count": 0}
    ordered = sorted(values)
    return {"count": len(ordered), "mean": round(sum(ordered) / len(ordered), 1),
            "median": round(ordered[len(ordered) // 2], 1), "max": round(ordered[-1], 1)}


def collect(root: util.PathLike, scope: str = "last") -> Dict[str, Any]:
    events = read_events(root, scope)
    skipped: Counter = Counter()
    outcomes: Counter = Counter()
    stage_seconds: Dict[str, List[float]] = defaultdict(list)
    stage_failures: Counter = Counter()
    static_errors: Counter = Counter()
    by_class: Counter = Counter()
    by_severity: Counter = Counter()
    undrivable: Counter = Counter()
    findings: Dict[Tuple[str, str], Dict[str, Any]] = {}
    reasons: Counter = Counter()
    builds: Counter = Counter()
    decisions: Counter = Counter()
    frameworks: Counter = Counter()
    databases: Counter = Counter()
    families: Counter = Counter()
    scores: Dict[str, int] = {}
    by_score: Dict[int, Dict[str, int]] = defaultdict(lambda: {"scanned": 0, "with_candidates": 0, "drivable": 0, "verified": 0})
    queued_databases: Dict[str, List[str]] = {}
    build_by_database: Dict[str, Counter] = defaultdict(Counter)
    logs: List[Dict[str, Any]] = []
    #: What changed the outcome of the verified findings: operator -> findings.
    enablers: Counter = Counter()
    #: operator -> [findings it was tried for, of those it enabled a verification]
    ledger: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    #: (operator, language) -> [tried, enabled]: what an operator is worth in each language
    ledger_by_language: Dict[Tuple[str, str], List[int]] = defaultdict(lambda: [0, 0])
    languages: Dict[str, str] = {}
    #: What the engine learned: [outcome, class, recipe, repository, why].
    learning: List[List[str]] = []
    windows = {"count": 0, "total": 0, "kept": 0}
    sync = {"executions": 0, "issues": 0, "failed": 0, "duplicates": 0}
    counters: Counter = Counter()
    lacking: Counter = Counter()
    build_errors: Counter = Counter()
    run: Dict[str, Any] = {}
    latest_resources: Dict[str, Any] = {}
    incomplete = 0
    for event in events:
        kind = event.get("type")
        repository = str(event.get("repository") or "")
        if kind == "run_started":
            run = {"id": event.get("run"), "started": event.get("ts"), "version": event.get("version"),
                   "build": event.get("build"), "options": event.get("options"), "status": "running"}
        elif kind == "run_stopping":
            run["status"] = "stopping"
            run["reason"] = event.get("reason")
        elif kind == "run_finished":
            run["status"] = event.get("status")
            run["finished"] = event.get("ts")
        elif kind == "preflight":
            run["preflight"] = event.get("ok")
        elif kind == "discovery_window":
            windows["count"] += 1
            windows["total"] += int(event.get("total") or 0)
            windows["kept"] += int(event.get("kept") or 0)
        elif kind == "repo_skipped":
            skipped[(str(event.get("stage")), str(event.get("reason")))] += 1
        elif kind == "repo_deferred":
            counters["deferred"] += 1
        elif kind == "repo_queued":
            counters["queued"] += 1
            scores[repository] = int(event.get("score") or 0)
            if event.get("language"):
                languages[repository] = str(event.get("language"))
            for name in event.get("frameworks") or []:
                frameworks[name] += 1
            for name in event.get("families") or []:
                families[name] += 1
            queued_databases[repository] = list(event.get("databases") or [])
            for name in queued_databases[repository] or ["none"]:
                databases[name] += 1
        elif kind == "stage_finished":
            stage = str(event.get("stage"))
            if isinstance(event.get("seconds"), (int, float)):
                stage_seconds[stage].append(float(event["seconds"]))
            if not event.get("ok"):
                stage_failures[stage] += 1
            if stage == "static":
                bucket = by_score[scores.get(repository, 0)]
                if event.get("ok"):
                    counters["scanned"] += 1
                    bucket["scanned"] += 1
                    incomplete += not event.get("complete")
                    counters["dependencies_missing"] += bool(event.get("dependencies_missing"))
                    for note in event.get("lacking") or []:
                        lacking[pipeline_reason(note)] += 1
                    if event.get("candidates"):
                        counters["with_candidates"] += 1
                        bucket["with_candidates"] += 1
                    if event.get("drivable"):
                        counters["with_drivable"] += 1
                        bucket["drivable"] += 1
                    counters["candidates"] += int(event.get("candidates") or 0)
                    counters["drivable"] += int(event.get("drivable") or 0)
                    by_class.update(event.get("by_class") or {})
                    by_severity.update(event.get("by_severity") or {})
                    undrivable.update(event.get("undrivable") or {})
                else:
                    static_errors[(str(event.get("error")), str(event.get("detail") or ""))] += 1
            elif stage == "verify":
                if event.get("ok"):
                    counters["verify_runs"] += 1
                    builds[str(event.get("build"))] += 1
                    for error in event.get("build_errors") or []:
                        build_errors[str(error)] += 1
                    for name in queued_databases.get(repository) or ["none"]:
                        build_by_database[name][str(event.get("build"))] += 1
                    if event.get("verified"):
                        by_score[scores.get(repository, 0)]["verified"] += 1
                else:
                    builds["error:%s" % event.get("error")] += 1
            elif stage == "sync":
                if event.get("success"):
                    sync["executions"] += 1
                    sync["issues"] += int(event.get("issues") or 0)
                    sync["duplicates"] += bool(event.get("duplicate"))
                else:
                    sync["failed"] += 1
        elif kind == "finding":
            key = (repository, str(event.get("fingerprint")))
            entry = findings.setdefault(key, {"repository": repository})
            entry.update({name: event[name] for name in ("class", "severity", "outcome", "entry", "fix", "decision",
                                                         "reason", "oracle", "recipes", "auth", "enabled_by", "tried_by",
                                                         "spelling")
                          if event.get(name) is not None})
        elif kind == "repo_finished":
            outcomes[str(event.get("outcome"))] += 1
        elif kind in ("recipe_learned", "recipe_example_learned", "recipe_not_learned", "recipe_retired",
                      "exploit_recipe_executable", "build_learned", "start_learned", "request_learned", "route_learned",
                      "signin_learned"):
            learning.append([kind.replace("recipe_", "").replace("_", " "), str(event.get("class")), str(event.get("recipe")),
                             str(event.get("repository")), str(event.get("reason") or "")])
        elif kind == "log" and event.get("level") in ("warning", "error"):
            logs.append({"ts": event.get("ts"), "level": event.get("level"), "message": event.get("message")})
        elif kind == "resources":
            latest_resources = {name: event.get(name) for name in ("cpu", "mem_used_gb", "mem_total_gb", "disk_free_gb",
                                                                   "slots", "running", "queued", "github", "containers",
                                                                   "download_proxy", "ts")}
    finding_table: Dict[str, Counter] = defaultdict(Counter)
    verified: List[Dict[str, Any]] = []
    #: recipe -> [verified findings whose fix the model wrote with it shown, of those proven]
    recipes: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    fix_rate: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
    for entry in findings.values():
        family = str(entry.get("class"))
        finding_table[family][str(entry.get("outcome"))] += 1
        if entry.get("outcome") == "skipped":
            # A reason that names another finding (`… as rss1-…, which stands for both`) is one reason.
            reasons[(family, re.sub(r"rss1-[0-9a-f]+", "another finding", str(entry.get("reason"))))] += 1
        elif entry.get("outcome") == "not-reproduced":
            reasons[(family, "not reproduced (behind authentication)" if entry.get("auth") else "not reproduced")] += 1
        language = languages.get(str(entry.get("repository")), "Rust")
        for operator in set(entry.get("tried_by") or []):
            enabled = entry.get("outcome") == "verified" and operator in (entry.get("enabled_by") or [])
            ledger[str(operator)][0] += 1
            ledger[str(operator)][1] += enabled
            ledger_by_language[(str(operator), language)][0] += 1
            ledger_by_language[(str(operator), language)][1] += enabled
        if entry.get("outcome") == "verified":
            verified.append(entry)
            for operator in entry.get("enabled_by") or ["built-in request"]:
                enablers[str(operator)] += 1
            finding_table[family]["fix:%s" % entry.get("fix")] += 1
            for key in ("all", family):
                fix_rate[key][0] += 1
                fix_rate[key][1] += entry.get("fix") == "proven"
            for recipe in entry.get("recipes") or []:
                recipes[str(recipe)][0] += 1
                recipes[str(recipe)][1] += entry.get("fix") == "proven"
            if entry.get("decision"):
                decisions[str(entry["decision"])] += 1
                finding_table[family]["decision:%s" % entry["decision"]] += 1
    first = float(events[0].get("ts") or 0) if events else 0.0
    last = float(events[-1].get("ts") or 0) if events else 0.0
    hours = max((last - first) / 3600.0, 1e-9)
    return {
        "run": run,
        "span": {"first": first, "last": last, "hours": round((last - first) / 3600.0, 2), "events": len(events)},
        "discovery": {"windows": windows, "skipped": [[stage, reason, count] for (stage, reason), count in skipped.most_common()]},
        "funnel": {
            "seen": sum(skipped.values()) + counters["queued"], "queued": counters["queued"],
            "deferred": counters["deferred"], "scanned": counters["scanned"],
            "scan_failed": stage_failures["static"], "with_candidates": counters["with_candidates"],
            "with_drivable": counters["with_drivable"], "verify_runs": counters["verify_runs"],
            "repositories_verified": sum(1 for name in {entry["repository"] for entry in verified}),
            "candidates": counters["candidates"], "drivable": counters["drivable"], "incomplete_scans": incomplete,
            "dependencies_missing": counters["dependencies_missing"],
        },
        "lacking": [[note, count] for note, count in lacking.most_common(8)],
        "static": {"by_class": dict(by_class.most_common()), "by_severity": dict(by_severity),
                   "undrivable": dict(undrivable.most_common()),
                   "errors": [[error, detail, count] for (error, detail), count in static_errors.most_common(12)]},
        "findings": {family: dict(table) for family, table in sorted(finding_table.items())},
        "fix_rate": {key: {"verified": counts[0], "proven": counts[1]} for key, counts in sorted(fix_rate.items())},
        "recipes": {name: {"shown": counts[0], "proven": counts[1]} for name, counts in sorted(recipes.items())},
        "learning": learning,
        "enablers": dict(enablers.most_common()),
        "ledger": {name: {"tried": counts[0], "enabled": counts[1]}
                   for name, counts in sorted(ledger.items(), key=lambda item: -item[1][0])},
        "ledger_by_language": [[operator, language, counts[0], counts[1]]
                               for (operator, language), counts in sorted(ledger_by_language.items(), key=lambda item: (item[0][0], -item[1][0]))],
        "reasons": [[family, reason, count] for (family, reason), count in reasons.most_common(25)],
        "builds": dict(builds.most_common()),
        "build_errors": [[error, count] for error, count in build_errors.most_common(15)],
        "builds_by_database": {name: dict(table) for name, table in sorted(build_by_database.items())},
        "decisions": dict(decisions),
        "sync": sync,
        "outcomes": dict(outcomes.most_common()),
        "queued": {"frameworks": dict(frameworks), "families": dict(families), "databases": dict(databases.most_common())},
        "score": {str(score): table for score, table in sorted(by_score.items())},
        "stages": {stage: _stats(values) for stage, values in sorted(stage_seconds.items())},
        "rates": {"scans_per_hour": round(counters["scanned"] / hours, 1), "verified_per_hour": round(len(verified) / hours, 2)},
        "verified": sorted(verified, key=lambda entry: (str(entry.get("repository")), str(entry.get("class")))),
        "problems": logs[-15:],
        "attacks": attack_requests(root, events),
        "resources": latest_resources,
    }


def headline(summary: Dict[str, Any]) -> Dict[str, Any]:
    """The few counters a `run_finished` event carries."""
    funnel = summary.get("funnel", {})
    return {"seen": funnel.get("seen"), "scanned": funnel.get("scanned"), "with_drivable": funnel.get("with_drivable"),
            "verified": len(summary.get("verified", [])), "synced_issues": summary.get("sync", {}).get("issues"),
            "hours": summary.get("span", {}).get("hours")}


def _table(rows: Iterable[Iterable[Any]], indent: str = "  ") -> List[str]:
    rows = [[str(cell) for cell in row] for row in rows]
    if not rows:
        return []
    columns = max(len(row) for row in rows)
    rows = [row + [""] * (columns - len(row)) for row in rows]
    widths = [max(len(row[column]) for row in rows) for column in range(columns)]
    return [indent + "  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows]


def download_proxy_line(proxy: Any) -> Optional[str]:
    """The host's bandwidth budget and the proxy's last minute (`resources.proxy_summary`)."""
    if not isinstance(proxy, dict) or not proxy:
        return None
    if proxy.get("off"):
        return "DOWNLOAD PROXY: off (SPECTOR_DOWNLOAD_PROXY); downloads go out directly"
    kbps = proxy.get("kbps")
    budget = "unlimited" if kbps == 0 else "%s KB/s" % kbps
    if not proxy.get("running"):
        return "DOWNLOAD PROXY: budget %s; not running (the next download starts it)" % budget
    minute = proxy.get("minute")
    if not isinstance(minute, dict):
        return "DOWNLOAD PROXY: budget %s; runs, no minute measured yet" % budget
    return "DOWNLOAD PROXY: budget %s; last minute %s KB/s (%.1f MB, %s connections, %s open, %s refused)" % (
        budget, minute.get("kbps"), float(minute.get("bytes") or 0) / 1e6, minute.get("connections"), proxy.get("open"),
        minute.get("refused"))


def render(summary: Dict[str, Any]) -> str:
    run = summary.get("run", {})
    span = summary.get("span", {})
    funnel = summary.get("funnel", {})
    lines: List[str] = []
    lines.append("pass %s  %s  build %s  %.2f h of events  status %s%s" % (
        run.get("id"), util.iso(util.now()) if not span.get("last") else time.strftime(
            "%Y-%m-%dT%H:%MZ", time.gmtime(span["last"])),
        run.get("build"), span.get("hours") or 0.0, run.get("status"),
        " (%s)" % run["reason"] if run.get("reason") else ""))
    lines.append("")
    lines.append("FUNNEL")
    lines += _table([
        ["seen by discovery", funnel.get("seen")], ["ranked for a scan", funnel.get("queued")],
        ["left the pool unscanned", funnel.get("deferred")], ["scanned", funnel.get("scanned")],
        ["scan failed", funnel.get("scan_failed")], ["scan incomplete (some files not extracted)", funnel.get("incomplete_scans")],
        ["scan without all dependencies", funnel.get("dependencies_missing")],
        ["with candidates", funnel.get("with_candidates")], ["with drivable candidates", funnel.get("with_drivable")],
        ["verification runs", funnel.get("verify_runs")], ["repositories with a verified finding", funnel.get("repositories_verified")],
    ])
    lines.append("")
    lines.append("WHY REPOSITORIES STOPPED EARLY (stage, reason, count)")
    lines += _table(summary.get("discovery", {}).get("skipped", [])[:18]) or ["  none"]
    lines.append("")
    lines.append("OUTCOMES OF ANALYZED REPOSITORIES")
    lines += _table(summary.get("outcomes", {}).items()) or ["  none"]
    static = summary.get("static", {})
    lines.append("")
    lines.append("CANDIDATES BY CLASS (CodeQL)   total %s, drivable %s" % (funnel.get("candidates"), funnel.get("drivable")))
    lines += _table(static.get("by_class", {}).items()) or ["  none"]
    lines.append("  by severity: %s" % (static.get("by_severity") or {}))
    lines.append("")
    lines.append("CANDIDATES THE ADAPTER COULD NOT DRIVE (why, count)")
    lines += _table(list(static.get("undrivable", {}).items())[:20]) or ["  none"]
    if static.get("errors"):
        lines.append("")
        lines.append("SCAN FAILURES (kind, first line, count)")
        lines += _table(static["errors"])
    if summary.get("lacking"):
        lines.append("")
        lines.append("WHAT SCANS LACKED (note, count)")
        lines += _table(summary["lacking"])
    lines.append("")
    lines.append("DRIVEN FINDINGS BY CLASS")
    lines += _table([[family] + ["%s=%s" % pair for pair in sorted(table.items())]
                     for family, table in summary.get("findings", {}).items()]) or ["  none"]
    rate = summary.get("fix_rate", {})
    if rate.get("all"):
        overall = rate["all"]
        lines.append("")
        lines.append("PROVEN FIXES: %s of %s verified findings (%d%%; goal 80%%)" % (
            overall["proven"], overall["verified"], round(100.0 * overall["proven"] / max(overall["verified"], 1))))
        lines += _table([[key, "%s/%s" % (table["proven"], table["verified"])] for key, table in rate.items() if key != "all"])
    if summary.get("recipes"):
        lines.append("FIX RECIPES (shown to the model for a verified finding, fix proven)")
        lines += _table([[name, table["shown"], table["proven"]] for name, table in summary["recipes"].items()])
    if summary.get("enablers"):
        lines.append("")
        lines.append("WHAT ENABLED THE VERIFIED FINDINGS (operator: findings): %s" % summary["enablers"])
    if summary.get("ledger"):
        lines.append("")
        lines.append("OPERATOR LEDGER (operator, findings it was tried for, verifications it enabled)")
        lines += _table([[name, table["tried"], table["enabled"]] for name, table in summary["ledger"].items()])
        by_language = summary.get("ledger_by_language") or []
        if len({row[1] for row in by_language}) > 1:
            lines.append("")
            lines.append("OPERATOR LEDGER BY LANGUAGE (operator, language, tried, enabled)")
            lines += _table(by_language)
    if summary.get("learning"):
        lines.append("")
        lines.append("WHAT THE ENGINE LEARNED (recipe proposals of proven, reviewed fixes; plans and start remedies that "
                     "started programs; request shapes, route lines and sign-in flows that verified findings and opened "
                     "sessions: outcome, class or language, recipe or stack, from, why)")
        lines += _table(summary["learning"][-15:])
    lines.append("")
    lines.append("WHY DRIVEN FINDINGS WERE NOT PROVEN (class, reason, count)")
    lines += _table(summary.get("reasons", [])) or ["  none"]
    attacks = summary.get("attacks") or {}
    if attacks.get("requests"):
        lines.append("")
        lines.append("ATTACK REQUESTS: %s sent; the planned sink ran during %s; the oracle saw the effect in %s" % (
            attacks["requests"], attacks.get("sink_ran"), attacks.get("effect")))
        lines.append("  answered (HTTP status: requests): %s" % ", ".join(
            "%s: %s" % pair for pair in (attacks.get("statuses") or {}).items()))
    lines.append("")
    lines.append("BUILDS: %s" % (summary.get("builds") or {}))
    if summary.get("builds_by_database"):
        lines.append("  by declared database: %s" % summary["builds_by_database"])
    if summary.get("build_errors"):
        lines.append("WHY BUILDS FAILED (first compiler error, repositories)")
        lines += _table(summary["build_errors"])
    lines.append("REVIEW DECISIONS: %s" % (summary.get("decisions") or {}))
    lines.append("SATORI: %s" % (summary.get("sync") or {}))
    queued = summary.get("queued", {})
    lines.append("")
    lines.append("RANKED REPOSITORIES: frameworks %s; sink families %s; databases %s" % (
        queued.get("frameworks"), queued.get("families"), queued.get("databases")))
    lines.append("SCORE -> scanned / with candidates / drivable / verified")
    lines += _table([[score, table["scanned"], table["with_candidates"], table["drivable"], table["verified"]]
                     for score, table in summary.get("score", {}).items()]) or ["  none"]
    lines.append("")
    lines.append("STAGE SECONDS (count, mean, median, max)")
    lines += _table([[stage, table.get("count"), table.get("mean", "-"), table.get("median", "-"), table.get("max", "-")]
                     for stage, table in summary.get("stages", {}).items()]) or ["  none"]
    rates = summary.get("rates", {})
    lines.append("RATES: %s scans/h, %s verified findings/h" % (rates.get("scans_per_hour"), rates.get("verified_per_hour")))
    resources = summary.get("resources") or {}
    if resources:
        lines.append("HOST: cpu %s, memory %s/%s GiB, disk free %s GiB, slots %s, running %s, queued %s, github %s" % (
            resources.get("cpu"), resources.get("mem_used_gb"), resources.get("mem_total_gb"), resources.get("disk_free_gb"),
            resources.get("slots"), resources.get("running"), resources.get("queued"), resources.get("github")))
        containers = resources.get("containers")
        if isinstance(containers, dict) and containers:
            # Held by every engine process of the host (and the clones), of each pool's size.
            pools = [pool for pool in ("deterministic", "ai", "downloads") if pool in containers]
            pools += sorted(pool for pool in containers if pool not in pools)
            lines.append("HOST SLOTS: " + ", ".join(
                "%s %s/%s" % (pool, containers[pool][0], containers[pool][1]) for pool in pools
                if isinstance(containers[pool], list) and len(containers[pool]) == 2))
        proxy_line = download_proxy_line(resources.get("download_proxy"))
        if proxy_line:
            lines.append(proxy_line)
    lines.append("")
    lines.append("VERIFIED FINDINGS")
    lines += _table([[entry.get("severity"), entry.get("class"), entry.get("repository"), entry.get("entry"),
                      "fix:%s" % entry.get("fix"), entry.get("decision") or "-"]
                     for entry in summary.get("verified", [])]) or ["  none"]
    if summary.get("problems"):
        lines.append("")
        lines.append("RECENT WARNINGS AND ERRORS")
        for problem in summary["problems"]:
            lines.append("  %s %-7s %s" % (time.strftime("%H:%M:%S", time.gmtime(float(problem.get("ts") or 0))),
                                           problem.get("level"), util.clip(str(problem.get("message")), 220)))
    return "\n".join(lines) + "\n"


def report(root: util.PathLike, *, scope: str = "last") -> str:
    return render(collect(root, scope))

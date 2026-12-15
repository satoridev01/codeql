"""The dashboard's model and view logic, driven by hand-written events. No test starts curses."""
from __future__ import annotations

import contextlib
import io
import itertools
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

from rsonline import state as statedir
from rsonline import tui

T0 = 1_800_000_000.0
_clock = itertools.count(1)


def ev(type: str, ts: Any = None, **fields: Any) -> Dict[str, Any]:  # noqa: A002 - the event's own field name
    """One event as the controller writes it; `ts` is seconds after `T0` (without one, a
    second after the previous event of the test)."""
    event = {"ts": T0 + (next(_clock) if ts is None else ts), "type": type, "run": "run-1"}
    event.update(fields)
    return event


class Case(unittest.TestCase):
    def setUp(self) -> None:
        global _clock
        _clock = itertools.count(1)   # every test starts its events a second after `T0`


def finding(repository: str, fingerprint: str, vulnerability: str, outcome: str, **fields: Any) -> Dict[str, Any]:
    return ev("finding", repository=repository, fingerprint=fingerprint, outcome=outcome, **{"class": vulnerability}, **fields)


def fold(*events: Dict[str, Any]) -> tui.DashboardState:
    dash = tui.DashboardState()
    for event in events:
        dash.apply(event)
    return dash


def started(ts: Any = 0, **options: Any) -> Dict[str, Any]:
    return ev("run_started", ts, version="1.2.3", build="abc1234", pid=77, options=options)


def resources(**fields: Any) -> Dict[str, Any]:
    sample = {"cpu": 0.5, "mem_used_gb": 4.0, "mem_total_gb": 16.0, "disk_free_gb": 100.0,
              "slots": {"static": 2, "verify": 4}, "running": {"static": 0, "verify": 0, "review": 0},
              "queued": {"static": 0, "verify": 0, "review": 0}, "github": {"core": 4000, "search": 25, "graphql": 4900}}
    sample.update(fields)
    return ev("resources", **sample)


def funnel(dash: tui.DashboardState) -> Dict[str, List[str]]:
    return {label.strip(): [count, detail] for label, count, detail in dash.funnel_rows()}


def pipeline() -> List[Dict[str, Any]]:
    """A small pass in the controller's order (cloned and looked at, then queued for the scan):
    five repositories cloned, three queued, one with a verified, reviewed and synced finding."""
    return [
        started(since="24h", language="Rust", slots={"static": 2, "verify": 4}, peer_review=True, satori_sync=True,
                satori_profile="research", fix=True, models={"fix": "sonnet", "review": "opus"}, run_minutes=120),
        ev("preflight", ok=True, checks=[{"name": "docker", "ok": True, "detail": "", "required": True}]),
        ev("discovery_window", since="2026-12-14T00:00:00Z", until="2026-12-15T00:00:00Z", total=950, kept=5),
        ev("repo_skipped", repository="x/fork1", stage="discovery", reason="fork"),
        ev("repo_skipped", repository="x/fork2", stage="discovery", reason="fork"),
        ev("repo_skipped", repository="x/old", stage="discovery", reason="archived"),
        ev("repo_skipped", repository="x/cli", stage="precheck", reason="no-web-framework"),
        ev("stage_started", repository="a/one", stage="clone"),
        ev("stage_finished", repository="a/one", stage="clone", ok=True, seconds=4, size_kb=900),
        ev("repo_queued", repository="a/one", frameworks=["axum"], stars=10, size_kb=900, license="MIT", score=80,
           families=["path", "sql"]),
        ev("stage_started", repository="a/two", stage="clone"),
        ev("stage_finished", repository="a/two", stage="clone", ok=True, seconds=8),
        ev("repo_skipped", repository="a/two", stage="contact", reason="no-contact-channel"),
        ev("stage_started", repository="a/three", stage="clone"),
        ev("stage_finished", repository="a/three", stage="clone", ok=False, seconds=120, error="timeout"),
        ev("repo_skipped", repository="a/three", stage="clone", reason="clone-failed"),
        ev("stage_started", repository="a/four", stage="clone"),
        ev("stage_finished", repository="a/four", stage="clone", ok=True, seconds=6),
        ev("repo_queued", repository="a/four", frameworks=["axum"], stars=0, score=1, families=["http"]),
        ev("stage_started", repository="a/five", stage="clone"),
        ev("stage_finished", repository="a/five", stage="clone", ok=True, seconds=2),
        ev("repo_queued", repository="a/five", frameworks=["actix-web"], stars=3, score=40, families=["sql"]),
        ev("repo_deferred", repository="a/four", reason="pool-full"),
        ev("stage_started", repository="a/one", stage="static", lane="static"),
        ev("stage_finished", repository="a/one", stage="static", ok=True, seconds=90, candidates=5, drivable=3,
           by_class={"sql-injection": 3, "path-traversal": 2}, by_severity={"high": 5},
           undrivable={"no route reaches the sink": 2}, complete=True),
        ev("stage_started", repository="a/one", stage="verify", lane="verify"),
        finding("a/one", "f1", "sql-injection", "verified", severity="high", entry="GET /users/:id", fix="proven"),
        finding("a/one", "f2", "sql-injection", "not-reproduced", severity="high", reason="payload-not-reflected"),
        finding("a/one", "f3", "path-traversal", "skipped", severity="medium", reason="needs-authentication"),
        ev("stage_finished", repository="a/one", stage="verify", ok=True, seconds=300, verified=1, not_reproduced=1,
           skipped=1, fixes_proven=1, reasons={"payload-not-reflected": 1, "needs-authentication": 1}, build="ok"),
        ev("stage_started", repository="a/one", stage="review", lane="review"),
        ev("stage_finished", repository="a/one", stage="review", ok=True, seconds=30, decisions={"publish_fixed": 1}),
        finding("a/one", "f1", "sql-injection", "verified", decision="publish_fixed"),
        ev("stage_started", repository="a/one", stage="sync", lane="review"),
        ev("stage_finished", repository="a/one", stage="sync", ok=True, seconds=2, success=True, issues=1, execution_id="r42"),
        ev("repo_finished", repository="a/one", outcome="synced", seconds=430, verified=1, synced=True),
    ]


class HeaderTests(Case):
    def test_no_event_yet_is_waiting_for_a_pass(self) -> None:
        dash = tui.DashboardState()
        self.assertEqual(dash.state, "starting")
        self.assertIn("waiting for a pass", dash.header_lines()[0])
        self.assertEqual(len(dash.header_lines()), 2)

    def test_run_version_state_elapsed_budget_and_options(self) -> None:
        dash = fold(*pipeline())
        first, second = dash.header_lines(now=T0 + 3600)
        for text in ("rustspector online 1.2.3", "build abc1234", "run run-1", "running", "elapsed 1h00m of 2h00m (1h00m left)"):
            self.assertIn(text, first)
        self.assertEqual(second, "since 24h · language Rust · Satori profile research · sync on · peer review on · "
                                 "fixes on · models fix sonnet, review opus · slots static 2, verify 4")

    def test_options_that_are_off_or_missing(self) -> None:
        dash = fold(started(since="7d", peer_review=False, satori_sync=False))
        self.assertEqual(dash.options_line(), "since 7d · Satori profile default · sync off · peer review off")
        self.assertEqual(fold(ev("run_started", 0)).options_line(), "options: not reported")
        self.assertNotIn(" of ", fold(started()).header_lines(now=T0 + 60)[0])   # no budget, none shown

    def test_states(self) -> None:
        dash = fold(started())
        self.assertEqual(dash.state, "starting")
        dash.apply(ev("preflight", ok=True, checks=[]))
        self.assertEqual(dash.state, "starting")
        dash.apply(ev("discovery_window", since="a", until="b", total=1, kept=1))
        self.assertEqual(dash.state, "running")
        dash.apply(ev("run_stopping", reason="run-minutes budget reached"))
        self.assertEqual(dash.state, "stopping")
        self.assertIn("stopping (run-minutes budget reached)", dash.header_lines()[0])
        for status in ("finished", "stopped", "failed"):
            with self.subTest(status=status):
                ended = fold(started(), ev("run_finished", 50, status=status, summary={"repositories": 3}))
                self.assertEqual(ended.state, status)
                self.assertIn("elapsed 50s", ended.header_lines(now=T0 + 99999)[0])   # the clock stops with the pass

    def test_why_a_pass_ended(self) -> None:
        stopped = fold(started(), ev("run_stopping", reason="asked"),
                       ev("run_finished", status="stopped", summary={"seen": 3}, reason="run-minutes budget reached"))
        self.assertIn(" · stopped (run-minutes budget reached) · ", stopped.header_lines()[0])
        failed = fold(started(), ev("run_finished", status="failed", summary={"reason": "preflight"}))
        self.assertIn(" · failed (preflight) · ", failed.header_lines()[0])
        self.assertIn(" · finished · ", fold(started(), ev("run_finished", status="finished", summary={})).header_lines()[0])

    def test_a_missing_optional_piece_is_not_a_failed_preflight(self) -> None:
        dash = fold(started(), ev("preflight", ok=True, checks=[
            {"name": "docker", "ok": True, "detail": "", "required": True},
            {"name": "satori", "ok": False, "detail": "no profile", "required": False}]))
        self.assertEqual(len(dash.header_lines()), 2)
        self.assertTrue(dash.activity_lines()[-1].endswith("preflight ok (2 checks); optional and missing: satori (no profile)"))

    def test_a_stop_flag_reads_as_stopping(self) -> None:
        dash = fold(started(), resources())
        dash.stop_requested = True
        self.assertEqual(dash.state, "stopping")
        self.assertEqual(dash.bottleneck(), "draining")

    def test_failed_preflight_and_logged_errors_take_a_third_line(self) -> None:
        dash = fold(started(), ev("preflight", ok=False, checks=[{"name": "docker", "ok": False, "detail": "not running"},
                                                              {"name": "git", "ok": True, "detail": ""}]),
                    ev("log", level="error", message="boom"))
        lines = dash.header_lines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[2], "preflight failed: docker (not running) · 1 error logged")

    def test_a_controller_that_left_without_run_finished_failed(self) -> None:
        dash = fold(*pipeline())
        dash.controller_exited(1)
        self.assertEqual(dash.state, "failed")
        self.assertIn("failed (the controller exited with code 1 and no run_finished)", dash.header_lines()[0])
        self.assertEqual(dash.active_rows(), [])
        self.assertIn("the controller exited with code 1", dash.activity_lines()[-1])
        clean = fold(started(), ev("run_finished", status="finished", summary={}))
        clean.controller_exited(0)
        self.assertEqual(clean.state, "finished")


class FunnelTests(Case):
    def test_funnel_counts(self) -> None:
        rows = funnel(fold(*pipeline()))
        self.assertEqual(rows["discovered"], ["9", "GitHub lists 950 in 1 window"])   # 3 queued + 6 skipped before the queue
        self.assertEqual(rows["skipped at discovery"], ["3", "fork 2, archived 1"])
        self.assertEqual(rows["skipped at precheck"], ["1", "no-web-framework 1"])
        self.assertEqual(rows["cloned"], ["4", "1 failed"])
        self.assertEqual(rows["skipped at clone"], ["1", "clone-failed 1"])
        self.assertEqual(rows["skipped at contact"], ["1", "no-contact-channel 1"])
        self.assertEqual(rows["queued"], ["3", "sinks: sql 2, http 1, path 1"])
        self.assertEqual(rows["deferred"], ["1", "pool-full 1"])
        self.assertEqual(rows["statically analyzed"], ["1", ""])
        self.assertEqual(rows["with candidates"], ["1", "5 candidates"])
        self.assertEqual(rows["with drivable candidates"], ["1", "3 drivable"])
        self.assertEqual(rows["verified repositories"], ["1", ""])
        self.assertEqual(rows["findings verified"], ["1", "critical 0 · high 1 · medium 0 · low 0"])
        self.assertEqual(rows["findings not-reproduced"], ["1", ""])
        self.assertEqual(rows["findings skipped"], ["1", ""])
        self.assertEqual(rows["fixes proven"], ["1", "of 1 verified"])
        self.assertEqual(rows["review decisions"], ["1", "publish_fixed 1"])
        self.assertEqual(rows["synced executions"], ["1", ""])
        self.assertEqual(rows["synced issues"], ["1", ""])

    def test_funnel_is_in_pipeline_order(self) -> None:
        labels = [label.strip() for label, _count, _detail in fold(*pipeline()).funnel_rows()]
        self.assertEqual(labels, [
            "discovered", "skipped at discovery", "skipped at precheck", "cloned", "skipped at clone", "skipped at contact",
            "queued", "deferred", "statically analyzed", "with candidates", "with drivable candidates", "verified repositories",
            "findings verified", "findings not-reproduced", "findings skipped", "fixes proven", "review decisions",
            "synced executions", "synced issues"])

    def test_compact_funnel(self) -> None:
        self.assertEqual(fold(*pipeline()).funnel_compact(), [
            "discovered 9 · skipped 6", "cloned 4 · queued 3 · deferred 1", "analyzed 1 · with candidates 1",
            "drivable 1 · verified repositories 1", "verified 1 · unproven 2 · fixes 1", "published 1 · synced 1 (1 issue)"])

    def test_a_second_run_started_resets_everything(self) -> None:
        dash = fold(*pipeline())
        dash.note("a line of the controller itself")
        dash.apply(ev("run_started", 5000, run="run-2", version="2.0.0", options={"since": "1h"}))
        dash.apply(ev("repo_skipped", repository="y/z", stage="discovery", reason="oversized", run="run-2"))
        rows = funnel(dash)
        self.assertEqual(rows["discovered"], ["1", ""])
        self.assertEqual(rows["skipped at discovery"], ["1", "oversized 1"])
        for label in ("queued", "cloned", "statically analyzed", "verified repositories", "findings verified",
                      "findings skipped", "fixes proven", "review decisions", "synced executions", "synced issues"):
            self.assertEqual(rows[label][0], "0", label)
        self.assertNotIn("deferred", rows)
        self.assertEqual(dash.class_rows(), [])
        self.assertEqual(dash.finding_rows(), [])
        self.assertEqual(dash.stage_rows(), [])
        self.assertEqual(dash.active_rows(), [])
        self.assertEqual(dash.machine_line(), "")
        self.assertEqual(dash.improve_lines()[1:], ["repositories skipped: 1 — oversized 1"])
        self.assertIn("run run-2", dash.header_lines()[0])
        self.assertIn("rustspector online 2.0.0", dash.header_lines()[0])
        self.assertEqual(dash.header_lines()[1], "since 1h")
        self.assertEqual(dash.elapsed(now=T0 + 5060), 60.0)
        log = dash.activity_lines()
        self.assertFalse([line for line in log if "a/one" in line], log)
        self.assertTrue(log[0].endswith("a line of the controller itself"))   # the child's own lines survive
        self.assertIn("pass run-2 started", log[1])

    def test_summary_and_per_finding_events_are_not_counted_twice(self) -> None:
        # Only the stage summary: every outcome still counts.
        summary_only = fold(started(), ev("stage_finished", repository="a/b", stage="verify", ok=True, seconds=1, verified=2,
                                          not_reproduced=3, skipped=40, fixes_proven=1, reasons={"no-route": 43}))
        self.assertEqual(summary_only.finding_totals(), {"verified": 2, "not-reproduced": 3, "skipped": 40, "fixes": 1})
        self.assertEqual(summary_only.verified_repositories(), 1)
        # Only the findings: the same.
        events_only = fold(started(), finding("a/b", "1", "x", "verified", fix="proven"), finding("a/b", "2", "x", "skipped"))
        self.assertEqual(events_only.finding_totals(), {"verified": 1, "not-reproduced": 0, "skipped": 1, "fixes": 1})
        # Both, the summary covering skipped candidates that were never reported one by one.
        both = fold(started(), finding("a/b", "1", "x", "verified", fix="proven"),
                    finding("a/b", "2", "x", "skipped", reason="no-route"),
                    ev("stage_finished", repository="a/b", stage="verify", ok=True, seconds=1, verified=1, not_reproduced=0,
                       skipped=40, fixes_proven=1, reasons={"no-route": 40}),
                    finding("c/d", "1", "x", "verified"))
        self.assertEqual(both.finding_totals(), {"verified": 2, "not-reproduced": 0, "skipped": 40, "fixes": 1})
        self.assertEqual(both.verified_repositories(), 2)
        self.assertIn("unproven findings: 40 — no-route 40", both.improve_lines())

    def test_a_later_event_completes_a_finding_instead_of_adding_one(self) -> None:
        dash = fold(started(), finding("a/b", "f1", "ssrf", "verified", severity="critical", entry="POST /fetch", fix="proven"))
        self.assertEqual(dash.finding_rows(), [["ssrf", "critical", "a/b", "POST /fetch", "proven", "-"]])
        dash.apply(finding("a/b", "f1", "ssrf", "verified", decision="publish_fixed"))
        self.assertEqual(dash.finding_rows(), [["ssrf", "critical", "a/b", "POST /fetch", "proven", "publish_fixed"]])
        self.assertEqual(dash.finding_totals()["verified"], 1)
        self.assertEqual(dash.class_rows(), [["ssrf", "0", "1", "0", "0", "1", "1"]])
        self.assertEqual(dash.decisions(), {"publish_fixed": 1})
        self.assertEqual(dash.severity_counts(), {"critical": 1, "high": 0, "medium": 0, "low": 0})
        # The review changed its mind: the counts follow.
        dash.apply(finding("a/b", "f1", "ssrf", "verified", decision="hold"))
        self.assertEqual(dash.class_rows(), [["ssrf", "0", "1", "0", "0", "1", "0"]])
        self.assertEqual(dash.decisions(), {"hold": 1})

    def test_a_skip_after_the_queue_is_not_discovered_twice(self) -> None:
        dash = fold(started(), ev("repo_queued", repository="a/b"), ev("repo_skipped", repository="a/b", stage="static", reason="unlicensed"),
                    ev("repo_skipped", repository="c/d", stage="some-later-stage", reason="new"))
        rows = funnel(dash)
        self.assertEqual(rows["discovered"][0], "1")
        self.assertEqual(rows["skipped at static"], ["1", "unlicensed 1"])
        self.assertEqual(rows["skipped at some-later-stage"], ["1", "new 1"])

    def test_sync_outcomes(self) -> None:
        dash = fold(started(),
                    ev("stage_finished", repository="a/1", stage="sync", ok=True, seconds=1, success=True, issues=2, execution_id="r1"),
                    ev("stage_finished", repository="a/2", stage="sync", ok=True, seconds=1, success=True, issues=1, duplicate=True),
                    ev("stage_finished", repository="a/3", stage="sync", ok=False, seconds=1, success=False, issues=0, error="HTTP 502"))
        rows = funnel(dash)
        self.assertEqual(rows["synced executions"], ["1", "1 failed, 1 already on Satori"])
        self.assertEqual(rows["synced issues"], ["2", ""])
        log = "\n".join(dash.activity_lines())
        self.assertIn("synced a/1: 2 issues, execution r1", log)
        self.assertIn("sync failed: a/3: HTTP 502", log)


class ClassTests(Case):
    def test_class_table(self) -> None:
        dash = fold(*pipeline())
        self.assertEqual(tui.CLASS_COLUMNS, ("class", "cand", "ver", "norep", "skip", "fix", "pub"))
        self.assertEqual(dash.class_rows(), [["sql-injection", "3", "1", "1", "0", "1", "1"],
                                             ["path-traversal", "2", "0", "0", "1", "0", "0"]])

    def test_a_class_seen_only_in_findings_or_only_statically(self) -> None:
        dash = fold(started(),
                    ev("stage_finished", repository="a/b", stage="static", ok=True, seconds=1, candidates=4, drivable=0,
                       by_class={"xss": 4}),
                    ev("stage_finished", repository="c/d", stage="static", ok=True, seconds=1, candidates=1, drivable=1,
                       by_class={"xss": 1}),
                    finding("c/d", "1", "ssrf", "verified", decision="publish_unfixed"))
        self.assertEqual(dash.class_rows(), [["ssrf", "0", "1", "0", "0", "0", "1"], ["xss", "5", "0", "0", "0", "0", "0"]])

    def test_severity_of_verified_findings_only(self) -> None:
        dash = fold(started(), finding("a/b", "1", "x", "verified", severity="Critical"),
                    finding("a/b", "2", "x", "verified", severity="low"), finding("a/b", "3", "x", "verified", severity="low"),
                    finding("a/b", "4", "x", "skipped", severity="high"), finding("a/b", "5", "x", "verified", severity="info"))
        self.assertEqual(dash.severity_line(), "critical 1 · high 0 · medium 0 · low 2 · info 1")


class ImproveTests(Case):
    def test_stage_timing_and_failures(self) -> None:
        dash = fold(started(),
                    ev("stage_finished", repository="a/1", stage="verify", ok=True, seconds=100),
                    ev("stage_finished", repository="a/2", stage="verify", ok=False, seconds=300),
                    ev("stage_finished", repository="a/1", stage="clone", ok=True, seconds=5),
                    ev("stage_finished", repository="a/1", stage="lint", seconds=1))
        self.assertEqual(dash.stage_rows(), [["clone", "1", "5s", "5s", "0"], ["verify", "2", "3m20s", "5m00s", "1"],
                                             ["lint", "1", "1s", "1s", "0"]])
        self.assertIn("stages: clone 1× mean 5s max 5s · verify 2× mean 3m20s max 5m00s, 1 failed · lint 1× mean 1s max 1s",
                      dash.improve_lines())
        self.assertTrue(dash.activity_lines()[-1].endswith("verify failed: a/2 (5m00s)"))
        self.assertEqual(dash.activity_entries()[-1][1], "bad")

    def test_reasons_builds_and_skips(self) -> None:
        events = [started()]
        events += [ev("repo_skipped", repository="s/%d" % index, stage="discovery", reason="fork") for index in range(5)]
        events += [ev("repo_skipped", repository="p/%d" % index, stage="precheck", reason="no-web-framework") for index in range(3)]
        events += [ev("repo_skipped", repository="c/1", stage="contact", reason="no-contact-channel")]
        events += [
            finding("a/1", "1", "x", "not-reproduced", reason="payload-not-reflected"),
            finding("a/1", "2", "x", "skipped", reason="needs-authentication"),
            finding("a/1", "3", "x", "skipped", reason="needs-authentication"),
            ev("stage_finished", repository="a/1", stage="verify", ok=True, seconds=1, verified=0, not_reproduced=1, skipped=2,
               reasons={"payload-not-reflected": 1, "needs-authentication": 2}, build="ok"),
            ev("stage_finished", repository="a/2", stage="verify", ok=True, seconds=1, verified=0, not_reproduced=0, skipped=6,
               reasons={"not-buildable": 6}, build="failed"),
            ev("stage_finished", repository="a/3", stage="verify", ok=False, seconds=1, build="timeout"),
            ev("stage_finished", repository="a/4", stage="verify", ok=True, seconds=1, build="ok"),
        ]
        lines = fold(*events).improve_lines()
        self.assertTrue(lines[0].startswith("bottleneck: "))
        self.assertIn("unproven findings: 9 — not-buildable 6, needs-authentication 2, payload-not-reflected 1", lines)
        self.assertIn("builds: ok 2 · failed 1 · timeout 1", lines)
        self.assertIn("repositories skipped: 9 — fork 5, no-web-framework 3, no-contact-channel 1", lines)

    def test_repository_outcomes(self) -> None:
        events = [started(), ev("stage_started", repository="a/0", stage="clone")]
        events += [ev("repo_finished", repository="a/%d" % index, outcome=outcome, seconds=1, verified=0, synced=False)
                   for index, outcome in enumerate(["no-candidates", "no-candidates", "static-failed", "timeout"])]
        self.assertIn("repositories finished: 4 — no-candidates 2, static-failed 1, timeout 1", fold(*events).improve_lines())

    def test_why_candidates_are_not_drivable_and_long_reasons(self) -> None:
        long = "the route is behind a guard this adapter cannot satisfy, so the sink is never reached by a request"
        dash = fold(started(),
                    ev("stage_finished", repository="a/1", stage="static", ok=True, seconds=1, candidates=9, drivable=2,
                       undrivable={"no entry point reaches the sink": 4, "below the severity floor": 3}),
                    ev("stage_finished", repository="a/2", stage="static", ok=True, seconds=1, candidates=1, drivable=0,
                       undrivable={"no entry point reaches the sink": 1}),
                    ev("stage_finished", repository="a/1", stage="verify", ok=True, seconds=1, skipped=2, reasons={long: 2}))
        lines = dash.improve_lines()
        self.assertIn("candidates not drivable: 8 — no entry point reaches the sink 5, below the severity floor 3", lines)
        self.assertIn("unproven findings: 2 — the route is behind a guard this adapter cannot satisfy… 2", lines)

    def test_a_failure_says_what_the_controller_said(self) -> None:
        dash = fold(started(), ev("stage_finished", repository="a/1", stage="static", ok=False, seconds=600, error="timeout",
                                  detail="codeql database create did not finish"))
        self.assertTrue(dash.activity_lines()[-1].endswith(
            "static failed: a/1: timeout: codeql database create did not finish (10m00s)"))
        self.assertEqual(funnel(dash)["statically analyzed"], ["0", "1 failed"])

    def test_build_outcomes_as_counts(self) -> None:
        dash = fold(started(), ev("stage_finished", repository="a/1", stage="verify", seconds=1, build={"ok": 3, "failed": 2}))
        self.assertIn("builds: ok 3 · failed 2", dash.improve_lines())

    def test_nothing_to_improve_yet_is_the_bottleneck_alone(self) -> None:
        self.assertEqual(fold(started()).improve_lines(),
                         ["bottleneck: discovery (nothing queued, nothing running: waiting for GitHub search)"])

    def test_bottleneck(self) -> None:
        def lanes(running: Dict[str, int], queued: Dict[str, int]) -> Dict[str, Any]:
            return resources(running=dict({"static": 0, "verify": 0, "review": 0}, **running),
                             queued=dict({"static": 0, "verify": 0, "review": 0}, **queued))

        cases = {
            "discovery": [lanes({}, {})],
            "static": [lanes({"static": 2, "verify": 1}, {"static": 5})],
            "verification": [lanes({"static": 2, "verify": 4}, {"static": 5, "verify": 3})],   # the later stage holds the rest back
            "review": [lanes({"static": 1, "verify": 1, "review": 1}, {"review": 2})],
            "idle": [lanes({"static": 1, "verify": 3}, {})],
            "draining": [lanes({"verify": 4}, {"verify": 3}), ev("run_stopping", reason="asked")],
        }
        for word, events in cases.items():
            with self.subTest(bottleneck=word):
                dash = fold(started(), *events)
                self.assertEqual(dash.bottleneck(), word)
                self.assertTrue(dash.improve_lines()[0].startswith("bottleneck: %s (" % word), dash.improve_lines()[0])
        self.assertEqual(sorted(cases), sorted(tui.BOTTLENECKS))

    def test_bottleneck_details(self) -> None:
        busy = fold(started(), resources(running={"static": 1, "verify": 4, "review": 0}, queued={"static": 0, "verify": 7, "review": 0}))
        self.assertEqual(busy.bottleneck_text(), "verification (verify 4/4 busy, 7 queued: more verify slots (+) help)")
        # Queued work with free slots is not a bottleneck: the controller is about to start it.
        room = fold(started(), resources(running={"static": 1, "verify": 2, "review": 0}, queued={"static": 4, "verify": 3, "review": 0}))
        self.assertEqual(room.bottleneck(), "idle")
        # The latest sample decides.
        busy.apply(resources())
        self.assertEqual(busy.bottleneck(), "discovery")
        self.assertEqual(fold(started(), resources(), ev("run_finished", status="finished")).bottleneck_text(),
                         "idle (the pass has ended)")

    def test_before_the_first_sample_the_stage_events_say_what_runs(self) -> None:
        dash = fold(started(), ev("stage_started", repository="a/b", stage="static"))
        self.assertEqual(dash.bottleneck(), "idle")
        dash.apply(ev("stage_finished", repository="a/b", stage="static", ok=True, seconds=1))
        self.assertEqual(dash.bottleneck(), "discovery")

    def test_rates_are_hidden_during_the_warm_up(self) -> None:
        events = [started()]
        events += [ev("stage_finished", index + 1, repository="a/%d" % index, stage="static", ok=True, seconds=1) for index in range(6)]
        events += [finding("a/0", "1", "x", "verified", ts=10), finding("a/0", "2", "x", "verified", ts=11),
                   finding("a/1", "1", "x", "verified", ts=12)]
        dash = fold(*events)
        self.assertIsNone(dash.rates(now=T0 + 299))
        self.assertEqual(dash.rate_text(now=T0 + 299), "")
        self.assertFalse([line for line in dash.improve_lines(now=T0 + 299) if line.startswith("rates")])
        self.assertEqual(dash.rates(now=T0 + 1800), (12.0, 6.0))
        self.assertIn("rates: 12.0 repositories/h · 6.00 verified findings/h", dash.improve_lines(now=T0 + 1800))

    def test_machine_line(self) -> None:
        self.assertEqual(fold(started()).machine_line(), "")
        dash = fold(started(), resources(cpu=0.414, mem_used_gb=6.23, mem_total_gb=15.6, disk_free_gb=151.2,
                                         running={"static": 2, "verify": 4, "review": 1},
                                         queued={"static": 0, "verify": 7, "review": 2}))
        self.assertEqual(dash.machine_line(), "machine: cpu 41% · mem 6.2/15.6 GB · disk 151 GB free · static 2/2 running, 0 queued · "
                                              "verify 4/4 running, 7 queued · review 1 running, 2 queued · "
                                              "GitHub left: core 4000, search 25, graphql 4900")
        self.assertEqual(fold(started(), ev("resources", cpu=1)).machine_line(), "machine: cpu 100%")
        intake = fold(started(), ev("resources", slots={"static": 2, "verify": 4}, running={"static": 0, "verify": 0, "review": 0, "clone": 2},
                                    queued={"static": 0, "verify": 0, "review": 0, "clone": 5, "fresh": 14}))
        self.assertEqual(intake.machine_line(), "machine: static 0/2 running, 0 queued · verify 0/4 running, 0 queued · "
                                                "review 0 running, 0 queued · clone 2 running, 5 queued · fresh 14 queued")
        self.assertEqual(intake.bottleneck_text(), "discovery (nothing to analyze yet: 21 repositories on the way in)")
        self.assertEqual(dash.slots(), {"static": 2, "verify": 4})
        self.assertEqual(fold(started(slots={"static": 1, "verify": 3})).slots(), {"static": 1, "verify": 3})


class ActiveTests(Case):
    def test_jobs_appear_show_progress_and_disappear(self) -> None:
        dash = fold(started())
        self.assertEqual(dash.active_rows(now=T0 + 500), [])
        dash.apply(ev("stage_started", 100, repository="a/one", stage="static"))
        dash.apply(ev("stage_started", 160, repository="b/two", stage="verify", lane="verify"))
        self.assertEqual(dash.active_rows(now=T0 + 225), [["a/one", "static", "-", "2m05s"], ["b/two", "verify", "-", "1m05s"]])
        dash.apply(ev("progress", 170, repository="b/two", event="runtime_started"))
        dash.apply(ev("progress", 180, repository="b/two", event="candidate_started", fingerprint="f1"))
        dash.apply(ev("progress", 181, repository="not/started", event="ignored"))
        self.assertEqual(dash.active_rows(now=T0 + 225)[1], ["b/two", "verify", "candidate_started", "1m05s"])
        dash.apply(ev("progress", 190, repository="b/two", event="positive_evidence", fingerprint="f1", evidence="sink_reached"))
        self.assertEqual(dash.active_rows(now=T0 + 225)[1][2], "positive_evidence: sink_reached")
        # The end of another stage of the repository changes nothing; the end of this one removes the job.
        dash.apply(ev("stage_finished", 230, repository="a/one", stage="clone", ok=True, seconds=1))
        self.assertEqual(len(dash.active_rows(now=T0 + 240)), 2)
        dash.apply(ev("stage_finished", 240, repository="a/one", stage="static", ok=True, seconds=140))
        self.assertEqual([row[0] for row in dash.active_rows(now=T0 + 240)], ["b/two"])
        dash.apply(ev("repo_finished", 250, repository="b/two", outcome="timeout", seconds=90, verified=0, synced=False))
        self.assertEqual(dash.active_rows(now=T0 + 260), [])

    def test_a_repository_moves_from_stage_to_stage(self) -> None:
        dash = fold(started(), ev("stage_started", 10, repository="a/one", stage="clone"),
                    ev("stage_finished", 12, repository="a/one", stage="clone", ok=True, seconds=2),
                    ev("stage_started", 12, repository="a/one", stage="static"),
                    ev("progress", 13, repository="a/one", event="codeql_database_create"))
        self.assertEqual(dash.active_rows(now=T0 + 42), [["a/one", "static", "codeql_database_create", "30s"]])

    def test_nothing_runs_once_the_pass_has_ended(self) -> None:
        dash = fold(started(), ev("stage_started", repository="a/one", stage="verify"), ev("run_finished", status="stopped"))
        self.assertEqual(dash.active_rows(), [])


class ActivityTests(Case):
    def test_notable_events_get_a_line_and_skips_only_count(self) -> None:
        dash = fold(*pipeline())
        log = dash.activity_lines()
        text = "\n".join(log)
        for expected in (
            "pass run-1 started (rustspector 1.2.3, build abc1234, pid 77)",
            "preflight ok (1 check)",
            "discovery 2026-12-14T00:00:00Z → 2026-12-15T00:00:00Z: 5 kept of 950",
            "queued a/one (axum; sinks path, sql; score 80; 10 stars)",
            "queued 2 repositories, latest a/five (actix-web; sinks sql; score 40; 3 stars)",
            "clone failed: a/three: timeout (2m00s)",
            "static a/one: 5 candidates, 3 drivable (1m30s)",
            "verified sql-injection (high) a/one GET /users/:id, fix proven",
            "verify a/one: 1 verified, 1 not-reproduced, 1 skipped, 1 fix proven (5m00s)",
            "review a/one: publish_fixed 1 (30s)",
            "decision publish_fixed: sql-injection (high) a/one GET /users/:id",
            "synced a/one: 1 issue, execution r42 (2s)",
            "a/one finished: synced (1 verified, synced) in 7m10s",
        ):
            self.assertIn(expected, text)
        for silent in ("x/fork1", "x/cli", "a/two", "no-contact-channel", "clone-failed", "pool-full", "deferred",
                       "payload-not-reflected"):
            self.assertNotIn(silent, text)
        self.assertEqual(len([line for line in log if "queued" in line]), 2)   # a burst is one line
        self.assertEqual(len(log), dash.activity_total)

    def test_every_line_starts_with_the_time_of_its_event(self) -> None:
        for line in fold(*pipeline()).activity_lines():
            self.assertRegex(line, r"^\d\d:\d\d:\d\d \S")

    def test_log_events_show_their_level(self) -> None:
        dash = fold(started(), ev("log", level="info", message="token 2 of 3 in use"),
                    ev("log", level="warning", message="GitHub search budget is low"),
                    ev("log", level="error", message="docker daemon went away"), ev("log", message="no level"))
        entries = dash.activity_entries()[1:]
        self.assertEqual([(text.split(" ", 1)[1], style) for text, style in entries], [
            ("info: token 2 of 3 in use", ""), ("warning: GitHub search budget is low", "warn"),
            ("error: docker daemon went away", "bad"), ("info: no level", "")])

    def test_the_end_of_a_repository_that_never_ran_a_stage_only_counts(self) -> None:
        dash = fold(started(), ev("repo_finished", repository="x/unlicensed", outcome="unlicensed", seconds=0, verified=0, synced=False))
        self.assertEqual(dash.finished, {"unlicensed": 1})
        self.assertFalse([line for line in dash.activity_lines() if "x/unlicensed" in line])

    def test_notes_and_the_activity_limit(self) -> None:
        dash = fold(started())
        dash.note("controller: first line\ncontroller: second line\n\n")
        self.assertEqual([line.split(" ", 1)[1] for line in dash.activity_lines()[1:]],
                         ["controller: first line", "controller: second line"])
        for index in range(tui.MAX_ACTIVITY + 50):
            dash.note("line %d" % index)
        self.assertEqual(len(dash.activity_lines()), tui.MAX_ACTIVITY)
        self.assertTrue(dash.activity_lines()[-1].endswith("line %d" % (tui.MAX_ACTIVITY + 49)))

    def test_a_queue_burst_is_broken_by_any_other_line(self) -> None:
        dash = fold(started(), ev("repo_queued", repository="a/1"), ev("repo_queued", repository="a/2"),
                    ev("log", level="info", message="between"), ev("repo_queued", repository="a/3"))
        self.assertEqual([line.split(" ", 1)[1] for line in dash.activity_lines()[1:]],
                         ["queued 2 repositories, latest a/2", "info: between", "queued a/3"])

    def test_recent_findings_are_bounded_and_newest_first(self) -> None:
        events = [started()]
        events += [finding("a/%d" % index, "f", "sql-injection", "verified", severity="high") for index in range(tui.MAX_FINDINGS + 10)]
        events += [finding("b/%d" % index, "f", "xss", "skipped", reason="no-route") for index in range(tui.MAX_FINDINGS + 10)]
        dash = fold(*events)
        rows = dash.finding_rows()
        self.assertEqual(len(rows), tui.MAX_FINDINGS)
        self.assertEqual(rows[0][2], "a/%d" % (tui.MAX_FINDINGS + 9))
        self.assertEqual(len(dash.unproven_rows()), tui.MAX_FINDINGS)
        self.assertEqual(dash.unproven_rows()[0], ["xss", "-", "b/%d" % (tui.MAX_FINDINGS + 9), "skipped", "no-route"])
        self.assertEqual(dash.finding_totals()["verified"], tui.MAX_FINDINGS + 10)   # the counters are not

    def test_text_from_a_repository_never_reaches_the_terminal_as_control_characters(self) -> None:
        dash = fold(started(), finding("a/b", "1", "xss", "verified", entry="GET /\x1b[2J\x07\r\nboo\u202e"),
                    ev("log", level="error", message="line one\nline two\x1b]0;title\x07"))
        dash.note("tab\tseparated\x00")
        text = "\n".join(dash.activity_lines() + [cell for row in dash.finding_rows() for cell in row])
        self.assertFalse([char for char in text if ord(char) < 32 and char != "\n"], repr(text))
        self.assertNotIn("\u202e", text)
        frame = tui.render_frame(dash, 100, 30)
        self.assertFalse([char for char in frame if ord(char) < 32 and char != "\n"])


class RobustnessTests(Case):
    def test_unknown_events_are_ignored(self) -> None:
        events = pipeline()
        before = fold(*events)
        after = fold(*events)
        for event in (ev("telemetry", anything={"nested": [1, 2]}), ev("stage_restarted", repository="a/one", stage="verify"),
                      ev("__init__"), ev("_reset"), ev("apply"), ev("note", line="x"), ev("a type with spaces")):
            after.apply(event)
        self.assertEqual(after.funnel_rows(), before.funnel_rows())
        self.assertEqual(after.class_rows(), before.class_rows())
        self.assertEqual(after.activity_lines(), before.activity_lines())
        self.assertEqual(after.malformed, 0)
        self.assertEqual(after.events, before.events + 7)

    def test_what_is_not_an_event_is_ignored(self) -> None:
        dash = fold(started())
        for junk in (None, 3, "run_started", [], {"no": "type"}, {"type": None}, {"type": 7, "ts": 1}):
            dash.apply(junk)  # type: ignore[arg-type]
        self.assertEqual(dash.events, 1)

    def test_missing_and_misshapen_fields_are_blank_not_fatal(self) -> None:
        dash = fold({"type": "run_started"}, {"type": "preflight"}, {"type": "discovery_window"}, {"type": "repo_skipped"},
                    {"type": "repo_queued"}, {"type": "repo_deferred"}, {"type": "stage_started"}, {"type": "progress"},
                    {"type": "stage_finished"}, {"type": "finding"}, {"type": "repo_finished"}, {"type": "resources"},
                    {"type": "log"}, {"type": "run_stopping"}, {"type": "run_finished"})
        self.assertEqual(dash.malformed, 0)
        self.assertEqual(dash.state, "finished")
        odd = fold(
            ev("run_started", options="not an object", version=["1"], pid={"a": 1}),
            ev("preflight", ok="yes", checks="none"),
            ev("repo_queued", repository=None, frameworks="axum", families={"sql": 1}, score="high", stars=None),
            ev("stage_finished", repository=7, stage="static", ok="true", seconds="long", candidates="many", drivable=None,
               by_class=["sql"], complete="?"),
            ev("stage_finished", repository="a/b", stage="verify", seconds=float("nan"), verified=-4, not_reproduced=1e400,
               skipped=True, reasons=["x"], build=["ok"]),
            ev("stage_finished", repository="a/b", stage="review", decisions=3),
            ev("stage_finished", repository="a/b", stage="sync", success="no", issues="two"),
            ev("finding", repository=["a"], fingerprint=None, severity=3, outcome=None, **{"class": None}),
            ev("resources", cpu="high", mem_used_gb=None, slots=4, running=[1], queued="none", github=7),
            ev("log", level=3, message={"a": 1}),
            {"type": "finding", "ts": "yesterday", "repository": "a/b"}, {"type": "log", "ts": True, "message": "m"},
            {"type": "run_finished", "ts": float("inf"), "status": 9, "summary": [1]},
        )
        self.assertEqual(odd.malformed, 0)
        for panel in (odd.header_lines(), odd.funnel_rows(), odd.funnel_compact(), odd.class_rows(), odd.stage_rows(),
                      odd.improve_lines(), [odd.machine_line()], odd.active_rows(), odd.finding_rows(), odd.unproven_rows(),
                      odd.activity_lines()):
            self.assertIsInstance(panel, list)
        self.assertIsInstance(tui.render_text(odd), str)
        self.assertIsInstance(tui.render_frame(odd, 120, 40), str)

    def test_events_before_any_run_started_still_show(self) -> None:
        dash = fold(ev("repo_queued", 10, repository="a/b"), ev("stage_started", 20, repository="a/b", stage="clone"))
        self.assertEqual(dash.state, "running")
        self.assertEqual(dash.queued, 1)
        self.assertEqual(dash.elapsed(now=T0 + 70), 60.0)
        self.assertIn("run unknown", dash.header_lines()[0])


class StateDirTests(Case):
    def setUp(self) -> None:
        super().setUp()
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name) / "state"

    def write_events(self, events: List[Dict[str, Any]], mode: str = "w") -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        with open(self.root / statedir.EVENTS_NAME, mode, encoding="utf-8") as handle:
            for event in events:
                handle.write(json.dumps(event) + "\n")

    def hold_lock(self) -> statedir.StateDir:
        holder = statedir.StateDir(self.root)
        holder.acquire()
        self.addCleanup(holder.release)
        return holder


class SnapshotTests(StateDirTests):
    def test_no_state_directory_or_no_events_is_waiting_for_a_pass(self) -> None:
        text = tui.snapshot(self.root)
        self.assertIn("waiting for a pass", text)
        self.assertIn("no events in %s yet" % (self.root / "events.jsonl"), text)
        self.assertIn("no pass is running", text)
        self.assertFalse(self.root.exists())   # looking creates nothing

    def test_snapshot_shows_every_panel_of_the_latest_pass(self) -> None:
        earlier = [ev("run_started", -9000, run="run-0", version="0.9.0", options={"since": "30d"}),
                   ev("repo_skipped", -8000, run="run-0", repository="old/skipped", stage="discovery", reason="stale-reason"),
                   finding("old/repo", "1", "old-class", "verified", ts=-7000),
                   ev("run_finished", -6000, run="run-0", status="finished", summary={})]
        self.write_events(earlier + pipeline() + [resources(), ev("run_finished", 4000, status="finished", summary={"verified": 1})])
        with open(self.root / statedir.EVENTS_NAME, "a", encoding="utf-8") as handle:
            handle.write("not json\n[1, 2]\n\n{\"type\": \"log\", \"message\": \"half a li")   # noise and a torn last line
        text = tui.snapshot(self.root)
        for expected in (
            "rustspector online 1.2.3 · finished · elapsed 1h06m of 2h00m · run run-1 · build abc1234",
            "since 24h · language Rust",
            "no pass is running",
            "Funnel\n  discovered                      9  GitHub lists 950 in 1 window",
            "    skipped at discovery          3  fork 2, archived 1",
            "  cloned                          4  1 failed\n    skipped at clone              1  clone-failed 1",
            "  queued                          3  sinks: sql 2, http 1, path 1\n    deferred                      1  pool-full 1",
            "  synced issues                   1",
            "Classes\n  class           cand  ver  norep  skip  fix  pub\n  sql-injection      3    1      1     0    1    1",
            "Verified findings by severity\n  critical 0 · high 1 · medium 0 · low 0",
            "Stages\n  stage   runs   mean    max  failed\n  clone      5    28s  2m00s       1",
            "Where to improve\n  bottleneck: idle (the pass has ended)",
            "  unproven findings: 2 — needs-authentication 1, payload-not-reflected 1",
            "  candidates not drivable: 2 — no route reaches the sink 2",
            "  builds: ok 1",
            "  repositories skipped: 6 — fork 2, archived 1, clone-failed 1, no-contact-channel 1, no-web-framework 1",
            "  repositories finished: 1 — synced 1",
            "  machine: cpu 50% · mem 4.0/16.0 GB · disk 100 GB free",
            "Active jobs (0)\n  (none)",
            "Verified findings (latest 1)\n  class          severity  repository  entry           fix     decision\n"
            "  sql-injection  high      a/one       GET /users/:id  proven  publish_fixed",
            "Activity (last 14 of 14)\n",
            "pass finished: verified 1",
        ):
            self.assertIn(expected, text)
        for leaked in ("0.9.0", "old/repo", "old-class", "stale-reason", "half a li"):
            self.assertNotIn(leaked, text)
        self.assertTrue(text.endswith("\n"))

    def test_a_pass_without_its_end_and_without_a_controller_has_failed(self) -> None:
        self.write_events(pipeline() + [ev("stage_started", 900, repository="a/two", stage="static")])
        text = tui.snapshot(self.root)
        self.assertIn("failed (the controller is gone: no run_finished)", text)
        self.assertIn("no pass is running", text)
        self.assertIn("Active jobs (0)", text)

    def test_a_pass_whose_controller_holds_the_lock_is_running(self) -> None:
        self.write_events(pipeline() + [ev("stage_started", 900, repository="a/two", stage="static")])
        self.hold_lock()
        text = tui.snapshot(self.root)
        self.assertIn(" · running · ", text)
        self.assertNotIn("no pass is running", text)
        self.assertIn("Active jobs (1)", text)
        tui.request_stop(self.root)
        self.assertIn(" · stopping · ", tui.snapshot(self.root))


class ControlTests(StateDirTests):
    def control(self) -> Dict[str, Any]:
        return json.loads((self.root / statedir.CONTROL_NAME).read_text(encoding="utf-8"))

    def test_write_control_counts_requests_and_keeps_the_static_slots(self) -> None:
        self.assertEqual(tui.read_control(self.root), {})
        self.assertEqual(tui.write_control(self.root, 5), {"verify": 5, "static": None, "request": 1})
        self.assertEqual(self.control(), {"verify": 5, "static": None, "request": 1})
        self.assertEqual(tui.write_control(self.root, 6, 3), {"verify": 6, "static": 3, "request": 2})
        self.assertEqual(tui.write_control(self.root, 7), {"verify": 7, "static": 3, "request": 3})   # static unchanged
        self.assertEqual(tui.write_control(self.root, 7, tui.KEEP), {"verify": 7, "static": 3, "request": 4})
        self.assertEqual(tui.write_control(self.root, None, None), {"verify": None, "static": None, "request": 5})
        self.assertEqual(self.control(), {"verify": None, "static": None, "request": 5})
        self.assertEqual(statedir.StateDir(self.root).control(), self.control())   # what the controller reads

    def test_write_control_bounds_the_slots_and_survives_a_broken_file(self) -> None:
        self.assertEqual(tui.write_control(self.root, 0)["verify"], 1)
        self.assertEqual(tui.write_control(self.root, 10_000)["verify"], tui.MAX_SLOTS)
        (self.root / statedir.CONTROL_NAME).write_text("{ not json", encoding="utf-8")
        self.assertEqual(tui.write_control(self.root, 2), {"verify": 2, "static": None, "request": 1})
        (self.root / statedir.CONTROL_NAME).write_text('{"request": "7", "static": true}', encoding="utf-8")
        self.assertEqual(tui.write_control(self.root, 2), {"verify": 2, "static": None, "request": 1})
        self.assertEqual([path.name for path in self.root.iterdir()], [statedir.CONTROL_NAME])   # no temporary file left

    def test_request_stop_is_the_controllers_own_flag(self) -> None:
        self.assertFalse(tui.stop_requested(self.root))
        flag = tui.request_stop(self.root)
        self.assertEqual(flag, self.root / statedir.STOP_NAME)
        self.assertTrue(flag.exists())
        self.assertTrue(tui.stop_requested(self.root))
        self.assertTrue(statedir.StateDir(self.root).stop_requested())
        tui.request_stop(self.root)   # asking twice is fine
        self.assertTrue(tui.stop_requested(self.root))


class FrameTests(Case):
    def busy(self) -> tui.DashboardState:
        events = pipeline()
        events += [finding("b/%d" % index, "f", "ssrf", "verified", severity="medium", entry="POST /fetch") for index in range(8)]
        events += [ev("stage_started", repository="live/%d" % index, stage="verify") for index in range(6)]
        events += [resources(running={"static": 1, "verify": 4, "review": 0}, queued={"static": 0, "verify": 9, "review": 0})]
        return fold(*events)

    def frame(self, dash: tui.DashboardState, width: int, height: int, **toggles: Any) -> str:
        view = tui.View(watch=True)
        view.now = T0 + 4000
        view.running = True
        for name, value in toggles.items():
            setattr(view, name, value)
        text = tui.render_frame(dash, width, height, view)
        lines = text.split("\n")
        self.assertEqual(len(lines), height)
        self.assertLessEqual(max(len(line) for line in lines), width)   # clipped, never wrapped
        return text

    def test_an_80x24_terminal_shows_every_panel(self) -> None:
        text = self.frame(self.busy(), 80, 24)
        lines = text.split("\n")
        self.assertTrue(lines[0].startswith("rustspector online 1.2.3 · running · elapsed 1h06m of 2h00m (53m20s left)"))
        self.assertTrue(lines[1].startswith("since 24h · language Rust"))
        self.assertTrue(lines[2].startswith("Funnel ─"))
        self.assertIn("Classes", lines[2])
        self.assertTrue(lines[3].startswith("discovered 9 · skipped 6"))
        self.assertIn("ssrf", lines[3])   # the class table sits beside the funnel
        for expected in ("bottleneck: verification (verify 4/4 busy, 9 queued", "machine: cpu 50%", "Active jobs (6)",
                         "live/0  verify", "Findings (9 verified)", "Activity ─"):
            self.assertIn(expected, text)
        self.assertTrue(lines[-1].startswith("h help · q close · s stop · +/- verify slots · a auto · f findings"))

    def test_a_200x60_terminal_shows_the_whole_funnel_and_every_job(self) -> None:
        text = self.frame(self.busy(), 200, 60)
        for expected in ("  skipped at discovery         3  fork 2, archived 1", "  deferred                     1  pool-full 1",
                         "findings verified              9  critical 0 · high 1 · medium 8 · low 0", "synced issues",
                         "class", "norep", "Where to improve ─", "unproven findings: 2 — ", "builds: ok 1",
                         "repositories skipped: 6 — ", "stages: clone 5× mean 28s max 2m00s, 1 failed", "rates: ",
                         "GitHub left: core 4000, search 25, graphql 4900", "live/5  verify", "decision publish_fixed"):
            self.assertIn(expected, text)

    def test_too_small_a_terminal_says_so(self) -> None:
        for (width, height), first in {(59, 24): "terminal too small (59x24, needs 60x16)",
                                       (80, 15): "terminal too small (80x15, needs 60x16)",
                                       (20, 5): "terminal too small …", (1, 1): "t"}.items():
            with self.subTest(size=(width, height)):
                lines = tui.render_frame(self.busy(), width, height).split("\n")
                self.assertEqual(lines[0], first)
                self.assertEqual([line for line in lines[1:] if line], [])
        self.assertEqual(tui.render_frame(self.busy(), 0, 0), "")
        self.assertEqual(tui.render_frame(self.busy(), 80, 0), "")
        self.assertIn("Funnel", tui.render_frame(self.busy(), tui.MIN_WIDTH, tui.MIN_HEIGHT))

    def test_no_size_and_no_toggle_raises(self) -> None:
        for dash in (self.busy(), tui.DashboardState(), fold(started())):
            for width in (0, 1, 30, 59, 60, 61, 79, 80, 100, 137, 250):
                for height in (0, 1, 15, 16, 17, 19, 20, 24, 29, 30, 31, 50, 100):
                    for toggles in ({}, {"help": True}, {"findings_full": True}, {"help": True, "findings_full": True}):
                        view = tui.View(watch=bool(width % 2))
                        view.scroll = view.findings_scroll = view.help_scroll = 10_000
                        view.message = "a message"
                        view.requested = "requested: 5 verify slots"
                        for name, value in toggles.items():
                            setattr(view, name, value)
                        lines = tui.render_frame(dash, width, height, view).split("\n")
                        self.assertLessEqual(max(len(line) for line in lines), width)

    def test_waiting_for_a_pass_names_the_events_file(self) -> None:
        text = self.frame(tui.DashboardState(), 100, 30, source="/var/lib/rs/events.jsonl", running=False)
        self.assertIn("waiting for a pass: no events in /var/lib/rs/events.jsonl yet", text)
        self.assertTrue(text.split("\n")[-1].startswith("no pass is running   h help"))

    def test_help_overlay_explains_keys_and_panels(self) -> None:
        text = self.frame(self.busy(), 120, 45, help=True)
        for expected in ("Help · h closes", "Keys", "Panels", "+ / -     one verify slot more / less", "Funnel    repositories",
                         "Classes   per vulnerability class", "Activity  one line per notable event"):
            self.assertIn(expected, text)
        small = self.frame(self.busy(), 80, 24, help=True)
        self.assertIn("Help · arrows scroll · h closes", small)

    def test_findings_alone_fill_the_lower_area(self) -> None:
        dash = self.busy()
        split = self.frame(dash, 120, 40)
        full = self.frame(dash, 120, 40, findings_full=True)
        self.assertIn("Activity ─", split)
        self.assertNotIn("Activity ─", full)
        self.assertIn("class          severity  repository  entry           fix     decision", full)

        def listed(frame: str) -> int:
            return len([line for line in frame.split("\n") if line.startswith("ssrf ") and "POST /fetch" in line])

        self.assertEqual(listed(full), 8)
        self.assertLess(listed(split), 8)
        below = self.frame(dash, 120, 40, findings_full=True, findings_scroll=10_000)   # scrolled to its end
        self.assertIn("Not proven (latest 2)", below)
        self.assertIn("path-traversal  medium    a/one       skipped         needs-authentication", below)

    def test_the_activity_scrolls_back_and_the_view_is_clamped(self) -> None:
        dash = fold(started())
        for index in range(100):
            dash.note("line %03d" % index)
        view = tui.View()
        newest = tui.render_frame(dash, 80, 24, view)
        self.assertIn("line 099", newest)
        view.scroll = 20
        back = tui.render_frame(dash, 80, 24, view)
        self.assertIn("line 079", back)
        self.assertNotIn("line 080", back)
        self.assertIn("20 lines back", back)
        view.scroll = 10_000
        oldest = tui.render_frame(dash, 80, 24, view)
        self.assertIn("pass run-1 started", oldest)
        self.assertLess(view.scroll, 101)

    def test_a_cut_line_ends_in_an_ellipsis(self) -> None:
        dash = fold(started(), ev("log", level="info", message="x" * 300))
        line = [line for line in tui.render_frame(dash, 80, 24).split("\n") if "info: xxx" in line][0]
        self.assertEqual(len(line), 80)
        self.assertTrue(line.endswith("x…"))

    def test_wide_characters_never_overflow_a_line(self) -> None:
        canvas = tui.TextCanvas(10, 1)
        canvas.put(0, 0, "漢字漢字漢字漢字")
        self.assertEqual(canvas.text(), "漢字漢字漢")
        canvas = tui.TextCanvas(9, 1)
        canvas.put(0, 4, "漢字漢字")
        self.assertEqual(canvas.text(), "    漢字")


class FakeChild:
    def __init__(self) -> None:
        self.code: Any = None
        self.pending: List[str] = []

    def poll(self) -> Any:
        return self.code

    def drain(self) -> List[str]:
        lines, self.pending = self.pending, []
        return lines


class DashboardTests(StateDirTests):
    def setUp(self) -> None:
        super().setUp()
        self.time = 1000.0

    def board(self, watch: bool = True, **options: Any) -> tui.Dashboard:
        return tui.Dashboard(self.root, watch=watch, clock=lambda: self.time, **options)

    def live_pass(self) -> tui.Dashboard:
        """A watched pass whose controller holds the lock, with four verify slots."""
        self.write_events(pipeline() + [resources()])
        self.hold_lock()
        board = self.board()
        board.poll()
        return board

    def control(self) -> Dict[str, Any]:
        return json.loads((self.root / statedir.CONTROL_NAME).read_text(encoding="utf-8"))

    def test_poll_follows_the_events_file(self) -> None:
        board = self.board()
        board.poll()
        self.assertEqual(board.dash.events, 0)
        self.assertIs(board.view.running, False)
        self.assertIn("waiting for a pass: no events in", tui.render_frame(board.dash, 100, 30, board.view))
        self.write_events(pipeline())
        board.poll()
        self.assertEqual(board.dash.queued, 3)
        self.write_events([ev("repo_queued", repository="a/six")], mode="a")
        board.poll()
        self.assertEqual(board.dash.queued, 4)

    def test_a_watched_pass_without_a_controller_has_failed(self) -> None:
        self.write_events(pipeline())
        board = self.board()
        board.poll()
        self.assertEqual(board.dash.state, "failed")
        self.assertTrue(tui.render_frame(board.dash, 100, 30, board.view).split("\n")[-1].startswith("no pass is running"))

    def test_a_watched_pass_with_a_controller_is_running_until_it_ends(self) -> None:
        self.write_events(pipeline())
        holder = self.hold_lock()
        board = self.board()
        board.poll()
        self.assertEqual(board.dash.state, "running")
        self.assertIs(board.view.running, True)
        self.assertNotIn("no pass is running", tui.render_frame(board.dash, 100, 30, board.view))
        self.write_events([ev("run_finished", status="finished", summary={})], mode="a")
        holder.release()
        self.time += tui.PROBE_S
        board.poll()
        self.assertEqual(board.dash.state, "finished")
        self.assertIs(board.view.running, False)

    def test_q_closes_a_watching_view_and_stops_nothing(self) -> None:
        board = self.live_pass()
        self.assertTrue(board.key(ord("q")))
        self.assertTrue(board.key(tui.KEY_INTERRUPT))
        self.assertFalse(tui.stop_requested(self.root))

    def test_s_twice_stops_the_watched_pass(self) -> None:
        board = self.live_pass()
        self.assertFalse(board.key(ord("s")))
        self.assertFalse(tui.stop_requested(self.root))
        self.assertEqual(board.view.message, "press s again within 3 s to stop the running pass")
        self.assertIn("press s again within 3 s", tui.render_frame(board.dash, 100, 30, board.view).split("\n")[-1])
        self.time += 1.0
        self.assertFalse(board.key(ord("s")))
        self.assertTrue(tui.stop_requested(self.root))
        self.assertEqual(board.dash.state, "stopping")
        self.assertIn("stop requested", board.view.message)
        self.assertFalse(board.key(ord("s")))
        self.assertEqual(board.view.message, "the pass is already stopping")

    def test_s_too_late_asks_again_and_the_prompt_expires(self) -> None:
        board = self.live_pass()
        board.key(ord("s"))
        self.time += tui.STOP_CONFIRM_S + 0.5
        board.poll()
        self.assertEqual(board.view.message, "")
        board.key(ord("s"))
        self.assertFalse(tui.stop_requested(self.root))
        self.assertIn("press s again", board.view.message)

    def test_keys_that_need_a_pass_say_when_there_is_none(self) -> None:
        self.write_events(pipeline() + [resources(), ev("run_finished", status="finished", summary={})])
        board = self.board()
        board.poll()
        for key in "s+-a":
            board.view.message = ""
            self.assertFalse(board.key(ord(key)))
            self.assertEqual(board.view.message, "no pass is running", key)
        self.assertFalse(tui.stop_requested(self.root))
        self.assertFalse((self.root / statedir.CONTROL_NAME).exists())

    def test_plus_and_minus_move_the_verify_slots_through_control_json(self) -> None:
        board = self.live_pass()
        board.key(ord("+"))
        self.assertEqual(self.control(), {"verify": 5, "static": None, "request": 1})
        self.assertEqual(board.view.requested, "requested: 5 verify slots (request 1), waiting for the pass to apply it")
        self.assertIn("requested: 5 verify slots", tui.render_frame(board.dash, 120, 40, board.view))
        board.key(ord("+"))   # counted from the request that is still pending, not from the last sample
        self.assertEqual(self.control(), {"verify": 6, "static": None, "request": 2})
        board.key(ord("-"))
        board.key(ord("-"))
        board.key(ord("-"))
        self.assertEqual(self.control(), {"verify": 3, "static": None, "request": 5})
        # The controller reports the new count: nothing is pending any more.
        self.write_events([resources(slots={"static": 2, "verify": 3})], mode="a")
        board.poll()
        self.assertEqual(board.view.requested, "")
        for _ in range(5):
            board.key(ord("-"))
        self.assertEqual(self.control(), {"verify": 1, "static": None, "request": 7})   # never below one, and no empty request
        self.assertEqual(board.view.message, "verify slots are already at the fewest (1)")

    def test_a_request_the_pass_does_not_apply_is_said_so(self) -> None:
        board = self.live_pass()
        board.key(ord("+"))
        self.time += tui.PENDING_S + 1
        board.poll()
        self.assertEqual(board.view.requested, "")
        self.assertEqual(board.view.message, "the pass has not applied the request for 5 verify slots")
        board.key(ord("+"))   # nothing pending: counted from what the pass reports
        self.assertEqual(self.control()["verify"], 5)

    def test_the_most_slots_a_pass_takes_when_it_says(self) -> None:
        self.write_events([started(slots={"static": 2, "verify": 4}, max_slots=5), resources()])
        self.hold_lock()
        board = self.board()
        board.poll()
        self.assertEqual(board.dash.slot_ceiling(), 5)
        board.key(ord("+"))
        board.key(ord("+"))
        self.assertEqual(self.control(), {"verify": 5, "static": None, "request": 1})
        self.assertEqual(board.view.message, "verify slots are already at the most the pass takes (5)")
        self.assertEqual(fold(started()).slot_ceiling(), tui.MAX_SLOTS)
        self.assertEqual(fold(started(max_slots={"verify": 8, "static": 3})).slot_ceiling("static"), 3)

    def test_a_hands_both_lanes_back_and_static_is_otherwise_kept(self) -> None:
        board = self.live_pass()
        tui.write_control(self.root, 4, 3)
        board.key(ord("="))
        self.assertEqual(self.control(), {"verify": 5, "static": 3, "request": 2})
        board.key(ord("a"))
        self.assertEqual(self.control(), {"verify": None, "static": None, "request": 3})
        self.assertIn("slots back to the controller", board.view.requested)
        board.key(ord("+"))   # after automatic, counting starts from what the pass reports
        self.assertEqual(self.control(), {"verify": 5, "static": None, "request": 4})

    def test_slots_are_unknown_before_the_pass_reports_them(self) -> None:
        self.write_events([ev("run_started", 0)])
        self.hold_lock()
        board = self.board()
        board.poll()
        board.key(ord("+"))
        self.assertEqual(board.view.message, "the verify slot count is not known yet")
        self.assertFalse((self.root / statedir.CONTROL_NAME).exists())

    def test_f_h_and_the_scroll_keys(self) -> None:
        board = self.live_pass()
        for index in range(60):
            board.dash.note("line %d" % index)
        board.poll()
        self.assertFalse(board.view.findings_full)
        board.key(ord("f"))
        self.assertTrue(board.view.findings_full)
        board.key(ord("f"))
        self.assertFalse(board.view.findings_full)
        board.frame(tui.TextCanvas(100, 30))
        board.key(tui.KEY_UP)
        board.key(tui.KEY_UP)
        self.assertEqual(board.view.scroll, 2)
        board.key(tui.KEY_PPAGE)
        self.assertEqual(board.view.scroll, 2 + board.view.page)
        board.key(tui.KEY_NPAGE)
        board.key(tui.KEY_DOWN)
        self.assertEqual(board.view.scroll, 1)
        board.dash.note("a new line while scrolled back")
        board.poll()
        self.assertEqual(board.view.scroll, 2)   # the lines on screen stay where they are
        board.key(tui.KEY_END)
        self.assertEqual(board.view.scroll, 0)
        board.key(ord("h"))
        self.assertTrue(board.view.help)
        for key in "+-asf":   # behind the help nothing happens to the pass or the view
            self.assertFalse(board.key(ord(key)))
        self.assertFalse((self.root / statedir.CONTROL_NAME).exists())
        self.assertEqual(board.view.message, "")
        self.assertFalse(board.view.findings_full)
        board.frame(tui.TextCanvas(80, 24))
        board.key(tui.KEY_DOWN)
        self.assertEqual(board.view.help_scroll, 1)   # the arrows scroll the help
        self.assertEqual(board.view.scroll, 0)
        self.assertFalse(board.key(ord("q")))   # q with the help open closes the help only
        self.assertFalse(board.view.help)
        board.key(ord("?"))
        self.assertTrue(board.view.help)
        board.key(ord("?"))
        self.assertFalse(board.view.help)
        self.assertTrue(board.key(ord("q")))

    def test_a_started_pass_is_asked_to_stop_first_and_q_closes_once_it_has_ended(self) -> None:
        self.write_events([ev("run_started", -500, run="run-0"), ev("repo_queued", -400, run="run-0", repository="old/one"),
                           ev("run_finished", -300, run="run-0", status="finished", summary={})])
        board = self.board(watch=False, from_start=False)
        child = FakeChild()
        board.attach(child)  # type: ignore[arg-type]
        board.poll()
        self.assertEqual(board.dash.events, 0)   # the earlier pass in the file is not this one
        child.pending = ["controller: unpacking"]
        self.write_events(pipeline() + [resources()], mode="a")
        board.poll()
        self.assertEqual(board.dash.queued, 3)
        self.assertEqual(board.dash.state, "running")
        self.assertTrue([line for line in board.dash.activity_lines() if line.endswith("controller: unpacking")])
        board.key(ord("s"))
        self.assertEqual(board.view.message, "q stops the pass safely")
        self.assertFalse(tui.stop_requested(self.root))
        self.assertFalse(board.key(ord("q")))
        self.assertTrue(tui.stop_requested(self.root))
        self.assertEqual(board.dash.state, "stopping")
        self.assertFalse(board.key(ord("q")))   # still draining: the view stays
        self.assertIn("still draining", board.view.message)
        self.assertIn("q stop, then close", tui.render_frame(board.dash, 160, 30, board.view).split("\n")[-1])
        self.write_events([ev("run_finished", status="stopped", summary={})], mode="a")
        child.code = 0
        board.poll()
        self.assertEqual(board.exit_code, 0)
        self.assertEqual(board.dash.state, "stopped")
        footer = tui.render_frame(board.dash, 100, 30, board.view).split("\n")[-1]
        self.assertTrue(footer.startswith("the pass has ended (exit code 0)   h help · q close · "), footer)
        self.assertTrue(board.key(ord("q")))

    def test_ctrl_c_asks_to_stop_then_leaves_the_view(self) -> None:
        board = self.board(watch=False)
        board.attach(FakeChild())  # type: ignore[arg-type]
        board.poll()
        self.assertFalse(board.key(tui.KEY_INTERRUPT))
        self.assertTrue(tui.stop_requested(self.root))
        self.assertTrue(board.key(tui.KEY_INTERRUPT))

    def test_a_controller_that_dies_shows_as_failed(self) -> None:
        board = self.board(watch=False)
        child = FakeChild()
        board.attach(child)  # type: ignore[arg-type]
        self.write_events(pipeline())
        board.poll()
        child.pending = ["Traceback (most recent call last):"]
        child.code = 2
        board.poll()
        self.assertEqual(board.exit_code, 2)
        self.assertEqual(board.dash.state, "failed")
        log = board.dash.activity_lines()
        self.assertTrue(log[-2].endswith("Traceback (most recent call last):"))
        self.assertTrue(log[-1].endswith("the controller exited with code 2"))
        self.assertTrue(board.key(ord("q")))


class RunDashboardTests(StateDirTests):
    def run_plain(self, *args: Any, **kwargs: Any) -> Any:
        out, err = io.StringIO(), io.StringIO()   # not terminals: curses never starts
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tui.run_dashboard(*args, **kwargs)
        return code, out.getvalue(), err.getvalue()

    def test_watching_without_a_terminal_prints_one_snapshot(self) -> None:
        self.write_events(pipeline())
        with mock.patch.object(tui, "_show", side_effect=AssertionError("curses must not start")):
            code, out, err = self.run_plain(self.root, watch=True)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("Funnel\n  discovered                      9", out)
        self.assertIn("no pass is running", out)
        self.assertIn("Activity (last ", out)
        code, again, _ = self.run_plain(str(self.root))   # nothing to start: the same as watching
        self.assertEqual(code, 0)
        self.assertEqual(again.split("\n")[1:], out.split("\n")[1:])
        code, empty, _ = self.run_plain(self.root / "nowhere", watch=True)
        self.assertEqual(code, 0)
        self.assertIn("waiting for a pass", empty)

    def test_a_child_without_a_terminal_is_relayed_and_its_exit_code_returned(self) -> None:
        self.write_events([ev("run_started", -500, run="run-0"), ev("repo_queued", -400, run="run-0", repository="old/one")])
        events = [started(), ev("repo_queued", repository="new/one"), ev("run_finished", status="failed", summary={})]
        script = ("import sys\n"
                  "print('controller: out', flush=True)\n"
                  "print('controller: err', file=sys.stderr, flush=True)\n"
                  "open(sys.argv[1], 'a').write(sys.argv[2])\n"
                  "sys.exit(3)\n")
        argv = [sys.executable, "-c", script, str(self.root / statedir.EVENTS_NAME),
                "".join(json.dumps(event) + "\n" for event in events)]
        code, out, err = self.run_plain(self.root, argv)
        self.assertEqual(code, 3)
        self.assertEqual(sorted(err.splitlines()), ["controller: err", "controller: out"])
        self.assertIn("rustspector online 1.2.3 · failed", out)
        self.assertIn("  queued                          1", out)   # this pass, not the one already in the file
        self.assertIn("  discovered                      1", out)
        self.assertIn("controller: out", out)
        self.assertIn("the controller exited with code 3", out)
        self.assertFalse(tui.stop_requested(self.root))

    def test_a_command_that_cannot_start(self) -> None:
        code, out, err = self.run_plain(self.root, [str(self.root / "no-such-controller")])
        self.assertEqual(code, 127)
        self.assertIn("could not start", err)


if __name__ == "__main__":
    unittest.main()

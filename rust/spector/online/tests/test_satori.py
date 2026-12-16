"""The Satori synchronization against a fake `satori-v2`: only peer-approved findings, one
private execution per evidence key, resuming instead of duplicating, the TP confirmation,
refused accounts, the staged playbook, and the list of repositories Satori already knows.
Satori is never contacted: every process is a fake, or a script this test writes."""
from __future__ import annotations

import copy
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rsonline import satori  # noqa: E402
from rsonline.satori import (  # noqa: E402
    ReportedRepositories, SatoriClient, SatoriError, SyncResult, SyncState, approved_findings, playbook_commands,
    rated_finding, repository_key, satori_error, sync_key, sync_report, synchronize,
)

REV = "a" * 40
REPO = "owner/app"
ROOT = "/work/checkout"
VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
CVSS_LINE = "**CVSS 4.0:** `%s`" % VECTOR
DIFF = "--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1 +1 @@\n-x\n+y\n"
PATH = os.environ.get("PATH", "/usr/bin:/bin")


def refusal(argv: List[str], status: int, detail: str = "refused") -> "subprocess.CompletedProcess[str]":
    return subprocess.CompletedProcess(argv, 1, json.dumps({"status_code": status, "detail": detail}), "")


class FakeSatori:
    """Just enough of `satori-v2`. `local --sync` reads the staged playbook, runs its command
    and keeps one issue per finding of the report that command printed. `failures` maps a
    command (`local`, `reports`, `issues`, `issue`) to the HTTP statuses its next calls fail
    with (`None`: that call works)."""

    def __init__(self, *, materialize_after: int = 0, ignore_status: bool = False, lose: int = 0,
                 repository_as: Optional[str] = None, failures: Optional[Dict[str, List[Optional[int]]]] = None) -> None:
        self.calls: List[List[str]] = []
        self.envs: List[Dict[str, str]] = []
        self.reports: List[Dict[str, Any]] = []
        self.issues: Dict[str, List[Dict[str, Any]]] = {}
        self.staged: Dict[str, Any] = {}
        self.materialize_after = materialize_after
        self.ignore_status = ignore_status
        self.lose = lose
        self.repository_as = repository_as
        self.failures = failures or {}

    def __call__(self, argv, env, timeout_s):
        self.calls.append(list(argv))
        self.envs.append(dict(env))
        args = list(argv[1:])
        if args and args[0] == "--json":
            args = args[1:]

        def ok(out: str = "") -> "subprocess.CompletedProcess[str]":
            return subprocess.CompletedProcess(argv, 0, out, "")

        queue = self.failures.get(args[0]) or []
        status = queue.pop(0) if queue else None
        if status:
            return refusal(argv, status, "PRO plan or better is required" if status == 402 else "upstream")
        if args[0] == "local":
            stage = Path(args[1])
            playbook = (stage / ".satori.yml").read_text(encoding="utf-8")
            commands = [json.loads(line.split("- ", 1)[1]) for line in playbook.splitlines()
                        if line.startswith("    - ")]
            # the command is a shell script made executable; it is read by the shell here, because
            # the first direct execution of a new file can take a second (StageTest executes it)
            command = shlex.split(commands[-1])
            replay = Path(command[0])
            assert replay.read_text(encoding="utf-8").startswith("#!/bin/sh\n") and os.access(str(replay), os.X_OK)
            replayed = subprocess.run(["/bin/sh", str(replay)] + command[1:], capture_output=True, text=True,
                                      check=True, cwd=str(stage))
            report = json.loads(replayed.stdout)
            tags = [(args[i + 1], args[i + 2]) for i, arg in enumerate(args) if arg == "--tag"]
            self.staged = {"report": report, "args": args, "playbook": playbook, "commands": commands,
                           "stage": str(stage), "files": sorted(os.listdir(str(stage))), "tags": tags}
            report_id = "rep-%d" % (len(self.reports) + 1)
            self.reports.append({"id": report_id, "tags": dict(tags), "polls": 0})
            repository = self.repository_as or args[args.index("--repo") + 1]
            findings = report["findings"][:len(report["findings"]) - self.lose]
            self.issues[report_id] = [
                {"id": "%s-i%d" % (report_id, n), "source": "TOOL", "repository": repository, "status": "OPEN",
                 "exploitability": "EXPLOITABLE", "title": found.get("title")} for n, found in enumerate(findings)]
            return ok("Report ID %s\n" % report_id)
        if args[:2] == ["reports", "search"]:
            key = args[args.index("--tag") + 1].split(":", 1)[1]
            items = [{"id": report["id"]} for report in self.reports if report["tags"].get("sync_key") == key]
            return ok(json.dumps({"total": len(items), "items": items}) if items else "No reports found.")
        if args[0] == "issues":
            report = next(report for report in self.reports if report["id"] == args[1])
            report["polls"] += 1
            items = self.issues[args[1]] if report["polls"] > self.materialize_after else []
            return ok(json.dumps({"total": len(items), "items": items}))
        if args[0] == "issue" and args[2] == "status":
            for items in self.issues.values():
                for issue in items:
                    if issue["id"] == args[1] and not self.ignore_status:
                        issue["status"] = args[3]
            return ok("updated")
        raise AssertionError("unexpected satori-v2 call %r" % (argv,))

    def made(self, command: str) -> int:
        return sum(1 for call in self.calls if command in call[1:3])


def finding(fingerprint: str = "rss1-1", decision: str = "publish_fixed", root: str = ROOT) -> Dict[str, Any]:
    main = root + "/src/main.rs"
    return {
        "class": "path-traversal", "cwe": "CWE-22", "severity": "high", "file": main, "function": "read_file",
        "fingerprint": fingerprint, "title": "Path traversal in GET /files",
        "description": "A request parameter chooses the file that is read.",
        "sink": {"file": main, "api": "std::fs::read_to_string", "line": 62}, "resource": "src/main.rs:62",
        "input": {"kind": "query", "name": "name"},
        "entry_alternatives": [{"method": "GET", "route": "/download", "file": root + "/src/alt.rs", "line": 9}],
        "cvss_vector": VECTOR,
        "exploitation": {"outcome": "verified", "oracle": "canary-file-read", "sink_observed": True,
                         "poc": {"command": "curl -sS 'http://TARGET_HOST/files?name=..%2Fcanary'",
                                 "stdout": "HTTP 200\n\nCANARY 1\n", "output_safety": "oracle-proof"}},
        "fix": {"outcome": "proven", "file": "src/main.rs", "diff": DIFF},
        "peer_review": {"decision": decision, "finding_fingerprint": fingerprint, "artifact_sha256": "f" * 64,
                        "agents": [{"agent": "adversarial_reviewer", "conclusion": "real and fixed",
                                    "evidence_refs": ["finding.exploitation.poc", "source_contexts[0]"]}]},
    }


def document(*findings: Dict[str, Any]) -> Dict[str, Any]:
    return {"tool": {"name": "rustspector", "version": "0.1.0"},
            "git": {"repository": "https://github.com/owner/app", "revision": REV, "dirty": False},
            "complete": True, "notes": ["built in %s/target" % ROOT], "scan_root": ROOT, "root": ROOT,
            "findings": list(findings)}


class StateCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.state = SyncState(self.dir / "sync.json")

    def saved(self) -> Dict[str, Any]:
        return json.loads(self.state.path.read_text(encoding="utf-8"))

    def sync(self, fake, *findings: Dict[str, Any], **kwargs: Any) -> SyncResult:
        client = SatoriClient(runner=fake, profile="research", env={"PATH": PATH})
        kwargs.setdefault("sleep", lambda seconds: None)
        kwargs.setdefault("state", self.state)
        return synchronize(document(*findings), list(findings), repository=REPO, revision=REV, client=client,
                           checkout=Path(ROOT), **kwargs)


def ticking(step: float = 50.0):
    """A clock that advances by `step` each time it is read."""
    now = [-step]

    def clock() -> float:
        now[0] += step
        return now[0]
    return clock


# ------------------------------------------------------------------------------ what is synchronized

class ApprovalTest(unittest.TestCase):
    def test_only_peer_approved_findings_are_accepted(self):
        given = [finding(), finding("rss1-2", "publish_unfixed")]
        approved = approved_findings(given)
        self.assertEqual(approved, given)
        self.assertIsNot(approved[0], given[0])
        no_review = {k: v for k, v in finding().items() if k != "peer_review"}
        for bad in (finding(decision="retry_fix"), finding(decision="hold_inconclusive"),
                    finding(decision="delete_false_positive"), dict(finding(), peer_review=None), no_review,
                    dict(finding(), peer_review={"error": "peer-review: timed out"})):
            with self.assertRaisesRegex(SatoriError, "approved peer review"):
                approved_findings([finding(), bad])
        with self.assertRaisesRegex(SatoriError, "identity mismatch"):
            approved_findings([dict(finding(), fingerprint="rss1-other")])


class SyncKeyTest(unittest.TestCase):
    def test_the_key_is_stable_for_the_same_evidence(self):
        base = sync_key(REPO, REV, [finding(), finding("rss1-2")])
        self.assertRegex(base, r"^[0-9a-f]{64}$")
        self.assertEqual(base, sync_key(REPO, REV, [finding(), finding("rss1-2")]))
        self.assertEqual(base, sync_key(REPO, REV, [finding("rss1-2"), finding()]))          # any order
        self.assertEqual(base, sync_key("Owner/APP", REV, [finding(), finding("rss1-2")]))   # GitHub ignores case
        moved = [finding(root="/elsewhere"), finding("rss1-2", root="/elsewhere")]
        self.assertEqual(base, sync_key(REPO, REV, moved))                                   # any checkout
        reworded = [dict(finding(), description="other words", title="x"), finding("rss1-2")]
        self.assertEqual(base, sync_key(REPO, REV, reworded))

    def test_the_key_changes_with_anything_that_was_reviewed(self):
        base = sync_key(REPO, REV, [finding()])
        self.assertNotEqual(base, sync_key("owner/other", REV, [finding()]))
        self.assertNotEqual(base, sync_key(REPO, "b" * 40, [finding()]))
        self.assertNotEqual(base, sync_key(REPO, REV, [finding("rss1-9")]))
        self.assertNotEqual(base, sync_key(REPO, REV, [finding(), finding("rss1-2")]))
        self.assertNotEqual(base, sync_key(REPO, REV, [finding(decision="publish_unfixed")]))
        other_evidence = finding()
        other_evidence["peer_review"]["artifact_sha256"] = "e" * 64
        self.assertNotEqual(base, sync_key(REPO, REV, [other_evidence]))
        other_fix = finding()
        other_fix["fix"]["diff"] = DIFF + " \n"
        self.assertNotEqual(base, sync_key(REPO, REV, [other_fix]))
        no_fix = finding()
        no_fix["fix"] = {"outcome": "unproven", "reason": "withheld"}
        self.assertNotEqual(base, sync_key(REPO, REV, [no_fix]))
        with mock.patch.object(satori, "PEER_REVIEW_POLICY", "another-policy"):
            self.assertNotEqual(base, sync_key(REPO, REV, [finding()]))


class ReportTest(unittest.TestCase):
    def test_rated_finding_appends_the_cvss_line_to_the_description(self):
        original = finding()
        before = copy.deepcopy(original)
        rated = rated_finding(original)
        self.assertEqual(original, before)
        self.assertEqual(rated["description"], "A request parameter chooses the file that is read.\n\n" + CVSS_LINE)
        self.assertEqual({k: v for k, v in rated.items() if k != "description"},
                         {k: v for k, v in original.items() if k != "description"})
        self.assertEqual(rated_finding(rated), rated)                    # the line is added once
        self.assertEqual(rated_finding(dict(original, description="Ends with a newline.\n"))["description"],
                         "Ends with a newline.\n\n" + CVSS_LINE)
        for empty in (None, "", "  "):
            self.assertEqual(rated_finding(dict(original, description=empty))["description"], CVSS_LINE)

    def test_a_finding_without_a_vector_is_returned_as_it_is(self):
        for vector in (None, "", 7, ["CVSS:4.0"]):
            plain = dict(finding(), cvss_vector=vector)
            self.assertEqual(rated_finding(plain), plain)
        unrated = {k: v for k, v in finding().items() if k != "cvss_vector"}
        self.assertEqual(rated_finding(unrated), unrated)

    def test_the_report_holds_only_the_given_findings_with_relative_paths(self):
        published, other = finding(), finding("rss1-x")
        source = document(published, other)
        before = copy.deepcopy((source, published))
        report = sync_report(source, [published], Path(ROOT))
        self.assertEqual((source, published), before)                   # the arguments are not modified
        self.assertEqual([f["fingerprint"] for f in report["findings"]], ["rss1-1"])
        staged = report["findings"][0]
        self.assertEqual((staged["file"], staged["sink"]["file"]), ("src/main.rs", "src/main.rs"))
        self.assertEqual(staged["entry_alternatives"][0]["file"], "src/alt.rs")
        self.assertEqual(report["notes"], ["built in target"])
        self.assertNotIn(ROOT, json.dumps(report))
        self.assertNotIn("scan_root", report)
        self.assertNotIn("root", report)
        self.assertEqual((report["tool"], report["git"], report["complete"]),
                         (source["tool"], source["git"], True))
        self.assertTrue(staged["description"].endswith("\n\n" + CVSS_LINE))

    def test_the_review_and_the_other_keys_of_a_finding_are_kept(self):
        published = finding()
        staged = sync_report(document(published), [published], Path(ROOT))["findings"][0]
        self.assertEqual(staged["input"], published["input"])
        self.assertEqual(staged["entry_alternatives"][0]["route"], "/download")
        self.assertEqual(staged["peer_review"], published["peer_review"])
        self.assertEqual(staged["peer_review"]["agents"][0]["evidence_refs"],
                         ["finding.exploitation.poc", "source_contexts[0]"])
        self.assertEqual((staged["exploitation"], staged["fix"], staged["cvss_vector"]),
                         (published["exploitation"], published["fix"], VECTOR))
        self.assertEqual(set(staged), set(published))

    def test_without_a_checkout_paths_are_left_alone_and_unapproved_findings_refused(self):
        published = finding()
        report = sync_report(document(published), [published], None)
        self.assertEqual(report["findings"][0]["file"], ROOT + "/src/main.rs")
        with self.assertRaises(SatoriError):
            sync_report(document(published), [finding(decision="retry_fix")], Path(ROOT))


# ------------------------------------------------------------------------------ the staged playbook

class StageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_the_playbook_replays_the_report_through_a_command_satori_recognizes(self):
        self.assertEqual(satori.REPLAY_NAME, "rustspector-jsspector-compat")
        self.assertEqual(playbook_commands(Path("/x/rustspector-jsspector-compat")),
                         ["/x/rustspector-jsspector-compat scan --json ."])
        command = playbook_commands(Path("/tmp/rustspector-satori-sync-abc") / satori.REPLAY_NAME)[0]
        # what Satori looks for in a command line to choose its verification-aware parser
        self.assertRegex(command, re.compile(r"\bjsspector\b", re.I))
        self.assertRegex(command, re.compile(r"--json\b", re.I))
        self.assertNotRegex(command, re.compile(r"\bpyspector\b", re.I))
        self.assertEqual(playbook_commands(Path("/it's here/r")), ["'/it'\"'\"'s here/r' scan --json ."])

    def test_the_stage_holds_the_playbook_the_report_and_an_executable_replay(self):
        stage = Path(self.tmp.name)
        report = {"tool": {"name": "rustspector"}, "findings": [{"fingerprint": "rss1-1", "title": "naïve \"quote\""}]}
        satori._stage(report, stage, "0.1.0+5a863f0")
        self.assertEqual(sorted(os.listdir(str(stage))), [".satori.yml", "report.json", "rustspector-jsspector-compat"])
        replay = stage / "rustspector-jsspector-compat"
        self.assertEqual((stage / ".satori.yml").read_text(encoding="utf-8"),
                         'settings:\n  name: "RustSpector verified exploit (0.1.0+5a863f0)"\n'
                         'test:\n  run:\n    - "%s scan --json ."\n' % replay)
        self.assertEqual(replay.read_text(encoding="utf-8"), "#!/bin/sh\nexec cat -- %s\n" % (stage / "report.json"))
        self.assertEqual(stat.S_IMODE(replay.stat().st_mode), 0o700)
        self.assertEqual(json.loads((stage / "report.json").read_text(encoding="utf-8")), report)
        printed = subprocess.run([str(replay), "scan", "--json", "."], capture_output=True, text=True, check=True,
                                 cwd=str(stage))
        self.assertEqual(json.loads(printed.stdout), report)

    def test_without_a_build_the_name_has_no_parenthesis_and_no_other_setting_is_written(self):
        stage = Path(self.tmp.name)
        satori._stage({"findings": []}, stage)
        playbook = (stage / ".satori.yml").read_text(encoding="utf-8")
        self.assertIn('\n  name: "RustSpector verified exploit"\n', playbook)
        for absent in ("video", "description", "(", "git "):
            self.assertNotIn(absent, playbook)
        self.assertEqual(len([line for line in playbook.splitlines() if line.startswith("    - ")]), 1)

    def test_a_stage_path_with_quotes_and_spaces_still_replays(self):
        stage = Path(self.tmp.name) / "it's a \"stage\""
        stage.mkdir()
        satori._stage({"findings": [], "n": 1}, stage, 'build "x"\nsecond: line')
        playbook = (stage / ".satori.yml").read_text(encoding="utf-8")
        self.assertEqual(len(playbook.splitlines()), 5)                  # nothing in a name or a path adds a line
        self.assertIn(r'name: "RustSpector verified exploit (build \"x\"\nsecond: line)"', playbook)
        command = json.loads(playbook.splitlines()[-1].split("- ", 1)[1])
        printed = subprocess.run(shlex.split(command), capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(printed.stdout), {"findings": [], "n": 1})


# ------------------------------------------------------------------------------ the synchronization

class SynchronizeTest(StateCase):
    def test_one_private_execution_is_created_and_confirmed_as_tp(self):
        fake = FakeSatori(materialize_after=1)
        sleeps: List[float] = []
        out = self.sync(fake, finding(), finding("rss1-2", "publish_unfixed"), sleep=sleeps.append)
        self.assertTrue(out.success)
        self.assertEqual((out.execution_id, out.issues, out.duplicate, out.resumed, out.error, out.account_refused),
                         ("rep-1", 2, False, False, None, False))
        self.assertEqual(out.exploitability, {"EXPLOITABLE": 2})
        self.assertEqual(out.key, sync_key(REPO, REV, [finding(), finding("rss1-2", "publish_unfixed")]))
        self.assertEqual(out.to_dict(), {"success": True, "key": out.key, "execution_id": "rep-1", "issues": 2,
                                         "exploitability": {"EXPLOITABLE": 2}})
        self.assertEqual(sleeps, [3.0])                                 # one poll found nothing yet

        local = next(call for call in fake.calls if "local" in call[1:3])
        self.assertEqual(local[:3], ["satori-v2", "--json", "local"])
        args = fake.staged["args"]
        self.assertEqual((args[args.index("--visibility") + 1], args[args.index("--repo") + 1], args[-1]),
                         ("private", REPO, "--sync"))
        self.assertEqual(fake.staged["tags"], [
            ("campaign", "verified_research"), ("tool", "rustspector"), ("repo", REPO), ("revision", REV),
            ("sync_key", out.key), ("peer_review_policy", "rustspector-peer-review")])
        self.assertEqual(fake.made("local"), 1)
        self.assertTrue(all(env["SATORI_PROFILE"] == "research" for env in fake.envs))

        # what Satori ran: the proven report, replayed
        self.assertTrue(os.path.basename(fake.staged["stage"]).startswith("rustspector-satori-sync-"))
        self.assertFalse(os.path.exists(fake.staged["stage"]))          # the stage is removed afterwards
        self.assertEqual(fake.staged["files"], [".satori.yml", "report.json", "rustspector-jsspector-compat"])
        self.assertIn('  name: "RustSpector verified exploit"\n', fake.staged["playbook"])
        self.assertEqual(len(fake.staged["commands"]), 1)
        self.assertTrue(fake.staged["commands"][0].endswith("/rustspector-jsspector-compat scan --json ."))
        report = fake.staged["report"]
        self.assertEqual([f["fingerprint"] for f in report["findings"]], ["rss1-1", "rss1-2"])
        self.assertEqual([f["file"] for f in report["findings"]], ["src/main.rs", "src/main.rs"])
        self.assertTrue(all(f["description"].endswith(CVSS_LINE) for f in report["findings"]))
        self.assertEqual([f["peer_review"]["decision"] for f in report["findings"]],
                         ["publish_fixed", "publish_unfixed"])
        self.assertNotIn("scan_root", report)
        self.assertNotIn(ROOT, json.dumps(report))

        # every issue was set to TP, and the state records the confirmed synchronization
        self.assertEqual([issue["status"] for issue in fake.issues["rep-1"]], ["TP", "TP"])
        self.assertEqual(sorted(call[1:] for call in fake.calls if call[1] == "issue"),
                         [["issue", "rep-1-i0", "status", "TP"], ["issue", "rep-1-i1", "status", "TP"]])
        saved = self.saved()
        self.assertEqual(saved["pending"], {})
        entry = saved["synced"][out.key]
        self.assertEqual({k: v for k, v in entry.items() if k != "synced_at"},
                         {"repository": REPO, "revision": REV, "execution_id": "rep-1", "confirmed_status": "TP",
                          "fingerprints": ["rss1-1", "rss1-2"], "outcomes": {"rss1-1": "proven", "rss1-2": "proven"}})
        self.assertRegex(entry["synced_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_the_same_evidence_is_never_synchronized_twice(self):
        fake = FakeSatori()
        first = self.sync(fake, finding())
        calls = len(fake.calls)
        again = self.sync(fake, finding())
        self.assertTrue(first.success and again.success)
        self.assertEqual((again.duplicate, again.key, again.issues, again.execution_id), (True, first.key, 1, "rep-1"))
        self.assertEqual(len(fake.calls), calls)                        # Satori is not even asked
        self.assertEqual(len(fake.reports), 1)
        # A new analysis of the same code that proves the same things (another review, another
        # diff) adds nothing Satori does not show: it is not sent again.
        rerun = self.sync(fake, finding(decision="publish_unfixed"))
        self.assertEqual((rerun.success, rerun.duplicate, rerun.execution_id), (True, True, "rep-1"))
        # A run that proves less (the fix not proven this time) does not replace what Satori shows.
        unfixed = finding(decision="publish_unfixed")
        unfixed["fix"] = {"outcome": "unproven", "reason": "no candidate change passed the proof"}
        worse = self.sync(fake, unfixed)
        self.assertEqual((worse.success, worse.duplicate, worse.execution_id), (True, True, "rep-1"))
        # A demonstration the earlier one lacked is worth showing.
        shown = finding()
        shown["exploitation"]["poc"]["demonstration"] = {"what": "read /etc/passwd", "command": "curl x", "output": "root:x:0:0:"}
        better = self.sync(fake, shown)
        self.assertEqual((better.success, better.duplicate), (True, False))
        # A new finding is another execution.
        other = self.sync(fake, finding(), finding("rss1-2"))
        self.assertEqual((other.success, other.duplicate, other.execution_id), (True, False, "rep-3"))

    def test_an_existing_execution_for_the_key_is_resumed_not_recreated(self):
        fake = FakeSatori()
        first = self.sync(fake, finding())
        calls = len(fake.calls)
        lost = SyncState(self.dir / "lost.json")                        # the local state did not survive
        resumed = self.sync(fake, finding(), state=lost)
        self.assertTrue(first.success and resumed.success)
        self.assertEqual((resumed.resumed, resumed.duplicate, resumed.execution_id), (True, False, "rep-1"))
        self.assertEqual(len(fake.reports), 1)
        self.assertFalse(any("local" in call[1:3] for call in fake.calls[calls:]))
        self.assertEqual(json.loads(lost.path.read_text(encoding="utf-8"))["synced"][first.key]["execution_id"], "rep-1")

    def test_the_build_and_extra_tags_are_named_on_the_execution(self):
        fake = FakeSatori()
        out = self.sync(fake, finding(), build="0.1.0+5a863f0",
                        extra_tags=[("security_advisories", "enabled"), ("run", "20261215T120000Z-abc123")])
        self.assertTrue(out.success)
        self.assertEqual(fake.staged["tags"][5:], [("peer_review_policy", "rustspector-peer-review"),
                                                   ("scanner_build", "0.1.0+5a863f0"),
                                                   ("security_advisories", "enabled"),
                                                   ("run", "20261215T120000Z-abc123")])
        self.assertIn('  name: "RustSpector verified exploit (0.1.0+5a863f0)"\n', fake.staged["playbook"])
        for reserved in ("sync_key", "repo", "revision", "tool"):
            refused = self.sync(FakeSatori(), finding("rss1-7"), extra_tags=[(reserved, "x")])
            self.assertFalse(refused.success)
            self.assertIn("may not replace %s" % reserved, refused.error)

    def test_a_finding_without_approval_never_reaches_satori(self):
        fake = FakeSatori()
        out = self.sync(fake, finding(), finding("rss1-2", "retry_fix"))
        self.assertFalse(out.success)
        self.assertIn("approved peer review", out.error)
        self.assertEqual(fake.calls, [])
        self.assertFalse(self.state.path.exists())

    def test_nothing_to_publish_and_a_missing_identity(self):
        fake = FakeSatori()
        client = SatoriClient(runner=fake, env={"PATH": PATH})
        empty = synchronize(document(), [], repository=REPO, revision=REV, client=client, state=self.state)
        self.assertEqual(empty.to_dict(), {"success": True})
        for repository, revision in (("", REV), ("not a repository", REV), ("-x/y", REV), (REPO, ""), (REPO, "main"),
                                     (REPO, "--upload-pack=x")):
            out = synchronize(document(finding()), [finding()], repository=repository, revision=revision,
                              client=client, state=self.state)
            self.assertFalse(out.success)
            self.assertIn("pinned revision", out.error)
        self.assertEqual(fake.calls, [])

    def test_a_refused_account_is_reported_and_the_work_stays_pending(self):
        fake = FakeSatori(failures={"local": [402]})
        out = self.sync(fake, finding())
        self.assertFalse(out.success)
        self.assertTrue(out.account_refused)
        self.assertEqual(out.error, "satori local --sync failed: HTTP 402: PRO plan or better is required")
        self.assertEqual(out.to_dict(), {"success": False, "key": out.key, "error": out.error, "account_refused": True})
        saved = self.saved()
        self.assertEqual(saved["synced"], {})
        self.assertEqual({k: v for k, v in saved["pending"][out.key].items() if k != "queued_at"},
                         {"repository": REPO, "revision": REV, "fingerprints": ["rss1-1"]})
        self.assertEqual(fake.reports, [])
        # once the account works again the same evidence is synchronized, once
        later = self.sync(fake, finding())
        self.assertEqual((later.success, later.resumed, later.key, fake.made("local")), (True, False, out.key, 2))
        self.assertEqual(self.saved()["pending"], {})

    def test_every_refusal_of_the_account_is_recognized(self):
        for status, refused in ((401, True), (402, True), (403, True), (500, False), (404, False)):
            for command in ("reports", "local", "issue"):
                with self.subTest(status=status, command=command):
                    state = SyncState(self.dir / ("%s-%s.json" % (command, status)))
                    out = self.sync(FakeSatori(failures={command: [status]}), finding(), state=state)
                    self.assertFalse(out.success)
                    self.assertEqual(out.account_refused, refused)
                    self.assertIn("HTTP %d" % status, out.error)

    def test_materialization_is_bounded_in_time(self):
        fake = FakeSatori(materialize_after=10_000)
        out = self.sync(fake, finding(), clock=ticking(50.0), materialize_timeout_s=120)
        self.assertFalse(out.success)
        self.assertEqual(out.error, "Satori did not materialize the 1 finding(s) in time")
        self.assertEqual((out.execution_id, out.issues, out.account_refused), (None, 0, False))
        self.assertEqual(fake.made("issues"), 3)                        # asked at 0, 50 and 100 seconds; 150 is late
        self.assertEqual(fake.made("issue"), 0)
        self.assertIn(out.key, self.saved()["pending"])
        self.assertEqual(self.saved()["synced"], {})

    def test_every_finding_has_to_materialize(self):
        fake = FakeSatori(lose=1)
        out = self.sync(fake, finding(), finding("rss1-2"), clock=ticking(100.0))
        self.assertFalse(out.success)
        self.assertIn("did not materialize the 2 finding(s)", out.error)
        self.assertEqual([issue["status"] for issue in fake.issues["rep-1"]], ["OPEN"])

    def test_a_read_that_fails_while_waiting_is_asked_again(self):
        fake = FakeSatori(failures={"reports": [None, 500, 500], "issues": [502]})
        out = self.sync(fake, finding())
        self.assertTrue(out.success)
        self.assertEqual((out.execution_id, fake.made("local")), ("rep-1", 1))
        never = FakeSatori(failures={"reports": [None] + [500] * 50})
        late = self.sync(never, finding("rss1-2"), clock=ticking(100.0))
        self.assertFalse(late.success)
        self.assertEqual(late.error, "Satori did not materialize the 1 finding(s) in time "
                                     "(satori query failed: HTTP 500: upstream)")
        refused = FakeSatori(failures={"reports": [None, 403]})
        out = self.sync(refused, finding("rss1-3"))
        self.assertEqual((out.success, out.account_refused), (False, True))
        self.assertEqual(refused.made("reports"), 2)                    # a refused account is not asked again

    def test_a_failed_lookup_creates_nothing(self):
        fake = FakeSatori(failures={"reports": [503]})
        out = self.sync(fake, finding())
        self.assertFalse(out.success)
        self.assertIn("HTTP 503", out.error)
        self.assertEqual((fake.made("local"), self.state.path.exists()), (0, False))

    def test_the_tp_status_is_confirmed_with_a_fresh_read(self):
        fake = FakeSatori(ignore_status=True)                           # Satori accepts the update and keeps OPEN
        out = self.sync(fake, finding(), clock=ticking(20.0), confirm_timeout_s=30)
        self.assertFalse(out.success)
        self.assertEqual(out.error, "Satori did not confirm the TP status in time")
        self.assertEqual((out.execution_id, out.issues), ("rep-1", 1))
        saved = self.saved()
        self.assertEqual(saved["synced"], {})
        self.assertIn(out.key, saved["pending"])
        # the next pass resumes the same execution and confirms it
        fake.ignore_status = False
        resumed = self.sync(fake, finding())
        self.assertEqual((resumed.success, resumed.resumed, resumed.execution_id), (True, True, "rep-1"))
        self.assertEqual(fake.made("local"), 1)
        self.assertEqual(self.saved()["pending"], {})

    def test_issues_that_are_already_tp_are_not_updated_again(self):
        fake = FakeSatori()
        self.sync(fake, finding())
        updates = fake.made("issue")
        self.sync(fake, finding(), state=SyncState(self.dir / "other.json"))
        self.assertEqual((updates, fake.made("issue")), (1, 1))

    def test_a_repository_is_the_same_in_any_spelling(self):
        fake = FakeSatori(repository_as="https://github.com/Owner/App")
        self.assertTrue(self.sync(fake, finding()).success)
        elsewhere = FakeSatori(repository_as="owner/another")
        out = self.sync(elsewhere, finding("rss1-2"), clock=ticking(100.0))
        self.assertIn("did not materialize", out.error)

    def test_a_cancelled_synchronization_stops_and_is_resumed_later(self):
        fake = FakeSatori()
        out = self.sync(fake, finding(), cancelled=lambda: True)
        self.assertEqual((out.success, out.error), (False, "cancelled"))
        self.assertEqual((fake.made("local"), fake.made("issue")), (1, 0))
        self.assertIn(out.key, self.saved()["pending"])
        answers = iter([False, True])
        during_confirmation = self.sync(fake, finding(), cancelled=lambda: next(answers))
        self.assertEqual((during_confirmation.success, during_confirmation.error), (False, "cancelled"))
        resumed = self.sync(fake, finding())
        self.assertEqual((resumed.success, resumed.resumed, fake.made("local")), (True, True, 1))

    def test_an_issue_without_an_id_is_an_error_and_nothing_is_updated(self):
        fake = FakeSatori()

        def without_id(argv, env, timeout_s):
            done = fake(argv, env, timeout_s)
            if "issues" in argv[1:3] and done.returncode == 0:
                payload = json.loads(done.stdout)
                for item in payload["items"][1:]:
                    del item["id"]
                return subprocess.CompletedProcess(argv, 0, json.dumps(payload), "")
            return done

        out = self.sync(without_id, finding(), finding("rss1-2"))
        self.assertFalse(out.success)
        self.assertIn("has no id", out.error)
        self.assertEqual(fake.made("issue"), 0)

    def test_a_state_file_that_cannot_be_written_stops_before_anything_is_created(self):
        blocked = self.dir / "a-file"
        blocked.write_text("x", encoding="utf-8")
        fake = FakeSatori()
        out = self.sync(fake, finding(), state=SyncState(blocked / "sync.json"))
        self.assertFalse(out.success)
        self.assertIn("could not be staged or recorded", out.error)
        self.assertEqual(fake.made("local"), 0)


# ------------------------------------------------------------------------------ the client

class Scripted:
    """A runner that answers each call with the next canned process result."""

    def __init__(self, *results):
        self.results = list(results)
        self.calls: List[List[str]] = []
        self.envs: List[Dict[str, str]] = []
        self.timeouts: List[float] = []

    def __call__(self, argv, env, timeout_s):
        self.calls.append(list(argv))
        self.envs.append(dict(env))
        self.timeouts.append(timeout_s)
        result = self.results.pop(0)
        if isinstance(result, BaseException):
            raise result
        code, stdout, stderr = result if isinstance(result, tuple) else (0, result, "")
        return subprocess.CompletedProcess(argv, code, stdout, stderr)


class ClientTest(unittest.TestCase):
    def client(self, *results, **kwargs):
        runner = Scripted(*results)
        kwargs.setdefault("env", {"PATH": "/bin"})
        return SatoriClient(runner=runner, **kwargs), runner

    def test_defaults(self):
        client = SatoriClient()
        self.assertEqual((client.cli, client.profile), ("satori-v2", None))
        self.assertEqual((SatoriClient("satori-v2", "research").profile, SatoriClient(profile="p").profile),
                         ("research", "p"))

    def test_query_reads_the_json_object_and_an_empty_listing(self):
        client, runner = self.client('Satori CLI 0.1.0\n{"total": 1, "items": [{"id": "r1"}]}\n', "No reports found.\n",
                                     "No issues found")
        self.assertEqual(client.query(["reports", "search"]), {"total": 1, "items": [{"id": "r1"}]})
        self.assertEqual(client.query(["reports", "search"]), {"total": 0, "items": []})
        self.assertEqual(client.query(["issues"]), {"total": 0, "items": []})
        self.assertEqual(runner.calls[0], ["satori-v2", "--json", "reports", "search"])
        self.assertEqual(runner.timeouts[0], 90.0)

    def test_query_failures_carry_the_status(self):
        client, _ = self.client((1, '{"status_code": 403, "detail": "forbidden"}', ""), (2, "", "boom"),
                                "plain words", '{"items": 3}', '{"items": [1, {"id": "x"}]}')
        with self.assertRaises(SatoriError) as raised:
            client.query(["issues"])
        self.assertEqual((raised.exception.status, raised.exception.account_refused, str(raised.exception)),
                         (403, True, "satori query failed: HTTP 403: forbidden"))
        with self.assertRaises(SatoriError) as raised:
            client.query(["issues"])
        self.assertEqual((raised.exception.status, raised.exception.account_refused, str(raised.exception)),
                         (None, False, "satori query failed: boom"))
        with self.assertRaisesRegex(SatoriError, "returned no JSON"):
            client.query(["issues"])
        with self.assertRaisesRegex(SatoriError, "no items array"):
            client.issues("rep-1")
        self.assertEqual(client.reports_for_key("k"), [{"id": "x"}])

    def test_a_cli_that_cannot_run_or_times_out_is_an_error(self):
        client, _ = self.client(subprocess.TimeoutExpired(["satori-v2"], 600), OSError("no such file"), (7, "", ""))
        with self.assertRaisesRegex(SatoriError, "satori-v2 local timed out"):
            client.local_sync(Path("/stage"), REPO, [])
        with self.assertRaisesRegex(SatoriError, "could not run: no such file"):
            client.query(["issues"])
        with self.assertRaisesRegex(SatoriError, "report delete failed: exit 7"):
            client.delete_report("rep-1")

    def test_the_commands_are_spelled_as_the_cli_expects(self):
        client, runner = self.client('{"items": []}', '{"items": []}', "updated", "Report ID rep-9\n", "deleted")
        client.reports_for_key("abc")
        client.issues("rep-1")
        client.set_status("rep-1-i0", "TP")
        output = client.local_sync(Path("/stage"), REPO, [("campaign", "verified_research"), ("sync_key", "abc")])
        client.delete_report("rep-9")
        self.assertEqual(runner.calls, [
            ["satori-v2", "--json", "reports", "search", "--tag", "sync_key:abc", "--quantity", "10"],
            ["satori-v2", "--json", "issues", "rep-1", "--quantity", "100"],
            ["satori-v2", "issue", "rep-1-i0", "status", "TP"],
            ["satori-v2", "--json", "local", "/stage", "--repo", REPO, "--visibility", "private",
             "--tag", "campaign", "verified_research", "--tag", "sync_key", "abc", "--sync"],
            ["satori-v2", "report", "rep-9", "delete"]])
        self.assertEqual((output, runner.timeouts[3]), ("Report ID rep-9\n", 600.0))

    def test_whoami(self):
        client, _ = self.client("Profile: default\nName: Tester \nEmail: t@example.com\n",
                                (1, '{"status_code": 401, "detail": "Invalid token"}', ""), "no name here")
        self.assertEqual(client.whoami(), "Tester")
        with self.assertRaises(SatoriError) as raised:
            client.whoami()
        self.assertEqual((str(raised.exception), raised.exception.account_refused),
                         ("not authenticated: HTTP 401: Invalid token", True))
        with self.assertRaisesRegex(SatoriError, "not authenticated"):
            client.whoami()

    def test_the_token_is_the_one_the_cli_holds_under_the_profile(self):
        banner = "Satori CLI 0.1.0 - Started on 2026-12-12 01:32:08\n\x1b[1mabcdefghijklmnop0123456789\x1b[0m\n"
        client, runner = self.client(banner, "Satori CLI 0.1.0\nNo token configured\n", (1, "", "error"),
                                     profile="research")
        self.assertEqual(client.token(), "abcdefghijklmnop0123456789")
        self.assertEqual((runner.calls[0], runner.envs[0]["SATORI_PROFILE"]),
                         (["satori-v2", "config", "token"], "research"))
        self.assertEqual((client.token(), client.token()), ("", ""))
        from_env, unused = self.client(env={"SATORI_TOKEN": " from-env-token-123456 "})
        self.assertEqual((from_env.token(), unused.calls), ("from-env-token-123456", []))

    def test_the_environment_keeps_satori_settings_and_drops_other_credentials(self):
        inherited = {"PATH": "/bin", "HOME": "/home/u", "GITHUB_TOKEN": "ghp_x", "GITHUB_TOKENS": "a,b",
                     "LLM_API_KEY": "k", "ANTHROPIC_API_KEY": "k", "AWS_SECRET_ACCESS_KEY": "s", "DB_PASSWORD": "p",
                     "SATORI_TOKEN": "satori-account-token", "SATORI_ENDPOINT": "https://api.example",
                     "SATORI_PROFILE": "inherited"}
        with mock.patch.dict(os.environ, inherited, clear=True):
            self.assertEqual(SatoriClient().environment(), {
                "PATH": "/bin", "HOME": "/home/u", "SATORI_TOKEN": "satori-account-token",
                "SATORI_ENDPOINT": "https://api.example", "SATORI_PROFILE": "inherited"})
            self.assertEqual(SatoriClient(profile="research").environment()["SATORI_PROFILE"], "research")
        given = SatoriClient(profile="p", env={"PATH": "/x", "ANYTHING": "kept"}).environment()
        self.assertEqual(given, {"PATH": "/x", "ANYTHING": "kept", "SATORI_PROFILE": "p"})

    def test_an_error_message_never_carries_a_credential(self):
        token = "account-token-0123456789"
        client, _ = self.client((1, json.dumps({"status_code": 401, "detail": "token %s is invalid" % token}), ""),
                                (1, "", "rejected ghp_0123456789abcdefghijABCDEFGHIJ"),
                                env={"PATH": "/bin", "SATORI_TOKEN": token})
        for _attempt in range(2):
            with self.assertRaises(SatoriError) as raised:
                client.query(["issues"])
            self.assertNotIn(token, str(raised.exception))
            self.assertNotIn("ghp_", str(raised.exception))
            self.assertIn("[redacted]", str(raised.exception))

    def test_satori_error_shapes(self):
        self.assertEqual(satori_error('{"status_code": 402, "detail": "no credit"}'), (402, "HTTP 402: no credit"))
        self.assertEqual(satori_error("", 'Error\n{"detail": "bad", "status_code": 401}'), (401, "HTTP 401: bad"))
        self.assertEqual(satori_error('{"detail": "just words"}'), (None, "just words"))
        self.assertEqual(satori_error('{"status_code": 503}'), (503, "HTTP 503"))
        self.assertEqual(satori_error('{"status_code": "402", "detail": "text status"}'), (None, "text status"))
        self.assertEqual(satori_error('{"detail": ""}', "the last line"), (None, ""))
        self.assertEqual(satori_error("", "boom\nlast line\n"), (None, "last line"))
        self.assertEqual(satori_error("only stdout\nsecond"), (None, "second"))
        self.assertEqual(satori_error('{"items": []}', "warning: slow"), (None, "warning: slow"))
        self.assertEqual(satori_error("{not json", ""), (None, "{not json"))
        self.assertEqual(satori_error("", ""), (None, ""))
        self.assertEqual(satori_error(None, None), (None, ""))
        boxed = ("Usage: satori-v2 issue [OPTIONS] FINDING-ID\n"
                 "╭─ Error ──────────────────────────╮\n│ Missing argument 'FINDING-ID'.   │\n"
                 "│ Try --help.                      │\n╰──────────────────────────────────╯\n")
        self.assertEqual(satori_error("", boxed), (None, "Missing argument 'FINDING-ID'. Try --help."))
        self.assertEqual(satori_error("x" * 500)[1], "x" * 300)
        status, message = satori_error('{"status_code": 401, "detail": "bad token sat_0123456789abcdefghijklmn"}')
        self.assertEqual((status, message), (401, "HTTP 401: bad token [redacted]"))

    def test_account_statuses(self):
        self.assertEqual(satori.ACCOUNT_STATUSES, {401, 402, 403})
        self.assertEqual([SatoriError("x", status).account_refused for status in (401, 402, 403, 404, 500, None)],
                         [True, True, True, False, False, False])


FAKE_CLI = """#!{python}
import json, os, sys, time
if "sleep" in sys.argv:
    time.sleep(60)
if "fail" in sys.argv:
    print(json.dumps({{"status_code": 402, "detail": "PRO plan or better is required"}}))
    sys.exit(1)
print(json.dumps({{"argv": sys.argv[1:], "profile": os.environ.get("SATORI_PROFILE"), "items": []}}))
"""


class ProcessTest(unittest.TestCase):
    """The real runner, against a script that stands in for the CLI."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.binary = Path(self.tmp.name) / "fake-satori-cli"
        self.binary.write_text(FAKE_CLI.format(python=sys.executable), encoding="utf-8")
        self.binary.chmod(0o700)
        self.client = SatoriClient(cli=str(self.binary), profile="research", env={"PATH": PATH})

    def test_the_default_runner_runs_the_cli_and_reads_what_it_printed(self):
        self.assertEqual(self.client.query(["issues", "rep-1"]),
                         {"argv": ["--json", "issues", "rep-1"], "profile": "research", "items": []})
        with self.assertRaises(SatoriError) as raised:
            self.client.query(["fail"])
        self.assertEqual((raised.exception.status, raised.exception.account_refused), (402, True))

    def test_the_default_runner_stops_the_cli_at_its_time_limit(self):
        with self.assertRaisesRegex(SatoriError, "satori-v2 sleep timed out"):
            self.client.run(["sleep"], timeout_s=0.3)

    def test_a_missing_cli_is_an_error(self):
        missing = SatoriClient(cli=str(Path(self.tmp.name) / "not-installed"), env={"PATH": PATH})
        with self.assertRaisesRegex(SatoriError, "satori-v2 could not run"):
            missing.whoami()


# ------------------------------------------------------------------------------ repositories Satori knows

class Listings:
    """A runner for the paged `issues` and `advisories` listings."""

    def __init__(self, with_total: bool = True, **repositories: List[Any]) -> None:
        self.repositories = repositories
        self.with_total = with_total
        self.fail = False
        self.calls: List[List[str]] = []

    def __call__(self, argv, env, timeout_s):
        self.calls.append(list(argv))
        if self.fail:
            return refusal(argv, 500, "listing is down")
        listing = argv[2]
        page, quantity = int(argv[argv.index("--page") + 1]), int(argv[argv.index("--quantity") + 1])
        names = self.repositories.get(listing, [])
        chunk = names[(page - 1) * quantity:page * quantity]
        if not names:
            return subprocess.CompletedProcess(argv, 0, "No %s found.\n" % listing, "")
        payload: Dict[str, Any] = {"items": [{"id": n, "repository": name} for n, name in enumerate(chunk)]}
        if self.with_total:
            payload["total"] = len(names)
        return subprocess.CompletedProcess(argv, 0, json.dumps(payload), "")


class ReportedRepositoriesTest(unittest.TestCase):
    def test_repository_key(self):
        for spelling in ("owner/app", "Owner/App", " owner/app ", "https://github.com/Owner/App",
                         "http://www.github.com/owner/app/", "github.com/owner/app.git",
                         "https://github.com/owner/app.git"):
            self.assertEqual(repository_key(spelling), "owner/app")
        self.assertEqual((repository_key(""), repository_key(None)), ("", ""))

    def test_a_listing_is_read_page_by_page(self):
        names = ["o/r%d" % n for n in range(5)]
        listings = Listings(issues=names)
        client = SatoriClient(runner=listings, env={"PATH": "/bin"})
        self.assertEqual(client.listed_repositories("issues", quantity=2), set(names))
        # the paging options come after the subcommand
        self.assertEqual(listings.calls, [["satori-v2", "--json", "issues", "--page", str(page), "--quantity", "2"]
                                          for page in (1, 2, 3)])

    def test_paging_stops_at_the_total_at_a_short_page_and_at_the_page_limit(self):
        def pages(listings, **kwargs):
            client = SatoriClient(runner=listings, env={"PATH": "/bin"})
            found = client.listed_repositories("issues", **kwargs)
            return len(found), len(listings.calls)

        four = ["o/r%d" % n for n in range(4)]
        self.assertEqual(pages(Listings(issues=four), quantity=2), (4, 2))                    # the total is reached
        self.assertEqual(pages(Listings(with_total=False, issues=four), quantity=2), (4, 3))  # an empty page ends it
        self.assertEqual(pages(Listings(with_total=False, issues=four), quantity=3), (4, 2))  # a short page ends it
        self.assertEqual(pages(Listings(with_total=False, issues=four), quantity=1, max_pages=2), (2, 2))
        self.assertEqual(pages(Listings(), quantity=100), (0, 1))                             # "No issues found."
        odd = Listings(issues=["Owner/App", "https://github.com/owner/app", "", None, 7, "o/other"])
        self.assertEqual(SatoriClient(runner=odd, env={}).listed_repositories("issues"), {"owner/app", "o/other"})
        broken = SatoriClient(runner=Scripted('{"total": 1}'), env={})
        with self.assertRaisesRegex(SatoriError, "issues listing returned no items array"):
            broken.listed_repositories("issues")

    def test_issues_and_advisories_are_both_listed(self):
        listings = Listings(issues=["o/with-issue", "O/Both"], advisories=["o/with-advisory", "o/both"])
        reported = ReportedRepositories(SatoriClient(runner=listings, env={"PATH": "/bin"}))
        self.assertEqual(reported.load(), 3)
        self.assertEqual([call[2] for call in listings.calls], ["issues", "advisories"])
        self.assertTrue(all(call[-1] == "100" for call in listings.calls))
        self.assertTrue(reported.contains("o/with-issue"))
        self.assertTrue(reported.contains("https://github.com/O/With-Advisory.git"))
        self.assertTrue(reported.contains("o/both"))
        self.assertFalse(reported.contains("o/unknown"))
        self.assertEqual((reported.count(), reported.error), (3, None))
        reported.add("Mine/Synced")
        reported.add("o/both")
        self.assertTrue(reported.contains("mine/synced"))
        self.assertEqual((reported.count(), len(listings.calls)), (4, 2))

    def test_the_list_is_read_again_when_it_is_old(self):
        now = [0.0]
        listings = Listings(issues=["o/first"])
        reported = ReportedRepositories(SatoriClient(runner=listings, env={"PATH": "/bin"}), refresh_s=100.0,
                                        retry_s=10.0, clock=lambda: now[0])
        self.assertTrue(reported.contains("o/first"))                   # the first question lists
        self.assertEqual(len(listings.calls), 2)
        listings.repositories["issues"].append("o/second")
        now[0] = 99.0
        self.assertFalse(reported.contains("o/second"))                 # not old yet: the same set
        self.assertEqual(len(listings.calls), 2)
        now[0] = 100.0
        self.assertTrue(reported.contains("o/second"))
        self.assertEqual(len(listings.calls), 4)

    def test_a_listing_that_fails_keeps_the_last_set_and_is_tried_again_sooner(self):
        now = [0.0]
        listings = Listings(issues=["o/first"])
        reported = ReportedRepositories(SatoriClient(runner=listings, env={"PATH": "/bin"}), refresh_s=100.0,
                                        retry_s=10.0, clock=lambda: now[0])
        self.assertEqual(reported.load(), 1)
        listings.fail = True
        listings.repositories["issues"].append("o/second")
        now[0] = 100.0
        self.assertTrue(reported.contains("o/first"))                   # the refresh failed: the old set stays
        self.assertFalse(reported.contains("o/second"))
        self.assertEqual(reported.error, "satori query failed: HTTP 500: listing is down")
        self.assertEqual(len(listings.calls), 3)
        now[0] = 109.0
        reported.contains("o/first")
        self.assertEqual(len(listings.calls), 3)                        # not before the retry delay
        listings.fail = False
        now[0] = 110.0
        self.assertTrue(reported.contains("o/second"))
        self.assertEqual((reported.error, reported.count()), (None, 2))

    def test_a_first_listing_that_fails_knows_nothing(self):
        listings = Listings(issues=["o/first"])
        listings.fail = True
        reported = ReportedRepositories(SatoriClient(runner=listings, env={"PATH": "/bin"}), clock=lambda: 0.0)
        self.assertIsNone(reported.load())
        self.assertIn("HTTP 500", reported.error)
        self.assertEqual((reported.contains("o/first"), reported.count()), (False, 0))
        reported.add("o/mine")
        self.assertTrue(reported.contains("o/mine"))


# ------------------------------------------------------------------------------ state

class SyncStateTest(StateCase):
    def test_a_missing_or_damaged_file_is_an_empty_state(self):
        self.assertEqual(self.state.load(), {"pending": {}, "synced": {}})
        for text in ("not json", "[1, 2]", '{"pending": [], "synced": "x", "other": 1}'):
            self.state.path.write_text(text, encoding="utf-8")
            loaded = self.state.load()
            self.assertEqual((loaded["pending"], loaded["synced"]), ({}, {}))
        self.assertIsNone(self.state.synced("k"))

    def test_only_a_confirmed_entry_counts_as_synced(self):
        def put(data):
            data["synced"]["confirmed"] = {"confirmed_status": "TP", "execution_id": "rep-1"}
            data["synced"]["unconfirmed"] = {"execution_id": "rep-2"}
            data["synced"]["damaged"] = "rep-3"
            data["pending"]["queued"] = {"repository": REPO}
        self.state.update(put)
        self.assertEqual(self.state.synced("confirmed"), {"confirmed_status": "TP", "execution_id": "rep-1"})
        for key in ("unconfirmed", "damaged", "queued", "unknown"):
            self.assertIsNone(self.state.synced(key))
        self.assertEqual(self.saved()["pending"], {"queued": {"repository": REPO}})
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["sync.json"])   # no temporary file is left

    def test_every_writer_of_a_state_file_takes_the_same_lock(self):
        one, other = SyncState(self.dir / "shared.json"), SyncState(str(self.dir / "shared.json"))
        self.assertIs(one.lock, other.lock)
        self.assertIsNot(SyncState(self.dir / "elsewhere.json").lock, one.lock)

        def add(n):
            def put(data):
                data["synced"]["k%d" % n] = {"n": n}
            return put

        workers = [threading.Thread(target=lambda n=n: SyncState(self.dir / "shared.json").update(add(n)))
                   for n in range(20)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        self.assertEqual(len(json.loads((self.dir / "shared.json").read_text(encoding="utf-8"))["synced"]), 20)


if __name__ == "__main__":
    unittest.main()

"""A whole pass with every outside service replaced: a scanner that writes what the real
one writes, a GitHub that knows three repositories, a reviewer that approves, and a
Satori that materializes what it is given. It checks the wiring between the stages, the
events the dashboard is built from, and what reaches Satori."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from rsonline import github, resources, satori, state, status
from rsonline.claude import LLMReply
from rsonline.controller import Controller
from rsonline.pipeline import Options

REVISION = "a" * 40

FAKE_SCANNER = textwrap.dedent('''\
    #!%(python)s
    import json, os, sys
    args = sys.argv[1:]
    def opt(name):
        return args[args.index(name) + 1] if name in args else None
    if args[:1] == ["--version"]:
        print("rustspector 0.0.0-test"); sys.exit(0)
    if args[:1] == ["doctor"]:
        print("ok       codeql: 2.27.7 at /fake"); sys.exit(0)
    if args[:1] == ["base-image"]:
        print("rustspector-base:test"); sys.exit(0)
    if args[:2] == ["download-proxy", "--ensure"]:
        print(json.dumps({"pid": os.getpid(), "port": 9, "listen": ["127.0.0.1:9"], "host_url": "http://127.0.0.1:9",
                          "container_host": None, "kbps": 300, "started": 0})); sys.exit(0)
    entry = {"kind": "http", "method": "GET", "route": "/files", "file": "src/main.rs", "line": 2}
    def candidate(fingerprint, family):
        return {"fingerprint": fingerprint, "class": family, "cwe": "CWE-22", "severity": "high", "file": "src/main.rs",
                "function": "files", "entry": entry, "source": {"kind": "http", "file": "src/main.rs", "line": 2, "expr": "q"},
                "sink": {"file": "src/main.rs", "line": 3, "api": "std::fs::read_to_string"}, "trace": []}
    if args[:1] == ["scan"]:
        assert "--scan-runtime" in args and opt("--scan-runtime") == "docker", args
        assert os.environ.get("SPECTOR_PROGRESS") == "1", "a scan's waits for the host's slots are followed"
        print('@@SPECTOR_PROGRESS@@{"schema":1,"event":"waiting","evidence":"deterministic 10/10","elapsed_ms":1}', file=sys.stderr)
        print('@@SPECTOR_PROGRESS@@{"schema":1,"event":"waited","evidence":"deterministic","duration_ms":5,"elapsed_ms":6}', file=sys.stderr)
        if opt("--sarif"):
            assert json.load(open(opt("--sarif"))) == {"runs": []}, "the kept log is the one reused"
        if opt("--keep-sarif"):
            json.dump({"runs": []}, open(opt("--keep-sarif"), "w"))
        found = []
        if os.path.exists(os.path.join(args[1], "VULN")):
            found = [candidate("rss1-aaaaaaaaaaaaaaaa", "path-traversal"), candidate("rss1-bbbbbbbbbbbbbbbb", "weak-hashing")]
        json.dump({"tool": {}, "complete": True, "notes": [], "candidates": found}, open(opt("--out"), "w"))
        json.dump({"findings": []}, open(opt("--output"), "w"))
        sys.exit(0)
    if args[:1] == ["verify"]:
        assert os.environ.get("SPECTOR_RUN_LABEL", "").startswith("rso-"), os.environ.get("SPECTOR_RUN_LABEL")
        assert "GITHUB_TOKEN" not in os.environ
        assert os.environ.get("SPECTOR_BUILD_BOOK", "").endswith("learned-builds.json"), os.environ.get("SPECTOR_BUILD_BOOK")
        assert os.environ.get("SPECTOR_REQUEST_BOOK", "").endswith("learned-requests.json"), os.environ.get("SPECTOR_REQUEST_BOOK")
        print('@@SPECTOR_PROGRESS@@{"schema":1,"event":"runtime_started","elapsed_ms":1}', file=sys.stderr)
        print("building", file=sys.stderr)
        findings = []
        for item in json.load(open(opt("--candidates")))["candidates"]:
            finding = dict(item, entry="GET /files", entry_point=entry, title="Path traversal in GET /files",
                           description="A value an attacker controls reaches a path.", remediation="Confine it.",
                           resource="src/main.rs:3", affected="`src/main.rs`",
                           cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N")
            if item["class"] == "path-traversal":
                finding["exploitation"] = {
                    "outcome": "verified", "how": "a canary file was returned", "tried": 2, "oracle": "canary-file-read",
                    "oracle_kind": "unique_per_run", "runtime": "docker", "sink_observed": True,
                    "poc": {"command": "curl -sS 'http://TARGET_HOST/files?name=..%%2Fcanary'", "method": "GET",
                            "target": "/files?name=..%%2Fcanary", "stdout": "HTTP 200\\n\\nCANARY x", "evidence": "the canary came back",
                            "output_safety": "oracle-proof",
                            "controls": [{"label": "an absent sibling did not return it", "observed": "HTTP 404", "passed": True}]}}
                finding["fix"] = {"outcome": "proven", "strategy": "llm", "model": "m", "file": "src/main.rs", "benign_status": 200,
                                  "diff": "--- a/src/main.rs\\n+++ b/src/main.rs\\n@@ -3,1 +3,1 @@\\n-    std::fs::read_to_string(q.name)\\n+    confined(q.name)\\n",
                                  "proof_controls": ["the changed file compiles and the program starts"], "attempts": 1}
            else:
                finding["exploitation"] = {"outcome": "skipped", "reason": "no oracle yet"}
            findings.append(finding)
        document = {"tool": {"name": "rustspector", "version": "0.0.0-test", "adapter": "codeql-rust"},
                    "git": {"repository": "o/shop", "revision": "%(revision)s", "dirty": False}, "complete": True,
                    "notes": [], "findings": findings,
                    "started_build": {"language": "javascript", "stack": "node", "source": "model", "manifests": ["package.json"],
                                      "manifests_digest": "d", "listened": True,
                                      "plan": {"stack": "node", "fetch": ["npm ci"], "build": [], "start": "node server.js",
                                               "env": {"PORT": "8080"}, "workdir": "."}},
                    "start_remedies": [{"language": "javascript", "program": ".#planned", "learned": False, "listened": True,
                                        "remedies": {"args": ["serve"], "env": {"APP_SECRET": "spector-regenerate:hex:64"}}}],
                    "request_shapes": [{"fingerprint": "rss1-aaaaaaaaaaaaaaaa", "class": "path-traversal", "language": "javascript",
                                        "file": "src/main.rs", "lines": [2, 3], "input": "name", "via": "model-hint",
                                        "shape": {"method": "GET", "route": "/files", "location": "query", "name": "name",
                                                  "siblings": {}, "setup": [], "encoding": None}},
                                       {"fingerprint": "rss1-bbbbbbbbbbbbbbbb", "class": "weak-hashing", "language": "javascript",
                                        "file": "src/main.rs", "lines": [2, 3], "input": "q", "via": "model-hint",
                                        "shape": {"method": "GET", "route": "/hash", "location": "query", "name": "q"}}],
                    "signin_flows": [{"framework": "javascript-routes", "operator": "sign-in", "account": "registered",
                                      "login": {"method": "POST", "path": "/api/login", "fields": ["email", "password"], "json": True},
                                      "session": ["header:Authorization"]}]}
        for name in ("--out", "--output"):
            json.dump(document, open(opt(name), "w"))
        sys.exit(0)
    sys.exit(64)
''')


class FakeGitHub:
    secrets = ()

    def __init__(self):
        web = '[package]\nname = "app"\n[dependencies]\naxum = "0.8"\n'
        self.raw = {"o/shop": web, "o/clean": web, "o/cli": '[package]\nname = "cli"\n[dependencies]\nclap = "4"\n'}

    def get_json(self, path, params=None, *, bucket="core"):
        if path.endswith("/private-vulnerability-reporting"):
            return {"enabled": False}
        name = path[len("/repos/"):]
        if name not in self.raw:
            raise github.GitHubError("not found", 404)
        return {"full_name": name, "default_branch": "main", "pushed_at": "2026-12-15T10:00:00Z", "stargazers_count": 3,
                "forks_count": 0, "size": 40, "license": {"spdx_id": "MIT"}, "language": "Rust", "fork": False,
                "archived": False, "description": "An API", "topics": ["axum"]}

    def graphql(self, query, variables):
        return ({"repository": {"isSecurityPolicyEnabled": False, "securityPolicyUrl": None,
                                "owner": {"__typename": "User", "email": "maintainer@project.dev",
                                          "socialAccounts": {"nodes": []}}},
                 "profile": None, "policies": None}, [])

    def raw_file(self, repository, ref, path, *, limit=2_000_000):
        return self.raw[repository] if path == "Cargo.toml" else None

    def rate_summary(self):
        return {"core": 4990}


class NoResults(FakeGitHub):
    """A GitHub whose search finds nothing."""

    def search_repositories(self, query, *, page=1, per_page=100, sort=None, order="desc"):
        return {"total_count": 0, "items": []}


def util_now_iso():
    from rsonline import util

    return util.iso()


def fake_clone(repository, dest, *, token=None, timeout=120.0, stop=None, proxy=None, _source=None):
    root = Path(dest)
    (root / "src").mkdir(parents=True)
    (root / "Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\nlicense = "MIT"\nauthors = ["Dev <dev@project.dev>"]\n\n'
        '[dependencies]\naxum = "0.8"\n', encoding="utf-8")
    (root / "src" / "main.rs").write_text(
        "use axum::extract::Query;\nasync fn files(Query(q): Query<Q>) -> String {\n    std::fs::read_to_string(q.name)\n}\n",
        encoding="utf-8")
    (root / "README.md").write_text("# app\nAn API.\n", encoding="utf-8")
    if repository == "o/shop":
        (root / "VULN").write_text("", encoding="utf-8")
    return github.CloneResult(revision=REVISION, seconds=0.1, size_kb=40)


class ApprovingReviewer:
    """Answers every review with `publish_fixed`, bound to what the prompt names."""

    def __init__(self):
        self.prompts = []

    def available(self):
        return True

    def ask_structured(self, prompt, schema, *, model, effort=None, timeout_s=600.0, system=None):
        self.prompts.append(prompt)
        fingerprint = re.search(r"Expected finding fingerprint: (\S+)", prompt).group(1)
        verdict = {
            "schema_version": 1, "finding_fingerprint": fingerprint, "reviewed_commit": REVISION,
            "agents": [{"agent": "adversarial_reviewer", "conclusion": "the canary proves the read", "evidence_refs": ["poc.stdout"]}],
            "exploit": {"verdict": "real", "reproduced": True, "oracle_kind": "unique_per_run", "cia": ["confidentiality"],
                        "sink_observed": True, "positive_controls": ["the canary came back"],
                        "negative_controls": ["an absent sibling did not"], "evidence_refs": ["poc"]},
            "fix": {"status": "verified", "diff_sha256": None, "exploit_blocked": True,
                    "legitimate_behavior_preserved": True, "tests": [], "bypasses_tested": ["encoded dots"]},
            "dissent": [], "operational_errors": [], "decision": "publish_fixed"}
        return LLMReply(value=verdict, model=model, duration_s=0.1, cost_usd=0.01)


class FakeSatori:
    """The `satori-v2` commands of a synchronization, as a runner for `SatoriClient`."""

    def __init__(self):
        self.executions = {}       # sync key -> {"id", "repository", "issues": [...], "report", "tags", "playbook"}
        self.calls = []

    def __call__(self, argv, env, timeout_s):
        args = argv[1:]
        self.calls.append(args)
        done = lambda text="", code=0: subprocess.CompletedProcess(argv, code, text, "")  # noqa: E731
        if args[:1] == ["whoami"]:
            return done("Profile: test\nName: Demo\n")
        if args[:1] == ["--json"]:
            args = args[1:]
        if args[:2] == ["reports", "search"]:
            key = args[args.index("--tag") + 1].split(":", 1)[1]
            found = [{"id": self.executions[key]["id"]}] if key in self.executions else []
            return done(json.dumps({"total": len(found), "items": found}))
        if args[:1] == ["local"]:
            stage = Path(args[1])
            tags = {}
            for index, word in enumerate(args):
                if word == "--tag":
                    tags[args[index + 1]] = args[index + 2]
            report = json.loads((stage / "report.json").read_text(encoding="utf-8"))
            identifier = "exec%d" % (len(self.executions) + 1)
            self.executions[tags["sync_key"]] = {
                "id": identifier, "repository": tags["repo"], "tags": tags, "report": report,
                "playbook": (stage / ".satori.yml").read_text(encoding="utf-8"),
                "replay_mode": stat.S_IMODE(os.stat(stage / satori.REPLAY_NAME).st_mode),
                "issues": [{"id": "%s-i%d" % (identifier, number), "source": "TOOL", "repository": tags["repo"],
                            "status": "NEW", "exploitability": "EXPLOITABLE"} for number, _ in enumerate(report["findings"])]}
            return done("{}")
        if args[:1] in (["issues"], ["advisories"]):
            if len(args) > 1 and not args[1].startswith("--"):
                execution = next(item for item in self.executions.values() if item["id"] == args[1])
                return done(json.dumps({"total": len(execution["issues"]), "items": execution["issues"]}))
            return done(json.dumps({"total": 0, "items": []}))
        if args[:1] == ["issue"] and args[2:3] == ["status"]:
            for execution in self.executions.values():
                for issue in execution["issues"]:
                    if issue["id"] == args[1]:
                        issue["status"] = args[3]
            return done("")
        return done("unexpected: %r" % (args,), 2)


class PassTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())
        scanner = self.directory / "rustspector"
        scanner.write_text(FAKE_SCANNER % {"python": sys.executable, "revision": REVISION}, encoding="utf-8")
        scanner.chmod(0o755)
        self.scanner = str(scanner)
        repos = self.directory / "repos.txt"
        repos.write_text("# three repositories\no/shop\nhttps://github.com/o/clean\no/cli\no/missing\n", encoding="utf-8")
        self.repos = str(repos)
        self.patches = [mock.patch.object(github, "clone", fake_clone),
                        mock.patch.object(resources, "docker_cleanup", lambda prefix: 0),
                        # The host's slots of this test only.
                        mock.patch.dict(os.environ, {"XDG_CACHE_HOME": str(self.directory / "cache")})]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)

    def options(self, **changes):
        base = dict(scanner=self.scanner, out=self.directory / "state", repos_file=self.repos, once=True,
                    skip_preflight=True, satori_sync=True, satori_profile="test", static_slots=1, verify_slots=1,
                    min_free_gb=0.0, drain_minutes=1.0)
        base.update(changes)
        return Options(**base)

    def run_pass(self, **changes):
        backend = FakeSatori()
        reviewer = ApprovingReviewer()
        lines = []
        controller = Controller(self.options(**changes), say=lines.append, client=FakeGitHub(),
                                satori_client=satori.SatoriClient(cli="satori-v2", profile="test", runner=backend),
                                claude=reviewer)
        with mock.patch("signal.signal"):
            code = controller.run()
        events = status.read_events(self.directory / "state")
        return code, events, backend, reviewer, lines

    def test_a_clone_holds_the_hosts_download_slot_and_a_scans_wait_is_shown(self):
        held, proxies = [], []

        def recording_clone(repository, dest, **kwargs):
            held.append(resources.slots_in_use()["downloads"][0])
            proxies.append(kwargs.get("proxy"))
            return fake_clone(repository, dest, **kwargs)

        with mock.patch.object(github, "clone", recording_clone):
            code, events, backend, reviewer, lines = self.run_pass()
        self.assertEqual(code, 0, lines)
        self.assertTrue(held and all(count == 1 for count in held), held)
        # Each clone goes through the host's download proxy, which the engine was asked to start.
        self.assertEqual(set(proxies), {"http://127.0.0.1:9"}, proxies)
        self.assertEqual(resources.slots_in_use()["downloads"][0], 0, "let go after each clone")
        self.assertTrue((self.directory / "cache" / "codeql-spector" / "slots" / "downloads" / "0.lock").is_file(),
                        "the engine's lock file")
        waits = [event for event in events if event["type"] == "progress" and event.get("event") == "waiting"]
        self.assertTrue(any(event.get("evidence") == "deterministic 10/10" for event in waits), waits)
        report = status.report(self.directory / "state")
        self.assertIn("HOST SLOTS: deterministic 0/10, ai 0/2, downloads 0/1", report)
        # The budget is shown; the fake engine's proxy never ran, so no minute is.
        self.assertRegex(report, r"DOWNLOAD PROXY: budget (\d+ KB/s|unlimited); not running")

    def test_a_verified_finding_is_reviewed_and_synchronized_and_the_others_are_settled(self):
        code, events, backend, reviewer, lines = self.run_pass()
        self.assertEqual(code, 0, lines)
        finished = {event["repository"]: event["outcome"] for event in events if event["type"] == "repo_finished"}
        self.assertEqual(finished, {"o/shop": "synced", "o/clean": "no-candidates"})
        skipped = {(event["repository"], event["stage"], event["reason"]) for event in events if event["type"] == "repo_skipped"}
        self.assertIn(("o/cli", "precheck", "no-web-framework"), skipped)
        self.assertIn(("o/missing", "discovery", "not-found"), skipped)

        self.assertEqual(len(backend.executions), 1)
        execution = next(iter(backend.executions.values()))
        self.assertEqual(execution["repository"], "o/shop")
        self.assertEqual([issue["status"] for issue in execution["issues"]], ["TP"])
        tags = execution["tags"]
        self.assertEqual(tags["campaign"], "verified_research")
        self.assertEqual(tags["tool"], "codeql")
        self.assertEqual(tags["revision"], REVISION)
        self.assertEqual(tags["security_advisories"], "disabled")
        self.assertIn("dev@project.dev", tags["repository_contact_emails"])
        self.assertIn("/codeql scan --json .", execution["playbook"])
        self.assertIn("--json", execution["playbook"])
        self.assertEqual(execution["replay_mode"], 0o700)
        published = execution["report"]["findings"]
        self.assertEqual([finding["class"] for finding in published], ["path-traversal"], "only what was verified and approved")
        self.assertEqual(published[0]["peer_review"]["decision"], "publish_fixed")
        self.assertEqual(published[0]["fix"]["outcome"], "proven")
        self.assertIn("CVSS 4.0", published[0]["description"])
        self.assertEqual(execution["report"]["git"]["revision"], REVISION)
        self.assertNotIn(str(self.directory), json.dumps(execution["report"]), "no path of this host is published")
        self.assertNotIn("started_build", execution["report"], "how the program was built is the engine's, not published")
        for engine_only in ("start_remedies", "request_shapes", "signin_flows"):
            self.assertNotIn(engine_only, execution["report"], "what the engine's books learn is not published")
        builds = json.loads((self.directory / "state" / "learned-builds.json").read_text(encoding="utf-8"))
        learned = builds["builds"]
        self.assertEqual(learned["o/shop|javascript|."]["plan"]["start"], "node server.js")
        self.assertTrue(any(event["type"] == "build_learned" and event["repository"] == "o/shop" for event in events))
        self.assertEqual(builds["starts"]["o/shop|javascript|.#planned"]["remedies"]["args"], ["serve"])
        requests = json.loads((self.directory / "state" / "learned-requests.json").read_text(encoding="utf-8"))
        self.assertEqual([entry["shape"]["route"] for entry in requests["requests"].values()], ["/files"],
                         "only the shape of the finding that verified")
        self.assertEqual([entry["flow"]["operator"] for entry in requests["signins"].values()], ["sign-in"])
        for kind in ("start_learned", "request_learned", "signin_learned"):
            self.assertTrue(any(event["type"] == kind and event["repository"] == "o/shop" for event in events), kind)

        self.assertEqual(len(reviewer.prompts), 1)
        self.assertIn("canary-file-read", reviewer.prompts[0])

        static = [event for event in events if event["type"] == "stage_finished" and event["stage"] == "static"]
        vulnerable = next(event for event in static if event["repository"] == "o/shop")
        self.assertEqual((vulnerable["candidates"], vulnerable["drivable"]), (2, 1))
        self.assertEqual(vulnerable["undrivable"], {"no-oracle:weak-hashing": 1})
        self.assertTrue(any(event["type"] == "progress" and event["event"] == "runtime_started" for event in events))
        self.assertEqual(events[-1]["type"], "run_finished")
        self.assertEqual(events[-1]["summary"]["verified"], 1)

        store = state.StateDir(self.directory / "state")
        self.assertTrue(store.completed("o/shop", "2027-01-01T00:00:00Z"), "what Satori holds is never analyzed again")
        self.assertTrue(store.completed("o/cli", "2026-12-15T10:00:00Z"))
        self.assertEqual(store.holder(), {})
        runs = list((self.directory / "state" / "runs").iterdir())
        self.assertEqual(list((runs[0] / "checkouts").iterdir()), [], "checkouts are removed once a repository is settled")
        self.assertTrue(list((runs[0] / "peer-reviews").rglob("verdict.json")))
        summary = status.collect(self.directory / "state")
        self.assertEqual(summary["sync"]["issues"], 1)
        self.assertEqual(summary["decisions"], {"publish_fixed": 1})

    def test_a_second_pass_over_named_repositories_never_duplicates_a_report(self):
        self.run_pass()
        code, events, backend, _reviewer, _lines = self.run_pass()
        self.assertEqual(code, 0)
        # Named repositories are analyzed again, and the evidence is the same: the sync is
        # recognized as done and Satori gets nothing new.
        finished = {event["repository"]: event["outcome"] for event in events if event["type"] == "repo_finished"}
        self.assertEqual(finished, {"o/shop": "synced", "o/clean": "no-candidates"})
        self.assertEqual(backend.executions, {})
        syncs = [event for event in events if event["type"] == "stage_finished" and event["stage"] == "sync"]
        self.assertEqual([(event["success"], event.get("duplicate")) for event in syncs], [(True, True)])

    def test_a_repository_a_pass_did_not_settle_is_taken_up_by_the_next(self):
        # A pass that was handed a repository and ended before settling it (here: recorded by hand).
        store = state.StateDir(self.directory / "state")
        store.acquire()
        store.note_handed({"full_name": "o/shop", "pushed_at": util_now_iso(), "default_branch": "main", "license": "MIT", "stars": 3})
        store.release()
        empty = self.directory / "none.txt"
        empty.write_text("o/missing\n", encoding="utf-8")
        # The next pass searches (here: finds nothing new) and still analyzes it.
        backend, reviewer = FakeSatori(), ApprovingReviewer()
        controller = Controller(self.options(repos_file=None, terms=(), licenses=(), sweep=False), say=lambda line: None,
                                client=NoResults(), satori_client=satori.SatoriClient(cli="satori-v2", profile="test", runner=backend),
                                claude=reviewer)
        with mock.patch("signal.signal"):
            self.assertEqual(controller.run(), 0)
        events = status.read_events(self.directory / "state")
        finished = {event["repository"]: event["outcome"] for event in events if event["type"] == "repo_finished"}
        self.assertEqual(finished, {"o/shop": "synced"})
        self.assertEqual(state.StateDir(self.directory / "state").unsettled(), [])

    def test_a_named_repository_goes_through_the_same_stages_and_is_analyzed_again(self):
        self.run_pass(satori_sync=False)
        # A second pass naming them: what an earlier pass settled is analyzed again, and the
        # regular filters still apply (the repository without a supported framework is skipped).
        code, events, _backend, _reviewer, _lines = self.run_pass(
            satori_sync=False, repos_file=None, repos=("o/shop", "o/cli"), codeql_query_test=True)
        self.assertEqual(code, 0)
        finished = {event["repository"]: event["outcome"] for event in events if event["type"] == "repo_finished"}
        self.assertEqual(finished, {"o/shop": "verified"})
        skipped = {(event["repository"], event["reason"]) for event in events if event["type"] == "repo_skipped"}
        self.assertIn(("o/cli", "no-web-framework"), skipped)
        logs = sorted((self.directory / "state" / "runs").rglob("o__shop.static.log"))
        self.assertIn("--codeql-query-test", logs[-1].read_text(encoding="utf-8"))

    def test_codeql_runs_once_per_revision_of_a_named_repository_and_of_the_packs(self):
        packs = self.directory / "packs-111"
        packs.mkdir()
        link = self.directory / "packs"
        link.symlink_to(packs.name)
        self.run_pass(satori_sync=False, packs=str(link))
        self.run_pass(satori_sync=False, packs=str(link))
        # New packs: the next pass runs CodeQL again.
        newer = self.directory / "packs-222"
        newer.mkdir()
        link.unlink()
        link.symlink_to(newer.name)
        code, events, _backend, _reviewer, _lines = self.run_pass(satori_sync=False, packs=str(link))
        self.assertEqual(code, 0)
        logs = sorted((self.directory / "state" / "runs").rglob("o__shop.static.log"))
        self.assertEqual(len(logs), 3)
        said = [log.read_text(encoding="utf-8") for log in logs]
        self.assertIn("--keep-sarif", said[0])
        self.assertIn("--sarif", said[1].replace("--keep-sarif", ""))
        self.assertIn("--keep-sarif", said[2])
        every = [json.loads(line) for line in (self.directory / "state" / "events.jsonl").read_text(encoding="utf-8").splitlines()]
        static = [event for event in every
                  if event["type"] == "stage_finished" and event["stage"] == "static" and event["repository"] == "o/shop"]
        self.assertEqual([bool(event.get("reused_analysis")) for event in static], [False, True, False])
        self.assertEqual(len(list((self.directory / "state" / "sarif-cache").glob("o__shop-*.sarif"))), 2)
        self.assertEqual(list((self.directory / "state" / "sarif-cache").glob("*.partial")), [])

    def test_without_the_sync_the_approved_findings_stay_on_disk(self):
        code, events, backend, _reviewer, _lines = self.run_pass(satori_sync=False)
        self.assertEqual(code, 0)
        self.assertEqual(backend.executions, {})
        finished = {event["repository"]: event["outcome"] for event in events if event["type"] == "repo_finished"}
        self.assertEqual(finished["o/shop"], "verified")
        kept = list((self.directory / "state" / "runs").rglob("*.publishable.json"))
        self.assertEqual(len(kept), 1)
        record = json.loads(kept[0].read_text(encoding="utf-8"))
        self.assertEqual(record["findings"][0]["peer_review"]["decision"], "publish_fixed")
        self.assertNotIn(str(self.directory), json.dumps(record))

        # What stayed on disk is sent later, once, without analyzing anything again.
        from rsonline import pipeline

        later = FakeSatori()
        client = satori.SatoriClient(cli="satori-v2", profile="test", runner=later)
        store = state.StateDir(self.directory / "state")
        said = []
        self.assertEqual(pipeline.resync(store, client, said.append), (1, 0))
        execution = next(iter(later.executions.values()))
        self.assertEqual((execution["repository"], [issue["status"] for issue in execution["issues"]]), ("o/shop", ["TP"]))
        self.assertEqual(execution["tags"]["security_advisories"], "disabled")
        self.assertEqual(pipeline.resync(store, client, said.append), (0, 0), "nothing is sent twice")
        self.assertEqual(len(later.executions), 1)

    def test_a_repository_satori_already_holds_is_not_analyzed(self):
        backend = FakeSatori()
        original = backend.__call__

        def listing(argv, env, timeout_s):
            args = argv[1:]
            if args[:2] == ["--json", "issues"] and "--page" in args:
                return subprocess.CompletedProcess(argv, 0, json.dumps({"total": 1, "items": [{"repository": "O/Shop"}]}), "")
            return original(argv, env, timeout_s)

        controller = Controller(self.options(), say=lambda line: None, client=FakeGitHub(),
                                satori_client=satori.SatoriClient(cli="satori-v2", profile="test", runner=listing),
                                claude=ApprovingReviewer())
        with mock.patch("signal.signal"):
            self.assertEqual(controller.run(), 0)
        events = status.read_events(self.directory / "state")
        self.assertIn(("o/shop", "already-reported"),
                      {(event["repository"], event["reason"]) for event in events if event["type"] == "repo_skipped"})
        self.assertEqual(backend.executions, {})


if __name__ == "__main__":
    unittest.main()

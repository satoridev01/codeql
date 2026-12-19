import os
import queue
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from rsonline import cli, resources, state
from rsonline import pipeline as pipeline_module
from rsonline.discover import RepoCandidate


class SyncRetryTest(unittest.TestCase):
    def test_only_a_transient_failure_is_tried_again(self):
        self.assertTrue(pipeline_module.transient_sync_error(
            "satori local --sync failed: ERROR: request to Satori timed out (ReadTimeout)"))
        self.assertTrue(pipeline_module.transient_sync_error("HTTP 503 Service Unavailable"))
        self.assertFalse(pipeline_module.transient_sync_error("the token was refused"))
        self.assertFalse(pipeline_module.transient_sync_error(None))


class VerifyArgvTest(unittest.TestCase):
    def argv(self, *arguments):
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, True)
        options = cli.options_from(cli.parser().parse_args(["--out", out, "--no-fix", "--verify-timeout", "2700"] + list(arguments)))
        made = pipeline_module.Pipeline(options, state.StateDir(out), None, stop=lambda: False, hard_stop=lambda: False)
        job = made.new_job(RepoCandidate(full_name="o/r", language="Rust"))
        job.checkout, job.candidates_path = Path(out) / "checkout", Path(out) / "candidates.json"
        return options, made._verify_argv(job, Path(out) / "spector.json", Path(out) / "report.json", ())

    def test_the_reserve_may_start_candidates_in_the_first_half_of_the_verify_time(self):
        options, argv = self.argv()
        self.assertTrue(options.reserve)
        self.assertEqual(argv[argv.index("--reserve-until") + 1], "1350")
        self.assertTrue(options.summary()["reserve"])

    def test_no_reserve_is_asked_for_with_no_reserve(self):
        options, argv = self.argv("--no-reserve")
        self.assertFalse(options.reserve)
        self.assertNotIn("--reserve-until", argv)
        self.assertIn("--max-candidates", argv)
        self.assertNotIn("--max-programs", argv)
        self.assertNotIn("--plan-by-model", argv)
        _, planned = self.argv("--plan-by-model")
        self.assertIn("--plan-by-model", planned)

    def test_a_training_repository_builds_every_lab_its_findings_are_in(self):
        _, argv = self.argv("--verify-intentionally-vulnerable")
        self.assertEqual(argv[argv.index("--max-programs") + 1], str(pipeline_module.TRAINING_PROGRAMS))



class CatalogTest(unittest.TestCase):
    def test_every_class_the_adapter_drives_is_one_the_pass_drives(self):
        # The adapter's catalog (`src/classes.rs`) is where an oracle is mapped to a class: a
        # class it drives that the pass does not know would be skipped before verification.
        import re
        catalog = (Path(__file__).resolve().parents[2] / "src" / "classes.rs").read_text(encoding="utf-8")
        driven = set()
        for entry in catalog.split("ClassInfo {")[1:]:
            name = re.search(r'class: "([a-z0-9-]+)"', entry)
            if name and "Drive::Driven(" in entry.split("description:")[0]:
                driven.add(name.group(1))
        self.assertTrue(driven, "the catalog was read")
        self.assertEqual(sorted(driven - pipeline_module.DRIVEN_CLASSES), [])

    def test_a_page_and_a_native_socket_are_driven(self):
        page = {"class": "xss", "severity": "high", "entry": {"kind": "browser", "route": "/"}}
        socket = {"class": "memory-corruption", "severity": "critical", "entry": {"kind": "socket", "route": ""}}
        self.assertIsNone(pipeline_module.is_drivable(page, "medium"))
        self.assertIsNone(pipeline_module.is_drivable(socket, "medium"))


class VerifyQueueTest(unittest.TestCase):
    def pipeline(self, *arguments):
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, True)
        packs = Path(out) / "packs-111"
        packs.mkdir()
        options = cli.options_from(cli.parser().parse_args(["--out", out, "--no-fix", "--packs", str(packs)] + list(arguments)))
        return pipeline_module.Pipeline(options, state.StateDir(out), None, stop=lambda: False, hard_stop=lambda: False)

    def test_the_most_promising_analyzed_repository_is_verified_first(self):
        ranked = resources.Ranked(lambda job: job["rank"])
        for name, rank in (("first-in", 1.0), ("promising", 30.0), ("middle", 5.0)):
            ranked.put({"name": name, "rank": rank})
        self.assertEqual(ranked.qsize(), 3)
        self.assertEqual([ranked.get(timeout=0.1)["name"] for _ in range(3)], ["promising", "middle", "first-in"])
        self.assertTrue(ranked.empty())
        with self.assertRaises(queue.Empty):
            ranked.get(timeout=0.05)
        with self.assertRaises(queue.Empty):
            ranked.get_nowait()

    def test_a_repositorys_promise_is_the_rate_of_its_best_drivable_classes(self):
        made = self.pipeline()
        made._class_yields = (time.monotonic(), {"ssrf": 0.4, "log-injection": 0.2, "path-traversal": 0.01})
        job = made.new_job(RepoCandidate(full_name="o/r", language="Go"))
        job.drivable = ["a", "b"]
        candidates = [{"fingerprint": "a", "class": "ssrf"}, {"fingerprint": "b", "class": "log-injection"},
                      {"fingerprint": "c", "class": "ssrf"}]
        strong = made.verify_promise(job, candidates)
        job.drivable = ["c"]
        weak = made.verify_promise(job, [{"fingerprint": "c", "class": "path-traversal"}])
        self.assertGreater(strong, weak)
        self.assertAlmostEqual(strong, 60.0, places=1)

    def test_a_discovered_repository_keeps_its_codeql_log_for_the_next_pass(self):
        made = self.pipeline()
        job = made.new_job(RepoCandidate(full_name="o/found", language="Go"))
        self.assertIsNone(made.sarif_cache(job), "no revision, no cache")
        job.revision = "abc123"
        cached = made.sarif_cache(job)
        self.assertIsNotNone(cached)
        cached.write_text("{}", encoding="utf-8")
        old = cached.with_name("o__old-0.sarif")
        old.write_text("{}", encoding="utf-8")
        stale = time.time() - (pipeline_module.SARIF_CACHE_DAYS + 1) * 86400
        os.utime(old, (stale, stale))
        self.assertEqual(made.prune_sarif_cache(), 1)
        self.assertTrue(cached.is_file())
        self.assertFalse(old.exists())


if __name__ == "__main__":
    unittest.main()

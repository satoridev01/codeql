import shutil
import tempfile
import unittest
from pathlib import Path

from rsonline import cli, state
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

    def test_a_training_repository_builds_every_lab_its_findings_are_in(self):
        _, argv = self.argv("--verify-intentionally-vulnerable")
        self.assertEqual(argv[argv.index("--max-programs") + 1], str(pipeline_module.TRAINING_PROGRAMS))


if __name__ == "__main__":
    unittest.main()

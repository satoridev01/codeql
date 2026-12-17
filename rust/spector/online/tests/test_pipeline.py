import unittest

from rsonline import pipeline as pipeline_module


class SyncRetryTest(unittest.TestCase):
    def test_only_a_transient_failure_is_tried_again(self):
        self.assertTrue(pipeline_module.transient_sync_error(
            "satori local --sync failed: ERROR: request to Satori timed out (ReadTimeout)"))
        self.assertTrue(pipeline_module.transient_sync_error("HTTP 503 Service Unavailable"))
        self.assertFalse(pipeline_module.transient_sync_error("the token was refused"))
        self.assertFalse(pipeline_module.transient_sync_error(None))


if __name__ == "__main__":
    unittest.main()

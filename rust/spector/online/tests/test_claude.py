"""The locked-down model client: its command line, the environment of the child, reply
decoding, and the gates that a usage limit and an exhausted budget close. No model is
called: every process is a fake, or a script this test writes."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rsonline import claude  # noqa: E402
from rsonline.claude import (  # noqa: E402
    GATE, ClaudeCLI, LLMError, LLMUnavailable, child_environment, decode_json_reply, reset_gate, usage_limit_reset,
)


def envelope(result, **extra):
    data = {"type": "result", "is_error": False, "result": result, "total_cost_usd": 0.01, "session_id": "s1"}
    data.update(extra)
    return json.dumps(data)


class Runner:
    """Stands in for the CLI: records each call and answers with the next canned output."""

    def __init__(self, *outputs):
        self.outputs = list(outputs)
        self.calls = []

    def __call__(self, argv, prompt, env, cwd, timeout_s):
        self.calls.append({"argv": list(argv), "prompt": prompt, "env": dict(env), "cwd": cwd, "timeout": timeout_s,
                           "cwd_entries": os.listdir(cwd)})
        out = self.outputs.pop(0)
        if isinstance(out, Exception):
            raise out
        code, stdout, stderr = out if isinstance(out, tuple) else (0, out, "")
        return subprocess.CompletedProcess(argv, code, stdout, stderr)


class GateCase(unittest.TestCase):
    def setUp(self):
        # The pause every pass on a host shares lives in the cache directory: a test's own.
        patcher = mock.patch.dict(os.environ, {"RUSTSPECTOR_CACHE": tempfile.mkdtemp()})
        patcher.start()
        self.addCleanup(patcher.stop)
        reset_gate()
        self.addCleanup(reset_gate)


class LockdownTest(GateCase):
    def test_argv_switches_every_capability_off_and_the_prompt_goes_on_stdin(self):
        runner = Runner(envelope('```json\n{"plans": []}\n```'))
        reply = ClaudeCLI(runner=runner, env={}).ask_structured("PROMPT", {"type": "object"}, model="m1", timeout_s=7, system="SYS")
        self.assertEqual(reply.value, {"plans": []})
        self.assertEqual((reply.model, reply.cost_usd, reply.session_id), ("m1", 0.01, "s1"))
        call = runner.calls[0]
        argv = call["argv"]
        self.assertEqual(argv[:4], ["claude", "-p", "--model", "m1"])
        for flag in ("--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--output-format") + 1], "json")
        self.assertEqual(argv[argv.index("--tools") + 1], "")
        self.assertEqual(argv[argv.index("--allowedTools") + 1], "")
        self.assertEqual(argv[argv.index("--permission-mode") + 1], "dontAsk")
        self.assertEqual(argv[argv.index("--setting-sources") + 1], "")
        self.assertEqual(argv[argv.index("--system-prompt") + 1], "SYS")
        self.assertEqual(call["prompt"], "PROMPT")
        self.assertNotIn("PROMPT", argv)
        self.assertEqual(call["timeout"], 7)

    def test_the_working_directory_is_empty_temporary_and_removed(self):
        runner = Runner(envelope('{"hello": 1}'))
        reply = ClaudeCLI(runner=runner, env={}).ask_structured("p", {"type": "object"}, model="m")
        self.assertEqual(reply.value, {"hello": 1})
        call = runner.calls[0]
        self.assertTrue(os.path.basename(call["cwd"]).startswith("rustspector-llm-"))
        self.assertEqual(call["cwd_entries"], [])
        self.assertFalse(os.path.exists(call["cwd"]))
        self.assertNotIn("--system-prompt", call["argv"])

    def test_the_child_sees_only_the_allowlisted_environment(self):
        source = {"PATH": "/bin", "HOME": "/home/u", "LANG": "C", "CLAUDE_CONFIG_DIR": "/c", "HTTPS_PROXY": "http://p",
                  "GITHUB_TOKEN": "ghp_secret", "GITHUB_TOKENS": "a,b", "SATORI_TOKEN": "sat", "AWS_SECRET_ACCESS_KEY": "k",
                  "DOCKER_HOST": "tcp://d", "RUSTSPECTOR_GITHUB_TOKENS_FILE": "/f", "ANTHROPIC_API_KEY": "stale",
                  "ANTHROPIC_AUTH_TOKEN": "stale", "ANTHROPIC_BASE_URL": "https://old", "ANTHROPIC_MODEL": "x"}
        self.assertEqual(child_environment(source), {"PATH": "/bin", "HOME": "/home/u", "LANG": "C",
                                                     "CLAUDE_CONFIG_DIR": "/c", "HTTPS_PROXY": "http://p"})
        runner = Runner(envelope("{}"))
        ClaudeCLI(runner=runner, env=source).ask_structured("p", {"type": "object"}, model="m")
        self.assertEqual(runner.calls[0]["env"], child_environment(source))
        self.assertTrue(set(runner.calls[0]["env"]) <= claude.SAFE_ENV_NAMES)

    def test_llm_variables_become_the_cli_variables_and_replace_inherited_ones(self):
        env = child_environment({"PATH": "/bin", "ANTHROPIC_API_KEY": "stale", "LLM_API_KEY": "k",
                                 "LLM_BASE_URL": "https://llm.example"})
        self.assertEqual(env, {"PATH": "/bin", "ANTHROPIC_API_KEY": "k", "ANTHROPIC_AUTH_TOKEN": "k",
                               "ANTHROPIC_BASE_URL": "https://llm.example"})
        self.assertFalse(any(name.startswith("LLM_") for name in env))

    def test_without_an_explicit_environment_the_process_environment_is_filtered(self):
        with mock.patch.dict(os.environ, {"PATH": "/bin", "GITHUB_TOKEN": "ghp_x", "ANTHROPIC_API_KEY": "stale",
                                          "LLM_API_KEY": "fresh"}, clear=True):
            self.assertEqual(child_environment(), {"PATH": "/bin", "ANTHROPIC_API_KEY": "fresh",
                                                   "ANTHROPIC_AUTH_TOKEN": "fresh"})

    def test_an_oversized_prompt_is_refused_before_anything_runs(self):
        runner = Runner(envelope("{}"))
        with mock.patch.object(claude, "MAX_PROMPT_CHARS", 10):
            with self.assertRaises(LLMError):
                ClaudeCLI(runner=runner, env={}).ask_structured("x" * 11, {"type": "object"})
        self.assertEqual(runner.calls, [])

    def test_a_missing_cli_is_unavailable_and_nothing_is_started(self):
        cli = ClaudeCLI(binary="/nonexistent/rustspector-test-no-such-cli", env={})
        self.assertFalse(cli.available())
        with self.assertRaises(LLMUnavailable) as raised:
            cli.ask_structured("p", {"type": "object"}, model="m")
        self.assertIn("not installed", str(raised.exception))
        self.assertTrue(ClaudeCLI(runner=Runner(), env={}).available())

    def test_a_cli_that_cannot_start_or_times_out_is_an_error(self):
        cli = ClaudeCLI(runner=Runner(OSError("exec format error"), LLMError("the model call timed out after 5s")),
                        env={})
        with self.assertRaises(LLMError) as raised:
            cli.ask_structured("p", {"type": "object"}, model="m")
        self.assertIn("could not run", str(raised.exception))
        self.assertNotIsInstance(raised.exception, LLMUnavailable)
        with self.assertRaises(LLMError) as raised:
            cli.ask_structured("p", {"type": "object"}, model="m")
        self.assertIn("timed out", str(raised.exception))


class ReplyTest(GateCase):
    def test_decode_json_reply(self):
        self.assertEqual(decode_json_reply('Sure: {"a": 1} trailing'), {"a": 1})
        self.assertEqual(decode_json_reply("[1, 2]"), [1, 2])
        self.assertEqual(decode_json_reply('```json\n{"a": [1, {"b": 2}]}\n```\nDone.'), {"a": [1, {"b": 2}]})
        self.assertEqual(decode_json_reply('```\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(decode_json_reply('a set {x} then {"ok": true}'), {"ok": True})
        for text in ("no json here", "", None, "{broken"):
            with self.assertRaises(LLMError):
                decode_json_reply(text)

    def test_a_cost_that_is_no_number_is_none(self):
        reply = ClaudeCLI(runner=Runner(envelope(None, total_cost_usd="n/a", structured_output={})), env={}).ask_structured("p", {"type": "object"}, model="m")
        self.assertEqual((reply.value, reply.cost_usd), ({}, None))

    def test_a_reply_needs_a_json_value(self):
        with self.assertRaises(LLMError):
            ClaudeCLI(runner=Runner(envelope("I cannot answer that.")), env={}).ask_structured("p", {"type": "object"})

    def test_ask_structured_binds_the_schema_and_returns_the_validated_object(self):
        schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}}
        runner = Runner(envelope("", structured_output={"ok": True}))
        reply = ClaudeCLI(runner=runner, env={}).ask_structured("p", schema, model="opus", effort="medium",
                                                                 timeout_s=30)
        self.assertEqual(reply.value, {"ok": True})
        argv = runner.calls[0]["argv"]
        self.assertEqual(json.loads(argv[argv.index("--json-schema") + 1]), schema)
        self.assertNotIn(" ", argv[argv.index("--json-schema") + 1])
        self.assertIn("--restricted", argv)
        self.assertEqual(argv[argv.index("--permission-prompts") + 1], "none")
        self.assertEqual(argv[argv.index("--effort") + 1], "medium")
        self.assertEqual(argv[argv.index("--model") + 1], "opus")
        self.assertEqual(argv[argv.index("--tools") + 1], "")
        self.assertEqual(runner.calls[0]["timeout"], 30)

    def test_ask_structured_defaults_and_fallbacks(self):
        runner = Runner(envelope('Here it is: {"ok": false}'), envelope("nothing structured"))
        cli = ClaudeCLI(runner=runner, env={})
        reply = cli.ask_structured("p", {"type": "object"}, model="m")
        self.assertEqual(reply.value, {"ok": False})                  # no structured_output: the text is decoded
        self.assertNotIn("--effort", runner.calls[0]["argv"])
        self.assertEqual(runner.calls[0]["timeout"], 600.0)
        with self.assertRaises(LLMError):
            cli.ask_structured("p", {"type": "object"}, model="m")

    def test_a_structured_reply_made_with_subagents_is_refused(self):
        for stats, refused in (({"spawned": 2}, True), ({"spawned": 0}, False), ({}, False), (None, False)):
            runner = Runner(envelope("", structured_output={"ok": True}, subagent_stats=stats))
            cli = ClaudeCLI(runner=runner, env={})
            if refused:
                with self.assertRaises(LLMError) as raised:
                    cli.ask_structured("p", {"type": "object"}, model="m")
                self.assertIn("subagents", str(raised.exception))
            else:
                self.assertEqual(cli.ask_structured("p", {"type": "object"}, model="m").value, {"ok": True})


class GateTest(GateCase):
    def test_a_usage_limit_pauses_every_caller_until_the_reset(self):
        runner = Runner(envelope("You've hit your limit · resets 3pm", is_error=True), envelope("{}"))
        cli = ClaudeCLI(runner=runner, env={})
        with self.assertRaises(LLMUnavailable):
            cli.ask_structured("p", {"type": "object"})
        self.assertGreater(GATE.paused_until, time.time())
        other = Runner(envelope("{}"))
        with self.assertRaises(LLMUnavailable) as raised:
            ClaudeCLI(runner=other, env={}).ask_structured("p", {"type": "object"})             # another client of the same process
        self.assertIn("usage limit", str(raised.exception))
        self.assertEqual((len(runner.calls), len(other.calls)), (1, 0))
        # Recorded for every pass on the host (the engine reads the same file).
        self.assertGreater(claude.shared_pause(), time.time())
        GATE.paused_until = time.time() - 1                           # the reset time has passed
        os.remove(claude.pause_file())
        self.assertEqual(cli.ask_structured("p", {"type": "object"}).value, {})

    def test_the_accounts_five_hour_limit_message_is_a_usage_limit_in_utc(self):
        now = datetime(2026, 12, 18, 10, 39, tzinfo=timezone.utc)
        reset = claude.usage_limit_reset("You've hit your 5-hour limit \u00b7 resets 10:40am (UTC)", now)
        self.assertEqual(datetime.fromtimestamp(reset, timezone.utc), datetime(2026, 12, 18, 10, 41, tzinfo=timezone.utc))

    def test_a_usage_limit_printed_without_an_envelope_also_pauses(self):
        runner = Runner((1, "", "Claude usage limit reached. Your limit resets at 9:30am"))
        with self.assertRaises(LLMUnavailable):
            ClaudeCLI(runner=runner, env={}).ask_structured("p", {"type": "object"}, model="m")
        self.assertGreater(GATE.paused_until, time.time())

    def test_reset_gate_reopens_model_calls(self):
        GATE.pause(time.time() + 3600)
        GATE.exhaust()
        with self.assertRaises(LLMUnavailable):
            GATE.check()
        reset_gate()
        GATE.check()
        self.assertEqual((GATE.paused_until, GATE.budget_exhausted), (0.0, False))

    def test_a_pause_is_never_shortened(self):
        later = time.time() + 7200
        GATE.pause(later)
        GATE.pause(time.time() + 60)
        self.assertEqual(GATE.paused_until, later)

    def test_usage_limit_reset_time(self):
        now = datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc)

        def at(text):
            return datetime.fromtimestamp(usage_limit_reset(text, now), timezone.utc)

        self.assertEqual(at("usage limit reached, resets 3pm"), datetime(2026, 12, 6, 15, 1, tzinfo=timezone.utc))
        self.assertEqual(at("rate limit: resets at 11:30am"), datetime(2026, 12, 6, 11, 31, tzinfo=timezone.utc))
        self.assertEqual(at("limit reached. Reset at 12am"), datetime(2026, 12, 7, 0, 1, tzinfo=timezone.utc))
        self.assertEqual(at("hit your limit, resets 9am"), datetime(2026, 12, 7, 9, 1, tzinfo=timezone.utc))
        self.assertEqual(at("out of extra usage, resets 17:45"), datetime(2026, 12, 6, 17, 46, tzinfo=timezone.utc))
        five_hours = now + timedelta(hours=5)
        self.assertEqual(at("usage limit reached"), five_hours)
        self.assertEqual(at("usage limit reached, resets 99"), five_hours)
        self.assertIsNone(usage_limit_reset("some other failure", now))
        self.assertIsNone(usage_limit_reset("", now))
        self.assertGreater(usage_limit_reset("usage limit reached"), time.time())

    def test_an_exhausted_budget_switches_model_calls_off(self):
        for failure in ((1, "", "API Error: 402 budget"),
                        envelope("Payment required", is_error=True, api_error_status=402),
                        (1, '{"error": "budget_exhausted"}', "")):
            reset_gate()
            runner = Runner(failure, envelope("{}"))
            cli = ClaudeCLI(runner=runner, env={})
            for _attempt in range(2):
                with self.assertRaises(LLMUnavailable) as raised:
                    cli.ask_structured("p", {"type": "object"})
                self.assertIn("budget", str(raised.exception))
            self.assertEqual(len(runner.calls), 1)
            self.assertTrue(GATE.budget_exhausted)

    def test_other_failures_raise_without_closing_the_gate(self):
        runner = Runner(envelope("Invalid API key", is_error=True, api_error_status=401), (3, "", "segfault"),
                        (0, "not json at all", ""), envelope('{"ok": 1}'))
        cli = ClaudeCLI(runner=runner, env={})
        for needle in ("Invalid API key", "segfault", "not json at all"):
            with self.assertRaises(LLMError) as raised:
                cli.ask_structured("p", {"type": "object"})
            self.assertNotIsInstance(raised.exception, LLMUnavailable)
            self.assertIn(needle, str(raised.exception))
        self.assertEqual(cli.ask_structured("p", {"type": "object"}).value, {"ok": 1})

    def test_a_failure_message_never_carries_a_credential(self):
        key = "llm-key-0123456789abcdef"
        runner = Runner(envelope("401 for key %s and sk-ant-REDACTME0123456789abcdef" % key, is_error=True),
                        (2, "", "bad token %s" % key), OSError("cannot exec with %s" % key))
        cli = ClaudeCLI(runner=runner, env={"PATH": "/bin", "LLM_API_KEY": key})
        for _attempt in range(3):
            with self.assertRaises(LLMError) as raised:
                cli.ask_structured("p", {"type": "object"}, model="m")
            self.assertNotIn(key, str(raised.exception))
            self.assertNotIn("sk-ant-REDACTME", str(raised.exception))
            self.assertIn("[redacted]", str(raised.exception))


FAKE_CLI = """#!{python}
import json, os, sys
prompt = sys.stdin.read()
if prompt == "sleep":
    import time
    time.sleep(60)
print(json.dumps({{"type": "result", "is_error": False, "session_id": "fake", "total_cost_usd": 0.5,
                  "result": json.dumps({{"prompt": prompt, "argv": sys.argv[1:], "cwd": os.getcwd(),
                                         "env": sorted(os.environ)}})}}))
"""


class ProcessTest(GateCase):
    """The real runner, against a script that stands in for the CLI."""

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.binary = Path(self.dir.name) / "fake-model-cli"
        self.binary.write_text(FAKE_CLI.format(python=sys.executable), encoding="utf-8")
        self.binary.chmod(self.binary.stat().st_mode | stat.S_IXUSR)

    def test_the_default_runner_feeds_the_prompt_and_reads_the_envelope(self):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GITHUB_TOKEN": "ghp_never", "LLM_API_KEY": "k" * 20}
        cli = ClaudeCLI(binary=str(self.binary), env=env)
        self.assertTrue(cli.available())
        reply = cli.ask_structured("what is proven?", {"type": "object"}, model="m9", timeout_s=30)
        self.assertEqual(reply.value["prompt"], "what is proven?")
        self.assertEqual(reply.value["argv"][:3], ["-p", "--model", "m9"])
        self.assertTrue(os.path.basename(reply.value["cwd"]).startswith("rustspector-llm-"))
        self.assertFalse(os.path.exists(reply.value["cwd"]))
        self.assertIn("ANTHROPIC_API_KEY", reply.value["env"])
        self.assertNotIn("GITHUB_TOKEN", reply.value["env"])
        self.assertNotIn("LLM_API_KEY", reply.value["env"])
        self.assertEqual((reply.cost_usd, reply.session_id), (0.5, "fake"))
        self.assertGreaterEqual(reply.duration_s, 0.0)

    def test_the_default_runner_stops_a_call_at_its_time_limit(self):
        cli = ClaudeCLI(binary=str(self.binary), env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
        started = time.monotonic()
        with self.assertRaises(LLMError) as raised:
            cli.ask_structured("sleep", {"type": "object"}, model="m", timeout_s=0.3)
        self.assertIn("timed out", str(raised.exception))
        self.assertNotIsInstance(raised.exception, LLMUnavailable)
        self.assertLess(time.monotonic() - started, 30)


if __name__ == "__main__":
    unittest.main()

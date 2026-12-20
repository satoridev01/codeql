"""Tokens, the rate-limit-aware client and the hardened clone (`rsonline.github`).

No test opens a connection: the client talks to a scripted transport, and a clone either runs
against a repository made in a temporary directory or against a recorded `util.run`.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rsonline import github as gh  # noqa: E402
from rsonline import util  # noqa: E402

A = "tokenAAAAAAAAAAAAAAAA"
B = "tokenBBBBBBBBBBBBBBBB"


class Call:
    def __init__(self, method, url, headers, body, limit):
        self.method, self.url, self.headers, self.body, self.limit = method, url, headers, body, limit

    @property
    def token(self):
        value = self.headers.get("Authorization")
        return value[len("Bearer "):] if value else None


class FakeHttp:
    """A scripted transport: `handler(call)` answers an `HttpResponse` or an exception to raise."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def get(self, url, headers, timeout, limit=None):
        return self._answer(Call("GET", url, dict(headers), None, limit))

    def post(self, url, headers, body, timeout):
        return self._answer(Call("POST", url, dict(headers), body, None))

    def _answer(self, call):
        self.calls.append(call)
        out = self.handler(call)
        if isinstance(out, Exception):
            raise out
        return out

    @property
    def tokens(self):
        return [call.token for call in self.calls]


def answer(payload=None, status=200, headers=None, body=None):
    if body is None:
        body = json.dumps({} if payload is None else payload).encode("utf-8")
    return gh.HttpResponse(status, dict(headers or {}), body)


def budget(remaining, reset=4600, resource=None, limit=None):
    headers = {"X-RateLimit-Remaining": str(remaining), "X-RateLimit-Reset": str(reset)}
    if resource:
        headers["X-RateLimit-Resource"] = resource
    if limit is not None:
        headers["X-RateLimit-Limit"] = str(limit)
    return headers


class Harness:
    """A client on a fake transport and a fake clock that only a sleep advances (it starts at 1000)."""

    def __init__(self, handler, tokens=(A, B), **options):
        self.sleeps = []
        self.http = FakeHttp(handler)
        options.setdefault("search_interval", 0)
        options.setdefault("core_interval", 0)
        self.client = gh.GitHubClient(list(tokens), http=self.http, sleep=self.sleeps.append, clock=self.now, **options)

    def now(self):
        return 1000.0 + sum(self.sleeps)

    @property
    def slept(self):
        return round(sum(self.sleeps), 6)


class Tokens(unittest.TestCase):
    def test_a_clone_reset_midway_is_one_http2_failure(self):
        said = "error: RPC failed; curl 92 HTTP/2 stream 5 was not closed cleanly: CANCEL (err 8)\nfatal: early EOF"
        self.assertTrue(gh._HTTP2_RESET.search(said))
        self.assertIsNone(gh._HTTP2_RESET.search("fatal: repository 'https://github.com/o/r/' not found"))

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home, True)

    def test_the_list_wins_over_the_single_token_and_repetitions_are_dropped(self):
        env = {"GITHUB_TOKENS": " %s, %s  %s\n%s," % (A, B, A, "third-token"), "GITHUB_TOKEN": "single", "HOME": self.home}
        self.assertEqual(gh.load_tokens(env), [A, B, "third-token"])
        self.assertEqual(gh.load_tokens({"GITHUB_TOKENS": " , ", "GITHUB_TOKEN": " single ", "HOME": self.home}), ["single"])

    def test_the_file_is_read_when_the_environment_names_no_token(self):
        named = Path(self.home) / "elsewhere"
        named.write_text("# the scanning accounts\n%s\n\n  %s  # second\n%s\n" % (A, B, A), encoding="utf-8")
        self.assertEqual(gh.load_tokens({"RUSTSPECTOR_GITHUB_TOKENS_FILE": str(named), "HOME": self.home}), [A, B])
        self.assertEqual(gh.load_tokens({"HOME": self.home}), [])
        default = Path(self.home) / ".config" / "rustspector" / "github-tokens"
        default.parent.mkdir(parents=True)
        default.write_text(B + "\n", encoding="utf-8")
        self.assertEqual(gh.load_tokens({"HOME": self.home}), [B])
        self.assertEqual(gh.load_tokens({"RUSTSPECTOR_GITHUB_TOKENS_FILE": str(Path(self.home) / "missing"),
                                         "HOME": self.home}), [])

    def test_the_client_shows_no_token(self):
        client = gh.GitHubClient([A, B, A], http=FakeHttp(lambda call: answer()))
        self.assertEqual(client.secrets, (A, B))
        self.assertNotIn(A, repr(client))
        self.assertTrue(client.authenticated)
        self.assertFalse(gh.GitHubClient([], http=FakeHttp(lambda call: answer())).authenticated)
        self.assertEqual(gh.GitHubClient(A, http=FakeHttp(lambda call: answer())).secrets, (A,))


class TokenChoice(unittest.TestCase):
    def test_each_request_goes_to_the_token_with_the_most_left(self):
        left = {A: 10, B: 50}

        def handler(call):
            left[call.token] -= 1
            return answer({"ok": True}, headers=budget(left[call.token]))

        h = Harness(handler)
        for _ in range(4):
            h.client.get_json("/rate")
        # A first (nothing is known, the first of equals), then B (unknown counts as full), then B: 49 > 9
        self.assertEqual(h.http.tokens, [A, B, B, B])
        self.assertEqual(h.sleeps, [])
        self.assertEqual(h.http.calls[0].headers["Accept"], "application/vnd.github+json")
        self.assertEqual(h.http.calls[0].url, "https://api.github.com/rate")

    def test_buckets_are_counted_apart(self):
        def handler(call):
            if "/search/" in call.url:
                return answer({"items": []}, headers=budget(0 if call.token == A else 20, reset=1060, resource="search"))
            return answer({}, headers=budget(4000 if call.token == A else 100, resource="core"))

        h = Harness(handler)
        h.client.search_repositories("language:Rust")          # A: its search budget is now spent
        h.client.get_json("/x")                                # core knows nothing yet: A
        h.client.get_json("/x")                                # B is unknown: B
        h.client.get_json("/x")                                # A has 4000 left, B 100
        h.client.search_repositories("language:Rust")          # A rests in search only: B
        self.assertEqual(h.http.tokens, [A, A, B, A, B])
        self.assertEqual(h.sleeps, [])

    def test_a_spent_token_rests_and_another_answers_then_the_first_reset_is_awaited(self):
        spent = {B: False}

        def handler(call):
            if call.token == A and h.now() < 1031:
                return answer({"message": "API rate limit exceeded"}, 403, budget(0, reset=1030, resource="core"))
            if call.token == B and spent[B]:
                return answer({"message": "API rate limit exceeded"}, 403, budget(0, reset=1050, resource="core"))
            return answer({"by": call.token}, headers=budget(40))

        h = Harness(handler)
        self.assertEqual(h.client.get_json("/x"), {"by": B})        # A refused, B answered: no wait
        self.assertEqual(h.client.get_json("/x"), {"by": B})        # A rests
        self.assertEqual(h.http.tokens, [A, B, B])
        self.assertEqual(h.sleeps, [])
        spent[B] = True
        self.assertEqual(h.client.get_json("/x"), {"by": A})        # both rest: wait for A's reset (1030 + 1 s)
        self.assertEqual(h.http.tokens, [A, B, B, B, A])
        self.assertEqual(h.slept, 31.0)
        self.assertLessEqual(max(h.sleeps), gh.STOP_POLL)

    def test_a_wait_longer_than_allowed_raises_with_the_seconds_to_wait(self):
        h = Harness(lambda call: answer({}, 403, budget(0, reset=6000)), max_wait=600)
        with self.assertRaises(gh.RateLimited) as raised:
            h.client.get_json("/x")
        self.assertEqual(raised.exception.wait, 5001.0)
        self.assertEqual(raised.exception.status, 429)
        self.assertIsInstance(raised.exception, gh.GitHubError)
        self.assertEqual(h.http.tokens, [A, B])                     # each token was tried once
        self.assertEqual(h.sleeps, [])
        self.assertNotIn(A, str(raised.exception))

    def test_a_secondary_limit_rests_the_token_for_retry_after(self):
        seen = []

        def handler(call):
            seen.append(call.token)
            if len(seen) == 1:
                return answer({"message": "You have exceeded a secondary rate limit"}, 429, {"Retry-After": "7"})
            return answer({"ok": True})

        h = Harness(handler, tokens=(A,))
        self.assertEqual(h.client.get_json("/x"), {"ok": True})
        self.assertEqual(h.slept, 8.0)
        # with a second token nothing is awaited
        seen[:] = []
        h = Harness(handler)
        self.assertEqual(h.client.get_json("/x"), {"ok": True})
        self.assertEqual((h.http.tokens, h.sleeps), ([A, B], []))

    def test_a_limit_answer_without_headers_rests_a_minute_and_a_plain_403_is_an_error(self):
        answers = [answer({"message": "You have exceeded a secondary rate limit."}, 403), answer({"ok": 1})]
        h = Harness(lambda call: answers.pop(0), tokens=(A,))
        self.assertEqual(h.client.get_json("/x"), {"ok": 1})
        self.assertEqual(h.slept, 60.0)
        answers = [answer(body=b"429: Too Many Requests", status=429), answer({"ok": 2})]
        h = Harness(lambda call: answers.pop(0), tokens=(A,))
        self.assertEqual((h.client.get_json("/x"), h.slept), ({"ok": 2}, 60.0))
        h = Harness(lambda call: answer({"message": "Repository access blocked"}, 403), tokens=(A,))
        with self.assertRaises(gh.GitHubError) as raised:
            h.client.get_json("/repos/o/r")
        self.assertEqual((raised.exception.status, len(h.http.calls)), (403, 1))
        self.assertNotIsInstance(raised.exception, gh.RateLimited)
        self.assertIn("Repository access blocked", str(raised.exception))

    def test_a_server_that_always_says_limited_does_not_hold_a_request_forever(self):
        h = Harness(lambda call: answer({}, 429, {"Retry-After": "0"}), tokens=(A,))
        with self.assertRaises(gh.RateLimited):
            h.client.get_json("/x")
        self.assertEqual(len(h.http.calls), gh.LIMIT_ANSWERS_PER_TOKEN + 1)
        # nor does a clock that a sleep does not advance: the wait is taken as served once slept
        http = FakeHttp(lambda call: answer({}, 403, budget(0, reset=1030)))
        frozen = gh.GitHubClient([A, B], http=http, sleep=lambda seconds: None, clock=lambda: 1000.0, core_interval=0)
        with self.assertRaises(gh.RateLimited):
            frozen.get_json("/x")
        self.assertEqual(len(http.calls), 2 * gh.LIMIT_ANSWERS_PER_TOKEN + 1)

    def test_a_token_github_refuses_is_set_aside_while_another_is_left(self):
        def handler(call):
            if call.token == A:
                return answer({"message": "Bad credentials"}, 401, budget(59, limit=60))
            return answer({"by": call.token}, headers=budget(4000, limit=5000))

        h = Harness(handler)
        self.assertEqual(h.client.rejected_tokens, 0)
        for _ in range(3):
            self.assertEqual(h.client.get_json("/x"), {"by": B})
        self.assertEqual(h.client.search_repositories("q"), {"by": B})
        self.assertEqual(h.http.tokens, [A, B, B, B, B])             # in no bucket is A sent again
        self.assertEqual((h.client.rejected_tokens, h.client.rate_summary()), (1, {"core": 4000, "search": 4000}))
        self.assertEqual(h.client.secrets, (A, B))                   # it is still a secret
        # the last token is not set aside: its refusal is the answer
        for tokens in ((A,), (A, "tokenCCCCCCCCCCCCCCCC")):
            h = Harness(lambda call: answer({"message": "Bad credentials"}, 401), tokens=tokens)
            with self.assertRaises(gh.GitHubError) as raised:
                h.client.get_json("/user")
            self.assertEqual((raised.exception.status, len(h.http.calls)), (401, len(tokens)))
            self.assertIn("Bad credentials", str(raised.exception))
        h = Harness(lambda call: answer({"message": "Requires authentication"}, 401), tokens=())
        with self.assertRaises(gh.GitHubError):
            h.client.graphql("q", {})
        self.assertEqual(len(h.http.calls), 1)

    def test_without_a_token_requests_are_anonymous(self):
        h = Harness(lambda call: answer({"ok": True}, headers=budget(59, limit=60)), tokens=())
        self.assertEqual(h.client.get_json("/x", {"a": "b c"}), {"ok": True})
        self.assertNotIn("Authorization", h.http.calls[0].headers)
        self.assertEqual(h.http.calls[0].url, "https://api.github.com/x?a=b+c")
        self.assertEqual(h.client.secrets, ())
        self.assertEqual(h.client.rate_summary(), {"core": 59})

    def test_searches_of_one_token_are_paced(self):
        left = {A: 30, B: 30}

        def handler(call):
            left[call.token] -= 1
            return answer({"items": []}, headers=budget(left[call.token], resource="search"))

        h = Harness(handler, search_interval=2.1)
        h.client.search_repositories("q")
        h.client.search_repositories("q")                           # the other token: no wait
        self.assertEqual((h.http.tokens, h.sleeps), ([A, B], []))
        h.client.search_repositories("q", page=2, sort="stars")
        self.assertEqual(h.slept, 2.1)
        self.assertIn("page=2", h.http.calls[2].url)
        self.assertIn("sort=stars&order=desc", h.http.calls[2].url)

    def test_the_summary_tells_the_most_a_token_has_left_per_bucket(self):
        def handler(call):
            if "/search/" in call.url:
                return answer({"items": []}, headers=budget(28, reset=1060, resource="search", limit=30))
            return answer({}, headers=budget(4990 if call.token == A else 3000, reset=1900, resource="core", limit=5000))

        h = Harness(handler)
        self.assertEqual(h.client.rate_summary(), {})
        h.client.get_json("/x")
        h.client.get_json("/x")
        h.client.search_repositories("q")
        self.assertEqual(h.client.rate_summary(), {"core": 4990, "search": 28})
        h.sleeps.append(100.0)                                      # past the reset of search: it is full again
        self.assertEqual(h.client.rate_summary(), {"core": 4990, "search": 30})


class Failures(unittest.TestCase):
    def test_server_errors_are_retried_with_a_growing_wait(self):
        answers = [answer({}, 502), answer({}, 503), answer({"ok": True})]
        h = Harness(lambda call: answers.pop(0))
        self.assertEqual(h.client.get_json("/x"), {"ok": True})
        self.assertEqual(h.sleeps, [1.0, 2.0])
        h = Harness(lambda call: answer({}, 502), attempts=4)
        with self.assertRaises(gh.GitHubError) as raised:
            h.client.get_json("/x")
        self.assertEqual((len(h.http.calls), h.sleeps, raised.exception.status), (4, [1.0, 2.0, 4.0], 502))

    def test_transport_errors_are_retried_and_never_show_a_token(self):
        failures = [OSError("connection reset"), OSError("timed out")]
        h = Harness(lambda call: failures.pop(0) if failures else answer({"ok": True}))
        self.assertEqual(h.client.get_json("/x"), {"ok": True})
        h = Harness(lambda call: OSError("proxy refused Bearer %s" % call.token), attempts=2)
        with self.assertRaises(gh.GitHubError) as raised:
            h.client.get_json("/x")
        self.assertNotIn(A, str(raised.exception))
        self.assertNotIn(B, str(raised.exception))
        self.assertIn("transport error", str(raised.exception))
        self.assertEqual(raised.exception.status, 0)

    def test_a_missing_page_and_invalid_json_are_errors_not_retried(self):
        h = Harness(lambda call: answer({"message": "Not Found"}, 404))
        with self.assertRaises(gh.GitHubError) as raised:
            h.client.get_json("/repos/o/missing")
        self.assertEqual((raised.exception.status, len(h.http.calls)), (404, 1))
        h = Harness(lambda call: answer(body=b"<html>"))
        with self.assertRaises(gh.GitHubError):
            h.client.get_json("/x")
        with self.assertRaises(ValueError):
            h.client.get_json("/x", bucket="other")

    def test_a_stop_ends_a_request(self):
        h = Harness(lambda call: answer({}), should_stop=lambda: True)
        with self.assertRaises(gh.GitHubError):
            h.client.get_json("/x")
        self.assertEqual(h.http.calls, [])


class GraphQL(unittest.TestCase):
    def test_a_query_is_posted_and_answers_data_with_the_errors_of_its_failed_parts(self):
        errors = [{"type": "NOT_FOUND", "path": ["profile"], "message": "Could not resolve"}, "noise"]
        h = Harness(lambda call: answer({"data": {"repository": {"id": 1}, "profile": None}, "errors": errors}))
        data, found = h.client.graphql("query($o: String!) { x }", {"o": "acme"})
        self.assertEqual(data["repository"], {"id": 1})
        self.assertEqual(found, errors[:1])
        call = h.http.calls[0]
        self.assertEqual((call.method, call.url, call.token), ("POST", "https://api.github.com/graphql", A))
        self.assertEqual(json.loads(call.body), {"query": "query($o: String!) { x }", "variables": {"o": "acme"}})

    def test_a_spent_graphql_budget_is_told_with_status_200_and_moves_to_another_token(self):
        def handler(call):
            if call.token == A:
                return answer({"errors": [{"type": "RATE_LIMITED", "message": "API rate limit exceeded"}]},
                              headers=budget(0, reset=1500, resource="graphql"))
            return answer({"data": {"ok": True}}, headers=budget(4000, resource="graphql"))

        h = Harness(handler)
        self.assertEqual(h.client.graphql("q", {}), ({"ok": True}, []))
        self.assertEqual(h.client.graphql("q", {}), ({"ok": True}, []))
        self.assertEqual((h.http.tokens, h.sleeps), ([A, B, B], []))
        self.assertEqual(h.client.rate_summary(), {"graphql": 4000})
        alone = Harness(lambda call: answer({"errors": [{"type": "RATE_LIMIT", "code": "graphql_rate_limit"}]}),
                        tokens=(A,), max_wait=30)
        with self.assertRaises(gh.RateLimited) as raised:
            alone.client.graphql("q", {})
        self.assertEqual(raised.exception.wait, 60.0)

    def test_an_answer_without_data_is_an_error_that_shows_no_token(self):
        h = Harness(lambda call: answer({"errors": [{"message": "Bad credentials for %s" % call.token}]}))
        with self.assertRaises(gh.GitHubError) as raised:
            h.client.graphql("q", {})
        self.assertIn("answered no data", str(raised.exception))
        self.assertNotIn(A, str(raised.exception))


class RawFiles(unittest.TestCase):
    def test_a_file_is_read_from_the_raw_host_with_a_token_and_a_size_limit(self):
        h = Harness(lambda call: answer(body=b"[[package]]\nname = \"axum\"\n\xff"))
        text = h.client.raw_file("acme/app", "main", "Cargo.lock")
        self.assertEqual(text, "[[package]]\nname = \"axum\"\n�")
        call = h.http.calls[0]
        self.assertEqual(call.url, "https://raw.githubusercontent.com/acme/app/main/Cargo.lock")
        self.assertEqual((call.token, call.limit), (A, 2_000_000))
        self.assertNotIn("Accept", call.headers)
        self.assertEqual(h.client.rate_summary(), {})                # it costs nothing of the API budgets
        anonymous = Harness(lambda call: answer(body=b"x"), tokens=())
        anonymous.client.raw_file("acme/app", "HEAD", "Cargo.toml")
        self.assertNotIn("Authorization", anonymous.http.calls[0].headers)

    def test_a_missing_file_and_one_too_large_answer_nothing(self):
        h = Harness(lambda call: answer(body=b"Not Found", status=404))
        self.assertIsNone(h.client.raw_file("acme/app", "main", "Cargo.lock"))
        self.assertEqual(len(h.http.calls), 1)
        h = Harness(lambda call: answer(body=b"x" * 11))
        self.assertIsNone(h.client.raw_file("acme/app", "main", "Cargo.lock", limit=10))
        self.assertEqual(h.http.calls[0].limit, 10)
        self.assertEqual(h.client.raw_file("acme/app", "main", "Cargo.lock", limit=11), "x" * 11)

    def test_refs_and_paths_that_could_address_something_else_are_refused(self):
        h = Harness(lambda call: answer(body=b"x"))
        for ref, path in (("main", "../Cargo.toml"), ("main", "/etc/passwd"), ("main", "a/../b"), ("main", ""),
                          ("main", "a//b"), ("main", "a\\b"), ("main", "a/./b"), ("main", "a\nb"), ("main", "dir/"),
                          ("..", "Cargo.toml"), ("/main", "Cargo.toml"), ("", "Cargo.toml"), ("a..b", "Cargo.toml"),
                          (None, "Cargo.toml"), ("main", None)):
            with self.assertRaises(ValueError, msg=repr((ref, path))):
                h.client.raw_file("acme/app", ref, path)
        for repository in ("acme", "acme/app/x", "../app", "acme/..", "acme/app.git", "a b/c", "acme/app?x=1", None):
            with self.assertRaises(ValueError, msg=repr(repository)):
                h.client.raw_file(repository, "main", "Cargo.toml")
        self.assertEqual(h.http.calls, [])
        h.client.raw_file("acme/app", "feature/x y", "crates/my api/Cargo.toml#1")
        self.assertEqual(h.http.calls[0].url,
                         "https://raw.githubusercontent.com/acme/app/feature/x%20y/crates/my%20api/Cargo.toml%231")

    def test_other_failures_are_errors_and_a_limit_of_the_raw_host_is_a_rate_limit(self):
        h = Harness(lambda call: answer(body=b"", status=500), attempts=2)
        with self.assertRaises(gh.GitHubError) as raised:
            h.client.raw_file("acme/app", "main", "Cargo.lock")
        self.assertEqual((raised.exception.status, len(h.http.calls)), (500, 2))
        h = Harness(lambda call: answer(body=b"", status=403))
        with self.assertRaises(gh.GitHubError) as raised:
            h.client.raw_file("acme/app", "main", "Cargo.lock")
        self.assertEqual(raised.exception.status, 403)
        h = Harness(lambda call: answer(body=b"", status=429, headers={"Retry-After": "3600"}))
        with self.assertRaises(gh.RateLimited):
            h.client.raw_file("acme/app", "main", "Cargo.lock")
        self.assertEqual(h.http.tokens, [A, B])
        # the raw host's limit rests the tokens for raw files only: the API still answers
        h = Harness(lambda call: answer(body=b"", status=429, headers={"Retry-After": "3600"})
                    if "raw." in call.url else answer({"ok": True}))
        with self.assertRaises(gh.RateLimited):
            h.client.raw_file("acme/app", "main", "Cargo.lock")
        self.assertEqual(h.client.get_json("/x"), {"ok": True})


class Transport(unittest.TestCase):
    def test_only_https_is_sent_and_a_body_is_read_up_to_its_limit(self):
        with self.assertRaises(OSError):
            gh.UrllibTransport().get("http://api.github.com/x", {}, 5.0)

        class Answer:
            status = 200
            headers = {"X-RateLimit-Remaining": "7"}

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, size=None):
                return b"x" * 100 if size is None else b"x" * min(size, 100)

        with mock.patch.object(gh._OPENER, "open", lambda request, timeout=None: Answer()):
            self.assertEqual(len(gh.UrllibTransport().get("https://raw.githubusercontent.com/o/r/HEAD/f", {}, 5.0, 10).body),
                             11)
            whole = gh.UrllibTransport().get("https://api.github.com/x", {}, 5.0)
            self.assertEqual((len(whole.body), whole.header("x-ratelimit-remaining")), (100, "7"))

    def test_a_body_cut_while_it_is_read_is_a_transport_error(self):
        import http.client

        class Cut:
            status = 200
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, size=None):
                raise http.client.IncompleteRead(b"x" * 10, 90)

        with mock.patch.object(gh._OPENER, "open", lambda request, timeout=None: Cut()):
            with self.assertRaises(OSError) as raised:
                gh.UrllibTransport().get("https://api.github.com/x", {}, 5.0)
        self.assertIn("IncompleteRead", str(raised.exception))

    def test_a_redirect_to_another_host_loses_the_credentials(self):
        import urllib.request

        handler = gh._SafeRedirect()
        request = urllib.request.Request("https://api.github.com/x", headers={"Authorization": "Bearer " + A, "Accept": "a"})
        moved = handler.redirect_request(request, None, 302, "Found", {}, "https://elsewhere.example/x")
        self.assertNotIn("Authorization", {name.title() for name in moved.headers})
        self.assertIn("Accept", moved.headers)
        same = handler.redirect_request(request, None, 302, "Found", {}, "https://api.github.com/y")
        self.assertEqual(same.headers.get("Authorization"), "Bearer " + A)
        self.assertIsNone(handler.redirect_request(request, None, 302, "Found", {}, "http://api.github.com/y"))


# ------------------------------------------------------------------------------ clone

def subcommand(argv):
    index = 1
    while argv[index] in ("-c", "-C"):
        index += 2
    return argv[index]


class RecordedRun:
    """Stands in for `util.run`: records each git call and answers what `script(argv)` says."""

    def __init__(self, script=None):
        self.script = script
        self.calls = []

    def __call__(self, argv, *, timeout, env=None, stop=None, **others):
        argv = list(argv)
        self.calls.append((argv, dict(env or {}), timeout))
        out = self.script(argv) if self.script else None
        if out is not None:
            return out
        if subcommand(argv) == "clone":
            Path(argv[-1]).mkdir(parents=True)
            (Path(argv[-1]) / "main.rs").write_bytes(b"x" * 3000)
        if subcommand(argv) == "rev-parse":
            return util.Finished(0, "a" * 40 + "\n", "", False, 0.0)
        return util.Finished(0, "", "", False, 0.0)


class CloneCommand(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.tmp), True)

    def clone(self, run, repository="acme/app", **options):
        with mock.patch.object(gh.util, "run", run):
            return gh.clone(repository, self.tmp / "dest", **options)

    def test_the_token_travels_in_the_environment_of_git_and_never_on_its_command_line(self):
        run = RecordedRun()
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": B, "SSH_AUTH_SOCK": "/tmp/agent", "GIT_ASKPASS": "/bin/ask"}):
            result = self.clone(run, token=A, timeout=50)
        self.assertEqual((result.revision, result.size_kb), ("a" * 40, 3))
        argv, env, timeout = run.calls[0]
        text = " ".join(argv)
        self.assertTrue(text.endswith("clone -q --depth 1 --single-branch --no-tags --no-recurse-submodules -- "
                                      "https://github.com/acme/app.git %s" % (self.tmp / "dest")), text)
        for setting in ("core.hooksPath=%s" % os.devnull, "protocol.file.allow=never", "protocol.ext.allow=never",
                        "filter.lfs.smudge=", "filter.lfs.process=", "credential.helper=", "core.symlinks=false",
                        "submodule.recurse=false"):
            self.assertIn("-c %s" % setting, text)
        basic = base64.b64encode(("x-access-token:%s" % A).encode()).decode()
        for call_argv, call_env, _ in run.calls:
            self.assertFalse([part for part in call_argv if A in part or basic in part])
            self.assertEqual(call_env["GIT_TERMINAL_PROMPT"], "0")
            self.assertEqual(call_env["GIT_CONFIG_NOSYSTEM"], "1")
            self.assertEqual(call_env["GIT_CONFIG_GLOBAL"], os.devnull)
            self.assertEqual(call_env["GIT_LFS_SKIP_SMUDGE"], "1")
            self.assertEqual(call_env["GIT_ALLOW_PROTOCOL"], "https")
            self.assertEqual(call_env["GIT_ASKPASS"], "")
            self.assertNotIn("GITHUB_TOKEN", call_env)
            self.assertNotIn("SSH_AUTH_SOCK", call_env)
            self.assertNotIn(B, " ".join(call_env.values()))
        self.assertEqual(env["GIT_CONFIG_COUNT"], "1")
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "http.https://github.com/.extraheader")
        self.assertEqual(env["GIT_CONFIG_VALUE_0"], "AUTHORIZATION: basic %s" % basic)
        self.assertLessEqual(timeout, 50)
        self.assertEqual([subcommand(call[0]) for call in run.calls],
                         ["clone", "config", "config", "config", "config", "rev-parse"])

    def test_without_a_token_git_gets_no_credential(self):
        run = RecordedRun()
        self.clone(run)
        self.assertFalse([key for key in run.calls[0][1] if key.startswith("GIT_CONFIG_KEY") or key == "GIT_CONFIG_COUNT"])

    def test_a_repository_that_is_gone_is_told_apart_and_leaves_nothing_behind(self):
        def gone(argv):
            if subcommand(argv) == "clone":
                Path(argv[-1]).mkdir(parents=True)
                return util.Finished(128, "", "remote: Repository not found.\nfatal: repository "
                                     "'https://github.com/acme/app.git/' not found\n", False, 0.3)
            return None

        with self.assertRaises(gh.CloneError) as raised:
            self.clone(RecordedRun(gone), token=A)
        self.assertEqual(raised.exception.kind, "not-found")
        self.assertFalse((self.tmp / "dest").exists())

    def test_a_refused_credential_prompt_is_a_failure_and_its_message_shows_no_token(self):
        basic = base64.b64encode(("x-access-token:%s" % A).encode()).decode()

        def refused(argv):
            if subcommand(argv) == "clone":
                return util.Finished(128, "", "header %s %s\nfatal: could not read Username for 'https://github.com': "
                                     "terminal prompts disabled\n" % (A, basic), False, 0.3)
            return None

        with self.assertRaises(gh.CloneError) as raised:
            self.clone(RecordedRun(refused), token=A)
        self.assertEqual(raised.exception.kind, "failed")
        self.assertIn("terminal prompts disabled", str(raised.exception))
        self.assertNotIn(A, str(raised.exception))
        self.assertNotIn(basic, str(raised.exception))

    def test_a_timeout_a_stop_and_a_missing_git_have_their_kind(self):
        def partial(finished):
            def script(argv):
                if subcommand(argv) == "clone":
                    Path(argv[-1]).mkdir(parents=True)
                    return finished
                return None
            return script

        for finished, kind in ((util.Finished(-15, "", "", True, 120.0), "timeout"),
                               (util.Finished(-15, "", "", False, 3.0, stopped=True), "failed"),
                               (util.Finished(None, "", "could not start git: no such file", False, 0.0), "failed")):
            with self.assertRaises(gh.CloneError) as raised:
                self.clone(RecordedRun(partial(finished)))
            self.assertEqual(raised.exception.kind, kind)
            self.assertFalse((self.tmp / "dest").exists())

    def test_a_clone_without_a_commit_fails(self):
        def empty(argv):
            if subcommand(argv) == "rev-parse":
                return util.Finished(128, "HEAD\n", "fatal: ambiguous argument 'HEAD'", False, 0.0)
            return None

        with self.assertRaises(gh.CloneError) as raised:
            self.clone(RecordedRun(empty))
        self.assertEqual(raised.exception.kind, "failed")
        self.assertFalse((self.tmp / "dest").exists())

    def test_a_name_that_is_not_a_repository_never_reaches_git(self):
        run = RecordedRun()
        for name in ("acme", "acme/app/extra", "../app", "acme/--upload-pack=x y", "https://github.com/acme/app",
                     "acme/app.git", "-acme/app", ""):
            with self.assertRaises(gh.CloneError, msg=name) as raised:
                self.clone(run, repository=name)
            self.assertEqual(raised.exception.kind, "failed")
        self.assertEqual(run.calls, [])

    def test_a_clone_goes_through_the_hosts_download_proxy_when_there_is_one(self):
        run = RecordedRun()
        self.clone(run, token=A, proxy="http://127.0.0.1:30501")
        clone_argv = run.calls[0][0]
        self.assertEqual(clone_argv[0], "git")
        # Before the subcommand: git's own configuration, which wins over the environment's proxy.
        position = clone_argv.index("http.proxy=http://127.0.0.1:30501")
        self.assertEqual(clone_argv[position - 1], "-c")
        self.assertLess(position, clone_argv.index("clone"))
        # The token stays in git's environment: through the tunnel it is never the proxy's to read.
        self.assertFalse([part for part in clone_argv if A in part])
        shutil.rmtree(str(self.tmp / "dest"))
        direct = RecordedRun()
        self.clone(direct)
        self.assertFalse([part for part in direct.calls[0][0] if part.startswith("http.proxy")])

    def test_a_clone_retried_over_http1_keeps_the_proxy(self):
        def reset_once(argv):
            if subcommand(argv) == "clone" and not any("http.version=HTTP/1.1" == part for part in argv):
                return util.Finished(128, "", "error: RPC failed; curl 92 HTTP/2 stream 5 was not closed cleanly", False, 0.0)
            return None

        run = RecordedRun(reset_once)
        self.clone(run, proxy="http://127.0.0.1:30501", timeout=300)
        clones = [argv for argv, _, _ in run.calls if subcommand(argv) == "clone"]
        self.assertEqual(len(clones), 2)
        self.assertTrue(all("http.proxy=http://127.0.0.1:30501" in argv for argv in clones))

    def test_a_repositorys_submodules_are_fetched_one_level_deep_over_https_only(self):
        def with_modules(argv):
            if subcommand(argv) == "clone":
                Path(argv[-1]).mkdir(parents=True)
                (Path(argv[-1]) / ".gitmodules").write_text('[submodule "dataexport"]\n\tpath = dataexport\n\turl = https://github.com/I-TECH-UW/dataexport.git\n')
                return util.Finished(0, "", "", False, 0.0)
            return None

        run = RecordedRun(with_modules)
        self.clone(run, proxy="http://127.0.0.1:30501")
        updates = [argv for argv, _, _ in run.calls if subcommand(argv) == "submodule"]
        self.assertEqual(len(updates), 1)
        argv = updates[0]
        self.assertIn("protocol.allow=never", argv)
        self.assertIn("protocol.https.allow=always", argv)
        self.assertIn("http.proxy=http://127.0.0.1:30501", argv)
        self.assertEqual(argv[argv.index("submodule"):][:5], ["submodule", "update", "--init", "--depth", "1"])
        self.assertNotIn("--recursive", argv)
        # A repository without submodules is not asked for any.
        shutil.rmtree(str(self.tmp / "dest"))
        plain = RecordedRun()
        self.clone(plain)
        self.assertFalse([argv for argv, _, _ in plain.calls if subcommand(argv) == "submodule"])

    def test_submodules_that_take_too_long_leave_the_checkout_without_them(self):
        def slow_modules(argv):
            if subcommand(argv) == "clone":
                Path(argv[-1]).mkdir(parents=True)
                (Path(argv[-1]) / "main.rs").write_bytes(b"x" * 3000)
                (Path(argv[-1]) / ".gitmodules").write_text('[submodule "testdata"]\n\tpath = testdata\n\turl = https://github.com/acme/testdata.git\n')
                return util.Finished(0, "", "", False, 0.0)
            if subcommand(argv) == "submodule":
                return util.Finished(-9, "", "", True, 240.0)
            return None

        run = RecordedRun(slow_modules)
        result = self.clone(run, timeout=600)
        self.assertEqual(result.revision, "a" * 40)
        self.assertTrue((self.tmp / "dest" / "main.rs").is_file())
        updates = [timeout for argv, _, timeout in run.calls if subcommand(argv) == "submodule"]
        self.assertEqual(len(updates), 1)
        self.assertLessEqual(updates[0], gh.SUBMODULE_SECONDS)

    def test_a_destination_that_holds_something_is_refused_and_kept(self):
        (self.tmp / "dest").mkdir()
        (self.tmp / "dest" / "keep").write_text("mine")
        run = RecordedRun()
        with self.assertRaises(gh.CloneError):
            self.clone(run)
        self.assertEqual((self.tmp / "dest" / "keep").read_text(), "mine")
        self.assertEqual(run.calls, [])


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class CloneOfALocalRepository(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.source = self.tmp / "source"
        (self.source / "src").mkdir(parents=True)
        (self.source / "Cargo.toml").write_text('[package]\nname = "app"\n')
        (self.source / "src" / "main.rs").write_text("fn main() {}\n" * 400)
        os.symlink("/etc/hosts", str(self.source / "hosts"))
        self.git("init", "-q", str(self.source))
        self.git("-C", str(self.source), "add", "-A")
        self.commit("first")
        (self.source / "src" / "lib.rs").write_text("pub fn f() {}\n")
        self.git("-C", str(self.source), "add", "-A")
        self.commit("second")
        self.head = self.git("-C", str(self.source), "rev-parse", "HEAD").stdout.strip()

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@corp.io", "-c", "commit.gpgsign=false",
                               *args], check=True, capture_output=True, text=True, env=gh.git_env())

    def commit(self, message):
        self.git("-C", str(self.source), "commit", "-q", "-m", message)

    def test_the_clone_is_shallow_pinned_measured_and_passive(self):
        dest = self.tmp / "checkouts" / "app"
        result = gh.clone("acme/app", dest, token=A, timeout=60, _source=self.source)
        self.assertEqual(result.revision, self.head)
        self.assertGreaterEqual(result.size_kb, 5)                  # 5.2 KiB of sources, without .git
        self.assertLess(result.size_kb, 12)
        self.assertGreater(result.seconds, 0)
        self.assertTrue((dest / "src" / "lib.rs").is_file())
        self.assertEqual(self.git("-C", str(dest), "rev-list", "--count", "HEAD").stdout.strip(), "1")
        # a symbolic link of the repository is a plain file here: nothing read later follows it out
        self.assertFalse((dest / "hosts").is_symlink())
        self.assertEqual((dest / "hosts").read_text(), "/etc/hosts")
        config = (dest / ".git" / "config").read_text()
        self.assertIn("hooksPath = %s" % os.devnull, config)
        self.assertNotIn(A, config)
        self.assertNotIn("extraheader", config)

    def test_a_proxy_named_to_git_is_a_real_setting_it_accepts(self):
        # A local source does not go through it; git still reads the setting and clones.
        dest = self.tmp / "checkouts" / "proxied"
        result = gh.clone("acme/app", dest, timeout=60, proxy="http://127.0.0.1:9", _source=self.source)
        self.assertEqual(result.revision, self.head)

    def test_a_source_that_is_no_repository_is_not_found_and_leaves_nothing_behind(self):
        with self.assertRaises(gh.CloneError) as raised:
            gh.clone("acme/app", self.tmp / "dest", _source=self.tmp / "nowhere")
        self.assertEqual(raised.exception.kind, "not-found")
        (self.tmp / "plain").mkdir()
        with self.assertRaises(gh.CloneError) as raised:
            gh.clone("acme/app", self.tmp / "dest", _source=self.tmp / "plain")
        self.assertEqual(raised.exception.kind, "not-found")
        self.assertFalse((self.tmp / "dest").exists())

    def test_the_size_leaves_git_out(self):
        (self.tmp / "tree" / ".git").mkdir(parents=True)
        (self.tmp / "tree" / ".git" / "pack").write_bytes(b"x" * 10240)
        (self.tmp / "tree" / "a").write_bytes(b"x" * 2048)
        self.assertEqual(gh.dir_size_kb(self.tmp / "tree"), 2)
        self.assertEqual(gh.dir_size_kb(self.tmp / "tree", skip_git=False), 12)


if __name__ == "__main__":
    unittest.main()

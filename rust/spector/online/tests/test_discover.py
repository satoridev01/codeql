"""Queries, filters, order, window bisection and coverage of the discovery (`rsonline.discover`)."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rsonline import discover as dc  # noqa: E402
from rsonline.github import GitHubClient, HttpResponse  # noqa: E402

NOW = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)
HOUR = timedelta(hours=1)


def at(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def item(name, stars=1, size=100, license="MIT", fork=False, archived=False, description=None, topics=()):
    return {"full_name": name, "stargazers_count": stars, "size": size, "language": "Rust", "fork": fork,
            "archived": archived, "pushed_at": "2026-02-28T00:00:00Z", "forks_count": 2, "default_branch": "main",
            "license": {"key": license.lower(), "spdx_id": license} if license else None,
            "description": description, "topics": list(topics)}


class FakeSearch:
    """Stands in for the client: `handler(query, page, sort)` answers `(items, total)`."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def search_repositories(self, query, *, page=1, per_page=100, sort=None):
        self.calls.append((query, page, sort))
        items, total = self.handler(query, page, sort)
        return {"total_count": len(items) if total is None else total, "items": items}

    @property
    def windows(self):
        """The `pushed:` windows asked, each once, in the order of their first query."""
        out = []
        for query, _, _ in self.calls:
            window = tuple(query.split("pushed:")[1].split(".."))
            if window not in out:
                out.append(window)
        return out


def busy(per_hour=600):
    """A GitHub where `per_hour` repositories were pushed in every hour: a window answers the count
    of its pushes, so one longer than about 100 minutes holds more than 1000 and has to be split.
    Every page but the last is full; a repository is named after its window and its rank."""

    def handler(query, page, sort):
        a, b = query.split("pushed:")[1].split("..")
        total = int(per_hour * ((at(b) - at(a)).total_seconds() + 1) / 3600)
        first = (page - 1) * 100
        last = min(total, 1000, first + 100)
        return [item("o/%s-%04d" % (a.replace(":", "").replace("-", ""), rank)) for rank in range(first, last)], total

    return FakeSearch(handler)


def is_leaf(window, per_hour=600):
    return int(per_hour * ((at(window[1]) - at(window[0])).total_seconds() + 1) / 3600) <= 1000


class Queries(unittest.TestCase):
    def test_a_query_is_built_from_validated_parts(self):
        query = dc.build_query(since=NOW - 24 * HOUR, until=NOW, min_stars=10)
        self.assertEqual(query, "language:Rust stars:>=10 size:<=102400 archived:false fork:false "
                                "pushed:2026-02-28T12:00:00Z..2026-03-01T12:00:00Z")
        self.assertIn("pushed:>=2026-02-28T12:00:00Z", dc.build_query(since=NOW - 24 * HOUR))
        self.assertIn("pushed:<=", dc.build_query(until=NOW))
        self.assertIn("fork:true", dc.build_query(forks="include"))
        self.assertIn("fork:only", dc.build_query(forks="only"))
        self.assertNotIn("archived:false", dc.build_query(archived=True))
        self.assertNotIn("size:", dc.build_query(max_size_kb=None))
        self.assertIn('language:"Jupyter Notebook"', dc.build_query(language="Jupyter Notebook"))
        for bad in ({"language": "Rust stars:>5"}, {"language": ""}, {"language": "a\nb"}, {"forks": "weird"},
                    {"min_stars": -1}, {"max_size_kb": 0}, {"language": "x" * 80}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                dc.build_query(**bad)

    def test_terms_are_one_lowercase_word_in_front_of_the_query(self):
        self.assertEqual(dc.build_query(terms="axum", max_size_kb=None),
                         "axum in:name,description,readme,topics language:Rust archived:false fork:false")
        self.assertTrue(dc.build_query(terms="actix-web").startswith("actix-web in:name,description,readme,topics "))
        for bad in ("Axum", "a", "two words", "x" * 31, "a_b", "axum stars:>5", "axum\n", "é" * 3, 7):
            with self.assertRaises(ValueError, msg=repr(bad)):
                dc.build_query(terms=bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                dc.discovery_query(dc.DiscoveryOptions(terms=bad))

    def test_a_coverage_belongs_to_one_query_terms_included(self):
        plain = dc.discovery_query(dc.DiscoveryOptions())
        self.assertEqual(plain, "language:Rust size:<=102400 archived:false fork:false")
        self.assertNotIn("pushed:", dc.discovery_query(dc.DiscoveryOptions(since=NOW - HOUR, until=NOW)))
        with_terms = dc.discovery_query(dc.DiscoveryOptions(terms="axum"))
        self.assertEqual(with_terms, "axum in:name,description,readme,topics " + plain)
        self.assertNotEqual(with_terms, dc.discovery_query(dc.DiscoveryOptions(terms="actix")))

    def test_the_terms_reach_every_search(self):
        client = FakeSearch(lambda query, page, sort: ([item("o/a")], None))
        dc.discover(client, dc.DiscoveryOptions(terms="axum", since=NOW - HOUR), now=NOW)
        self.assertTrue(client.calls[0][0].startswith("axum in:name,description,readme,topics language:Rust "))
        with self.assertRaises(ValueError):
            dc.discover(client, dc.DiscoveryOptions(terms="Not Valid", since=NOW - HOUR), now=NOW)
        self.assertEqual(len(client.calls), 1)


class Candidates(unittest.TestCase):
    def test_a_search_item_becomes_a_candidate(self):
        found = dc.RepoCandidate.from_api_item(item("acme/shop-api", stars=7, size=33, license="Apache-2.0",
                                                    description="An axum backend", topics=["axum", 5, "rest"]))
        self.assertEqual((found.full_name, found.url, found.default_branch), ("acme/shop-api",
                                                                               "https://github.com/acme/shop-api", "main"))
        self.assertEqual((found.stars, found.forks, found.size_kb, found.language), (7, 2, 33, "Rust"))
        self.assertEqual((found.license, found.description, found.topics), ("Apache-2.0", "An axum backend",
                                                                            ["axum", "rest"]))
        self.assertEqual((found.fork, found.archived, found.web_hint, found.pushed_at),
                         (False, False, 3, "2026-02-28T00:00:00Z"))
        self.assertEqual(json.loads(json.dumps(found.to_dict()))["license"], "Apache-2.0")
        self.assertEqual(sorted(found.to_dict()), sorted([
            "full_name", "url", "default_branch", "pushed_at", "stars", "forks", "size_kb", "license", "language", "fork",
            "archived", "description", "topics", "web_hint"]))

    def test_a_license_github_does_not_recognize_is_no_license(self):
        for held in (None, {"spdx_id": "NOASSERTION"}, {"spdx_id": None}, {}, "MIT", {"spdx_id": ""}):
            self.assertIsNone(dc.RepoCandidate.from_api_item({"full_name": "o/r", "license": held}).license, held)
        bare = dc.RepoCandidate.from_api_item({"full_name": "o/r", "stargazers_count": True, "topics": "axum"})
        self.assertEqual((bare.stars, bare.size_kb, bare.topics, bare.description, bare.default_branch),
                         (None, None, [], None, None))

    def test_a_name_that_is_not_a_repository_is_refused(self):
        for bad in ({}, {"full_name": "../x"}, {"full_name": "a b/c"}, {"full_name": 5}, {"full_name": "a/b/c"},
                    {"full_name": "a/.."}, {"full_name": "-a/b"}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                dc.RepoCandidate.from_api_item(bad)

    def test_only_licenses_the_osi_approved_are_accepted(self):
        for spdx in ("MIT", "mit", "Apache-2.0", "apache-2.0", "BSD-3-Clause", "0BSD", "ISC", "MPL-2.0", "GPL-3.0",
                     "GPL-3.0-only", "GPL-2.0-or-later", "LGPL-2.1", "AGPL-3.0-or-later", "Unlicense", "Zlib", "BSL-1.0",
                     "EUPL-1.2", "MIT-0", "BlueOak-1.0.0", "MulanPSL-2.0", "Python-2.0", " MIT "):
            self.assertTrue(dc.license_ok(spdx), spdx)
        for spdx in (None, "", "NOASSERTION", "CC0-1.0", "WTFPL", "BSD-4-Clause", "CC-BY-4.0", "CC-BY-SA-4.0",
                     "BUSL-1.1", "SSPL-1.0", "Elastic-2.0", "proprietary", 7):
            self.assertFalse(dc.license_ok(spdx), spdx)
        self.assertNotIn("CC0-1.0", dc.OSI_LICENSES)
        self.assertEqual({name for name in dc.OSI_LICENSES if name.startswith("CC-BY")}, set())

    def test_reject_reasons(self):
        options = dc.DiscoveryOptions(min_stars=5, max_size_kb=100)
        R = dc.RepoCandidate
        self.assertIsNone(dc.reject_reason(R("o/a", stars=5, size_kb=100, license="MIT"), options))
        self.assertEqual(dc.reject_reason(R("o/a", archived=True, fork=True, license="MIT"), options), "archived")
        self.assertEqual(dc.reject_reason(R("o/a", fork=True, size_kb=999, license="MIT"), options), "fork")
        self.assertEqual(dc.reject_reason(R("o/a", size_kb=101, stars=1, license="MIT"), options), "oversized")
        self.assertEqual(dc.reject_reason(R("o/a", stars=4), options), "stars")
        self.assertEqual(dc.reject_reason(R("o/a", stars=9), options), "unlicensed")
        self.assertEqual(dc.reject_reason(R("o/a", stars=9, license="CC0-1.0"), options), "unlicensed")
        # a size or a star count GitHub did not give never rejects
        self.assertIsNone(dc.reject_reason(R("o/a", license="mit"), options))
        self.assertIsNone(dc.reject_reason(R("o/a", fork=True, license="MIT"), dc.DiscoveryOptions(forks="include")))
        self.assertIsNone(dc.reject_reason(R("o/a", size_kb=10 ** 9, license="MIT"), dc.DiscoveryOptions(max_size_kb=None)))

    def test_the_web_hint_counts_frameworks_twice_and_other_kinds_against(self):
        self.assertEqual(dc.web_hint("acme/shop-api", "An axum backend for the store", ["axum"]), 3)
        self.assertEqual(dc.web_hint("acme/actix_web_starter", None, None), 3)
        self.assertEqual(dc.web_hint("acme/blog", "Built with Rocket", []), 3)
        self.assertEqual(dc.web_hint("acme/things", "", ["salvo"]), 2)
        self.assertEqual(dc.web_hint("acme/gateway", "Reverse proxy", []), 1)
        self.assertEqual(dc.web_hint("acme/notes", "REST APIs and webhooks", []), 1)
        self.assertEqual(dc.web_hint("acme/axum-extras", "A library of extractors for axum", ["crate"]), 1)
        self.assertEqual(dc.web_hint("acme/tool", "Command-line library for parsing", ["cli"]), 0)
        self.assertEqual(dc.web_hint("acme/driver", "no_std firmware for a sensor", ["embedded", "no-std"]), 0)
        self.assertEqual(dc.web_hint("acme/aoc", "Advent of Code, see https://example.com/api/server", []), 0)
        self.assertEqual(dc.web_hint("acme/parser", "Fast tokenizer", ["parsing"]), 0)
        self.assertEqual(dc.web_hint("acme/http-server-tui", "a game", []), 0)
        self.assertEqual(dc.web_hint(None, None, "axum"), 0)

    def test_the_queue_has_likely_web_applications_first_then_stars_then_names(self):
        R = dc.RepoCandidate
        items = [R("b/lib", stars=900, web_hint=0), R("z/app", stars=8, web_hint=3), R("c/api", stars=50, web_hint=1),
                 R("A/api", stars=50, web_hint=1), R("u/unknown", web_hint=1), R("B/LIB", stars=1, web_hint=3)]
        self.assertEqual([c.full_name for c in dc.order_candidates(items)],
                         ["z/app", "A/api", "c/api", "u/unknown", "b/lib"])        # B/LIB repeats b/lib: first wins
        self.assertEqual([c.full_name for c in dc.order_candidates(reversed(items))][:2], ["z/app", "B/LIB"])


class Discovery(unittest.TestCase):
    def test_one_window_is_filtered_ordered_and_reported(self):
        items = [item("o/low", stars=1), item("o/big", stars=100, size=500000), item("o/fork", stars=50, fork=True),
                 item("o/ok", stars=50), item("o/web", stars=20, description="actix-web service"),
                 item("o/none", stars=70, license=None), item("o/cc", stars=70, license="CC0-1.0"),
                 item("o/old", stars=70, archived=True), item("o/ok", stars=50), {"full_name": "../bad"}, "text", None]
        client = FakeSearch(lambda query, page, sort: (items, None))
        batches, rejects, windows = [], [], []
        result = dc.discover(client, dc.DiscoveryOptions(min_stars=10, since=NOW - 24 * HOUR), now=NOW,
                             on_batch=lambda batch: batches.append([c.full_name for c in batch]),
                             on_reject=lambda candidate, reason: rejects.append((candidate.full_name, reason)),
                             on_window=lambda *window: windows.append(window))
        self.assertEqual([c.full_name for c in result.candidates], ["o/web", "o/ok"])
        self.assertEqual(batches, [["o/web", "o/ok"]])
        self.assertEqual(result.rejected, {"stars": 1, "oversized": 1, "fork": 1, "unlicensed": 2, "archived": 1})
        self.assertEqual(sorted(rejects), [("o/big", "oversized"), ("o/cc", "unlicensed"), ("o/fork", "fork"),
                                           ("o/low", "stars"), ("o/none", "unlicensed"), ("o/old", "archived")])
        self.assertEqual((result.raw, result.duplicates, result.parse_errors, result.queries, result.truncated),
                         (12, 1, 3, 1, False))
        self.assertEqual(windows, [(NOW - 24 * HOUR, NOW, 12, 2)])
        query, page, sort = client.calls[0]
        self.assertEqual((page, sort), (1, None))
        self.assertIn("language:Rust stars:>=10", query)
        self.assertIn("pushed:2026-02-28T12:00:00Z..2026-03-01T12:00:00Z", query)

    def test_the_real_client_is_asked_with_the_query_as_a_parameter(self):
        seen = []

        class Http:
            def get(self, url, headers, timeout, limit=None):
                seen.append(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query))
                return HttpResponse(200, {}, json.dumps({"total_count": 1, "items": [item("o/a")]}).encode())

        client = GitHubClient(["tokenAAAAAAAAAAAA"], http=Http(), sleep=lambda seconds: None, search_interval=0)
        result = dc.discover(client, dc.DiscoveryOptions(since=NOW - HOUR), now=NOW)
        self.assertEqual([c.full_name for c in result.candidates], ["o/a"])
        self.assertEqual(seen[0]["per_page"], ["100"])
        self.assertIn("pushed:2026-03-01T11:00:00Z..2026-03-01T12:00:00Z", seen[0]["q"][0])

    def test_a_window_with_more_than_1000_results_is_halved_until_each_part_fits(self):
        client = busy()                                             # 600 an hour: 14 400 in the day asked for
        batches, windows = [], []
        result = dc.discover(client, dc.DiscoveryOptions(since=NOW - 24 * HOUR), now=NOW,
                             on_batch=batches.append, on_window=lambda *window: windows.append(window))
        asked = client.windows
        leaves = [window for window in asked if is_leaf(window)]
        self.assertEqual(asked[0], ("2026-02-28T12:00:00Z", "2026-03-01T12:00:00Z"))
        self.assertEqual(len(leaves), 16)                           # 24 h -> 12 -> 6 -> 3 -> 1.5 h
        # the newest window first, and the windows cover the day without overlap, to the second
        self.assertEqual(leaves[0][1], "2026-03-01T12:00:00Z")
        self.assertEqual(leaves[-1][0], "2026-02-28T12:00:00Z")
        for newer, older in zip(leaves, leaves[1:]):
            self.assertEqual(at(newer[0]) - at(older[1]), timedelta(seconds=1))
        # no result is asked beyond the first 1000 of a query, and nothing of the day is lost
        self.assertTrue(all(page <= 10 for _, page, _ in client.calls))
        total = sum(int(600 * ((at(b) - at(a)).total_seconds() + 1) / 3600) for a, b in leaves)
        self.assertEqual((result.raw, len(result.candidates), result.truncated), (total, total, False))
        self.assertGreater(total, 14000)
        self.assertEqual(len(batches), 16)
        self.assertEqual([(dc.util.github_time(a), dc.util.github_time(b)) for a, b, _, _ in windows], leaves)
        self.assertEqual(sum(kept for _, _, _, kept in windows), total)
        self.assertTrue(all(count == kept == len(batch) for (_, _, count, kept), batch in zip(windows, batches)))

    def test_a_window_that_cannot_be_halved_further_is_truncated_and_noted(self):
        client = FakeSearch(lambda query, page, sort: ([item("o/p%d-%d" % (page, i)) for i in range(100)], 5000))
        result = dc.discover(client, dc.DiscoveryOptions(since=NOW - timedelta(minutes=1)), now=NOW)
        self.assertTrue(result.truncated)
        self.assertIn("only the first 1000", result.notes[0])
        self.assertEqual((len(result.candidates), result.queries), (1000, 10))

    def test_each_window_is_handed_over_once_fetched_without_what_an_earlier_one_brought(self):
        order = {}

        def handler(query, page, sort):
            if "2026-02-28T12:00:00Z..2026-03-01T12:00:00Z" in query:
                return [], 5000                                     # the whole day: too many, halve it
            n = order.setdefault(query, len(order))
            return [item("o/w%d" % n, stars=n), item("o/shared", stars=1), item("o/big%d" % n, size=999999)], None

        batches = []
        result = dc.discover(FakeSearch(handler), dc.DiscoveryOptions(since=NOW - 24 * HOUR), now=NOW,
                             on_batch=lambda batch: batches.append([c.full_name for c in batch]))
        self.assertEqual(batches, [["o/shared", "o/w0"], ["o/w1"]])
        self.assertEqual(sorted(c.full_name for c in result.candidates), ["o/shared", "o/w0", "o/w1"])
        self.assertEqual((result.duplicates, result.rejected), (1, {"oversized": 2}))

    def test_a_small_limit_asks_the_most_starred_and_goes_on_until_enough_are_kept(self):
        def handler(query, page, sort):
            first = (page - 1) * 100
            return [item("o/r%03d" % i, stars=1000 - i, license="MIT" if i % 2 else None)
                    for i in range(first, min(first + 100, 450))], 450

        client = FakeSearch(handler)
        batches = []
        result = dc.discover(client, dc.DiscoveryOptions(limit=120, since=NOW - 24 * HOUR), now=NOW,
                             on_batch=batches.append)
        self.assertEqual([(page, sort) for _, page, sort in client.calls], [(1, "stars"), (2, "stars"), (3, "stars")])
        self.assertEqual(len(result.candidates), 120)
        self.assertEqual(result.candidates[0].full_name, "o/r001")
        self.assertEqual([len(batch) for batch in batches], [50, 50, 20])
        self.assertEqual(result.rejected, {"unlicensed": 120})      # what follows the last one kept was not judged
        short = FakeSearch(lambda query, page, sort: ([item("o/a"), item("o/b")], None))
        self.assertEqual(len(dc.discover(short, dc.DiscoveryOptions(limit=5), now=NOW).candidates), 2)
        self.assertEqual(len(short.calls), 1)

    def test_a_larger_limit_ends_the_walk_when_it_is_reached(self):
        client = busy()
        result = dc.discover(client, dc.DiscoveryOptions(limit=1500, since=NOW - 24 * HOUR), now=NOW)
        self.assertEqual(len(result.candidates), 1500)
        self.assertTrue(result.truncated)
        self.assertEqual(len([window for window in client.windows if is_leaf(window)]), 2)

    def test_max_raw_ends_a_pass_early(self):
        client = busy()
        result = dc.discover(client, dc.DiscoveryOptions(since=NOW - 24 * HOUR, max_raw=1000), now=NOW)
        self.assertTrue(result.truncated)
        self.assertEqual(len([window for window in client.windows if is_leaf(window)]), 2)
        self.assertIn("stopped before every window was walked", result.notes)

    def test_a_stop_and_a_window_the_wrong_way_round(self):
        client = FakeSearch(lambda query, page, sort: ([item("o/a")], None))
        result = dc.discover(client, dc.DiscoveryOptions(), now=NOW, should_stop=lambda: True)
        self.assertEqual((result.candidates, client.calls, result.truncated), ([], [], True))
        with self.assertRaises(ValueError):
            dc.discover(client, dc.DiscoveryOptions(since=NOW, until=NOW - HOUR), now=NOW)
        # the default window is the last day; a time without a zone is UTC, and windows are whole seconds
        windows = []
        dc.discover(client, dc.DiscoveryOptions(), now=NOW.replace(tzinfo=None, microsecond=654321),
                    on_window=lambda *window: windows.append(window))
        self.assertIn("pushed:2026-02-28T12:00:00Z..2026-03-01T12:00:00Z", client.calls[0][0])
        self.assertEqual(windows, [(NOW - 24 * HOUR, NOW, 1, 1)])


class CoverageAcrossPasses(unittest.TestCase):
    def test_every_window_walked_is_recorded_but_the_one_that_reaches_the_present(self):
        client = busy()
        walked = dc.Coverage(query="q")
        saves = []
        dc.discover(client, dc.DiscoveryOptions(since=NOW - 6 * HOUR), now=NOW, on_batch=lambda batch: None,
                    coverage=walked, on_covered=lambda coverage: saves.append(list(coverage.spans)))
        leaves = [window for window in client.windows if is_leaf(window)]
        self.assertEqual(leaves[0][1], "2026-03-01T12:00:00Z")
        self.assertEqual([at(a) for a, _ in leaves], sorted((at(a) for a, _ in leaves), reverse=True))
        self.assertEqual(walked.spans, [(NOW - 6 * HOUR, at(leaves[0][0]) - timedelta(seconds=1))])
        self.assertEqual(len(saves), len(leaves) - 1)

    def test_a_window_with_an_end_given_is_recorded_whole(self):
        walked = dc.Coverage(query="q")
        dc.discover(busy(), dc.DiscoveryOptions(since=NOW - 3 * HOUR, until=NOW), now=NOW, on_batch=lambda batch: None,
                    coverage=walked)
        self.assertEqual(walked.spans, [(NOW - 3 * HOUR, NOW)])

    def test_a_pass_goes_on_where_the_last_one_stopped_the_newest_pushes_first(self):
        walked = dc.Coverage(query="q")
        first = busy()
        dc.discover(first, dc.DiscoveryOptions(since=NOW - timedelta(days=2), max_raw=2500), now=NOW,
                    on_batch=lambda batch: None, coverage=walked)
        self.assertEqual(len(walked.spans), 1)
        reached, recorded_until = walked.spans[0]
        self.assertGreater(reached, NOW - 12 * HOUR)                 # max_raw ended it early
        later = NOW + 2 * HOUR
        second = busy()
        dc.discover(second, dc.DiscoveryOptions(since=later - timedelta(days=2), max_raw=4000), now=later,
                    on_batch=lambda batch: None, coverage=walked)
        starts = [at(a) for a, b in second.windows if is_leaf((a, b))]
        self.assertGreaterEqual(starts[0], NOW - 2 * HOUR)           # first what was pushed since the last pass
        self.assertLess(min(starts), reached)                        # then what is older than it reached
        self.assertEqual([start for start in starts if reached <= start <= recorded_until], [])   # nothing twice
        self.assertLess(walked.spans[0][0], reached)

    def test_a_window_a_stop_cut_short_is_not_recorded_and_stays_to_walk(self):
        client = busy()
        walked = dc.Coverage(query="q")
        batches = []
        # the stop is asked for once the second page of the first window was read
        result = dc.discover(client, dc.DiscoveryOptions(since=NOW - HOUR, until=NOW), now=NOW, on_batch=batches.append,
                             coverage=walked, should_stop=lambda: len(client.calls) >= 2)
        self.assertEqual((walked.spans, result.truncated), ([], True))
        self.assertEqual((len(client.calls), len(batches[0])), (2, 200))    # what it read was handed over
        again = busy()
        dc.discover(again, dc.DiscoveryOptions(since=NOW - HOUR, until=NOW), now=NOW, on_batch=lambda batch: None,
                    coverage=walked)
        self.assertEqual(walked.spans, [(NOW - HOUR, NOW)])
        self.assertEqual(len(again.calls), 6)                        # 600 results: six full pages

    def test_a_coverage_needs_batches_and_no_limit(self):
        with self.assertRaises(ValueError):
            dc.discover(busy(), dc.DiscoveryOptions(), now=NOW, coverage=dc.Coverage(query="q"))
        with self.assertRaises(ValueError):
            dc.discover(busy(), dc.DiscoveryOptions(limit=5000), now=NOW, on_batch=lambda batch: None,
                        coverage=dc.Coverage(query="q"))

    def test_a_kept_coverage_belongs_to_its_query_and_window(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = Path(directory) / "state" / "discovery.json"
        query = dc.discovery_query(dc.DiscoveryOptions(max_size_kb=30000, terms="axum"))
        kept = dc.Coverage(query=query)
        kept.add(NOW - timedelta(days=40), NOW - timedelta(days=31))
        kept.add(NOW - 5 * HOUR, NOW - 3 * HOUR)
        kept.add(NOW - 3 * HOUR + timedelta(seconds=1), NOW - HOUR)             # adjacent: one span
        kept.save(path)
        since = NOW - timedelta(days=30)
        loaded = dc.Coverage.load(path, query, since)
        self.assertEqual(loaded.spans, [(NOW - 5 * HOUR, NOW - HOUR)])
        self.assertEqual(loaded.gaps(since, NOW), [(NOW - HOUR + timedelta(seconds=1), NOW),
                                                   (since, NOW - 5 * HOUR - timedelta(seconds=1))])
        self.assertEqual(loaded.walked_within(since, NOW), timedelta(hours=4, seconds=1))
        self.assertEqual(dc.Coverage.load(path, dc.discovery_query(dc.DiscoveryOptions(max_size_kb=30000)), since).spans, [])
        self.assertEqual(dc.Coverage.load(path, query.replace("axum", "actix"), since).spans, [])
        self.assertEqual(dc.Coverage.load(Path(directory) / "missing.json", query, since).spans, [])
        path.write_text("{not json")
        self.assertEqual(dc.Coverage.load(path, query, since).spans, [])
        path.write_text(json.dumps({"query": query, "spans": [["2026-03-01T10:00:00Z"], "x"]}))
        self.assertEqual(dc.Coverage.load(path, query, since).spans, [])


class GivenList(unittest.TestCase):
    def test_names_and_urls_are_accepted_with_comments_and_without_repetition(self):
        found = dc.parse_repos_lines([
            "# the ones to look at", "", "acme/web-app", "  acme-labs/api.server  # trailing", "https://github.com/o/r.git",
            "https://github.com/ACME/Web-App", "https://github.com/a_b/c.d/", "o/r"])
        self.assertEqual([c.full_name for c in found], ["acme/web-app", "acme-labs/api.server", "o/r", "a_b/c.d"])
        self.assertEqual(found[2].url, "https://github.com/o/r")
        self.assertEqual((found[0].stars, found[0].size_kb, found[0].license, found[0].default_branch),
                         (None, None, None, None))
        self.assertEqual(dc.parse_repos_lines([]), [])

    def test_a_line_that_is_no_repository_is_named(self):
        for bad in ("just-a-word", "http://github.com/o/r", "https://gitlab.com/o/r", "https://u:p@github.com/o/r",
                    "file:///etc/passwd", "../../etc", "o/r/tree/main", "o/r@main", "ext::sh -c id", "a/--upload-pack=x"):
            with self.assertRaises(ValueError, msg=bad) as raised:
                dc.parse_repos_lines(["o/ok", bad])
            self.assertIn("line 2", str(raised.exception))


if __name__ == "__main__":
    unittest.main()

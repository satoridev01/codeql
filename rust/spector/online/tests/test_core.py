"""The shared base of the controller: files, the state directory, the ranking pool, the
pre-screen, the stage helpers and the status report."""
from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from rsonline import pipeline, resources, screen, state, status, util


@contextlib.contextmanager
def mock_env(changes):
    """The environment with `changes` (None removes a variable), restored afterwards."""
    saved = {name: os.environ.get(name) for name in changes}
    try:
        for name, value in changes.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


class UtilTests(unittest.TestCase):
    def test_durations_and_times_are_strict(self):
        self.assertEqual(util.parse_duration("1h30m").total_seconds(), 5400)
        for bad in ("", "24", "-1h", "1.5h", "1y", "0s"):
            with self.assertRaises(ValueError):
                util.parse_duration(bad)
        moment = util.parse_timestamp("2026-12-15T10:00:00Z")
        self.assertEqual(util.github_time(moment), "2026-12-15T10:00:00Z")
        self.assertEqual(util.github_time(util.parse_since("2h", moment)), "2026-12-15T08:00:00Z")
        self.assertEqual(util.parse_since("2026-12-01", moment).day, 1)

    def test_redaction_covers_given_secrets_and_token_shapes(self):
        text = util.redact("a ghp_abcdefghijklmnopqrstuvwxyz0123 b hunter2secret c", ["hunter2secret"])
        self.assertNotIn("ghp_", text)
        self.assertNotIn("hunter2secret", text)

    def test_a_child_is_stopped_with_its_group_at_the_limit(self):
        started = time.monotonic()
        finished = util.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.5)
        self.assertTrue(finished.timed_out)
        self.assertFalse(finished.ok)
        self.assertLess(time.monotonic() - started, 15)

    def test_a_child_reports_its_lines_and_can_be_stopped(self):
        lines = []
        finished = util.run([sys.executable, "-c", "import sys; print('out'); print('one', file=sys.stderr); print('two', file=sys.stderr)"],
                            timeout=20, on_stderr_line=lines.append)
        self.assertTrue(finished.ok)
        self.assertEqual(finished.stdout.strip(), "out")
        self.assertEqual(lines, ["one", "two"])
        stopped = util.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=30, stop=lambda: True)
        self.assertTrue(stopped.stopped)

    def test_a_childs_waits_for_the_host_move_its_time_limit(self):
        finished = util.run([sys.executable, "-c", "import time; time.sleep(1.5)"], timeout=0.5, paused=lambda: 5.0)
        self.assertTrue(finished.ok, finished)
        self.assertFalse(finished.timed_out)
        bounded = util.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.5, paused=lambda: -9.0)
        self.assertTrue(bounded.timed_out)

    def test_the_child_environment_carries_no_credentials(self):
        os.environ["RSONLINE_TEST_TOKEN"] = "x"
        try:
            env = util.child_env({"KEPT": "1"})
        finally:
            del os.environ["RSONLINE_TEST_TOKEN"]
        self.assertNotIn("RSONLINE_TEST_TOKEN", env)
        self.assertEqual(env["KEPT"], "1")

    def test_json_files_are_replaced_whole(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "a" / "b.json"
            util.write_json(path, {"x": 1})
            util.write_json(path, {"x": 2})
            self.assertEqual(util.read_json(path), {"x": 2})
            self.assertEqual(util.read_json(Path(directory) / "missing.json", 7), 7)
            self.assertEqual(sorted(os.listdir(path.parent)), ["b.json"])


class TransferTests(unittest.TestCase):
    def test_a_compressed_answer_is_expanded_within_a_bound(self):
        import gzip

        from rsonline import github

        packed = gzip.compress(b"x" * 100000)
        self.assertEqual(github._inflate(packed, 1 << 20), (b"x" * 100000, True))
        data, whole = github._inflate(packed, 500)
        self.assertEqual((len(data), whole), (500, False), "a small answer cannot expand without bound")
        data, whole = github._inflate(packed[: len(packed) // 2], 1 << 20)
        self.assertEqual((data[:10], whole), (b"x" * 10, False), "a body cut short is not taken for the whole")
        with self.assertRaises(OSError):
            github._inflate(b"not gzip at all", 100)


class StateTests(unittest.TestCase):
    def test_one_pass_at_a_time(self):
        with tempfile.TemporaryDirectory() as directory:
            first = state.StateDir(directory)
            run = first.acquire()
            with self.assertRaises(state.LockHeld) as held:
                state.StateDir(directory).acquire()
            self.assertEqual(held.exception.holder.get("run_id"), run)
            self.assertEqual(state.StateDir(directory).holder().get("pid"), os.getpid())
            first.release()
            self.assertEqual(state.StateDir(directory).holder(), {})
            second = state.StateDir(directory)
            self.assertNotEqual(second.acquire(), "")
            second.release()

    def test_events_are_whole_lines_a_follower_reads_incrementally(self):
        with tempfile.TemporaryDirectory() as directory:
            store = state.StateDir(directory)
            store.acquire()
            follower = state.follow_events(store.path(state.EVENTS_NAME))
            self.assertEqual(next(follower), [])
            store.emit("log", level="info", message="one", absent=None)
            batch = next(follower)
            self.assertEqual([event["message"] for event in batch], ["one"])
            self.assertNotIn("absent", batch[0])
            threads = [threading.Thread(target=lambda: [store.emit("log", message="x" * 300) for _ in range(50)]) for _ in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(len(next(follower)), 200)
            store.release()

    def test_the_ledger_decides_what_is_analyzed_again(self):
        with tempfile.TemporaryDirectory() as directory:
            store = state.StateDir(directory)
            store.acquire()
            old, new = "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"
            store.record("o/scanned", "no-candidates", pushed_at=old)
            store.record("o/cheap", "no-web-framework", pushed_at=old)
            store.record("o/broken", "clone-failed", pushed_at=old)
            store.record("o/synced", "synced", pushed_at=old)
            self.assertFalse(store.completed("o/unknown"))
            self.assertTrue(store.completed("O/Scanned", old))
            self.assertTrue(store.completed("o/scanned", new), "a scan is not repeated at every push")
            self.assertFalse(store.completed("o/scanned", new, at=time.time() + state.RESCAN_AFTER_S + 60))
            self.assertFalse(store.completed("o/cheap", new))
            self.assertTrue(store.completed("o/cheap", old))
            self.assertFalse(store.completed("o/broken", old), "a failure of this host is retried")
            self.assertTrue(store.completed("o/synced", new, at=time.time() + 10 * state.RESCAN_AFTER_S))
            store.release()
            again = state.StateDir(directory)
            self.assertTrue(again.completed("o/scanned", old))
            self.assertTrue(again.completed("o/cheap", old), "the ledger is read again whole")

    def test_an_outcome_the_pass_no_longer_stops_for_is_reopened(self):
        with tempfile.TemporaryDirectory() as directory:
            store = state.StateDir(directory)
            store.acquire()
            store.note_handed({"full_name": "o/unreachable", "pushed_at": "2026-12-10T00:00:00Z"})
            store.record("o/unreachable", "no-contact-channel", pushed_at="2026-12-10T00:00:00Z")
            store.record("o/scanned", "no-candidates", pushed_at="2026-12-10T00:00:00Z")
            self.assertTrue(store.completed("o/unreachable", "2026-12-10T00:00:00Z"))
            self.assertEqual(store.unsettled(), [])
            store.note_handed({"full_name": "o/unreachable", "pushed_at": "2026-12-10T00:00:00Z"})
            store.reopened = frozenset({"no-contact-channel"})
            self.assertFalse(store.completed("o/unreachable", "2026-12-10T00:00:00Z"))
            self.assertTrue(store.completed("o/scanned", "2026-12-10T00:00:00Z"))
            self.assertEqual([entry["full_name"] for entry in store.unsettled()], ["o/unreachable"])
            store.release()

    def test_what_was_handed_over_and_not_settled_comes_back(self):
        with tempfile.TemporaryDirectory() as directory:
            store = state.StateDir(directory)
            store.acquire()
            for name, pushed in (("o/done", "2026-12-10T00:00:00Z"), ("o/waiting", "2026-12-10T00:00:00Z"),
                                 ("o/old", "2026-12-01T00:00:00Z"), ("o/waiting", "2026-12-11T00:00:00Z"),
                                 ("o/failed", "2026-12-10T00:00:00Z")):
                store.note_handed({"full_name": name, "pushed_at": pushed, "stars": 1})
            store.record("o/done", "no-candidates", pushed_at="2026-12-10T00:00:00Z")
            store.record("o/failed", "clone-failed", pushed_at="2026-12-10T00:00:00Z")
            left = store.unsettled("2026-12-05T00:00:00Z")
            self.assertEqual(sorted((entry["full_name"], entry["pushed_at"]) for entry in left),
                             [("o/failed", "2026-12-10T00:00:00Z"), ("o/waiting", "2026-12-11T00:00:00Z")])
            self.assertEqual(len(store.path(state.HANDED_NAME).read_text(encoding="utf-8").splitlines()), 2, "the file is compacted")
            store.record("o/waiting", "synced", pushed_at="2026-12-11T00:00:00Z")
            self.assertEqual([entry["full_name"] for entry in store.unsettled()], ["o/failed"])
            store.release()

    def test_directory_names_cannot_leave_their_parent(self):
        self.assertEqual(state.repo_dirname("owner/repo"), "owner__repo")
        hostile = state.repo_dirname("../../etc/passwd")
        self.assertNotIn("/", hostile)
        self.assertFalse(hostile.startswith("."))
        self.assertNotEqual(state.repo_dirname("a/b c"), state.repo_dirname("a/b_c"))


class ResourceTests(unittest.TestCase):
    def test_the_pool_serves_the_best_and_drops_the_worst(self):
        pool = resources.Pool(2)
        self.assertIsNone(pool.put(1, "low"))
        self.assertIsNone(pool.put(5, "high"))
        self.assertEqual(pool.put(3, "middle"), "low")
        self.assertEqual(pool.put(0, "worst"), "worst")
        self.assertEqual(pool.pop(lambda: False), "high")
        self.assertEqual(pool.pop(lambda: False), "middle")
        self.assertIsNone(pool.pop(lambda: True))

    def test_a_gate_follows_its_limit(self):
        gate = resources.Gate(1)
        self.assertTrue(gate.acquire(lambda: False))
        self.assertFalse(gate.acquire(lambda: True))
        gate.set_limit(2)
        self.assertTrue(gate.acquire(lambda: False))
        self.assertEqual(gate.running, 2)
        gate.release()
        gate.release()
        self.assertFalse(gate.acquire(lambda: True, admit=lambda: False), "admission can hold a free slot")

    def test_the_host_slots_are_read_as_the_engine_reads_them(self):
        self.assertEqual(resources.slot_sizes({}), {"deterministic": 10, "ai": 2, "downloads": 1})
        self.assertEqual(resources.slot_sizes({"SPECTOR_CONTAINERS": "8", "SPECTOR_AI_CONTAINERS": "3", "SPECTOR_DOWNLOADS": "2"}),
                         {"deterministic": 5, "ai": 3, "downloads": 2})
        self.assertEqual(resources.slot_sizes({"SPECTOR_CONTAINERS": "x", "SPECTOR_AI_CONTAINERS": "30", "SPECTOR_DOWNLOADS": "0"}),
                         {"deterministic": 1, "ai": 11, "downloads": 1})
        self.assertEqual(resources.slot_sizes({"SPECTOR_CONTAINERS": "-4"}), {"deterministic": 10, "ai": 2, "downloads": 1})
        self.assertEqual(resources.slots_dir({"XDG_CACHE_HOME": "/c", "HOME": "/h"}), Path("/c/codeql-spector/slots"))
        self.assertEqual(resources.slots_dir({"HOME": "/h"}), Path("/h/.cache/codeql-spector/slots"))

    def test_slots_are_taken_all_or_none_and_let_go(self):
        sizes = {"deterministic": 3, "ai": 1, "downloads": 1}
        with tempfile.TemporaryDirectory() as root:
            first, _ = resources.try_slots("deterministic", 2, root=Path(root), sizes=sizes)
            self.assertEqual(first.count, 2)
            # One free slot is not two: the one it could take is let go again.
            none, busy = resources.try_slots("deterministic", 2, root=Path(root), sizes=sizes)
            self.assertIsNone(none)
            self.assertEqual(busy, 2)
            self.assertEqual(resources.slots_in_use(root=Path(root), sizes=sizes),
                             {"deterministic": [2, 3], "ai": [0, 1], "downloads": [0, 1]})
            # A unit larger than its pool takes the whole pool.
            whole, _ = resources.try_slots("ai", 5, root=Path(root), sizes=sizes)
            self.assertEqual(whole.count, 1)
            first.release()
            whole.release()
            self.assertEqual(resources.slots_in_use(root=Path(root), sizes=sizes)["deterministic"], [0, 3])
            with resources.acquire_slots("deterministic", 3, root=Path(root), sizes=sizes) as held:
                self.assertEqual(held.count, 3)
            self.assertEqual(resources.slots_in_use(root=Path(root), sizes=sizes)["deterministic"], [0, 3])
            self.assertTrue((Path(root) / "deterministic" / "2.lock").is_file(), "the engine's file names")

    def test_a_clone_waits_for_the_download_slot(self):
        sizes = {"deterministic": 1, "ai": 1, "downloads": 1}
        with tempfile.TemporaryDirectory() as root:
            engine, _ = resources.try_slots("downloads", root=Path(root), sizes=sizes)
            told = []
            self.assertIsNone(resources.acquire_slots("downloads", root=Path(root), sizes=sizes, on_wait=told.append,
                                                      stop=lambda: bool(told)))
            self.assertEqual(told, ["downloads 1/1"])
            threading.Timer(0.3, engine.release).start()
            held = resources.acquire_slots("downloads", root=Path(root), sizes=sizes, stop=lambda: False)
            self.assertEqual(held.count, 1)
            self.assertGreaterEqual(held.waited, 0.25)
            held.release()

    def test_a_unit_waits_for_the_turn_of_the_one_before_it(self):
        sizes = {"deterministic": 2, "ai": 1, "downloads": 1}
        with tempfile.TemporaryDirectory() as root:
            # The engine's unit whose turn it is (it waits for two slots, holding none).
            turn = resources._locked(Path(root) / "deterministic" / "turn.lock")
            told = []
            self.assertIsNone(resources.acquire_slots("deterministic", root=Path(root), sizes=sizes, on_wait=told.append,
                                                      stop=lambda: bool(told)))
            self.assertEqual(told, ["deterministic 0/2"])
            os.close(turn)
            held = resources.acquire_slots("deterministic", root=Path(root), sizes=sizes, stop=lambda: False)
            self.assertEqual(held.count, 1)
            held.release()

    def _proxy_state(self, root, pid):
        state = {"pid": pid, "port": 30501, "listen": ["127.0.0.1:30501", "172.17.0.1:30501"],
                 "host_url": "http://127.0.0.1:30501", "container_host": "172.17.0.1", "kbps": 300, "started": 0}
        (Path(root) / "state.json").write_text(json.dumps(state), encoding="utf-8")
        return state

    def _hold(self, path):
        """Holds the lock as the running proxy does (another open of the file)."""
        import fcntl
        descriptor = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o644)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.addCleanup(os.close, descriptor)

    def test_the_proxy_runs_while_its_lock_is_held_by_a_living_process(self):
        with tempfile.TemporaryDirectory() as root:
            state = self._proxy_state(root, os.getpid())
            self.assertIsNone(resources.proxy_state(Path(root)), "a state file no lock stands behind: a dead proxy's")
            self._hold(Path(root) / "proxy.lock")
            self.assertEqual(resources.proxy_state(Path(root)), state)
            self._proxy_state(root, 2 ** 31 - 2)
            self.assertIsNone(resources.proxy_state(Path(root)), "its process is gone")
        self.assertEqual(resources.proxy_dir({"XDG_CACHE_HOME": "/c"}), Path("/c/codeql-spector/proxy"))

    def test_the_clones_use_the_running_proxy_or_ask_the_engine_to_start_one(self):
        with tempfile.TemporaryDirectory() as root:
            calls, warnings, clock = [], [], [0.0]

            def engine(argv, **_):
                calls.append(argv)
                state = json.dumps({"pid": 4242, "host_url": "http://127.0.0.1:30777"})
                return util.Finished(0, "[proxy] started\n" + state + "\n", "", False, 0.1)

            proxy = resources.DownloadProxy("/opt/codeql-spector", root=Path(root), ttl=60.0, warn=warnings.append,
                                            run=engine, clock=lambda: clock[0])
            with mock_env({"SPECTOR_DOWNLOAD_PROXY": None}):
                self.assertEqual(proxy.url(), "http://127.0.0.1:30777")
                self.assertEqual(calls, [["/opt/codeql-spector", "download-proxy", "--ensure"]])
                # Within its time to live, nothing is asked again.
                self.assertEqual(proxy.url(), "http://127.0.0.1:30777")
                self.assertEqual(len(calls), 1)
                # Later, the running proxy is read from its files, without the engine.
                self._proxy_state(root, os.getpid())
                self._hold(Path(root) / "proxy.lock")
                clock[0] = 61.0
                self.assertEqual(proxy.url(), "http://127.0.0.1:30501")
                self.assertEqual(len(calls), 1)
            self.assertEqual(warnings, [])

    def test_a_proxy_that_cannot_start_leaves_the_clones_direct_with_one_warning(self):
        with tempfile.TemporaryDirectory() as root:
            warnings, clock = [], [0.0]
            failed = lambda argv, **_: util.Finished(3, "", "codeql-spector: the host's download proxy could not be started", False, 0.1)
            proxy = resources.DownloadProxy("codeql-spector", root=Path(root), warn=warnings.append, run=failed, clock=lambda: clock[0])
            with mock_env({"SPECTOR_DOWNLOAD_PROXY": None}):
                self.assertIsNone(proxy.url())
                clock[0] = 100.0
                self.assertIsNone(proxy.url())
            self.assertEqual(len(warnings), 1, warnings)
            self.assertIn("could not be started", warnings[0])
            self.assertIn("clones go out directly", warnings[0])
            # Turned off: nothing is asked and nothing is said.
            off = resources.DownloadProxy("codeql-spector", root=Path(root), warn=warnings.append,
                                          run=lambda *a, **k: self.fail("asked the engine"))
            with mock_env({"SPECTOR_DOWNLOAD_PROXY": "0"}):
                self.assertIsNone(off.url())
                self.assertEqual(resources.proxy_summary(Path(root)), {"off": True})
            self.assertEqual(len(warnings), 1)

    def test_the_budget_and_the_last_minute_are_summarized(self):
        with tempfile.TemporaryDirectory() as root, mock_env({"SPECTOR_DOWNLOAD_PROXY": None, "SPECTOR_DOWNLOAD_KBPS": "250"}):
            self.assertEqual(resources.proxy_summary(Path(root)), {"kbps": 250, "running": False})
            self.assertEqual(status.download_proxy_line({"kbps": 250, "running": False}),
                             "DOWNLOAD PROXY: budget 250 KB/s; not running (the next download starts it)")
            (Path(root) / "kbps").write_text("120\n", encoding="utf-8")
            self._proxy_state(root, os.getpid())
            self._hold(Path(root) / "proxy.lock")
            stats = {"ts": 1000, "pid": os.getpid(), "kbps": 120, "open": 2,
                     "minute": {"bytes": 7200000, "kbps": 120.0, "connections": 4, "refused": 1}}
            (Path(root) / "stats.json").write_text(json.dumps(stats), encoding="utf-8")
            summary = resources.proxy_summary(Path(root), now=1060)
            self.assertEqual(summary["kbps"], 120, "the budget an operator set wins over the environment")
            self.assertEqual(summary["minute"], {"kbps": 120.0, "bytes": 7200000, "connections": 4, "refused": 1})
            self.assertEqual(status.download_proxy_line(summary),
                             "DOWNLOAD PROXY: budget 120 KB/s; last minute 120.0 KB/s (7.2 MB, 4 connections, 2 open, 1 refused)")
            self.assertNotIn("minute", resources.proxy_summary(Path(root), now=2000), "a stale minute is not shown")

    def test_slots_that_cannot_be_used_limit_nothing(self):
        with tempfile.TemporaryDirectory() as root:
            blocked = Path(root) / "file"
            blocked.write_text("", encoding="utf-8")
            held = resources.acquire_slots("downloads", root=blocked, sizes={"deterministic": 1, "ai": 1, "downloads": 1})
            self.assertEqual(held.count, 0)

    def test_the_waits_a_child_reports_are_added_up(self):
        waits = resources.SlotWaits()
        self.assertEqual(waits.seconds(), 0.0)
        waits.on_event("waiting")
        time.sleep(0.05)
        self.assertGreater(waits.seconds(), 0.04, "a wait counts while it lasts")
        waits.on_event("waited")
        done = waits.seconds()
        time.sleep(0.05)
        self.assertEqual(waits.seconds(), done)
        waits.on_event("app_ready")
        self.assertEqual(waits.seconds(), done)

    def test_the_machine_reports_disk_everywhere(self):
        with tempfile.TemporaryDirectory() as directory:
            machine = resources.Machine(directory)
            machine.sample()
            self.assertIsInstance(machine.sample()["disk_free_gb"], float)
            self.assertIn(machine.busy(cpu=2.0, memory_free_gb=0.0), (False,))


class ScreenTests(unittest.TestCase):
    def tree(self, files):
        directory = tempfile.mkdtemp()
        for name, text in files.items():
            path = Path(directory) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return Path(directory)

    def test_a_tree_without_sink_apis_is_not_worth_a_scan(self):
        root = self.tree({"src/main.rs": "async fn hello(Query(q): Query<Q>) -> String { q.name }\n"})
        found = screen.screen(root)
        self.assertEqual(found.score, 0)
        self.assertEqual(screen.skip_reason(found), "no-sink-apis")
        self.assertEqual(screen.skip_reason(screen.screen(self.tree({"README.md": "x"}))), "empty")

    def test_a_library_has_no_program_to_start(self):
        library = self.tree({"src/lib.rs": "pub async fn get(Path(name): Path<String>) { std::fs::read_to_string(name); }\n",
                             "examples/demo/src/main.rs": "fn main() {}\n"})
        self.assertEqual(screen.skip_reason(screen.screen(library)), "library")
        nested = self.tree({"server/src/bin/api.rs": "async fn get(Path(name): Path<String>) { std::fs::read_to_string(name); }\n"})
        self.assertIsNone(screen.skip_reason(screen.screen(nested)))

    def test_html_and_allocations_written_by_a_handler_are_sink_apis(self):
        page = screen.screen(self.tree({"src/main.rs": "async fn greet(Query(q): Query<Q>) -> Html<String> { Html(format!(\"<p>{}</p>\", q.name)) }\n"}))
        self.assertEqual(page.direct, ("xss",))
        sized = screen.screen(self.tree({"src/main.rs": "async fn items(Query(q): Query<Q>) -> String { let v: Vec<u8> = Vec::with_capacity(q.count); format!(\"{}\", v.len()) }\n"}))
        self.assertEqual(sized.direct, ("allocation",))
        self.assertIsNone(screen.skip_reason(sized))

    def test_sinks_beside_handlers_rank_higher(self):
        near = screen.screen(self.tree({"src/main.rs": "async fn get(Path(name): Path<String>) { std::fs::read_to_string(name); }\n"}))
        far = screen.screen(self.tree({"src/main.rs": "async fn get(Path(name): Path<String>) {}\n",
                                       "src/store.rs": "fn load() { std::fs::read_to_string(\"x\"); }\n"}))
        self.assertGreater(near.score, far.score)
        self.assertIsNone(screen.skip_reason(far))
        sql = screen.screen(self.tree({"src/db.rs": "async fn f(Query(q): Query<Q>) { sqlx::query(&format!(\"SELECT * FROM t WHERE n = '{}'\", q.n)).fetch_all(&p).await; }\n"}))
        self.assertEqual(sql.sql_format, 1)
        self.assertGreater(sql.score, near.score)

    def test_a_sink_in_the_body_of_a_handler_ranks_highest(self):
        direct = screen.screen(self.tree({"src/main.rs": (
            "async fn download(\n    State(app): State<App>,\n    Path(name): Path<String>,\n) -> Result<String, E> {\n"
            "    let path = app.root.join(&name);\n    if x { y } \n    Ok(tokio::fs::read_to_string(path).await?)\n}\n")}))
        apart = screen.screen(self.tree({"src/main.rs": (
            "async fn download(Path(name): Path<String>) -> String { load(&name) }\n"
            "fn load(name: &str) -> String { std::fs::read_to_string(name).unwrap() }\n")}))
        self.assertEqual((direct.direct, apart.direct), (("path",), ()))
        self.assertGreater(direct.score, apart.score)
        self.assertEqual(screen.handler_bodies("trait T { fn get(q: Query<Q>); }\nfn plain(a: u8) { fs::read(a); }\n"), [])
        self.assertEqual(len(screen.handler_bodies("fn a(req: HttpRequest) { " + "{" * 50000)), 1, "an unclosed body is bounded")

    def test_tests_and_vendored_code_are_not_the_program(self):
        root = self.tree({"tests/it.rs": "fn t() { std::process::Command::new(\"ls\"); }\n",
                          "vendor/x/src/lib.rs": "fn t() { std::fs::read(\"a\"); }\n", "src/lib.rs": "pub fn a() {}\n"})
        self.assertEqual(screen.screen(root).families, {})

    def test_projects_vulnerable_on_purpose_are_recognized(self):
        root = self.tree({"README.md": "# Shop\nThis app is intentionally vulnerable, for workshops.\n"})
        self.assertIn("README.md", screen.intentionally_vulnerable(root, "o/shop") or "")
        self.assertIsNotNone(screen.intentionally_vulnerable(self.tree({}), "o/sql-injection-demo"))
        # An account that publishes vulnerable targets: its projects are its labs.
        self.assertIn("owner", screen.intentionally_vulnerable(self.tree({}), "Afrika-Vuln-Lab/go-web-shopvault") or "")
        self.assertIsNone(screen.intentionally_vulnerable(self.tree({}), "vulncheck/scanner"))
        self.assertIsNone(screen.intentionally_vulnerable(self.tree({"README.md": "# Shop\nA shop.\n"}), "o/shop", "An API"))


class PipelineHelperTests(unittest.TestCase):
    def test_what_can_be_driven_and_why_not(self):
        base = {"class": "path-traversal", "severity": "high", "entry": {"kind": "http", "method": "GET", "route": "/f"},
                "source": {"kind": "http"}}
        self.assertIsNone(pipeline.is_drivable(base, "medium"))
        self.assertEqual(pipeline.is_drivable(dict(base, severity="low"), "medium"), "below-severity:path-traversal")
        self.assertEqual(pipeline.is_drivable(dict(base, **{"class": "weak-hashing"}), "medium"), "no-oracle:weak-hashing")
        self.assertIsNone(pipeline.is_drivable(dict(base, **{"class": "xss"}), "medium"))
        # An MCP tool at its endpoint, and a hard-coded key or default password (the program itself).
        self.assertIsNone(pipeline.is_drivable(dict(base, entry={"kind": "mcp", "method": "POST", "route": "/mcp", "tool": "read"}), "medium"))
        self.assertIsNone(pipeline.is_drivable(dict(base, **{"class": "hardcoded-cryptographic-value"}, entry={"kind": "credential"}), "medium"))
        self.assertIsNone(pipeline.is_drivable(dict(base, **{"class": "deserialization"}), "medium"))
        self.assertEqual(pipeline.is_drivable(dict(base, entry=None, source={"kind": "commandargs"}), "medium"),
                         "no-entry-point:path-traversal:commandargs")

    def test_the_adapter_own_refusal_keeps_a_candidate_out_of_the_build(self):
        refused = {"class": "path-traversal", "severity": "high", "entry": {"kind": "http", "method": "DELETE", "route": "/x/{id}"},
                   "undrivable": "the tainted request input is typed `i64`, which cannot carry a path, a command, a query or a URL"}
        self.assertEqual(pipeline.is_drivable(refused, "medium"),
                         "undrivable:path-traversal:the tainted request input is typed `…`, which cannot carry a path, a command, a query or a URL")

    def test_build_failures_are_named_by_the_compiler_error(self):
        reason = ("the application could not be built: the project does not compile:\n"
                  "error: failed to run custom build command for `openssl-sys v0.9.104`\n  Caused by: …")
        self.assertEqual(pipeline.build_error(reason), "error: failed to run custom build command for `…`")
        self.assertEqual(pipeline.build_error("the project does not compile:\n   Compiling x v1.0.0"), "no compiler error in the output")
        self.assertIsNone(pipeline.build_error("the program did not listen within 90 s"))

    def test_reasons_count_together_across_repositories(self):
        one = pipeline.reason_tag("the project does not compile:\nerror[E0432]: unresolved import `foo::bar`\n --> src/a.rs:3:5")
        two = pipeline.reason_tag("the project does not compile:\nerror: could not find `x`")
        self.assertEqual(one, two)
        self.assertEqual(pipeline.reason_tag("the program did not listen within 90 s:\nlogs"),
                         pipeline.reason_tag("the program did not listen within 120 s:\nother"))
        self.assertEqual(pipeline.reason_tag(None), "no reason given")

    def test_the_build_state_is_read_from_the_adapter_reasons(self):
        def finding(outcome, reason=None):
            return {"exploitation": {"outcome": outcome, "reason": reason}}
        self.assertEqual(pipeline.build_state([finding("verified")]), "ok")
        self.assertEqual(pipeline.build_state([finding("not-reproduced"), finding("skipped", "x")]), "ok")
        self.assertEqual(pipeline.build_state([finding("skipped", "the project does not compile:\n…")]), "failed")
        self.assertEqual(pipeline.build_state([finding("skipped", "the dependencies could not be downloaded:\n…")]), "fetch")
        self.assertEqual(pipeline.build_state([finding("skipped", "the build did not finish within 1500 s")]), "timeout")
        self.assertEqual(pipeline.build_state([finding("skipped", "the program exited before it listened:\n…")]), "start")
        self.assertEqual(pipeline.build_state([]), "none")


class StatusTests(unittest.TestCase):
    def test_the_report_counts_the_last_pass_only(self):
        with tempfile.TemporaryDirectory() as directory:
            store = state.StateDir(directory)
            store.acquire()
            store.emit("run_started", version="0", build="0", options={})
            store.emit("repo_skipped", repository="old/one", stage="discovery", reason="unlicensed")
            store.release()
            store = state.StateDir(directory)
            store.acquire()
            store.emit("run_started", version="0.1.0", build="0.1.0+abc", options={"since": "24h"})
            store.emit("repo_skipped", repository="a/b", stage="precheck", reason="no-web-framework")
            store.emit("repo_queued", repository="c/d", frameworks=["axum"], score=6, families=["path"], databases=["sqlx"])
            store.emit("stage_finished", repository="c/d", stage="static", ok=True, seconds=200.0, candidates=3, drivable=1,
                       by_class={"path-traversal": 1, "xss": 2}, by_severity={"high": 3}, undrivable={"no-oracle:xss": 2}, complete=True)
            store.emit("finding", repository="c/d", fingerprint="rss1-1", **{"class": "path-traversal"}, severity="high",
                       outcome="verified", entry="GET /f", fix="proven")
            store.emit("stage_finished", repository="c/d", stage="verify", ok=True, seconds=400.0, verified=1, build="ok")
            store.emit("finding", repository="c/d", fingerprint="rss1-1", **{"class": "path-traversal"}, severity="high",
                       outcome="verified", entry="GET /f", fix="proven", decision="publish_fixed")
            store.emit("finding", repository="c/d", fingerprint="rss1-2", **{"class": "ssrf"}, severity="high",
                       outcome="not-reproduced", entry="GET /g", tried_by=["model-hint", "sign-in"])
            store.emit("finding", repository="c/d", fingerprint="rss1-3", **{"class": "ssrf"}, severity="high",
                       outcome="verified", entry="GET /h", fix="proven", tried_by=["sign-in"], enabled_by=["sign-in"])
            store.emit("stage_finished", repository="c/d", stage="sync", ok=True, seconds=20.0, success=True, issues=1)
            store.emit("repo_finished", repository="c/d", outcome="synced", seconds=700.0, verified=1, synced=1)
            store.emit("run_finished", status="finished", summary={})
            store.release()
            summary = status.collect(directory)
            self.assertEqual(summary["funnel"]["seen"], 2)
            self.assertEqual(summary["funnel"]["scanned"], 1)
            self.assertEqual(summary["static"]["undrivable"], {"no-oracle:xss": 2})
            self.assertEqual(len(summary["verified"]), 2, "a finding reviewed later is one finding")
            self.assertEqual(summary["ledger"], {"sign-in": {"tried": 2, "enabled": 1}, "model-hint": {"tried": 1, "enabled": 0}})
            # Without a language on the repository, Rust; one language, no breakdown printed.
            self.assertEqual(summary["ledger_by_language"], [["model-hint", "Rust", 1, 0], ["sign-in", "Rust", 2, 1]])
            self.assertNotIn("BY LANGUAGE", status.render(summary))
            self.assertEqual(summary["decisions"], {"publish_fixed": 1})
            self.assertEqual(summary["sync"]["issues"], 1)
            self.assertEqual(summary["score"]["6"]["verified"], 1)
            self.assertEqual(summary["builds_by_database"], {"sqlx": {"ok": 1}})
            text = status.render(summary)
            self.assertIn("publish_fixed", text)
            self.assertIn("OPERATOR LEDGER", text)
            self.assertIn("no-web-framework", text)
            self.assertNotIn("old/one", json.dumps(summary))
            self.assertEqual(status.collect(directory, "all")["funnel"]["seen"], 3)
            self.assertEqual(status.headline(summary)["verified"], 2)

    def test_rows_of_different_lengths_are_one_table(self):
        self.assertEqual(status._table([["a", "x=1"], ["bbb", "x=1", "y=2"]]), ["  a    x=1", "  bbb  x=1  y=2"])

    def test_an_empty_directory_reports_nothing_without_failing(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertIn("FUNNEL", status.report(directory))


if __name__ == "__main__":
    unittest.main()

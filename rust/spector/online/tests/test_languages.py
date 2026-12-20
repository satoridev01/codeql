"""A pass that searches several languages: names, turns, quotas and the screen of each."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rsonline import controller as controller_module, languages, screen, status  # noqa: E402
from rsonline.controller import Controller  # noqa: E402
from rsonline.pipeline import Options  # noqa: E402


def item(name, language):
    return {"full_name": name, "stargazers_count": 3, "size": 100, "language": language, "fork": False, "archived": False,
            "pushed_at": "2026-12-17T00:00:00Z", "forks_count": 0, "default_branch": "main",
            "license": {"key": "mit", "spdx_id": "MIT"}, "description": None, "topics": []}


class Searches:
    """Answers every search with `per_window` repositories of the searched language."""

    def __init__(self, per_window):
        self.per_window = per_window
        self.queries = []

    def search_repositories(self, query, page=1, per_page=100, sort=None):
        self.queries.append(query)
        language = query.split("language:", 1)[1].split(" ", 1)[0].strip('"')
        start = len(self.queries) * 1000
        if len(self.queries) == 1 and self.per_window:
            # More than a search can reach: the window is split in two halves.
            return {"total_count": 5000, "items": []}
        return {"total_count": self.per_window,
                "items": [item("o/%s-%d" % (language.lower(), start + index), language) for index in range(self.per_window)]}


class Names(unittest.TestCase):
    def test_the_list_is_read_in_order_and_each_name_maps_to_the_adapter(self):
        self.assertEqual(languages.parse("rust, Go,csharp,ts,go"), ("Rust", "Go", "C#", "TypeScript"))
        with self.assertRaises(ValueError):
            languages.parse("Rust,COBOL")
        self.assertEqual([languages.engine(name) for name in ("C#", "TypeScript", "Rust")], ["csharp", "javascript", "rust"])
        # GitHub's language when the pass searches it, else the pass's first.
        self.assertEqual(languages.of("Go", ("Rust", "Go")), "Go")
        self.assertEqual(languages.of("HTML", ("JavaScript", "Python")), "JavaScript")
        self.assertEqual(languages.of(None, ("Rust",)), "Rust")

    def test_each_language_searches_its_own_frameworks_unless_words_are_given(self):
        options = Options(scanner="x", out=Path(tempfile.mkdtemp()), language="Rust,Python")
        self.assertEqual(options.terms_for("Rust"), ("axum", "actix"))
        self.assertEqual(options.terms_for("Python"), ("fastapi", "flask", "django"))
        self.assertEqual(Options(scanner="x", out=Path("."), language="Go", terms=("api",)).terms_for("Go"), ("api",))


class CommandLine(unittest.TestCase):
    def test_the_list_and_the_default_words_go_through_the_command_line(self):
        from rsonline import cli
        out = tempfile.mkdtemp()
        options = cli.options_from(cli.parser().parse_args(["--out", out, "--language", "Go,C#,TypeScript"]))
        self.assertEqual((options.languages, options.terms), (("Go", "C#", "TypeScript"), None))
        self.assertEqual(options.terms_for("C#"), ("aspnetcore", "webapi"))
        given = cli.options_from(cli.parser().parse_args(["--out", out, "--terms", "api"]))
        self.assertEqual((given.languages, given.terms_for("Rust")), (("Rust",), ("api",)))
        with self.assertRaises(ValueError):
            cli.options_from(cli.parser().parse_args(["--out", out, "--language", "Rust,Fortran"]))


class Turns(unittest.TestCase):
    def controller(self, **changes):
        base = dict(scanner="x", out=Path(tempfile.mkdtemp()) / "state", skip_preflight=True, min_free_gb=0.0,
                    licenses=("mit",), since="1h")
        base.update(changes)
        made = Controller(Options(**base), say=lambda line: None, client=Searches(0))
        made.store.acquire()
        self.addCleanup(made.store.release)
        return made

    def test_every_step_goes_through_the_languages_in_turn(self):
        phases = self.controller(language="Rust,Go")._phases()
        self.assertEqual(phases, [("axum", "mit", "Rust"), ("actix", "mit", "Rust"), ("gin", "mit", "Go"),
                                  ("echo", "mit", "Go"), ("fiber", "mit", "Go"), ("", "mit", "Rust"), ("", "mit", "Go")])

    def test_a_walk_of_a_pass_of_several_languages_stops_at_its_quota_and_hands_its_window_whole(self):
        one = self.controller(language="Rust,Go", terms=())
        one.client = Searches(controller_module.WALK_QUOTA + 15)
        offered = []
        one.pipeline = object()
        one._offer = lambda batch, record=True: offered.extend(batch)
        handed = one._walk("", "mit", "Go")
        # The first window is handed whole, then the walk stops for the next search's turn.
        self.assertEqual(handed, controller_module.WALK_QUOTA + 15)
        self.assertEqual(len(one.client.queries), 2)       # the split, then the newer half only
        self.assertTrue(one._quota_cuts["Go"])
        self.assertTrue(all(candidate.language == "Go" for candidate in offered))
        windows = [event for event in status.read_events(one.options.out) if event["type"] == "discovery_window"]
        self.assertEqual([event.get("language") for event in windows], ["Go"])
        alone = self.controller(language="Rust", terms=())
        alone.client = Searches(controller_module.WALK_QUOTA + 15)
        alone.pipeline = object()
        alone._offer = lambda batch, record=True: None
        alone._walk("", "mit", "Rust")
        self.assertFalse(alone._quota_cuts.get("Rust"))


class Screens(unittest.TestCase):
    def tree(self, files):
        directory = Path(tempfile.mkdtemp())
        for name, text in files.items():
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return directory

    def test_a_handler_reaching_a_sink_api_ranks_in_every_language(self):
        flask = screen.screen(self.tree({"app.py": "app = Flask(__name__)\n@app.route('/ping')\ndef ping():\n    host = request.args['host']\n"
                                                    "    return subprocess.check_output('ping ' + host, shell=True)\n"}), "python")
        self.assertEqual((flask.direct, screen.skip_reason(flask)), (("command",), None))
        express = screen.screen(self.tree({"server.js": "app.get('/file', (req, res) => {\n  res.sendFile(req.query.name);\n});\napp.listen(8080);\n"}), "javascript")
        self.assertEqual(express.direct, ("path",))
        gin = screen.screen(self.tree({"main.go": "package main\n\nfunc run(c *gin.Context) {\n\tout, _ := exec.Command(\"sh\", \"-c\", c.Query(\"cmd\")).Output()\n}\n"}), "go")
        self.assertEqual(gin.direct, ("command",))
        spring = screen.screen(self.tree({"src/main/java/A.java": "@RestController\nclass A {\n  public static void main(String[] a) { SpringApplication.run(A.class, a); }\n  @GetMapping(\"/f\")\n  String f(@RequestParam String n) throws Exception {\n"
                                                                  "    return Files.readString(Paths.get(n));\n  }\n}\n"}), "java")
        self.assertEqual(spring.direct, ("path",))
        self.assertGreater(spring.score, 0)
        # C and C++: a server's handler reading the request into a buffer it copies (any native
        # HTTP or socket server); a tree of headers and no `main` is a library.
        native = screen.screen(self.tree({"CMakeLists.txt": "project(srv CXX)\n",
                                          "src/server.cpp": "int main(int argc, char** argv) {\n  return serve();\n}\n"
                                                            "static int handler(struct mg_connection* c) {\n  char buf[64];\n  int n = mg_read(c, buf, 4096);\n"
                                                            "  memcpy(buf, buf + 1, n);\n  return 0;\n}\n"}), "C++")
        self.assertEqual((native.direct, screen.skip_reason(native)), (("memory",), None))
        headers = screen.screen(self.tree({"include/codec.h": "int decode(const char* in, char* out);\n", "src/codec.c": "int decode(const char* in, char* out) { strcpy(out, in); return 0; }\n"}), "C")
        self.assertEqual(screen.skip_reason(headers), "library")
        # A single-page application: a web client built and served statically is a program.
        spa = screen.screen(self.tree({"package.json": "{\"scripts\": {\"build\": \"vite build\"}, \"dependencies\": {\"react\": \"18\"}}",
                                       "public/index.html": "<div id=root></div>",
                                       "src/viewer.js": "document.getElementById('root').innerHTML = decodeURIComponent(location.hash.slice(1));\n"}), "javascript")
        self.assertNotEqual(screen.skip_reason(spa), "library")
        plain = screen.screen(self.tree({"package.json": "{\"scripts\": {\"build\": \"tsc\"}}", "src/index.js": "module.exports = 1;\n"}), "javascript")
        self.assertEqual(screen.skip_reason(plain), "library", "a package without a front-end framework and a page")

    def test_code_that_serves_no_request_has_no_program_to_drive(self):
        library = screen.screen(self.tree({"index.js": "module.exports = (p) => require('fs').readFileSync(p);\n"}), "javascript")
        self.assertEqual(screen.skip_reason(library), "library")
        # A framework: handlers and sink APIs in its source, no program that starts it.
        framework = screen.screen(self.tree({"ctx.go": "package fiber\n\nfunc (c *Ctx) SendFile(p string) {\n\tos.ReadFile(p)\n}\n",
                                             "_examples/hello/main.go": "package main\n"}), "go")
        self.assertEqual(screen.skip_reason(framework), "library")
        # A Go library whose only program is a tool in a module of its own (`cmd/x/go.mod`): the
        # verifier would find no program for the library's module.
        handler = "package fuego\n\nfunc Serve(w http.ResponseWriter, r *http.Request) {\n\tos.ReadFile(r.URL.Query().Get(\"p\"))\n}\n"
        tool_module = screen.screen(self.tree({"go.mod": "module example.com/fw\n", "serve.go": handler,
                                               "cmd/fw/go.mod": "module example.com/fw/cmd/fw\n\nrequire github.com/spf13/cobra v1.8.0\n",
                                               "cmd/fw/main.go": "package main\n\nfunc main() {}\n"}), "go")
        self.assertEqual(screen.skip_reason(tool_module), "library")
        # A server module of the repository that requires the handlers' module serves them.
        server_module = screen.screen(self.tree({"go.mod": "module example.com/fw\n", "serve.go": handler,
                                                 "server/go.mod": "module example.com/server\n\nrequire example.com/fw v0.0.0\n",
                                                 "server/main.go": "package main\n\nfunc main() {}\n"}), "go")
        self.assertEqual(screen.skip_reason(server_module), None)
        # One module, a program in cmd/: it serves its handlers.
        one_module = screen.screen(self.tree({"go.mod": "module example.com/app\n", "internal/api/serve.go": handler,
                                              "cmd/app/main.go": "package main\n\nfunc main() {}\n"}), "go")
        self.assertEqual(screen.skip_reason(one_module), None)
        # Handlers the screen does not recognize (a framework it does not know): any program counts.
        unknown = screen.screen(self.tree({"go.mod": "module example.com/gfapp\n",
                                           "api/a.go": "package api\n\nfunc A(r *ghttp.Request) {\n\tos.ReadFile(r.Get(\"p\"))\n}\n",
                                           "tools/x/go.mod": "module example.com/gfapp/tools/x\n", "tools/x/main.go": "package main\n"}), "go")
        self.assertNotEqual(screen.skip_reason(unknown), "library")
        tests_only = screen.screen(self.tree({"tests/test_app.py": "@app.route('/x')\ndef x():\n    open(request.args['f'])\n"}), "python")
        self.assertEqual(screen.skip_reason(tests_only), "empty")


if __name__ == "__main__":
    unittest.main()


class Deferral(unittest.TestCase):
    """A repository the pool let go is cloned again only when it would now enter it."""

    def test_the_pool_floor_is_the_least_promising_priority_once_full(self):
        from rsonline import resources

        pool = resources.Pool(2)
        self.assertIsNone(pool.floor())
        pool.put(1.0, "low")
        self.assertIsNone(pool.floor())
        pool.put(5.0, "high")
        self.assertEqual(pool.floor(), 1.0)
        pool.put(3.0, "middle")  # "low" leaves
        self.assertEqual(pool.floor(), 3.0)

    def test_a_deferred_repository_is_not_cloned_again_below_the_floor(self):
        from rsonline import state
        from rsonline.discover import RepoCandidate
        from rsonline.pipeline import Pipeline

        directory = Path(tempfile.mkdtemp())
        store = state.StateDir(directory / "state")
        store.acquire()
        self.addCleanup(store.release)
        store.record("o/app", state.DEFERRED, pushed_at="2026-12-17T00:00:00Z", priority=3.0)
        self.assertFalse(store.completed("o/app", "2026-12-17T00:00:00Z"), "the pool decides, not the ledger")
        self.assertEqual(store.deferred_priority("o/app", "2026-12-17T00:00:00Z"), 3.0)
        self.assertIsNone(store.deferred_priority("o/app", "2026-12-18T00:00:00Z"), "pushed since: a new revision")

        pipeline = Pipeline(Options(scanner="x", out=directory / "state"), store, None, stop=lambda: False, hard_stop=lambda: False)
        candidate = RepoCandidate(full_name="o/app", pushed_at="2026-12-17T00:00:00Z", language="Rust")
        pipeline.pool_floor = lambda: 5.0
        self.assertFalse(pipeline.precheck(pipeline.new_job(candidate)))
        pipeline.pool_floor = lambda: 2.0
        self.assertTrue(pipeline.precheck(pipeline.new_job(candidate)), "it would now enter the pool")
        pipeline.pool_floor = lambda: None
        self.assertTrue(pipeline.precheck(pipeline.new_job(candidate)), "the pool has room")


class Queues(unittest.TestCase):
    def test_each_language_has_its_queue_and_they_are_taken_in_turn(self):
        import queue as queue_module

        from rsonline.controller import LanguageQueues

        queues = LanguageQueues(["Rust", "Go"], maxsize=10)
        for index in range(3):
            queues.queue_for("Rust").put("rust-%d" % index)
        queues.queue_for("Go").put("go-0")
        self.assertEqual([queues.get(0.1) for _ in range(4)], ["rust-0", "go-0", "rust-1", "rust-2"])
        self.assertTrue(queues.empty())
        with self.assertRaises(queue_module.Empty):
            queues.get(0.05)
        # A language a pass does not search goes to the first one's queue.
        queues.queue_for("COBOL").put("x")
        self.assertEqual(queues.qsize(), 1)


class OwnerCopies(unittest.TestCase):
    def test_a_finding_published_for_one_repository_is_a_copy_in_its_owners_others(self):
        from rsonline import state

        store = state.StateDir(Path(tempfile.mkdtemp()) / "state")
        store.acquire()
        self.addCleanup(store.release)
        self.assertIsNone(store.owner_finding("Acme/node-1", "rss1-abc"))
        store.claim_owner_finding("Acme/node-1", "rss1-abc")
        self.assertEqual(store.owner_finding("acme/node-2", "rss1-abc"), "Acme/node-1")
        self.assertIsNone(store.owner_finding("Acme/node-1", "rss1-abc"), "its own repository is not a copy")
        self.assertIsNone(store.owner_finding("other/node-2", "rss1-abc"), "another owner is told separately")
        self.assertIsNone(store.owner_finding("acme/node-2", "rss1-def"))


class ScanCost(unittest.TestCase):
    def test_a_cheap_language_ranks_higher_and_a_costly_one_lower_within_bounds(self):
        from rsonline import state
        from rsonline.pipeline import Pipeline

        directory = Path(tempfile.mkdtemp())
        store = state.StateDir(directory / "state")
        pipeline = Pipeline(Options(scanner="x", out=directory / "state"), store, None, stop=lambda: False, hard_stop=lambda: False)
        self.assertEqual(pipeline.scan_cost_factor("Ruby"), 2.0)          # 35 s: capped at 2
        self.assertEqual(pipeline.scan_cost_factor("Java"), 0.5)          # 30 min: floored at 0.5
        self.assertAlmostEqual(pipeline.scan_cost_factor("Rust"), (300 / 420) ** 0.5)
        # The pass's own measurements replace the defaults once it has a few.
        for seconds in (1200, 1300, 1250):
            pipeline.note_scan_seconds("Python", seconds)
        self.assertLess(pipeline.scan_cost_factor("Python"), 0.6)


class SatoriPreflight(unittest.TestCase):
    def test_a_timed_out_account_request_is_asked_again(self):
        from rsonline import preflight, satori

        class Slow:
            def __init__(self, failures):
                self.failures, self.calls = failures, 0

            def whoami(self):
                self.calls += 1
                if self.calls <= self.failures:
                    raise satori.SatoriError("ERROR: request to Satori timed out (ReadTimeout)")
                return "Demo"

        self.assertEqual(preflight.satori_account(Slow(2), wait=0), "Demo")
        with self.assertRaises(satori.SatoriError):
            preflight.satori_account(Slow(5), wait=0)

        class Refused:
            calls = 0

            def whoami(self):
                Refused.calls += 1
                raise satori.SatoriError("not authenticated")

        with self.assertRaises(satori.SatoriError):
            preflight.satori_account(Refused(), wait=0)
        self.assertEqual(Refused.calls, 1, "only a timeout is asked again")


class RankBeforeClone(unittest.TestCase):
    def test_a_repository_unlikely_to_enter_a_full_pool_is_not_cloned_but_some_still_are(self):
        from rsonline import pipeline as pipeline_module, state
        from rsonline.discover import RepoCandidate
        from rsonline.pipeline import Pipeline

        directory = Path(tempfile.mkdtemp())
        store = state.StateDir(directory / "state")
        store.acquire()
        self.addCleanup(store.release)
        pipeline = Pipeline(Options(scanner="x", out=directory / "state", language="Python,Rust"), store, None,
                            stop=lambda: False, hard_stop=lambda: False)

        def job(name, stars=0):
            return pipeline.new_job(RepoCandidate(full_name=name, pushed_at="2026-12-18T00:00:00Z", language="Python", stars=stars))

        for index in range(pipeline_module.PRIORITY_SAMPLES):
            cloned = job("o/p%d" % index)
            cloned.priority = float(index)               # Python repositories like it ranked 0..29
            pipeline.note_priority(cloned)
        pipeline.pool_floor = lambda: None
        self.assertTrue(pipeline.precheck(job("o/new-1")), "the pool has room: cloned")
        pipeline.pool_floor = lambda: 100.0              # none like it beat the floor
        decisions = [pipeline.precheck(job("o/new-%d" % index)) for index in range(2, 22)]
        self.assertEqual(decisions.count(True), 2, "one in ten is cloned all the same")
        pipeline.pool_floor = lambda: 10.0               # 19 of 30 like it beat it
        self.assertTrue(pipeline.precheck(job("o/new-x")))
        pipeline.named.add("o/named")
        pipeline.pool_floor = lambda: 100.0
        self.assertTrue(pipeline.precheck(job("o/named")), "a named repository is always cloned")


class CheckoutLanguages(unittest.TestCase):
    """The language a repository's program is in, when GitHub's is a page's."""

    def tree(self, files):
        directory = Path(tempfile.mkdtemp())
        for name, text in files.items():
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return directory

    def checkout_language(self, root, reported, searched=("Rust", "Go", "Java", "C#", "Ruby", "Python", "TypeScript", "JavaScript")):
        from types import SimpleNamespace
        from rsonline import pipeline, prefilter
        stub = SimpleNamespace(options=SimpleNamespace(languages=searched))
        job = SimpleNamespace(language=languages.of(reported, searched), candidate=SimpleNamespace(language=reported),
                              manifests=prefilter.probe_checkout(root))
        return pipeline.Pipeline._checkout_language(stub, job, root)

    def test_a_django_app_github_calls_html_is_python(self):
        root = self.tree({"manage.py": "from django.core.management import execute_from_command_line\nexecute_from_command_line()\n",
                          "requirements.txt": "Django==4.2\n",
                          "introduction/views.py": "def cmd_lab(request):\n    out = subprocess.check_output('nslookup ' + request.POST['domain'], shell=True)\n",
                          "introduction/static/js/app.js": "$(function(){})\n" * 50})
        self.assertEqual(languages.checkout_languages(root, ("Rust", "Python", "JavaScript")), ["Python"])
        self.assertEqual(self.checkout_language(root, "HTML"), "Python")

    def test_an_aspnet_app_github_calls_javascript_is_csharp(self):
        root = self.tree({"AspGoat.csproj": "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>\n",
                          "Program.cs": "var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.Run();\n",
                          "Controllers/FilesController.cs": "public class FilesController : Controller {\n  [HttpGet]\n  public IActionResult Get(string name) {\n"
                                                            "    return Content(System.IO.File.ReadAllText(name));\n  }\n}\n",
                          "wwwroot/lib/jquery/jquery.js": "function x(){}\n" * 100})
        self.assertEqual(self.checkout_language(root, "JavaScript"), "C#")

    def test_a_plone_add_on_github_calls_javascript_for_its_bundles_is_python(self):
        bundle = "!function(e){var t={};function n(r){return t[r]}}(" + "x" * 300000 + ");\n"
        root = self.tree({"setup.py": "from setuptools import setup\nsetup(name='senaite.core', install_requires=['Products.CMFPlone'])\n",
                          "package.json": "{\"devDependencies\": {\"webpack\": \"5\"}}",
                          "webpack/app/senaite.core.js": "import $ from 'jquery';\n$(function(){ init(); });\n",
                          "src/senaite/core/browser/static/js/senaite.core.js": bundle,
                          "src/senaite/core/browser/static/js/vendor.min.js": "x" * 2000,
                          "src/senaite/core/browser/views.py": "from Products.Five import BrowserView\nclass Report(BrowserView):\n"
                                                               "    def __call__(self):\n        return open(self.request.form.get('report')).read()\n" * 20})
        written = languages.source_bytes(root, ("Python", "JavaScript"))
        self.assertGreater(written["Python"], written["JavaScript"])
        self.assertEqual(self.checkout_language(root, "JavaScript", searched=("Java", "JavaScript", "TypeScript", "Python")), "Python")

    def test_a_language_github_reports_and_the_screen_accepts_stays(self):
        root = self.tree({"package.json": "{\"dependencies\": {\"express\": \"4\"}}",
                          "server.js": "app.get('/file', (req, res) => {\n  res.sendFile(req.query.name);\n});\napp.listen(8080);\n",
                          "tools/requirements.txt": "requests\n"})
        self.assertEqual(self.checkout_language(root, "JavaScript"), "JavaScript")

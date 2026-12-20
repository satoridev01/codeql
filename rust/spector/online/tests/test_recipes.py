import json
import tempfile
import unittest
from pathlib import Path

from rsonline import recipes


def proposal(identifier, change, cls="xss", when="Handlers build HTML with format! and a request value."):
    return {"id": identifier, "class": cls, "when": when, "not_when": "A template engine escapes it.",
            "change": change, "example": "fn escape(text: &str) -> String { text.replace('<', \"&lt;\") }"}


BUILTIN = [proposal("xss-escape-html", "Escape the five HTML-significant characters of every dynamic value "
                    "before it is interpolated into the page.")]


class LearnedBookTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.book = Path(self.directory.name) / "learned-recipes.json"

    def tearDown(self):
        self.directory.cleanup()

    def test_a_new_strategy_is_learned_once(self):
        new = proposal("xss-json-in-script", "Serialize the value with serde_json and replace `<` by its unicode "
                       "escape before writing it inside a script element, so the string cannot close the script.",
                       when="A handler writes a request value into an inline script block of a page.")
        kept, why = recipes.learn(self.book, new, {"repository": "o/r", "fingerprint": "rss1-1"}, BUILTIN)
        self.assertEqual(kept, "recipe", why)
        book = json.loads(self.book.read_text())
        self.assertEqual([recipe["id"] for recipe in book["recipes"]], ["xss-json-in-script"])
        self.assertEqual(book["recipes"][0]["learned"]["repository"], "o/r")
        again, why = recipes.learn(self.book, new, {"repository": "o/s"}, BUILTIN)
        self.assertIsNone(again)
        self.assertIn("exists", why)

    def test_what_a_known_recipe_says_is_not_learned_again(self):
        same = proposal("xss-escape-html-in-pages", "Escape the five HTML-significant characters of each dynamic "
                        "value before it is interpolated into the HTML page.")
        kept, why = recipes.learn(self.book, same, {}, BUILTIN)
        # Its example uses the standard library only, as the recipe's own does: nothing to keep.
        self.assertIsNone(kept)
        self.assertIn("xss-escape-html", why)

    def test_the_same_strategy_in_another_language_is_its_own_example(self):
        same = proposal("xss-escape-html-in-go-pages", "Escape the five HTML-significant characters of each dynamic "
                        "value before it is interpolated into the HTML page.")
        same["example"] = "func page(q string) string { return \"<p>\" + html.EscapeString(q) + \"</p>\" }"
        same["language"] = "Go"
        kept, why = recipes.learn(self.book, same, {"repository": "o/g"}, BUILTIN)
        # The recipe's own example is Rust's standard library; Go's is a proven example of its own.
        self.assertEqual(kept, "example", why)
        examples = json.loads(self.book.read_text())["examples"]["xss-escape-html"]
        self.assertEqual((examples[0]["language"], examples[0]["crates"]), ("Go", []))
        again = dict(same, id="xss-escape-html-in-go-again")
        self.assertIsNone(recipes.learn(self.book, again, {}, BUILTIN)[0], "one Go standard-library example is enough")

    def test_an_incomplete_proposal_is_refused(self):
        broken = dict(proposal("xss-x", "Escape."), example="")
        self.assertEqual(recipes.learn(self.book, broken, {}, BUILTIN), (None, "the proposal has no `example`"))

    def test_a_class_holds_a_few_learned_recipes(self):
        distinct = [
            ("Percent-encode the target of a Location header and refuse schemes other than http and https.",
             "A redirect sends the visitor to an address taken from the query."),
            ("Render markdown with raw HTML disabled, then sanitize the output with an allow-list of tags.",
             "User-written markdown previews are returned as markup."),
            ("Serve uploaded SVG images as attachments with a restrictive content security policy.",
             "Images people upload are displayed inline from the site's origin."),
            ("Set a strict Content-Type of text/plain on bodies that echo diagnostics, with nosniff.",
             "Diagnostic endpoints echo parameters back without declaring their media type."),
            ("Quote attribute values and encode them with an attribute encoder, never interpolate unquoted.",
             "Templates assemble tag attributes from identifiers chosen by clients."),
        ]
        results = [recipes.learn(self.book, proposal("xss-%d" % index, change, when=when), {}, BUILTIN)[0]
                   for index, (change, when) in enumerate(distinct)]
        self.assertEqual(results, ["recipe"] * recipes.MAX_PER_CLASS + [None] * (len(distinct) - recipes.MAX_PER_CLASS))

    def test_a_learned_recipe_that_never_proves_a_fix_is_retired(self):
        recipes.learn(self.book, proposal("xss-json-in-script", "Serialize into the script with serde_json and "
                                          "unicode-escape angle brackets."), {}, BUILTIN)
        retired = []
        for _ in range(recipes.RETIRE_AFTER_SHOWN):
            retired += recipes.record(self.book, ["xss-escape-html", "xss-json-in-script"], proven=False)
        self.assertEqual(retired, ["xss-json-in-script"])
        book = json.loads(self.book.read_text())
        self.assertEqual(book["recipes"], [])
        self.assertEqual(book["retired"][0]["shown"], recipes.RETIRE_AFTER_SHOWN)
        # A retired recipe is not learned again.
        self.assertIsNone(recipes.learn(self.book, proposal("xss-json-in-script", "anything else entirely"), {}, BUILTIN)[0])

    def test_a_recipe_that_proves_fixes_stays(self):
        recipes.learn(self.book, proposal("xss-json-in-script", "Serialize into the script with serde_json and "
                                          "unicode-escape angle brackets."), {}, BUILTIN)
        recipes.record(self.book, ["xss-json-in-script"], proven=True)
        for _ in range(recipes.RETIRE_AFTER_SHOWN):
            self.assertEqual(recipes.record(self.book, ["xss-json-in-script"], proven=False), [])
        self.assertEqual(json.loads(self.book.read_text())["recipes"][0]["proven"], 1)

    def test_a_model_decides_whether_a_strategy_is_new(self):
        asked = []

        def judge(candidate, known):
            asked.append((candidate["id"], [recipe["id"] for recipe in known]))
            new = candidate["id"] == "xss-svg-attachment"
            return new, "a different mechanism" if new else "the same escaping", None if new else "xss-escape-html"

        paraphrase = proposal("xss-escape-before-reflecting", "Replace angle brackets and quotes by entities in the "
                              "reflected parameter.", when="A handler reflects a query parameter into markup.")
        paraphrase["example"] = "use askama::filters::escape;\nfn page(q: &str) -> String { format!(\"<p>{}</p>\", askama::filters::escape(q)) }"
        # Not a new strategy, but a proven example of the recipe it follows, for a crate it had none for.
        kept, why = recipes.learn(self.book, paraphrase, {"repository": "o/r"}, BUILTIN, judge=judge)
        self.assertEqual(kept, "example", why)
        examples = json.loads(self.book.read_text())["examples"]["xss-escape-html"]
        self.assertEqual((examples[0]["crates"], examples[0]["learned"]["repository"]), (["askama"], "o/r"))
        # The same crates again add nothing.
        again = dict(paraphrase, id="xss-escape-again")
        self.assertIsNone(recipes.learn(self.book, again, {}, BUILTIN, judge=judge)[0])
        svg = proposal("xss-svg-attachment", "Serve uploaded SVG images as attachments under a restrictive content "
                       "security policy.", when="Uploaded images are displayed inline from the site's origin.")
        self.assertEqual(recipes.learn(self.book, svg, {}, BUILTIN, judge=judge)[0], "recipe")
        self.assertEqual(asked[0], ("xss-escape-before-reflecting", ["xss-escape-html"]))
        # A model that cannot be asked learns nothing.
        other = proposal("xss-attribute", "Quote attribute values and use an attribute encoder.",
                         when="Tag attributes are built from client identifiers.")
        kept, why = recipes.learn(self.book, other, {}, BUILTIN, judge=lambda candidate, known: (None, "usage limit", None))
        self.assertIsNone(kept)
        self.assertIn("could not be decided", why)

    def test_the_crates_an_example_uses(self):
        code = "use rusqlite::{params, Connection};\nlet rows = conn.query_row(\"SELECT ?1\", params![name], |r| r.get(0))?;\n" \
               "let body = std::fs::read(path)?; let c = reqwest::Client::builder().build()?; io::stdout();"
        self.assertEqual(recipes.crates_of(code), ["reqwest", "rusqlite"])
        noisy = "use axum::{extract::Query, response::Html};\n// the::caller passes user input\nlet n = row.get::<_, i64>(0)?;\n" \
                "let s = \"tokio::spawn\"; let html = Html(escape(&q));"
        self.assertEqual(recipes.crates_of(noisy), ["axum"])
        self.assertIn("untrusted_proposal", recipes.novelty_prompt(BUILTIN[0], BUILTIN))

    def test_what_verified_a_finding_becomes_an_exploit_recipe(self):
        book = recipes.exploit_book_path(self.book)

        def finding(spelling, enabled_by):
            return {"class": "path-traversal", "entry": {"kind": "http"}, "input": {"location": "json"},
                    "sink": {"api": "std::fs::read"},
                    "exploitation": {"outcome": "verified", "privileges": "low", "spelling": spelling,
                                     "oracle": "canary-file-read", "enabled_by": enabled_by}}

        self.assertIsNone(recipes.record_exploit(book, finding("dot-dot", ["sign-in", "repair-fields"]), "o/one"))
        self.assertIsNone(recipes.record_exploit(book, finding("dot-dot", ["sign-in"]), "O/One"), "the same repository")
        key = recipes.record_exploit(book, finding("absolute", ["sign-in"]), "o/two")
        self.assertIsNotNone(key)
        entry = json.loads(book.read_text())["exploits"][key]
        self.assertEqual(entry["maturity"], "executable")
        self.assertEqual(entry["operators"], {"sign-in": 3, "repair-fields": 1})
        self.assertEqual(entry["spellings"], {"dot-dot": 2, "absolute": 1})
        self.assertEqual(len(entry["repositories"]), 2)
        self.assertNotIn("o/one", book.read_text(), "a recipe never names a repository")
        self.assertEqual(entry["signature"], {"class": "path-traversal", "entry": "http", "input": "json",
                                              "sink": "std::fs::read", "session": "yes"})
        published = {"class": "command-injection", "entry": "POST /cmdi/ping", "entry_point": {"kind": "http"},
                     "source": {"kind": "http", "expr": "Form(params): Form<PingParameters>"}, "sink": {"api": "x"},
                     "exploitation": {"outcome": "verified"}}
        self.assertEqual(recipes.signature_of(published)["input"], "form")
        self.assertEqual(recipes.input_of({"source": {"expr": "ApiJson(body): ApiJson<LoginBody>"}}), "json")

    def test_only_a_plan_whose_program_listened_is_learned_and_it_is_counted_per_program(self):
        book = recipes.build_book_path(self.book)
        self.assertEqual(book.name, "learned-builds.json")
        plan = {"stack": "python", "fetch": ["python3 -m venv .venv"], "build": [], "start": ".venv/bin/python app.py",
                "env": {"PORT": "8080"}, "workdir": "."}

        def started(plan, source="model", **changes):
            return dict({"language": "python", "stack": plan["stack"], "source": source, "manifests": ["requirements.txt"],
                         "manifests_digest": "d1", "plan": plan, "listened": True}, **changes)

        # Nothing that did not listen, and nothing of a shape no plan has, is written.
        self.assertIsNone(recipes.record_build(book, started(plan, listened=False), "o/app"))
        self.assertIsNone(recipes.record_build(book, dict(started(plan), listened=None), "o/app"))
        self.assertIsNone(recipes.record_build(book, started(dict(plan, start=7)), "o/app"))
        self.assertIsNone(recipes.record_build(book, started(plan, source="guess"), "o/app"))
        self.assertFalse(book.exists(), "no plan that did not start is ever recorded")

        self.assertEqual(recipes.record_build(book, started(plan, program="app-audit"), "O/App"), "learned")
        self.assertEqual(json.loads(book.read_text())["builds"]["o/app|python|."]["program"], "app-audit")
        self.assertEqual(recipes.record_build(book, started(plan, source="learned"), "o/app"), "counted")
        entry = json.loads(book.read_text())["builds"]["o/app|python|."]
        self.assertEqual((entry["repository"], entry["source"], entry["started"], entry["reused"]), ("o/app", "model", 2, 1))
        self.assertEqual(entry["plan"], plan)
        self.assertEqual(entry["manifests"], ["requirements.txt"])

        # Another plan that started the same program replaces it; one in another directory is
        # another program, and the learned plan it starts instead of is dropped.
        mended = dict(plan, start=".venv/bin/python -m flask run --port 8080")
        self.assertEqual(recipes.record_build(book, started(mended, source="convention"), "o/app"), "replaced")
        self.assertEqual(json.loads(book.read_text())["builds"]["o/app|python|."]["started"], 1)
        # A plan that verified findings is kept from one that started the program and verified none.
        self.assertEqual(recipes.record_build(book, started(mended, source="learned"), "o/app", verified=2), "counted")
        self.assertEqual(recipes.record_build(book, started(plan), "o/app"), "kept")
        self.assertEqual(json.loads(book.read_text())["builds"]["o/app|python|."]["plan"], mended)
        self.assertEqual(json.loads(book.read_text())["builds"]["o/app|python|."]["verified"], 2)
        api = dict(plan, workdir="./api/")
        self.assertEqual(recipes.record_build(book, started(api, instead_of=mended), "o/app"), "learned")
        builds = json.loads(book.read_text())["builds"]
        self.assertEqual(sorted(builds), ["o/app|python|api"])
        self.assertEqual(recipes.record_build(book, started(plan), "o/other"), "learned")
        self.assertIn("o/other|python|.", json.loads(book.read_text())["builds"])

    def test_only_the_remedies_a_program_listened_with_are_kept_and_counted_per_program(self):
        book = recipes.build_book_path(self.book)
        remedies = {"args": ["serve", "--port", "8080", "--jwt-secret", "spector-regenerate:hex:64"],
                    "env": {"DASHBOARD_URL": "http://127.0.0.1:9", "APP_SECRET": "spector-regenerate:text:12"},
                    "workdir": "", "files": [{"path": "config.toml", "example": "config.example.toml"}], "writable": ["/data"]}

        def started(remedies, **changes):
            return dict({"language": "rust", "program": ".#app", "remedies": remedies, "learned": False, "listened": True}, **changes)

        # Nothing of a start that failed, nothing of the wrong shape, nothing a start did not need.
        self.assertIsNone(recipes.record_start(book, started(remedies, listened=False), "o/app"))
        self.assertIsNone(recipes.record_start(book, started(dict(remedies, args="serve")), "o/app"))
        self.assertIsNone(recipes.record_start(book, started({}), "o/app"))
        self.assertIsNone(recipes.record_start(book, dict(started(remedies), program=""), "o/app"))
        self.assertFalse(book.exists(), "no remedy of a start that failed is ever recorded")

        self.assertEqual(recipes.record_start(book, started(remedies), "O/App"), "learned")
        self.assertEqual(recipes.record_start(book, started(remedies, learned=True), "o/app"), "counted")
        written = json.loads(book.read_text())
        self.assertEqual(written["builds"], {}, "the plans' section is kept beside")
        entry = written["starts"]["o/app|rust|.#app"]
        self.assertEqual((entry["started"], entry["reused"], entry["remedies"]), (2, 1, remedies))
        # A secret's value that slipped through is written as its shape, never as it was.
        leaked = dict(remedies, env={"DASHBOARD_URL": "http://127.0.0.1:9", "APP_SECRET": "hunter2hunter2"},
                      args=["serve", "--token", "abcdef123456", "--api-key=zzz999"])
        self.assertEqual(recipes.record_start(book, started(leaked), "o/leak"), "learned")
        kept = json.loads(book.read_text())["starts"]["o/leak|rust|.#app"]["remedies"]
        self.assertNotIn("hunter2", json.dumps(kept))
        self.assertEqual(kept["env"]["APP_SECRET"], "spector-regenerate:text:14")
        self.assertEqual(kept["args"], ["serve", "--token", "spector-regenerate:text:12", "--api-key=spector-regenerate:text:6"])
        # Other remedies that started it replace them; the book's that did not start it are dropped.
        other = {"args": ["run"]}
        self.assertEqual(recipes.record_start(book, started(other, instead_of=remedies), "o/app"), "replaced")
        self.assertEqual(recipes.record_start(book, started({}, instead_of=other), "o/app"), "dropped")
        self.assertNotIn("o/app|rust|.#app", json.loads(book.read_text())["starts"])
        self.assertIsNone(recipes.record_start(book, started({}, instead_of=other), "o/app"), "nothing left to drop")

    def test_only_request_shapes_of_verified_findings_are_kept_per_handler(self):
        book = recipes.request_book_path(self.book)
        self.assertEqual(book.name, "learned-requests.json")
        shape = {"method": "POST", "route": "/api/items/{INPUT}/fetch", "location": "path", "name": "item_id",
                 "siblings": {"kind": "image"}, "setup": [{"method": "POST", "route": "/api/items", "json": None}], "encoding": None}

        def item(fingerprint, via="model-hint", **changes):
            return dict({"fingerprint": fingerprint, "class": "ssrf", "language": "python", "file": "app/views.py", "function": None,
                         "lines": [40, 44], "input": "item_id", "shape": shape, "via": via,
                         "declared": {"file": "app/views.py", "line": 5, "text": "@api.route('/items/<int:item_id>/fetch')",
                                      "pattern": "@api.route('…')"}}, **changes)

        # A shape of a finding the report does not say verified, of another source, or of no shape.
        kept = recipes.record_requests(book, [item("rss1-b"), item("rss1-a", via="guess"), item("rss1-a", shape={"route": "http://x/"})],
                                       "o/app", ["rss1-a"])
        self.assertEqual(kept, [])
        self.assertFalse(book.exists())
        kept = recipes.record_requests(book, [item("rss1-a")], "O/App", ["rss1-a"])
        self.assertEqual([change for change, _ in kept], ["learned", "route"])
        kept = recipes.record_requests(book, [item("rss1-a", via="learned-request", lines=[43, 47])], "o/app", ["rss1-a"])
        self.assertEqual([change for change, _ in kept], ["counted"], "the book's shape verified again; the route line is known")
        written = json.loads(book.read_text())
        [entry] = written["requests"].values()
        self.assertEqual((entry["repository"], entry["verified"], entry["reused"], entry["lines"]), ("o/app", 2, 1, [43, 47]))
        self.assertEqual(entry["shape"], shape)
        [route] = written["routes"].values()
        self.assertEqual((route["language"], route["pattern"], route["extension"], route["route"]),
                         ("python", "@api.route('…')", "py", "/api/items/{INPUT}/fetch"))
        self.assertNotIn("o/app", json.dumps(route), "the repositories a route line came from are counted, not named")
        # A convention's route needs no evidence for the conventions, nor one the program's own pages link to.
        recipes.record_requests(book, [item("rss1-c", via="convention-route", input="url")], "o/app", ["rss1-c"])
        self.assertEqual(len(json.loads(book.read_text())["routes"]), 1)
        self.assertEqual(len(json.loads(book.read_text())["requests"]), 2)
        crawled = dict(shape, route="/cmdInjection/exec.Command/query/unsafe", location="query", name="input", siblings={}, setup=[])
        kept = recipes.record_requests(book, [item("rss1-d", via="crawled-route", input="input", shape=crawled)], "o/app", ["rss1-d"])
        self.assertEqual([change for change, _ in kept], ["learned"])
        self.assertEqual(len(json.loads(book.read_text())["routes"]), 1)
        self.assertEqual(len(json.loads(book.read_text())["requests"]), 3)

    def test_sign_in_flows_are_kept_by_name_per_repository_and_framework(self):
        book = recipes.request_book_path(self.book)
        flow = {"framework": "django", "operator": "django-superuser", "account": "known",
                "login": {"method": "POST", "path": "/admin/login/", "fields": ["username", "password"], "json": False},
                "created_by": {"method": "RUN", "path": "manage.py createsuperuser"},
                "csrf": "field:csrfmiddlewaretoken", "session": ["cookie:sessionid", "header:X-CSRFToken"]}
        self.assertEqual([change for change, _ in recipes.record_signins(book, [flow, {"operator": "x", "account": "stolen"}], "o/a")],
                         ["learned"])
        self.assertEqual([change for change, _ in recipes.record_signins(book, [flow], "o/a")], ["counted"])
        recipes.record_signins(book, [flow], "o/b")
        # Whatever is not a name is not written: a cookie's or a header's value, a password.
        leaky = dict(flow, session=["cookie:sessionid=s3cr3t", "header:Authorization"], csrf="field:x=Tq7Zk9", password="hunter2",
                     identity="admin", login=dict(flow["login"], fields=["username", "password=hunter2"]))
        recipes.record_signins(book, [leaky], "o/c")
        written = json.loads(book.read_text())
        text = json.dumps(written)
        for secret in ("s3cr3t", "hunter2", "Tq7Zk9"):
            self.assertNotIn(secret, text)
        own = written["signins"]["o/a|%s" % recipes.flow_key(flow)]
        self.assertEqual((own["opened"], own["framework"], own["flow"]["session"]), (2, "django", ["cookie:sessionid", "header:X-CSRFToken"]))
        shared = written["frameworks"]["django|%s" % recipes.flow_key(flow)]
        self.assertEqual((shared["opened"], len(shared["repositories"])), (3, 2))
        self.assertNotIn("o/a", json.dumps(shared), "repositories are counted, not named")
        stripped = written["signins"]["o/c|%s" % recipes.flow_key(recipes.signin_flow(leaky))]["flow"]
        self.assertEqual((stripped["session"], stripped.get("csrf"), stripped.get("login")), (["header:Authorization"], None, None))

    def test_what_verifies_is_learned_from_the_history(self):
        events = ([{"type": "finding", "class": "xss", "outcome": "verified"}] * 4
                  + [{"type": "finding", "class": "xss", "outcome": "not-reproduced"}] * 6
                  + [{"type": "finding", "class": "path-traversal", "outcome": "not-reproduced"}] * 190
                  + [{"type": "finding", "class": "path-traversal", "outcome": "verified", "decision": "publish_fixed"}]
                  + [{"type": "finding", "class": "ssrf", "outcome": "skipped"}])
        yields = recipes.class_yields(events)
        self.assertEqual(yields["xss"], round((4 + 0.5) / 20, 4))
        self.assertLess(yields["path-traversal"], 0.01)
        self.assertNotIn("ssrf", yields, "a skipped candidate was not tried")
        self.assertEqual(recipes.family_yield(["path", "xss"], yields), yields["xss"])
        self.assertEqual(recipes.family_yield(["ssrf"], yields), recipes.PRIOR_RATE)

    def test_the_built_in_book_is_found_beside_the_package(self):
        ids = [recipe["id"] for recipe in recipes.builtin_recipes()]
        self.assertIn("ssrf-revalidate-redirects", ids)


if __name__ == "__main__":
    unittest.main()

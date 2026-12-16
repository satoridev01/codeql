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
        learned, why = recipes.learn(self.book, new, {"repository": "o/r", "fingerprint": "rss1-1"}, BUILTIN)
        self.assertTrue(learned, why)
        book = json.loads(self.book.read_text())
        self.assertEqual([recipe["id"] for recipe in book["recipes"]], ["xss-json-in-script"])
        self.assertEqual(book["recipes"][0]["learned"]["repository"], "o/r")
        again, why = recipes.learn(self.book, new, {"repository": "o/s"}, BUILTIN)
        self.assertFalse(again)
        self.assertIn("exists", why)

    def test_what_a_known_recipe_says_is_not_learned_again(self):
        same = proposal("xss-escape-html-in-pages", "Escape the five HTML-significant characters of each dynamic "
                        "value before it is interpolated into the HTML page.")
        learned, why = recipes.learn(self.book, same, {}, BUILTIN)
        self.assertFalse(learned)
        self.assertIn("xss-escape-html", why)

    def test_an_incomplete_proposal_is_refused(self):
        broken = dict(proposal("xss-x", "Escape."), example="")
        self.assertEqual(recipes.learn(self.book, broken, {}, BUILTIN), (False, "the proposal has no `example`"))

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
        self.assertEqual(results, [True] * recipes.MAX_PER_CLASS + [False] * (len(distinct) - recipes.MAX_PER_CLASS))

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
        self.assertFalse(recipes.learn(self.book, proposal("xss-json-in-script", "anything else entirely"), {}, BUILTIN)[0])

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
            return candidate["id"] == "xss-svg-attachment", "a different mechanism"

        paraphrase = proposal("xss-escape-before-reflecting", "Replace angle brackets and quotes by entities in the "
                              "reflected parameter.", when="A handler reflects a query parameter into markup.")
        self.assertEqual(recipes.learn(self.book, paraphrase, {}, BUILTIN, judge=judge),
                         (False, "not a new strategy: a different mechanism"))
        svg = proposal("xss-svg-attachment", "Serve uploaded SVG images as attachments under a restrictive content "
                       "security policy.", when="Uploaded images are displayed inline from the site's origin.")
        self.assertTrue(recipes.learn(self.book, svg, {}, BUILTIN, judge=judge)[0])
        self.assertEqual(asked[0], ("xss-escape-before-reflecting", ["xss-escape-html"]))
        # A model that cannot be asked learns nothing.
        other = proposal("xss-attribute", "Quote attribute values and use an attribute encoder.",
                         when="Tag attributes are built from client identifiers.")
        learned, why = recipes.learn(self.book, other, {}, BUILTIN, judge=lambda candidate, known: (None, "usage limit"))
        self.assertFalse(learned)
        self.assertIn("could not be decided", why)
        self.assertIn("untrusted_proposal", recipes.novelty_prompt(svg, BUILTIN))

    def test_the_built_in_book_is_found_beside_the_package(self):
        ids = [recipe["id"] for recipe in recipes.builtin_recipes()]
        self.assertIn("ssrf-revalidate-redirects", ids)


if __name__ == "__main__":
    unittest.main()

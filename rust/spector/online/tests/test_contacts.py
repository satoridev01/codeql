"""The channels to the maintainers of a repository, and whether it is analyzed (`rsonline.contacts`)."""
from __future__ import annotations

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

from rsonline import contacts as ct  # noqa: E402
from rsonline.github import GitHubClient, GitHubError, HttpResponse, RateLimited, git_env  # noqa: E402

HAS_GIT = bool(shutil.which("git"))

FILES = {
    "SECURITY.md": "# Security\nReport vulnerabilities to sec@corp.io, not to you@example.com\n",
    ".github/SECURITY.md": "Or write to psirt@corp.io\n",
    "docs/SECURITY.md": "docs-sec@corp.io\n",
    ".well-known/security.txt": "Contact: mailto:wellknown@corp.io\nExpires: 2030-01-01T00:00:00Z\n",
    "Cargo.toml": '[package]\nname = "app"\nauthors = ["Ann Author <ann@corp.io>", "No Mail",\n'
                  '  "Placeholder <your.name@corp.io>"]\n'
                  '[package.metadata.release]\nauthors = ["Meta <meta@corp.io>"]\n'
                  '[dependencies]\naxum = "0.7"\n',
    "crates/api/Cargo.toml": '[package]\nname = "api"\nauthors = ["Bob Builder <bob@corp.io>"]\n',
    "crates/shared/Cargo.toml": '[package]\nname = "shared"\nauthors.workspace = true\n',
    "workspace/Cargo.toml": '[workspace]\nmembers = []\n[workspace.package]\nauthors = ["Team <team@corp.io>"]\n',
    "README.md": "# Usage\nmail dave@corp.io for nothing\n## Contact\nWrite to hello@corp.io\n"
                 "## Reporting a vulnerability\nreadme-sec@corp.io\n",
    "CONTRIBUTING.md": "Ask the maintainers: maint@corp.io\n",
    "examples/README.md": "## Contact\nexample-owner@corp.io\n",
    "examples/SECURITY.md": "example-sec@corp.io\n",
    "vendor/dep/SECURITY.md": "other@vendor.io\n",
    "vendor/dep/Cargo.toml": '[package]\nauthors = ["Vendored <vendored@vendor.io>"]\n',
    "target/package/Cargo.toml": '[package]\nauthors = ["Built <built@corp.io>"]\n',
    "AUTHORS": "Carol <carol@corp.io>\nSomeone <noreply@corp.io>\n",
    "MAINTAINERS.md": "- Erin (erin@corp.io)\n",
    "docs/CONTACT.txt": "frank@corp.io\n",
    "src/contact.rs": 'const SUPPORT: &str = "code@corp.io";\n',
    "src/authors.rs": 'const A: &str = "code2@corp.io";\n',
    "logo@2x.png": "not an address\n",
}


def tree(root, files):
    for relative, text in files.items():
        path = Path(root) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return Path(root)


def git(*args):
    subprocess.run(["git", *args], check=True, capture_output=True, env=git_env())


class Addresses(unittest.TestCase):
    def test_placeholders_and_no_reply_addresses_are_dropped(self):
        text = ("a@users.noreply.github.com noreply@corp.io no-reply@corp.io you@example.com email@corp.io "
                "user@localhost john.doe@corp.io x@corp.invalid placeholder@corp.io your-email@corp.io "
                "logo@2x.png real.person@corp.io security@corp.io")
        self.assertEqual(ct.emails_in(text), ("real.person@corp.io", "security@corp.io"))
        self.assertEqual(ct.emails_in({"a": ["x@corp.io", {"b": "y@corp.io"}], "c": 5}), ("x@corp.io", "y@corp.io"))
        self.assertEqual(ct.emails_in(None), ())

    def test_merging_keeps_every_source_and_lets_a_security_source_win(self):
        merged = ct.merge([("Dev@corp.io", "README.md", "general"), ("a@corp.io", "AUTHORS", "general"),
                           ("dev@corp.io", "SECURITY.md", "security"), ("a@corp.io", "AUTHORS", "general")])
        self.assertEqual(merged, (("Dev@corp.io", "README.md, SECURITY.md", "security"), ("a@corp.io", "AUTHORS", "general")))
        many = ct.merge(("user%02d@corp.io" % i, "s" * 200, "general") for i in range(40))
        self.assertEqual((len(many), len(many[0][1])), (ct.MAX_CONTACTS, 80))

    def test_cargo_authors_are_those_of_the_package_and_of_the_workspace(self):
        self.assertEqual(ct.cargo_authors(FILES["Cargo.toml"]), ("ann@corp.io",))
        self.assertEqual(ct.cargo_authors(FILES["workspace/Cargo.toml"]), ("team@corp.io",))
        self.assertEqual(ct.cargo_authors(FILES["crates/shared/Cargo.toml"]), ())
        self.assertEqual(ct.cargo_authors('[package]\nauthors = [\n  "A <a@corp.io>", # first\n  \'B <b@corp.io>\',\n]\n'),
                         ("a@corp.io", "b@corp.io"))
        self.assertEqual(ct.cargo_authors('[dependencies]\nauthors = "c@corp.io"\n[bin]\nauthors = ["d@corp.io"]\n'), ())

    def test_a_profile_readme_keeps_only_what_is_presented_as_a_contact(self):
        text = "# Hi\nI like bikes ann@corp.io\n## Reach me\nann.work@corp.io\n### Security disclosure\nsec@ann.dev\n"
        self.assertEqual(ct.contacts_from_profile(text),
                         (("sec@ann.dev", "GitHub owner profile README: Security disclosure", "security"),
                          ("ann.work@corp.io", "GitHub owner profile README: Reach me", "general")))


class Checkout(unittest.TestCase):
    def setUp(self):
        self.root = tree(tempfile.mkdtemp(), FILES)
        self.addCleanup(shutil.rmtree, str(self.root), True)

    def check(self, found):
        self.assertEqual(found["sec@corp.io"], ("SECURITY.md", "security"))
        self.assertEqual(found["psirt@corp.io"], (".github/SECURITY.md", "security"))
        self.assertEqual(found["docs-sec@corp.io"], ("docs/SECURITY.md", "security"))
        self.assertEqual(found["wellknown@corp.io"], (".well-known/security.txt", "security"))
        self.assertEqual(found["ann@corp.io"], ("Cargo.toml authors", "general"))
        self.assertEqual(found["bob@corp.io"], ("crates/api/Cargo.toml authors", "general"))
        self.assertEqual(found["team@corp.io"], ("workspace/Cargo.toml authors", "general"))
        self.assertEqual(found["hello@corp.io"], ("README.md: Contact", "general"))
        self.assertEqual(found["readme-sec@corp.io"], ("README.md: Reporting a vulnerability", "security"))
        self.assertEqual(found["maint@corp.io"], ("CONTRIBUTING.md", "general"))
        self.assertEqual(found["carol@corp.io"], ("AUTHORS", "general"))
        self.assertEqual(found["erin@corp.io"], ("MAINTAINERS.md", "general"))
        self.assertEqual(found["frank@corp.io"], ("docs/CONTACT.txt", "general"))
        self.assertEqual(len(found), 13)
        # not a contact: a line of the README about something else, a nested README or policy, vendored and
        # generated directories, source files that merely have such a name, placeholders
        for absent in ("dave@corp.io", "example-owner@corp.io", "example-sec@corp.io", "other@vendor.io",
                       "vendored@vendor.io", "built@corp.io", "code@corp.io", "code2@corp.io", "meta@corp.io",
                       "your.name@corp.io", "noreply@corp.io", "you@example.com"):
            self.assertNotIn(absent, found)
        self.assertEqual([confidence for _, confidence in found.values()][:5], ["security"] * 5)

    def test_the_files_of_a_plain_directory_are_read(self):
        self.check({email: (source, confidence) for email, source, confidence in ct.contacts_from_checkout(self.root)})
        self.assertEqual(ct.contacts_from_checkout(str(self.root)), ct.contacts_from_checkout(self.root))

    @unittest.skipUnless(HAS_GIT, "git is not installed")
    def test_in_a_git_checkout_only_tracked_files_are_read(self):
        git("init", "-q", str(self.root))
        git("-C", str(self.root), "add", "-A")
        (self.root / "MAINTAINERS").write_text("untracked@corp.io\n")       # what a build or a tool left behind
        (self.root / "docs" / "AUTHORS.md").write_text("untracked2@corp.io\n")
        found = {email: (source, confidence) for email, source, confidence in ct.contacts_from_checkout(self.root)}
        self.check(found)
        listed = {path.as_posix() for path in ct.repository_files(self.root)}
        self.assertIn(".github/SECURITY.md", listed)
        self.assertNotIn("MAINTAINERS", listed)
        self.assertNotIn("vendor/dep/SECURITY.md", listed)

    def test_a_file_is_never_read_through_a_link_and_a_large_one_is_left(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(outside), True)
        (outside / "secret").write_text("outside@corp.io\n")
        (self.root / "SECURITY.md").unlink()
        os.symlink(str(outside / "secret"), str(self.root / "SECURITY.md"))
        (self.root / "AUTHORS").write_text("big@corp.io\n" + "x" * 200000)
        found = {email for email, _, _ in ct.contacts_from_checkout(self.root)}
        self.assertFalse({"outside@corp.io", "sec@corp.io", "big@corp.io"} & found)
        self.assertIn("psirt@corp.io", found)

    def test_nested_manifests_are_bounded(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(root), True)
        files = {"Cargo.toml": '[package]\nauthors = ["root@corp.io"]\n'}
        files.update({"crates/c%d/Cargo.toml" % i: '[package]\nauthors = ["m%d@corp.io"]\n' % i for i in range(6)})
        files["deeper/than/those/Cargo.toml"] = '[package]\nauthors = ["deep@corp.io"]\n'
        tree(root, files)
        self.assertEqual(len(ct.contacts_from_checkout(root)), 8)
        with mock.patch.object(ct, "MAX_NESTED_MANIFESTS", 3):
            found = [email for email, _, _ in ct.contacts_from_checkout(root)]
        self.assertEqual(found, ["m0@corp.io", "m1@corp.io", "m2@corp.io", "root@corp.io"])   # the nearest ones

    def test_a_checkout_that_does_not_exist_has_no_contact(self):
        self.assertEqual(ct.contacts_from_checkout(self.root / "missing"), ())


def owner_answer(*, owner_type="User", email="", socials=(), policy_url=None, profile=None, policies=None, errors=()):
    """GitHub's answer to `OWNER_QUERY`: a profile or a `.github` repository the owner does not have is a NOT_FOUND
    error on that part, and the other parts are answered."""
    holder = {"__typename": owner_type, "email": email}
    if owner_type == "User":
        holder["socialAccounts"] = {"nodes": [{"provider": p, "url": u} for p, u in socials]}
    data = {"repository": {"isSecurityPolicyEnabled": policy_url is not None, "securityPolicyUrl": policy_url,
                           "owner": holder},
            "profile": {"readme": {"text": profile, "isTruncated": False}} if profile is not None else None,
            "policies": {place: {"text": text, "isTruncated": False} if text else None
                         for place, text in (policies or {}).items()} if policies is not None else None}
    found = list(errors)
    for part, name in (("profile", "acme/acme"), ("policies", "acme/.github")):
        if data[part] is None:
            found.append({"type": "NOT_FOUND", "path": [part],
                          "message": "Could not resolve to a Repository with the name '%s'." % name})
    return data, found


PVR = "/repos/acme/app/private-vulnerability-reporting"


class FakeGitHub:
    def __init__(self, answers, graphql=None):
        self.answers = answers
        self.graphql_answer = graphql if graphql is not None else owner_answer()
        self.paths = []
        self.queries = []

    def get_json(self, path, params=None, *, bucket="core"):
        self.paths.append(path)
        value = self.answers.get(path, 404)
        if isinstance(value, Exception):
            raise value
        if isinstance(value, int):
            raise GitHubError("GitHub answered %d" % value, value)
        return value

    def graphql(self, query, variables):
        self.queries.append((query, dict(variables)))
        if isinstance(self.graphql_answer, Exception):
            raise self.graphql_answer
        return self.graphql_answer


class Lookups(unittest.TestCase):
    def test_reporting_policy_owner_email_and_profile_are_found(self):
        gh = FakeGitHub({PVR: {"enabled": True}},
                        owner_answer(owner_type="Organization", email="hello@acme.io",
                                     policy_url="https://github.com/acme/app/security/policy",
                                     policies={"github": None, "root": "Email security@acme.io", "docs": None},
                                     profile="## Contact\nowner@acme.io\n"))
        found = ct.repository_contacts("acme/app", None, gh)
        self.assertEqual(gh.queries, [(ct.OWNER_QUERY, {"owner": "acme", "name": "app"})])
        self.assertEqual((found.errors, found.security_advisories, found.reachable), ([], "enabled", True))
        self.assertEqual(found.security_policy_url, "https://github.com/acme/app/security/policy")
        self.assertEqual(found.emails[0], ("security@acme.io", "owner's default SECURITY.md (.github)", "security"))
        self.assertEqual({email for email, _, _ in found.emails}, {"security@acme.io", "hello@acme.io", "owner@acme.io"})
        self.assertEqual(found.email_dicts()[0], {"email": "security@acme.io", "confidence": "security",
                                                  "source": "owner's default SECURITY.md (.github)"})
        self.assertEqual(json.loads(json.dumps(found.to_dict()))["security_advisories"], "enabled")
        self.assertIsNone(ct.contact_skip_reason(found))

    def test_a_policy_url_of_another_repository_is_refused_and_no_answer_on_reporting_is_unknown(self):
        gh = FakeGitHub({PVR: 500}, owner_answer(policy_url="https://github.com/evil/app/security/policy"))
        found = ct.repository_contacts("acme/app", None, gh)
        self.assertEqual((found.security_advisories, found.security_policy_url, found.reachable), ("unknown", None, False))
        self.assertEqual(ct.contact_skip_reason(found), "contactability-unknown")
        nobody = ct.repository_contacts("acme/app", None, FakeGitHub({}))
        self.assertEqual((nobody.security_advisories, nobody.errors), ("disabled", []))     # nothing failed: nothing is there
        self.assertEqual(ct.contact_skip_reason(nobody), "no-contact-channel")

    def test_a_repository_that_cannot_take_private_reports_is_not_an_unanswered_one(self):
        for status in (403, 404, 422, 451):
            found = ct.repository_contacts("acme/app", None, FakeGitHub({PVR: status}))
            self.assertEqual((found.security_advisories, found.errors), ("disabled", []), status)
        self.assertEqual(ct.contact_skip_reason(found), "no-contact-channel")
        self.assertIsNone(ct.has_pvr(FakeGitHub({PVR: OSError("reset")}), "acme/app"))
        self.assertIsNone(ct.has_pvr(FakeGitHub({PVR: ["not", "an", "object"]}), "acme/app"))

    def test_the_first_channel_found_is_enough_and_spends_no_further_request(self):
        root = tree(tempfile.mkdtemp(), {"Cargo.toml": '[package]\nauthors = ["Ann <ann@corp.io>"]\n'})
        self.addCleanup(shutil.rmtree, str(root), True)
        gh = FakeGitHub({})
        found = ct.repository_contacts("acme/app", root, gh, first_channel=True)
        self.assertIsNone(ct.contact_skip_reason(found))
        self.assertEqual((gh.paths, gh.queries, found.security_advisories), ([], [], "unknown"))   # the checkout answered
        linked = FakeGitHub({}, owner_answer(socials=[("LINKEDIN", "https://www.linkedin.com/in/ann-owner")]))
        self.assertIsNone(ct.contact_skip_reason(ct.repository_contacts("acme/app", None, linked, first_channel=True)))
        self.assertEqual((len(linked.queries), linked.paths), (1, []))                       # no reporting request
        reporting = FakeGitHub({PVR: {"enabled": True}})
        self.assertIsNone(ct.contact_skip_reason(ct.repository_contacts("acme/app", None, reporting, first_channel=True)))
        self.assertEqual(reporting.paths, [PVR])
        # without a client only the checkout is asked
        self.assertEqual(ct.contact_skip_reason(ct.repository_contacts("acme/app", None)), "no-contact-channel")
        self.assertTrue(ct.repository_contacts("acme/app", root).reachable)

    def test_a_lookup_github_did_not_answer_leaves_the_question_open(self):
        disabled = {PVR: {"enabled": False}}
        down = FakeGitHub(disabled, GitHubError("GitHub did not answer /graphql after 4 attempts (server error 502)"))
        found = ct.repository_contacts("acme/app", None, down, first_channel=True)
        self.assertEqual(ct.contact_skip_reason(found), "contactability-unknown")
        self.assertIn("server error 502", found.errors[0])
        gone = FakeGitHub(disabled, ({"repository": None, "profile": None, "policies": None},
                                     [{"type": "NOT_FOUND", "path": ["repository"],
                                       "message": "Could not resolve to a Repository with the name 'acme/app'."}]))
        found = ct.repository_contacts("acme/app", None, gone, first_channel=True)
        self.assertEqual(ct.contact_skip_reason(found), "contactability-unknown")
        self.assertIn("acme/app", found.errors[0])
        silent = FakeGitHub(disabled, ({"repository": None}, []))
        self.assertIn("no repository", ct.repository_contacts("acme/app", None, silent).errors[0])

    def test_a_spent_budget_is_kept_with_its_wait_and_never_raised(self):
        spent = FakeGitHub({PVR: RateLimited(1500.0)})
        found = ct.repository_contacts("acme/app", None, spent, first_channel=True)
        self.assertEqual((ct.contact_skip_reason(found), found.retry_after), ("contactability-unknown", 1500.0))
        graphql_spent = FakeGitHub({PVR: {"enabled": False}}, RateLimited(1200.0))
        found = ct.repository_contacts("acme/app", None, graphql_spent, first_channel=True)
        self.assertEqual((ct.contact_skip_reason(found), found.retry_after), ("contactability-unknown", 1200.0))
        with self.assertRaises(RateLimited):
            ct.has_pvr(spent, "acme/app")

    def test_channels_found_earlier_stay_when_a_later_lookup_is_not_answered(self):
        gate = ct.repository_contacts("acme/app", None, FakeGitHub({}, owner_answer(email="owner@acme.io")),
                                      first_channel=True)
        self.assertTrue(gate.reachable)
        later = ct.repository_contacts("acme/app", None, FakeGitHub({PVR: 0}, GitHubError("no data")))
        merged = later.merged_with(gate)
        self.assertEqual((merged.reachable, merged.security_advisories, [e for e, _, _ in merged.emails]),
                         (True, "unknown", ["owner@acme.io"]))
        answered = ct.repository_contacts("acme/app", None, FakeGitHub({PVR: {"enabled": False}},
                                                                       owner_answer(email="owner@acme.io")))
        self.assertEqual(answered.merged_with(gate).security_advisories, "disabled")

    def test_through_the_real_client(self):
        class Http:
            def get(self, url, headers, timeout, limit=None):
                return HttpResponse(200, {}, b'{"enabled": true}')

            def post(self, url, headers, body, timeout):
                data, errors = owner_answer(email="owner@acme.io")
                return HttpResponse(200, {}, json.dumps({"data": data, "errors": errors}).encode())

        client = GitHubClient(["tokenAAAAAAAAAAAA"], http=Http(), sleep=lambda seconds: None, core_interval=0)
        found = ct.repository_contacts("acme/app", None, client)
        self.assertEqual((found.security_advisories, found.errors, [e for e, _, _ in found.emails]),
                         ("enabled", [], ["owner@acme.io"]))


class Socials(unittest.TestCase):
    def test_linkedin_urls_are_brought_to_one_form_and_hostile_ones_refused(self):
        for value, canonical in [
            ("https://linkedin.com/in/owner/?trk=github#profile", "https://www.linkedin.com/in/owner"),
            ("https://www.linkedin.com/company/acme", "https://www.linkedin.com/company/acme"),
            ("https://LinkedIn.com/IN/Owner", "https://www.linkedin.com/IN/Owner"),
            ("https://linkedin.com.attacker.invalid/in/owner", None),
            ("https://owner@linkedin.com/in/owner", None),
            ("https://linkedin.com:444/in/owner", None),
            ("https://linkedin.com/feed", None),
            ("https://linkedin.com/in/%2e%2e/feed", None),
            ("https://linkedin.com/in/a%2Fb", None),
            ("https://linkedin.com/in/a%5Cb", None),
            ("https://linkedin.com/in/a%20b", None),
            ("https://linkedin.com/in/a%0Ab", None),
            ("https://linkedin.com/in/a%7Fb", None),
            ("https://linkedin.com/posts/owner", None),
            ("http://linkedin.com/in/owner", None),
            ("https://linkedin.com/in/" + "a" * 2040, None),
            (None, None),
        ]:
            self.assertEqual(ct.public_linkedin_url(value), canonical, value)

    def test_the_owner_linkedin_comes_only_from_the_social_accounts_published_on_github(self):
        gh = FakeGitHub({PVR: {"enabled": False}}, owner_answer(socials=[
            ("LINKEDIN", "https://linkedin.com/in/ann-owner/?trk=github"),
            ("LINKEDIN", "https://www.LinkedIn.com/in/ann-owner"),                  # the same profile
            ("TWITTER", "https://twitter.com/ann"),
            ("GENERIC", "https://www.linkedin.com/in/someone-else"),                # not published as LinkedIn
            ("LINKEDIN", "https://linkedin.com.attacker.invalid/in/ann"),
        ]))
        found = ct.repository_contacts("acme/app", None, gh)
        self.assertEqual(found.socials, (("linkedin", "https://www.linkedin.com/in/ann-owner", "GitHub owner social account"),))
        self.assertEqual((found.reachable, found.emails, found.security_advisories), (True, (), "disabled"))
        self.assertEqual(found.social_dicts(), [{"provider": "linkedin", "url": "https://www.linkedin.com/in/ann-owner",
                                                 "source": "GitHub owner social account"}])
        self.assertEqual(found.to_dict()["contact_socials"], found.social_dicts())

    def test_at_most_four_profiles_are_kept_and_an_unanswered_lookup_finds_none(self):
        many = [("LINKEDIN", "https://www.linkedin.com/in/owner-%d" % i) for i in range(6)]
        self.assertEqual(len(ct.repository_contacts("acme/app", None, FakeGitHub({}, owner_answer(socials=many))).socials), 4)
        down = ct.repository_contacts("acme/app", None, FakeGitHub({}, GitHubError("no answer")))
        self.assertEqual((down.socials, bool(down.errors)), ((), True))

    def test_stored_socials_are_validated_again_and_fit_the_size_of_a_tag(self):
        stored = [{"provider": "linkedin", "url": "https://linkedin.com/in/ann", "source": "x" * 200},
                  {"provider": "linkedin", "url": "https://owner@linkedin.com/in/ann", "source": "tampered"},
                  {"provider": "linkedin", "url": "https://www.linkedin.com/in/ann"},             # no provenance
                  "not a contact"]
        self.assertEqual(ct.stored_socials(stored), (("linkedin", "https://www.linkedin.com/in/ann", "x" * 80),))
        self.assertEqual(ct.stored_socials("nothing"), ())
        long = [{"provider": "linkedin", "source": "GitHub owner social account",
                 "url": "https://www.linkedin.com/in/%s%s" % (c, "a" * 2000)} for c in "abcd"]
        fitted = ct.socials_for_satori(long)
        self.assertEqual(len(fitted), 3)
        self.assertLessEqual(len(json.dumps(fitted, separators=(",", ":")).encode()), ct.MAX_SOCIAL_TAG_BYTES)


class SkipReason(unittest.TestCase):
    def test_reachable_unknown_or_no_channel(self):
        R = ct.RepositoryContacts
        self.assertIsNone(ct.contact_skip_reason(R(security_advisories="enabled")))
        self.assertIsNone(ct.contact_skip_reason(R(emails=(("a@corp.io", "AUTHORS", "general"),), errors=["x"])))
        self.assertIsNone(ct.contact_skip_reason(R(socials=(("linkedin", "https://www.linkedin.com/in/a", "s"),))))
        self.assertEqual(ct.contact_skip_reason(R(security_advisories="disabled")), "no-contact-channel")
        self.assertEqual(ct.contact_skip_reason(R()), "no-contact-channel")
        self.assertEqual(ct.contact_skip_reason(R(errors=["owner and policy lookup: no answer"])), "contactability-unknown")
        self.assertEqual(ct.contact_skip_reason(R(security_policy_url="https://github.com/o/r/security/policy")),
                         "no-contact-channel")


if __name__ == "__main__":
    unittest.main()

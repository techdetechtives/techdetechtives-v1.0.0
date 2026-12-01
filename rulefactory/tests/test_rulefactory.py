# TechDetechtives rule factory tests. Copyright (c) 2026 TechDetechtives. MIT licence.
"""Run from the repository root:  python3 -m unittest discover -s rulefactory/tests -v

Offline: the KEV feed and the exploit templates come from fixtures/.
"""
import dataclasses
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from datetime import date
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "platform" / "tests"))

from rulefactory import community, draft, factory, feeds, nuclei  # noqa: E402
from rulefactory.common import suricata_text  # noqa: E402
import test_detection_rules as rules  # noqa: E402  (module import, so its tests are not collected twice)
import test_attack_tags as attack_tags  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def kev_sample():
    data = json.loads((FIXTURES / "kev-sample.json").read_text())
    for entry in data["vulnerabilities"]:
        if entry["dateAdded"] == "TODAY":
            entry["dateAdded"] = date.today().isoformat()
    return data["vulnerabilities"]


CONFLUENCE = feeds.Vulnerability(cve="CVE-2022-26134", vendor="Atlassian", product="Confluence Server and Data Center",
                                 name="Atlassian Confluence Server and Data Center Remote Code Execution Vulnerability",
                                 cwes=["CWE-917"], in_kev=True)


class Feeds(unittest.TestCase):
    def test_remote_code_execution_is_recognised(self):
        self.assertTrue(feeds.Vulnerability(cve="CVE-2024-4577", cwes=["CWE-78"]).is_rce)
        self.assertTrue(feeds.Vulnerability(cve="CVE-2024-1", description="allows remote attackers to execute arbitrary code").is_rce)
        self.assertFalse(feeds.Vulnerability(cve="CVE-2023-0001", cwes=["CWE-200"], description="exposes memory").is_rce)

    def test_recent_rce_picks_recent_code_execution_only(self):
        with mock.patch.object(feeds, "kev", kev_sample), mock.patch.object(feeds, "nvd", lambda cve: {}):
            picked = [v.cve for v in feeds.recent_rce(14, [])]
            self.assertEqual(sorted(picked), ["CVE-2022-26134", "CVE-2024-4577"])
            self.assertEqual([v.cve for v in feeds.recent_rce(14, ["confluence"])], ["CVE-2022-26134"])


class Templates(unittest.TestCase):
    def test_variables_become_fixed_stand_ins(self):
        template = nuclei.load(FIXTURES / "CVE-2021-44228.yaml")
        self.assertTrue(template.requests)
        for request in template.requests:
            text = request.uri + json.dumps(request.headers) + request.body
            self.assertNotIn("{{", text)
        self.assertIn("jndi:ldap", template.requests[0].uri)


class Drafting(unittest.TestCase):
    def test_suricata_draft_from_the_exploit_request(self):
        template = nuclei.load(FIXTURES / "CVE-2022-26134.yaml")
        made = draft.suricata(CONFLUENCE, template, sid=1900777)
        self.assertIsNotNone(made)
        rule = made.text.strip().splitlines()[-1]
        self.assertRegex(rule, rules.SuricataRules.HEADER)
        self.assertIn("@java.lang.Runtime@getRuntime", rule)
        self.assertIn("sid:1900777;", rule)
        self.assertIn("reference:cve,2022-26134;", rule)
        self.assertNotIn("TDVAR", rule)
        positives = [c for c in made.cases["suricata"] if c["alerts"]]
        negatives = [c for c in made.cases["suricata"] if not c["alerts"]]
        self.assertGreaterEqual(len(positives), 1)
        self.assertGreaterEqual(len(negatives), 1)
        self.assertEqual(made.cases["covers"], [1900777])
        tags = attack_tags.attack_layers.suricata_rule(rule, made.path.name, 1)
        self.assertEqual(tags["techniques"], ["T1190"])
        self.assertEqual(tags["tactic_ids"], ["TA0001"])
        self.assertEqual(attack_tags.check(tags), [])

    def test_suricata_draft_for_a_payload_in_the_address(self):
        template = nuclei.load(FIXTURES / "CVE-2021-44228.yaml")
        log4j = feeds.Vulnerability(cve="CVE-2021-44228", vendor="Apache", product="Log4j2", name="Apache Log4j2 Remote Code Execution Vulnerability")
        made = draft.suricata(log4j, template, sid=1900778)
        self.assertIn('content:"jndi:ldap:"', made.text)

    def test_sigma_draft_matches_its_own_cases(self):
        made = draft.sigma(CONFLUENCE)
        self.assertIsNotNone(made)
        import yaml
        rule = yaml.safe_load(made.text)
        self.assertTrue(rule["title"].startswith("TechDetechtives - "))
        for name, case in made.cases["sigma"].items():
            for event in case["match"]:
                self.assertTrue(rules.sigma_matches(rule, event), event)
            for event in case["nomatch"]:
                self.assertFalse(rules.sigma_matches(rule, event), event)
        self.assertEqual(made.validation[0]["title"], rule["title"])
        tags = attack_tags.attack_layers.sigma_rule(made.text, made.path.name)
        self.assertEqual(tags["techniques"], ["T1190", "T1059.004"])  # Confluence runs on Linux
        self.assertEqual(attack_tags.check(tags), [])

    def test_sigma_draft_for_a_windows_product_is_tagged(self):
        entry = next(p for p in draft.load_products() if p["platform"] == "windows")
        vuln = feeds.Vulnerability(cve="CVE-2099-0002", vendor="Example", product=entry["match"][0], name="Remote Code Execution")
        made = draft.sigma(vuln)
        self.assertIsNotNone(made)
        tags = attack_tags.attack_layers.sigma_rule(made.text, made.path.name)
        self.assertEqual(tags["techniques"], ["T1190", "T1059.003", "T1059.001"])
        self.assertEqual(attack_tags.check(tags), [])

    def test_no_sigma_draft_for_unknown_products(self):
        self.assertIsNone(draft.sigma(feeds.Vulnerability(cve="CVE-2024-9999", vendor="Nobody", product="Nothing")))

    def test_yara_draft_from_an_uploaded_script(self):
        template = nuclei.load(FIXTURES / "upload-template.yaml")
        made = draft.yara(feeds.Vulnerability(cve="CVE-2099-0001", vendor="Example", product="Portal"), template)
        self.assertIsNotNone(made)
        self.assertIn("rule TechDetechtives_CVE_2099_0001_Uploaded_Script", made.text)
        self.assertIn("shell_exec", made.text)
        self.assertIn("filesize < 1MB", made.text)
        [tags] = attack_tags.attack_layers.yara_rules_in(made.text, made.path.name)
        self.assertEqual((tags["techniques"], tags["domain"]), (["T1505.003"], "enterprise"))
        self.assertEqual(attack_tags.check(tags), [])

    def test_no_yara_draft_without_an_upload(self):
        self.assertIsNone(draft.yara(CONFLUENCE, nuclei.load(FIXTURES / "CVE-2022-26134.yaml")))

    def test_sid_is_stable_and_avoids_collisions(self):
        first = draft.allocate_sid("CVE-2022-26134", taken=set())
        self.assertEqual(first, draft.allocate_sid("CVE-2022-26134", taken=set()))
        self.assertTrue(draft.SID_FIRST <= first <= draft.SID_LAST)
        self.assertNotEqual(first, draft.allocate_sid("CVE-2022-26134", taken={first}))

    def test_reserved_characters_become_hex(self):
        self.assertEqual(suricata_text('a"b;c|d\\e'), "a|22|b|3B|c|7C|d|5C|e")
        self.assertEqual(suricata_text('";'), "|22 3B|")

    def test_a_method_that_is_not_a_plain_name_is_not_drafted(self):
        template = nuclei.load(FIXTURES / "CVE-2022-26134.yaml")
        for method in ("GET\r\nalert http any any -> any any (sid:1;)", 'GET"; pcre:"/x/', "get", "G"):
            odd = dataclasses.replace(template, requests=[dataclasses.replace(r, method=method) for r in template.requests])
            with self.assertLogs("rulefactory", "WARNING"):
                self.assertIsNone(draft.suricata(CONFLUENCE, odd, sid=1900779), method)

    def test_comment_lines_stay_comments(self):
        template = nuclei.load(FIXTURES / "CVE-2022-26134.yaml")
        template.id = "x\nalert http any any -> any any (msg:\"x\"; sid:1;)\r\nconfig classification: x"
        vuln = dataclasses.replace(CONFLUENCE, vendor="drop tcp any any -> any any (sid:2;)\n#reject", product="\npass ip any any")
        made = draft.suricata(vuln, template, sid=1900780)
        lines = made.text.splitlines()
        self.assertEqual(len(lines), 4, "three comment lines and the rule")
        for line in lines[:-1]:
            self.assertTrue(line.startswith("# "), line)
            self.assertNotRegex(line, r"^#[\s#]*(alert|pass|drop|reject|config)", line)
        self.assertTrue(lines[-1].startswith("alert http "))
        self.assertEqual(draft._comments("alert tcp any any", "## config x", "fine"),
                         "# Note: alert tcp any any\n# Note: config x\n# fine\n")


class Factory(unittest.TestCase):
    def test_a_cve_our_rules_already_name_is_not_redrafted(self):
        result = factory.build("CVE-2024-4577", offline=True)
        self.assertTrue(any("techdetechtives-web.rules" in path for path in result.already))
        self.assertEqual(result.drafts, [])

    def test_report_says_what_was_searched_and_drafted(self):
        result = factory.build("CVE-2022-26134", nuclei_path=FIXTURES / "CVE-2022-26134.yaml", offline=True, vuln=CONFLUENCE)
        self.assertEqual({d.kind for d in result.drafts}, {"suricata", "sigma"})
        report = factory.render_report(result)
        self.assertIn("Not searched: ET Open, SigmaHQ and YARA Forge (running offline)", report)
        self.assertIn("Suricata sid", report)
        self.assertIn("Before approving", report)
        self.assertNotRegex(report, re.compile(r"\b10\.\d+\.\d+\.\d+\b"), "no internal addresses in a public report")


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeGitHub:
    """Stands in for api.github.com: records the requests, answers from a list of pulls."""

    def __init__(self, pulls=None, create_error=None):
        self.pulls, self.create_error, self.calls = list(pulls or []), create_error, []

    def urlopen(self, request, timeout=None):
        self.calls.append((request.get_method(), request.full_url))
        if request.get_method() == "GET":
            return _Response(json.dumps(self.pulls).encode())
        if self.create_error:
            raise urllib.error.HTTPError(request.full_url, self.create_error, "error", {}, io.BytesIO(b'{"message": "no"}'))
        self.pulls.append({"html_url": "https://github.com/o/r/pull/7"})
        return _Response(json.dumps(self.pulls[-1]).encode())


class Publishing(unittest.TestCase):
    def setUp(self):
        self.result = factory.build("CVE-2022-26134", nuclei_path=FIXTURES / "CVE-2022-26134.yaml", offline=True, vuln=CONFLUENCE)
        self.git = []

    def fake_git(self, fail_on=None):
        def run(*args, check=True):
            self.git.append(args)
            if fail_on and args[0] == fail_on:
                raise subprocess.CalledProcessError(1, ["git", *args])
            return subprocess.CompletedProcess(["git", *args], 0, "", "")
        return run

    def test_a_branch_without_a_pull_request_is_not_processed(self):
        api = FakeGitHub()
        with mock.patch.object(factory, "remote_branch_exists", lambda branch: True), \
                mock.patch.object(factory.urllib.request, "urlopen", api.urlopen):
            self.assertFalse(factory.processed("CVE-2099-0002", "owner/repo", "token"))
            self.assertIn("head=owner%3Arulefactory%2Fcve-2099-0002", api.calls[0][1])
            self.assertIn("state=all", api.calls[0][1])
            api.pulls.append({"html_url": "https://github.com/owner/repo/pull/1"})
            self.assertTrue(factory.processed("CVE-2099-0002", "owner/repo", "token"))
        with mock.patch.object(factory, "remote_branch_exists", lambda branch: False):
            self.assertFalse(factory.processed("CVE-2099-0002", "owner/repo", "token"))

    def test_a_failed_pull_request_is_retried_and_base_is_checked_out(self):
        for code in (403, 502):
            api = FakeGitHub(create_error=code)
            self.git = []
            with mock.patch.object(factory, "_git", self.fake_git()), mock.patch.object(factory, "remote_branch_exists", lambda b: True), \
                    mock.patch.object(factory.urllib.request, "urlopen", api.urlopen):
                with self.assertRaisesRegex(RuntimeError, f"HTTP {code}"):
                    factory.publish(self.result, "o/r", "token")
                self.assertFalse(factory.processed("CVE-2022-26134", "o/r", "token"), "the next run must try again")
            self.assertIn(("checkout", "-q", "main"), self.git)
        api = FakeGitHub()           # the retry: the branch is there, the pull request is made now
        with mock.patch.object(factory, "_git", self.fake_git()), mock.patch.object(factory, "remote_branch_exists", lambda b: True), \
                mock.patch.object(factory.urllib.request, "urlopen", api.urlopen):
            self.assertEqual(factory.publish(self.result, "o/r", "token"), "https://github.com/o/r/pull/7")
            self.assertEqual(factory.publish(self.result, "o/r", "token"), "https://github.com/o/r/pull/7")
        self.assertEqual([m for m, _ in api.calls].count("POST"), 1, "an existing pull request is reused")

    def test_a_failed_push_still_returns_to_base(self):
        with mock.patch.object(factory, "_git", self.fake_git(fail_on="push")), mock.patch.object(factory, "remote_branch_exists", lambda b: False):
            with self.assertRaises(subprocess.CalledProcessError):
                factory.publish(self.result, "o/r", "token")
        self.assertEqual(self.git[-1], ("checkout", "-q", "main"))


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class CommunityCache(unittest.TestCase):
    """The cached shallow clones must follow upstream after it moves on."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.upstream = self.tmp / "upstream"
        self.env = mock.patch.dict(os.environ, {"TD_RF_CACHE": str(self.tmp / "cache"), "GIT_CONFIG_NOSYSTEM": "1",
                                                "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                                                "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})
        self.env.start()
        self.addCleanup(self.env.stop)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.upstream)], check=True)
        self.commit("rules/a.yml", "title: first\n")
        self.url = self.upstream.as_uri()

    def commit(self, name, text):
        path = self.upstream / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        subprocess.run(["git", "-C", str(self.upstream), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(self.upstream), "commit", "-q", "-m", name], check=True)

    def expire(self, clone):
        old = time.time() - 2 * 24 * 3600
        os.utime(clone / ".td-updated", (old, old))

    def test_cache_follows_upstream(self):
        clone = community._sparse_repo(self.url, "sigmahq", ["rules"])
        self.assertTrue((clone / "rules" / "a.yml").exists())
        self.commit("rules/b.yml", "title: second\n")
        self.commit("other/c.yml", "outside the sparse paths\n")
        self.expire(clone)
        community.refresh_errors.clear()
        clone = community._sparse_repo(self.url, "sigmahq", ["rules"])
        self.assertTrue((clone / "rules" / "b.yml").exists(), "the new upstream commit is in the cache")
        self.assertFalse((clone / "other").exists(), "the sparse checkout is kept")
        self.assertEqual(community.refresh_errors, [])

    def test_repeated_refresh_failure_is_reported(self):
        clone = community._sparse_repo(self.url, "sigmahq", ["rules"])
        shutil.rmtree(self.upstream)
        community.refresh_errors.clear()
        for attempt in (1, 2):
            self.expire(clone)
            with self.assertLogs("rulefactory", "WARNING"):
                clone = community._sparse_repo(self.url, "sigmahq", ["rules"])
            self.assertTrue((clone / "rules" / "a.yml").exists(), "the old copy is still used")
            self.assertEqual(len(community.refresh_errors), attempt - 1, "one failure is a warning, the second an error")
        with mock.patch.object(community, "SIGMA_REPO", self.url), mock.patch.object(community, "et_open", lambda cve: []), \
                mock.patch.object(community, "yara_forge", lambda cve: []):
            self.expire(clone)
            with self.assertLogs("rulefactory", "WARNING"):
                coverage = community.search("CVE-2099-0003", offline_nuclei=FIXTURES / "CVE-2022-26134.yaml")
        self.assertTrue(any(e.startswith(community.STALE) and "3 times in a row" in e for e in coverage.errors), coverage.errors)
        report = factory.render_report(factory.Result(feeds.Vulnerability(cve="CVE-2099-0003"), coverage, None))
        self.assertIn("- Searched an old copy: ", report)


if __name__ == "__main__":
    unittest.main()

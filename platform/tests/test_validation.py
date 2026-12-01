# TechDetechtives detection validation tests. Copyright (c) 2026 TechDetechtives. MIT licence.
"""Run with:  python3 -m unittest discover -s platform/tests -v

The Atomic Red Team pairings in platform/detections/validation.yml against
the index in platform/detections/attack/atomics.json; the lab plans in
lab/validation/ against scripts/validation_plan.py; scripts/validation_check.py
against a stand-in for the platform (fake_alert_platform.py), including
--update; and a dry run of lab/validation/run-atomics.ps1 when pwsh is
installed.

Standard library only. Where PyYAML is installed, validation.yml is also
read with it.
"""
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import validation_check  # noqa: E402
import validation_data  # noqa: E402
import validation_plan  # noqa: E402
from fake_alert_platform import FakeAlertPlatform  # noqa: E402

try:
    import yaml
except ImportError:
    yaml = None

VALIDATION = validation_data.load_validation()
ATOMICS = validation_data.load_atomics()
INDEX = validation_data.guid_index(ATOMICS)
TAG = re.compile(r"^\s*-\s*attack\.(t\d{4}(?:\.\d{3})?)\s*$", re.IGNORECASE)


def sigma_techniques(rule: str) -> set:
    """ATT&CK technique tags of a Sigma rule (read without PyYAML)."""
    text = (validation_data.DETECTIONS / rule).read_text(encoding="utf-8")
    return {match.group(1).upper() for line in text.splitlines() if (match := TAG.match(line))}


class AtomicIndexTest(unittest.TestCase):
    def test_commit_is_pinned_in_one_place(self):
        commit = ATOMICS["art_commit"]
        self.assertRegex(commit, r"^[0-9a-f]{40}$")
        self.assertEqual(VALIDATION["atomic_red_team"]["commit"], commit, "validation.yml and atomics.json name different commits")
        lock = [line.split("|") for line in (ROOT / "upstream.lock").read_text().splitlines() if line.startswith("atomic-red-team|")]
        self.assertEqual(len(lock), 1)
        self.assertEqual(lock[0][3], commit, "upstream.lock names a different Atomic Red Team commit")
        for plan_platform in validation_data.ART_PLATFORMS:
            plan = json.loads((validation_plan.OUT / f"plan-{plan_platform}.json").read_text(encoding="utf-8"))
            self.assertEqual(plan["art_commit"], commit)

    def test_index_entries_are_well_formed(self):
        problems = []
        for technique, tests in ATOMICS["techniques"].items():
            if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique):
                problems.append(f"{technique}: not a technique ID")
            seen = set()
            for test in tests:
                if not validation_data.GUID.match(test["guid"]):
                    problems.append(f"{technique}: bad GUID {test['guid']}")
                if test["platform"] not in validation_data.ART_PLATFORMS:
                    problems.append(f"{technique} {test['guid']}: platform {test['platform']}")
                if not test.get("name") or not test.get("executor"):
                    problems.append(f"{technique} {test['guid']}: no name or executor")
                if (test["guid"], test["platform"]) in seen:
                    problems.append(f"{technique} {test['guid']}: listed twice for {test['platform']}")
                seen.add((test["guid"], test["platform"]))
        self.assertEqual(problems, [])

    def test_atomic_index_check_mode(self):
        if "--check" not in (ROOT / "scripts/atomic_index.py").read_text(encoding="utf-8"):
            self.skipTest("scripts/atomic_index.py has no --check mode (it needs an Atomic Red Team checkout)")
        result = subprocess.run([sys.executable, str(ROOT / "scripts/atomic_index.py"), "--check"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class PairingTest(unittest.TestCase):
    def test_yaml_subset_reader_agrees_with_pyyaml(self):
        if yaml is None:
            self.skipTest("PyYAML is not installed")
        self.assertEqual(VALIDATION, yaml.safe_load(validation_data.VALIDATION.read_text(encoding="utf-8")))

    def test_every_guid_is_in_the_index_under_its_technique_and_platform(self):
        problems = []
        pairings = validation_data.atomic_pairings(VALIDATION)
        self.assertTrue(pairings)
        for item in pairings:
            where = f"{item['ref']} ({item['technique']})"
            if not validation_data.GUID.match(str(item["guid"])):
                problems.append(f"{where}: not a GUID")
                continue
            if item["platform"] not in validation_data.ART_PLATFORMS:
                problems.append(f"{where}: runs on '{item['platform']}', not windows or linux")
                continue
            known = INDEX.get(item["guid"], [])
            if not known:
                problems.append(f"{where}: GUID not in atomics.json")
                continue
            fits = [entry for entry in known if entry["platform"] == item["platform"]
                    and item["technique"] in (entry["technique"], entry["art_technique"])]
            if not fits:
                problems.append(f"{where}: in atomics.json as {[(e['art_technique'], e['platform']) for e in known]}, "
                                f"not under {item['technique']} for {item['platform']}")
            elif item["name"] != fits[0]["name"]:
                problems.append(f"{where}: name '{item['name']}' differs from Atomic Red Team's '{fits[0]['name']}'")
            if item["expect"] not in ("alert", "none"):
                problems.append(f"{where}: expect must be alert or none")
            run = item.get("run")
            if run and (f" {item['technique']} " not in run or item["guid"] not in run):
                problems.append(f"{where}: run line does not name {item['technique']} and the GUID")
        self.assertEqual(problems, [], "\n".join(problems))

    def test_sigma_rules_with_atomic_tests_are_paired_or_say_why_not(self):
        problems = []
        for check in VALIDATION["checks"]:
            platforms = validation_data.RULE_PLATFORMS.get(check.get("platform"), ())
            techniques = sigma_techniques(check["rule"]) | {check.get("technique")} - {None}
            available = {t: len(validation_data.tests_for(t, platforms, ATOMICS)) for t in sorted(techniques)}
            atomic = [t for t in check.get("tests") or [] if t.get("kind") == "atomic"]
            expecting = [t for t in atomic if t.get("expect") == "alert"]
            marked = check.get("atomic") == "none"
            reason = str(check.get("atomic_reason") or "").strip()
            if marked and not reason:
                problems.append(f"{check['rule']}: atomic: none without atomic_reason")
            if marked and atomic:
                problems.append(f"{check['rule']}: atomic: none but atomic tests are listed")
            if "atomic" in check and not marked:
                problems.append(f"{check['rule']}: atomic may only be 'none'")
            if any(available.values()) and not expecting and not marked:
                problems.append(f"{check['rule']}: Atomic Red Team has tests for {available} on {list(platforms)}, "
                                "but none is paired with an alert expected, and there is no 'atomic: none' reason")
        self.assertEqual(problems, [], "\n".join(problems))


class PlanTest(unittest.TestCase):
    def test_plans_are_reproducible_and_current(self):
        first, second = validation_plan.generate(), validation_plan.generate()
        self.assertEqual(first, second)
        for path, text in first.items():
            self.assertTrue(path.is_file(), f"missing {path.relative_to(ROOT)}")
            self.assertEqual(path.read_text(encoding="utf-8"), text,
                             f"{path.relative_to(ROOT)} is out of date (run: python3 scripts/validation_plan.py)")
        result = subprocess.run([sys.executable, str(ROOT / "scripts/validation_plan.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_plans_cover_every_pairing_and_every_ref_can_be_updated(self):
        lines = validation_data.VALIDATION.read_text(encoding="utf-8").split("\n")
        refs = set()
        for plan_platform in validation_data.ART_PLATFORMS:
            plan = validation_plan.plan(plan_platform, VALIDATION, ATOMICS)
            self.assertEqual(plan["platform"], plan_platform)
            for test in plan["tests"]:
                self.assertTrue(test["executor"], f"{test['guid']}: no executor")
                for key in test["placeholders"]:
                    self.assertRegex(test["input_args"][key], r"<[^<>]+>")
                for rule in test["rules"]:
                    self.assertIn(rule["expect"], ("alert", "none"))
                    self.assertIn(rule["seen_by"], ("endpoint", "network"))
                    self.assertTrue(rule["titles"] and all(rule["titles"]), f"{rule['ref']}: no alert title")
                    self.assertIsNotNone(validation_check.locate(lines, rule["ref"]), f"--update cannot find {rule['ref']}")
                    refs.add(rule["ref"])
        self.assertEqual(refs, {item["ref"] for item in validation_data.atomic_pairings(VALIDATION)})


# ------------------------------------------------------------------ validation_check.py
WMI = "sigma/techdetechtives_wmi_spawns_script_interpreter.yml"
WMI_TITLE = "TechDetechtives - WMI Provider Host Spawning a Script Interpreter"
WMI_ALERT_GUID = "b3bdfc91-b33e-4c6d-a5c8-d64bee0276b3"
WMI_QUIET_GUID = "7db7a7f9-9531-4840-9b30-46220135441c"
NOW = datetime(2026, 11, 2, 9, 0, tzinfo=timezone.utc)


def plan_test(guid: str, platform: str = "windows") -> dict:
    plan = json.loads((validation_plan.OUT / f"plan-{platform}.json").read_text(encoding="utf-8"))
    return next(test for test in plan["tests"] if test["guid"] == guid)


def results(*tests: dict, host: str = "WIN-VICTIM", addresses=("10.10.20.21",), execute: bool = True) -> dict:
    return {"execute": execute, "host": host, "host_addresses": list(addresses), "platform": "windows", "tests": list(tests)}


def ran(test: dict, start: str, end: str, status: str = "ran") -> dict:
    return dict(test, status=status, start_utc=start, end_utc=end)


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.platform = FakeAlertPlatform()
        self.alerts = validation_check.Alerts(validation_check.Settings(
            {"TD_ES_URL": self.platform.url, "TD_ES_API_KEY": self.platform.api_key}))
        self.wmi = plan_test(WMI_ALERT_GUID)
        self.quiet = plan_test(WMI_QUIET_GUID)
        self.assertEqual(self.wmi["rules"][0]["titles"], [WMI_TITLE])
        self.assertEqual(self.quiet["rules"][0]["expect"], "none")
        self.temp = Path(tempfile.mkdtemp())

    def tearDown(self):
        self.platform.close()
        shutil.rmtree(self.temp, ignore_errors=True)

    def rows(self, data: dict, now=NOW) -> dict:
        return {row["guid"]: row for row in validation_check.evaluate(data, self.alerts, now)}

    def run_main(self, data: dict, *extra: str) -> tuple[int, str]:
        path = self.temp / "results.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = validation_check.main([str(path), *extra], alerts=self.alerts, now=NOW)
        return code, out.getvalue() + err.getvalue()

    def test_alert_in_window_on_the_host_passes(self):
        self.platform.alert("2026-11-01T10:02:00Z", WMI_TITLE, "win-victim.lab.local")
        row = self.rows(results(ran(self.wmi, "2026-11-01T10:00:00Z", "2026-11-01T10:00:30Z")))[WMI_ALERT_GUID]
        self.assertEqual((row["result"], row["alerts"]), ("PASS", 1))
        # The search is read-only, with the key, and limited to alerts in the window.
        method, path, body = self.platform.requests[-1]
        self.assertIn("/_search", path)
        self.assertIn({"match": {"tags": "alert"}}, body["query"]["bool"]["filter"])

    def test_missing_alert_fails(self):
        self.platform.alert("2026-11-01T10:02:00Z", "TechDetechtives - Some Other Rule", "win-victim")
        row = self.rows(results(ran(self.wmi, "2026-11-01T10:00:00Z", "2026-11-01T10:00:30Z")))[WMI_ALERT_GUID]
        self.assertEqual(row["result"], "FAIL")
        self.assertEqual(row["detail"], "no matching alert")

    def test_alert_from_another_host_fails(self):
        self.platform.alert("2026-11-01T10:02:00Z", WMI_TITLE, "win-other")
        row = self.rows(results(ran(self.wmi, "2026-11-01T10:00:00Z", "2026-11-01T10:00:30Z")))[WMI_ALERT_GUID]
        self.assertEqual(row["result"], "FAIL")

    def test_alert_outside_the_window_fails(self):
        self.platform.alert("2026-11-01T09:58:59Z", WMI_TITLE, "win-victim")    # more than a minute before
        self.platform.alert("2026-11-01T10:05:31Z", WMI_TITLE, "win-victim")    # more than five minutes after
        row = self.rows(results(ran(self.wmi, "2026-11-01T10:00:00Z", "2026-11-01T10:00:30Z")))[WMI_ALERT_GUID]
        self.assertEqual(row["result"], "FAIL")
        self.platform.alert("2026-11-01T10:05:29Z", WMI_TITLE, "WIN-VICTIM")
        row = self.rows(results(ran(self.wmi, "2026-11-01T10:00:00Z", "2026-11-01T10:00:30Z")))[WMI_ALERT_GUID]
        self.assertEqual(row["result"], "PASS")

    def test_expect_none(self):
        data = results(ran(self.quiet, "2026-11-01T10:00:00Z", "2026-11-01T10:00:30Z"))
        row = self.rows(data)[WMI_QUIET_GUID]
        self.assertEqual((row["result"], row["detail"]), ("PASS", "quiet, as expected"))
        # Until the window closes, quiet is not final.
        row = self.rows(data, now=datetime(2026, 11, 1, 10, 3, tzinfo=timezone.utc))[WMI_QUIET_GUID]
        self.assertEqual(row["result"], "WAIT")
        self.platform.alert("2026-11-01T10:01:00Z", WMI_TITLE, "win-victim")
        row = self.rows(data)[WMI_QUIET_GUID]
        self.assertEqual(row["result"], "FAIL")
        self.assertIn("where none was expected", row["detail"])

    def test_network_rules_match_by_address(self):
        dns = plan_test("1700f5d6-5a44-487b-84de-bc66f507b0a6")
        self.assertEqual(dns["rules"][0]["seen_by"], "network")
        title = dns["rules"][0]["titles"][0]
        data = results(ran(dns, "2026-11-01T10:00:00Z", "2026-11-01T10:00:30Z"))
        self.platform.alert("2026-11-01T10:00:20Z", title, "sensor", **{"source.ip": "10.10.20.99"})
        self.assertEqual(self.rows(data)[dns["guid"]]["result"], "FAIL")
        self.platform.alert("2026-11-01T10:00:21Z", title, "sensor", **{"source.ip": "10.10.20.21"})
        self.assertEqual(self.rows(data)[dns["guid"]]["result"], "PASS")

    def test_tests_not_run_are_reported_and_dry_runs_refused(self):
        row = self.rows(results(dict(self.wmi, status="skipped", message="destructive")))[WMI_ALERT_GUID]
        self.assertEqual((row["result"], row["detail"]), ("NOT RUN", "destructive"))
        code, output = self.run_main(results(ran(self.wmi, "2026-11-01T10:00:00Z", "2026-11-01T10:00:30Z"), execute=False))
        self.assertEqual(code, 2)
        self.assertIn("dry run", output)

    def test_exit_status(self):
        data = results(ran(self.wmi, "2026-11-01T10:00:00Z", "2026-11-01T10:00:30Z"),
                       ran(self.quiet, "2026-11-01T10:10:00Z", "2026-11-01T10:10:30Z"))
        self.assertEqual(self.run_main(data)[0], 1)
        self.platform.alert("2026-11-01T10:01:00Z", WMI_TITLE, "win-victim")
        code, output = self.run_main(data)
        self.assertEqual(code, 0, output)
        self.assertIn("2 pass, 0 fail", output)

    def test_update_writes_confirmed_and_last_failure(self):
        validation = self.temp / "validation.yml"
        shutil.copy(validation_data.VALIDATION, validation)
        before_text = validation.read_text(encoding="utf-8")
        before = validation_data.parse_yaml_subset(before_text)
        dns = plan_test("1700f5d6-5a44-487b-84de-bc66f507b0a6")
        data = results(ran(self.wmi, "2026-11-01T10:00:00Z", "2026-11-01T10:00:30Z"),          # passes
                       ran(self.quiet, "2026-11-01T10:10:00Z", "2026-11-01T10:10:30Z"),         # fails: alert seen
                       ran(dns, "2026-11-01T10:20:00Z", "2026-11-01T10:20:30Z"),                # fails: nothing
                       dict(plan_test(WMI_ALERT_GUID),
                            guid="00000000-0000-0000-0000-000000000000", status="skipped"))     # left alone
        self.platform.alert("2026-11-01T10:01:00Z", WMI_TITLE, "win-victim")
        self.platform.alert("2026-11-01T10:11:00Z", WMI_TITLE, "win-victim")
        code, output = self.run_main(data, "--update", "--platform-version", "TechDetechtives test",
                                     "--validation", str(validation))
        self.assertEqual(code, 1, output)
        after_text = validation.read_text(encoding="utf-8")
        after = validation_data.parse_yaml_subset(after_text)
        if yaml is not None:
            self.assertEqual(after, yaml.safe_load(after_text))

        def test_item(doc, rule, guid):
            check = next(c for c in doc["checks"] if c["rule"] == rule)
            return next(t for t in check["tests"] if t.get("guid") == guid)

        def network_item(doc, guid):
            return next(e for e in doc["network_checks"] if e.get("guid") == guid)

        stamp = "2026-11-02 TechDetechtives test"
        self.assertEqual(test_item(after, WMI, WMI_ALERT_GUID)["confirmed"], stamp)
        quiet = test_item(after, WMI, WMI_QUIET_GUID)
        self.assertEqual(quiet["confirmed"], "no")
        self.assertTrue(quiet["last_failure"].startswith(stamp + ": 1 alert(s) where none was expected"))
        net = network_item(after, dns["guid"])
        self.assertEqual(net["confirmed"], "no")
        self.assertEqual(net["last_failure"], f"{stamp}: no matching alert")

        # Nothing else changed.
        test_item(before, WMI, WMI_ALERT_GUID)["confirmed"] = stamp
        test_item(before, WMI, WMI_QUIET_GUID).update(confirmed="no", last_failure=quiet["last_failure"])
        network_item(before, dns["guid"]).update(confirmed="no", last_failure=net["last_failure"])
        self.assertEqual(after, before)
        self.assertEqual(len(after_text.splitlines()), len(before_text.splitlines()) + 2)

        # A later pass clears the failure.
        self.platform.documents.clear()
        self.platform.alert("2026-11-01T10:20:10Z", dns["rules"][0]["titles"][0], "sensor", **{"destination.ip": "10.10.20.21"})
        code, output = self.run_main(results(ran(dns, "2026-11-01T10:20:00Z", "2026-11-01T10:20:30Z")),
                                     "--update", "--platform-version", "TechDetechtives test", "--validation", str(validation))
        self.assertEqual(code, 0, output)
        again = validation_data.parse_yaml_subset(validation.read_text(encoding="utf-8"))
        self.assertEqual(network_item(again, dns["guid"])["confirmed"], stamp)
        self.assertNotIn("last_failure", network_item(again, dns["guid"]))
        self.assertEqual(validation_data.VALIDATION.read_text(encoding="utf-8"), before_text, "the real file was touched")


# ------------------------------------------------------------------ lab runner
class RunnerTest(unittest.TestCase):
    RUNNER = ROOT / "lab/validation/run-atomics.ps1"

    def setUp(self):
        self.pwsh = shutil.which("pwsh")
        if not self.pwsh:
            self.skipTest("pwsh is not installed")
        self.temp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.temp, ignore_errors=True)

    def run_runner(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([self.pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(self.RUNNER), *args],
                              capture_output=True, text=True, timeout=120, cwd=self.temp)

    def test_dry_run_writes_a_results_file_the_checker_refuses(self):
        out = self.temp / "dry.json"
        result = self.run_runner("-Platform", "windows", "-ModulePath", str(self.temp / "none.psd1"),
                                 "-AtomicsPath", str(self.temp / "atomics"), "-Results", str(out))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(out.read_text(encoding="utf-8"))
        plan = json.loads((validation_plan.OUT / "plan-windows.json").read_text(encoding="utf-8"))
        self.assertIs(data["execute"], False)
        self.assertEqual(data["art_commit"], plan["art_commit"])
        self.assertEqual(sorted(t["guid"] for t in data["tests"]), sorted(t["guid"] for t in plan["tests"]))
        statuses = {t["guid"]: t["status"] for t in data["tests"]}
        self.assertEqual(statuses[WMI_ALERT_GUID], "dry run")
        for test in plan["tests"]:
            if test["destructive"] or test["needs_domain_controller"]:
                self.assertEqual(statuses[test["guid"]], "skipped")
        self.assertIn("Invoke-AtomicTest T1047 -TestGuids " + WMI_ALERT_GUID, result.stdout)
        rows = validation_check.evaluate(data, None)
        self.assertTrue(rows and all(row["result"] == "NOT RUN" for row in rows))

    def test_execute_needs_a_matching_allow_host(self):
        for args in ((), ("-AllowHost", "*"), ("-AllowHost", "no-such-lab-host-*")):
            result = self.run_runner("-Platform", "linux", "-Execute", *args, "-Results", str(self.temp / "x.json"))
            self.assertEqual(result.returncode, 2, f"{args}: {result.stdout}{result.stderr}")
            self.assertIn("refused", result.stderr)
            self.assertFalse((self.temp / "x.json").exists())


if __name__ == "__main__":
    unittest.main()

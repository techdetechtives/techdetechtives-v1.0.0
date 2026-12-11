# TechDetechtives ATT&CK tag tests. Copyright (c) 2026 TechDetechtives. MIT licence.
"""Run with:  python3 -m unittest discover -s platform/tests -v

Every Suricata, Sigma and YARA rule names at least one MITRE ATT&CK technique,
and every tag is checked against MITRE's data in platform/detections/attack/
(written by scripts/attack_data.py): the technique exists in its domain
(Enterprise or ICS) and is current, not deprecated or revoked; Suricata
technique and tactic names match MITRE's; and each tactic belongs to its
technique. The Navigator layers in docs/attack/ must match the rules.

Standard library only. The rule factory's tests use check() on its drafts.
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import attack_layers  # noqa: E402

REFERENCE = attack_layers.load_reference()
TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
TACTIC_ID = re.compile(r"^TA\d{4}$")


def _technique(technique: str, domain: str, where: str, problems: list) -> dict | None:
    """The current technique, or None after noting why it is not one."""
    if not TECHNIQUE.match(technique):
        problems.append(f"{where}: '{technique}' is not a technique ID")
        return None
    data = REFERENCE.get(domain)
    if data is None:
        problems.append(f"{where}: unknown ATT&CK domain '{domain}' (enterprise or ics)")
        return None
    if technique in data["techniques"]:
        return data["techniques"][technique]
    if technique in data["retired"]:
        gone = data["retired"][technique]
        instead = f", use {gone['replaced_by']}" if gone.get("replaced_by") else ""
        problems.append(f"{where}: {technique} {gone['name']} is {gone['status']} in ATT&CK {data['version']}{instead}")
        return None
    other = attack_layers.domain_of(technique, REFERENCE)
    hint = f" (it is an ATT&CK {other} technique)" if other else ""
    problems.append(f"{where}: {technique} is not in ATT&CK {domain} {data['version']}{hint}")
    return None


def check(rule: dict) -> list:
    """Problems with the ATT&CK tags of one rule read by attack_layers."""
    where = f"{rule['file']}:{rule['line']} {rule['name']}"
    problems = []
    if not rule["techniques"]:
        return [f"{where}: no ATT&CK technique"]

    if rule["engine"] == "Suricata":
        counts = {len(rule[key]) for key in ("tactic_ids", "tactic_names", "techniques", "technique_names")}
        if len(counts) != 1:
            return [f"{where}: each mitre_technique_id needs one mitre_tactic_id, mitre_tactic_name and mitre_technique_name"]
        keys = [k for k, _ in rule["metadata"] if k.startswith("mitre_")]
        if keys != ["mitre_tactic_id", "mitre_tactic_name", "mitre_technique_id", "mitre_technique_name"] * len(rule["techniques"]):
            problems.append(f"{where}: write the mitre_ pairs as tactic id, tactic name, technique id, technique name, per technique")
        for tactic_id, tactic_name, technique, name in zip(rule["tactic_ids"], rule["tactic_names"],
                                                          rule["techniques"], rule["technique_names"]):
            domain = attack_layers.domain_of(technique, REFERENCE) or "enterprise"
            found = _technique(technique, domain, where, problems)
            if not found:
                continue
            if name != attack_layers.underscored(found["name"]):
                problems.append(f"{where}: {technique} is named {attack_layers.underscored(found['name'])}, not {name}")
            tactics = REFERENCE[domain]["tactics"]
            short = next((s for s, t in tactics.items() if t["id"] == tactic_id), None)
            if not TACTIC_ID.match(tactic_id) or short is None:
                problems.append(f"{where}: {tactic_id} is not an ATT&CK {domain} tactic")
                continue
            if tactic_name != attack_layers.underscored(tactics[short]["name"]):
                problems.append(f"{where}: {tactic_id} is named {attack_layers.underscored(tactics[short]['name'])}, not {tactic_name}")
            if short not in found["tactics"]:
                problems.append(f"{where}: {technique} does not belong to {tactic_id}; its tactics are {found['tactics']}")
        return problems

    if rule["engine"] == "Sigma":
        # Techniques are looked up in the domain their ID belongs to, so a rule may carry
        # Enterprise and ICS techniques side by side. Any ICS technique needs attack.ics.
        current, domains = [], set()
        marked = "attack.ics" in [t.lower() for t in rule["tags"]]
        for technique in rule["techniques"]:
            domain = attack_layers.domain_of(technique, REFERENCE) or rule["domain"]
            if domain == "ics" and not marked:
                problems.append(f"{where}: {technique} is an ATT&CK for ICS technique; add attack.ics")
                continue
            found = _technique(technique, domain, where, problems)
            if found:
                current.append(found)
                domains.add(domain)
        if marked and rule["techniques"] and "ics" not in domains and not problems:
            problems.append(f"{where}: attack.ics but no ATT&CK for ICS technique")
        known = {tactic for domain in (domains or {rule["domain"]}) for tactic in REFERENCE[domain]["tactics"]}
        for tactic in rule["tactics"]:
            if tactic not in known:
                problems.append(f"{where}: attack.{tactic} is not an ATT&CK tactic of the rule's techniques")
            elif current and not any(tactic in t["tactics"] for t in current):
                problems.append(f"{where}: attack.{tactic} belongs to none of the rule's techniques")
        return problems

    # YARA
    if rule["domain"] not in attack_layers.DOMAINS:
        problems.append(f"{where}: mitre_domain must be \"enterprise\" or \"ics\"")
        return problems
    for technique in rule["techniques"]:
        _technique(technique, rule["domain"], where, problems)
    return problems


class AttackTags(unittest.TestCase):
    def test_reference_data_is_present(self):
        for domain in attack_layers.DOMAINS:
            data = REFERENCE[domain]
            self.assertRegex(data["version"], r"^\d+\.\d+$")
            self.assertGreater(len(data["techniques"]), 50, domain)
            for technique, entry in data["techniques"].items():
                self.assertTrue(entry["tactics"], f"{domain} {technique} has no tactic")

    def test_every_rule_is_counted(self):
        rules = attack_layers.all_rules()
        detections = ROOT / "platform/detections"
        suricata = sum(1 for path in (detections / "suricata").glob("*.rules")
                       for line in path.read_text().splitlines() if line.startswith("alert"))
        self.assertEqual(sum(r["engine"] == "Suricata" for r in rules), suricata)
        self.assertEqual(sum(r["engine"] == "Sigma" for r in rules), len(list((detections / "sigma").glob("*.yml"))))
        yara = sum(len(re.findall(r"^rule \w+", p.read_text(), re.M)) for p in (detections / "yara").glob("*.yar"))
        self.assertEqual(sum(r["engine"] == "YARA" for r in rules), yara)

    def test_every_rule_has_valid_current_techniques(self):
        problems = [problem for rule in attack_layers.all_rules() for problem in check(rule)]
        self.assertEqual(problems, [], "\n" + "\n".join(problems))

    def test_check_catches_mistakes(self):
        line = ('alert tcp any any -> any 102 (msg:"TECHDETECHTIVES x"; sid:1900999; rev:1; metadata:created_at 2026_01_01, '
                'mitre_tactic_id {tid}, mitre_tactic_name {tname}, mitre_technique_id {id}, mitre_technique_name {name};)')
        good = dict(tid="TA0107", tname="Inhibit_Response_Function", id="T0816", name="Device_Restart/Shutdown")
        self.assertEqual(check(attack_layers.suricata_rule(line.format(**good))), [])
        for change in ({"id": "T0839", "name": "Module_Firmware"},       # revoked
                       {"name": "Device_Restart"},                       # wrong name
                       {"tid": "TA0040", "tname": "Impact"},             # an Enterprise tactic
                       {"tid": "TA0105", "tname": "Impact"}):            # ICS tactic the technique is not in
            self.assertTrue(check(attack_layers.suricata_rule(line.format(**{**good, **change}))), change)
        sigma = "title: x\ntags:\n  - attack.{tactic}\n  - attack.{technique}\n"
        self.assertEqual(check(attack_layers.sigma_rule(sigma.format(tactic="impact", technique="t1490"))), [])
        self.assertTrue(check(attack_layers.sigma_rule(sigma.format(tactic="defense-evasion", technique="t1490"))))
        self.assertTrue(check(attack_layers.sigma_rule(sigma.format(tactic="impact", technique="t1562.001"))))
        self.assertTrue(check(attack_layers.sigma_rule(sigma.format(tactic="impact", technique="t0816"))))  # ICS without attack.ics
        mixed = "title: x\ntags:\n  - attack.execution\n  - attack.t1059.001\n  - attack.ics\n  - attack.t1701.001\n"
        self.assertEqual(check(attack_layers.sigma_rule(mixed)), [])
        self.assertTrue(check(attack_layers.sigma_rule(mixed.replace("  - attack.ics\n", ""))))  # ICS ID, no attack.ics
        self.assertTrue(check(attack_layers.sigma_rule(sigma.format(tactic="execution", technique="t1059.001") + "  - attack.ics\n")))
        self.assertTrue(check(attack_layers.sigma_rule(mixed + "  - attack.evasion\n")))  # tactic of neither technique
        yara = 'rule x\n{{\n    meta:\n        mitre_attack = "{ids}"\n        mitre_domain = "{domain}"\n    condition:\n        true\n}}\n'
        self.assertEqual(check(attack_layers.yara_rules_in(yara.format(ids="T1505.003", domain="enterprise"))[0]), [])
        self.assertTrue(check(attack_layers.yara_rules_in(yara.format(ids="T1505.003", domain="ics"))[0]))
        self.assertTrue(check(attack_layers.yara_rules_in(yara.format(ids="", domain="enterprise"))[0]))

    def test_navigator_layers_are_up_to_date(self):
        stale = [str(path.relative_to(ROOT)) for path, text in attack_layers.generate().items()
                 if not path.is_file() or path.read_text(encoding="utf-8") != text]
        self.assertEqual(stale, [], "run: python3 scripts/attack_layers.py")


if __name__ == "__main__":
    unittest.main()

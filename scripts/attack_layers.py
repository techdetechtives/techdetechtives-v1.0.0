#!/usr/bin/env python3
# TechDetechtives: MITRE ATT&CK Navigator layers from the rule tags.
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""Read the ATT&CK tags in every TechDetechtives rule (Suricata metadata, Sigma
tags, YARA meta) and write:

  docs/attack/techdetechtives-enterprise.json   ATT&CK Navigator layer, Enterprise
  docs/attack/techdetechtives-ics.json          ATT&CK Navigator layer, ICS
  docs/attack/techdetechtives-validation.json   Enterprise layer: which techniques are validated
                                                with Atomic Red Team tests, and the gaps
  docs/attack/README.md                         how to open them, a coverage table and the
                                                validation status

The validation layer also reads platform/detections/validation.yml and
platform/detections/attack/atomics.json (scripts/atomic_index.py).

Usage:
  python3 scripts/attack_layers.py           write the files
  python3 scripts/attack_layers.py --check   exit 1 if the files differ from what would be written

The tag reading here is also used by platform/tests/test_attack_tags.py.
Standard library only.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validation_data  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DETECTIONS = ROOT / "platform/detections"
REFERENCE = DETECTIONS / "attack"
OUT = ROOT / "docs/attack"
DOMAINS = ("enterprise", "ics")
NAVIGATOR_DOMAIN = {"enterprise": "enterprise-attack", "ics": "ics-attack"}
TITLE = {"enterprise": "Enterprise", "ics": "ICS"}
TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
GRADIENT = ["#dbe9f6", "#6baed6", "#08519c"]
# Validation layer colours and their meaning.
STATUS = {
    "green": ("#31a354", "Rule and a paired Atomic Red Team test"),
    "yellow": ("#fdd835", "Rule; Atomic Red Team tests exist but none is paired"),
    "blue": ("#6baed6", "Rule; no Atomic Red Team test for the technique: validate manually"),
    "red": ("#e34a33", "Atomic Red Team tests exist; no TechDetechtives rule (gap)"),
}
GAP_ROWS = 40


# ------------------------------------------------------------------ reference data
def load_reference() -> dict:
    return {name: json.loads((REFERENCE / f"{name}.json").read_text(encoding="utf-8")) for name in DOMAINS}


def domain_of(technique: str, reference: dict) -> str | None:
    """The domain whose current or retired techniques include this ID (the two do not share IDs)."""
    for name in DOMAINS:
        if technique in reference[name]["techniques"] or technique in reference[name]["retired"]:
            return name
    return None


def underscored(name: str) -> str:
    """A technique or tactic name as Emerging Threats writes it in Suricata metadata."""
    return re.sub(r"[\s-]+", "_", name.strip())


# ------------------------------------------------------------------ reading the rules
def suricata_rule(line: str, file: str = "", number: int = 0) -> dict | None:
    """The ATT&CK tags of one Suricata rule line (None for comments and blank lines)."""
    if not line.strip() or line.lstrip().startswith("#"):
        return None
    sid = re.search(r"\bsid:(\d+);", line)
    msg = re.search(r'msg:"([^"]*)"', line)
    meta = re.search(r"\bmetadata:([^;]*);", line)
    pairs = []
    for item in (meta.group(1).split(",") if meta else []):
        key, _, value = item.strip().partition(" ")
        pairs.append((key, value.strip()))
    return {
        "engine": "Suricata", "file": file, "line": number,
        "name": f"Suricata {sid.group(1) if sid else '?'}: "
                + (msg.group(1).removeprefix("TECHDETECHTIVES ") if msg else "?"),
        "metadata": pairs,
        "tactic_ids": [v for k, v in pairs if k == "mitre_tactic_id"],
        "tactic_names": [v for k, v in pairs if k == "mitre_tactic_name"],
        "techniques": [v for k, v in pairs if k == "mitre_technique_id"],
        "technique_names": [v for k, v in pairs if k == "mitre_technique_name"],
    }


def suricata_rules() -> list[dict]:
    rules = []
    for path in sorted((DETECTIONS / "suricata").glob("*.rules")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            rule = suricata_rule(line, f"suricata/{path.name}", number)
            if rule:
                rules.append(rule)
    return rules


def _sigma_fields(text: str) -> tuple[str, list[str]]:
    """Title and tags of a Sigma rule, read without a YAML library (block list or flow list)."""
    title, tags, in_tags = "", [], False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        top = not line[0].isspace()
        if top and line.startswith("title:"):
            title = line.split(":", 1)[1].strip().strip("'\"")
        if top and not line.startswith("- "):
            in_tags = line.startswith("tags:")
            rest = line.split(":", 1)[1].strip() if in_tags else ""
            if rest.startswith("["):
                tags += [t.strip().strip("'\"") for t in rest.strip("[]").split(",") if t.strip()]
                in_tags = False
            continue
        if in_tags and line.strip().startswith("- "):
            tags.append(line.strip()[2:].strip().strip("'\""))
    return title, tags


def sigma_rule(text: str, file: str = "") -> dict:
    """The ATT&CK tags of one Sigma rule."""
    title, tags = _sigma_fields(text)
    attack = [t.lower() for t in tags if t.lower().startswith("attack.")]
    techniques = [t.split(".", 1)[1].upper() for t in attack if re.match(r"^attack\.t\d{4}(\.\d{3})?$", t)]
    tactics = [t.split(".", 1)[1].replace("_", "-") for t in attack
               if not re.match(r"^attack\.[tgsc]\d{4}", t) and t != "attack.ics"]
    return {
        "engine": "Sigma", "file": file, "line": 1,
        "name": "Sigma: " + title.removeprefix("TechDetechtives - "),
        "domain": "ics" if "attack.ics" in attack else "enterprise",
        "tags": tags, "tactics": tactics, "techniques": techniques,
    }


def sigma_rules() -> list[dict]:
    return [sigma_rule(path.read_text(encoding="utf-8"), f"sigma/{path.name}")
            for path in sorted((DETECTIONS / "sigma").glob("*.yml"))]


def yara_rules_in(text: str, file: str = "") -> list[dict]:
    """The ATT&CK tags of every rule in one YARA file."""
    rules = []
    for name, body in re.findall(r"^rule (\w+)[^{]*\{(.*?)^\}", text, re.M | re.S):
        meta = body.split("strings:", 1)[0].split("condition:", 1)[0]
        attack = re.search(r'^\s*mitre_attack\s*=\s*"([^"]*)"', meta, re.M)
        domain = re.search(r'^\s*mitre_domain\s*=\s*"([^"]*)"', meta, re.M)
        rules.append({
            "engine": "YARA", "file": file, "line": 1,
            "name": "YARA: " + name,
            "domain": domain.group(1) if domain else None,
            "techniques": [t.strip() for t in attack.group(1).split(",") if t.strip()] if attack else [],
        })
    return rules


def yara_rules() -> list[dict]:
    return [rule for path in sorted((DETECTIONS / "yara").glob("*.yar"))
            for rule in yara_rules_in(path.read_text(encoding="utf-8"), f"yara/{path.name}")]


def all_rules() -> list[dict]:
    return suricata_rules() + sigma_rules() + yara_rules()


def coverage(rules: list[dict], reference: dict) -> dict:
    """{domain: {technique ID: [rule names]}} for current techniques."""
    found = {name: {} for name in DOMAINS}
    for rule in rules:
        for technique in dict.fromkeys(rule["techniques"]):
            # Suricata and Sigma rules may carry Enterprise and ICS techniques side by side (a
            # behaviour that is the same on an office PC and an engineering workstation); the
            # technique ID says which domain it is in. YARA rules name their domain.
            domain = rule.get("domain") if rule["engine"] == "YARA" else domain_of(technique, reference)
            if domain in found and technique in reference[domain]["techniques"]:
                found[domain].setdefault(technique, []).append(rule["name"])
    return {name: dict(sorted(items.items())) for name, items in found.items()}


# ------------------------------------------------------------------ output
def _major(version: str) -> str:
    return version.split(".")[0]


def layer(domain: str, covered: dict, reference: dict) -> dict:
    data = reference[domain]
    top = max((len(names) for names in covered.values()), default=1)
    techniques = []
    parents_with_children = {t.split(".")[0] for t in covered if "." in t}
    for technique, names in covered.items():
        techniques.append({
            "techniqueID": technique,
            "score": len(names),
            "color": "",
            "comment": "; ".join(names),
            "enabled": True,
            "metadata": [],
            "links": [],
            "showSubtechniques": technique in parents_with_children,
        })
    for parent in sorted(parents_with_children - set(covered)):
        techniques.append({"techniqueID": parent, "color": "", "comment": "", "enabled": True,
                           "metadata": [], "links": [], "showSubtechniques": True})
    techniques.sort(key=lambda t: t["techniqueID"])
    rule_count = len({name for names in covered.values() for name in names})
    return {
        "name": f"TechDetechtives - ATT&CK {TITLE[domain]}",
        "versions": {"attack": _major(data["version"]), "navigator": "5.1.0", "layer": "4.5"},
        "domain": NAVIGATOR_DOMAIN[domain],
        "description": (f"Techniques tagged in the TechDetechtives Suricata, Sigma and YARA rules: "
                        f"{len(covered)} techniques, {rule_count} rules. Score = number of rules; "
                        f"the comment names them. ATT&CK {data['version']}. Generated by scripts/attack_layers.py."),
        "sorting": 0,
        "layout": {"layout": "side", "aggregateFunction": "average", "showID": True, "showName": True,
                   "showAggregateScores": False, "countUnscored": False, "expandedSubtechniques": "annotated"},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": GRADIENT, "minValue": 1, "maxValue": max(top, 2)},
        "legendItems": [
            {"label": "Tagged in 1 rule", "color": GRADIENT[0]},
            {"label": f"Tagged in {max(top, 2)} or more rules", "color": GRADIENT[-1]},
        ],
        "metadata": [{"name": "generated by", "value": "scripts/attack_layers.py"},
                     {"name": "ATT&CK data", "value": f"{data['attack']} {data['version']}"}],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }


# ------------------------------------------------------------------ validation layer
def validation_status(covered: dict, reference: dict, validation: dict, atomics: dict) -> dict:
    """{technique: {status, score, comment}} for the Enterprise validation layer."""
    paired = validation_data.rule_names_paired(validation)
    reasons = validation_data.no_fit_reasons(validation)
    sigma_titles = {rule["name"]: rule["file"] for rule in sigma_rules()}
    status = {}
    for technique in sorted(set(covered) | set(atomics["techniques"])):
        if technique not in reference["techniques"]:
            continue
        tests = atomics["techniques"].get(technique, [])
        windows = sum(t["platform"] == "windows" for t in tests)
        linux = len(tests) - windows
        counts = f"{len(tests)} Atomic Red Team tests (Windows {windows}, Linux {linux})"
        names = covered.get(technique)
        if not names:
            status[technique] = {"status": "red", "score": len(tests), "comment": f"Gap: {counts}; no TechDetechtives rule"}
            continue
        items = [(name, item) for name in names for item in paired.get(name, [])]
        # Name the tests filed under this technique; otherwise the rule's tests for its other techniques.
        items = [(n, i) for n, i in items if i["technique"] == technique] or items
        validated = [f"{name} <- {item['name']} ({item['technique']}, {item['guid']})" for name, item in items]
        if validated:
            status[technique] = {"status": "green", "score": len(tests), "comment": "Validated: " + "; ".join(validated)}
        elif tests:
            why = []
            for name in names:
                file = sigma_titles.get(name)
                if file and reasons.get(file):
                    why.append(f"{name}: {reasons[file]}")
                elif name.startswith(("Suricata", "YARA")):
                    why.append(f"{name}: no Atomic Red Team test sends this traffic or file past the sensor")
                else:
                    why.append(f"{name}: no paired test")
            status[technique] = {"status": "yellow", "score": len(tests), "comment": f"{counts}, none paired. " + "; ".join(why)}
        else:
            status[technique] = {"status": "blue", "score": 0,
                                 "comment": "No Atomic Red Team test; validate manually (platform/detections/validation.yml). Rules: " + "; ".join(names)}
    return status


def validation_layer(status: dict, reference: dict, atomics: dict) -> dict:
    data = reference["enterprise"]
    techniques = []
    listed = set(status)
    parents = {t.split(".")[0] for t in listed if "." in t}
    for technique, entry in status.items():
        techniques.append({
            "techniqueID": technique, "score": entry["score"], "color": STATUS[entry["status"]][0],
            "comment": entry["comment"], "enabled": True,
            "metadata": [{"name": "validation", "value": entry["status"]}], "links": [],
            "showSubtechniques": technique in parents,
        })
    for parent in sorted(parents - listed):
        techniques.append({"techniqueID": parent, "color": "", "comment": "", "enabled": True,
                           "metadata": [], "links": [], "showSubtechniques": True})
    techniques.sort(key=lambda t: t["techniqueID"])
    counts = {name: sum(entry["status"] == name for entry in status.values()) for name in STATUS}
    return {
        "name": "TechDetechtives - Detection validation (Atomic Red Team)",
        "versions": {"attack": _major(data["version"]), "navigator": "5.1.0", "layer": "4.5"},
        "domain": NAVIGATOR_DOMAIN["enterprise"],
        "description": (f"Green: rule and paired Atomic Red Team test ({counts['green']}). Yellow: rule, tests exist but "
                        f"none paired ({counts['yellow']}). Blue: rule, no Atomic Red Team test, validate manually "
                        f"({counts['blue']}). Red: Atomic Red Team tests but no rule ({counts['red']}). Score = number of "
                        f"Atomic Red Team tests (Windows and Linux) at commit {atomics['art_commit'][:12]}. "
                        f"ATT&CK {data['version']}. Generated by scripts/attack_layers.py."),
        "sorting": 3,
        "layout": {"layout": "side", "aggregateFunction": "average", "showID": True, "showName": True,
                   "showAggregateScores": False, "countUnscored": False, "expandedSubtechniques": "annotated"},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#ffffff", "#ffffff"], "minValue": 0, "maxValue": 1},
        "legendItems": [{"label": label, "color": colour} for colour, label in STATUS.values()],
        "metadata": [{"name": "generated by", "value": "scripts/attack_layers.py"},
                     {"name": "ATT&CK data", "value": f"{data['attack']} {data['version']}"},
                     {"name": "Atomic Red Team commit", "value": atomics["art_commit"]}],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }


def _full_name(technique: str, data: dict) -> str:
    name = data["techniques"][technique]["name"]
    if "." in technique:
        name = f"{data['techniques'][technique.split('.')[0]]['name']}: {name}"
    return name


def validation_readme(status: dict, reference: dict, atomics: dict, validation: dict) -> list[str]:
    data = reference["enterprise"]
    counts = {name: sum(entry["status"] == name for entry in status.values()) for name in STATUS}
    sigma = sigma_rules()
    paired = validation_data.rule_names_paired(validation)
    sigma_paired = sum(rule["name"] in paired for rule in sigma)
    none = len(validation_data.no_fit_reasons(validation))
    lines = [
        "", "## Validation with Atomic Red Team", "",
        "[techdetechtives-validation.json](techdetechtives-validation.json) colours every Enterprise technique that has a "
        "TechDetechtives rule or an [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) test for Windows or Linux "
        f"(commit `{atomics['art_commit'][:12]}`, index in `platform/detections/attack/atomics.json`). A test counts as paired when "
        "`platform/detections/validation.yml` names it for one of the technique's rules and expects an alert. "
        "Hover over a technique to see the rules and tests, or the number of tests for a gap. "
        "How to run the tests: [DETECTION-VALIDATION.md](../DETECTION-VALIDATION.md#atomic-red-team).",
        "",
        "| Colour | Meaning | Techniques |",
        "| --- | --- | --- |",
    ]
    for name, (colour, label) in STATUS.items():
        lines.append(f"| {name} (`{colour}`) | {label} | {counts[name]} |")
    lines += [
        "",
        f"Sigma rules with a paired Atomic Red Team test that expects an alert: {sigma_paired} of {len(sigma)}. "
        f"Sigma rules marked `atomic: none` (tests exist for their techniques, none fits): {none}. "
        "Yellow techniques are those whose only rules are such Sigma rules, or Suricata and YARA rules: "
        "Atomic Red Team tests rarely send traffic or files the sensor can read.",
        "",
        f"### Largest gaps (top {GAP_ROWS} by number of Atomic Red Team tests)",
        "",
        "| Technique | Name | Tactics | Tests (Windows / Linux) |",
        "| --- | --- | --- | --- |",
    ]
    gaps = [(t, atomics["techniques"].get(t, [])) for t, entry in status.items() if entry["status"] == "red"]
    gaps.sort(key=lambda item: (-len(item[1]), item[0]))
    for technique, tests in gaps[:GAP_ROWS]:
        tactics = ", ".join(data["tactics"][short]["name"] for short in sorted(
            data["techniques"][technique]["tactics"], key=lambda s: data["tactics"][s]["order"]))
        windows = sum(t["platform"] == "windows" for t in tests)
        lines.append(f"| {technique} | {_cell(_full_name(technique, data))} | {tactics} | {windows} / {len(tests) - windows} |")
    return lines


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def readme(covers: dict, reference: dict, validation_lines: list[str] | None = None, validated_count: int = 0) -> str:
    lines = [
        "# ATT&CK coverage of the TechDetechtives rules",
        "",
        "Every TechDetechtives Suricata, Sigma and YARA rule carries the MITRE ATT&CK techniques it detects "
        "(Enterprise or ICS). The files here are generated from those tags by `scripts/attack_layers.py`; "
        "do not edit them by hand. `scripts/verify.sh repo` and the detection rules workflow fail when they are out of date.",
        "",
        "| File | Domain | ATT&CK version | Techniques |",
        "| --- | --- | --- | --- |",
    ]
    for domain in DOMAINS:
        lines.append(f"| [techdetechtives-{domain}.json](techdetechtives-{domain}.json) | {TITLE[domain]} | "
                     f"{reference[domain]['version']} | {len(covers[domain])} |")
    if validation_lines:
        lines.append(f"| [techdetechtives-validation.json](techdetechtives-validation.json) | Enterprise, validation status "
                     f"([below](#validation-with-atomic-red-team)) | {reference['enterprise']['version']} | {validated_count} |")
    lines += [
        "",
        "## Opening a layer",
        "",
        "1. Go to https://mitre-attack.github.io/attack-navigator/ (or your own copy of the ATT&CK Navigator).",
        "2. Choose **Open Existing Layer**, then **Upload from local**, and pick one of the JSON files above.",
        "3. Covered techniques are coloured by the number of rules that carry them; hover over one to see the rules.",
        "",
        f"The layers are written for ATT&CK version {_major(reference['enterprise']['version'])}. A Navigator that "
        "offers another version asks whether to upgrade the layer; the technique IDs carry over unless MITRE has "
        "retired one.",
        "",
        "## How the tags are written",
        "",
        "| Rules | Where the tag is | Example |",
        "| --- | --- | --- |",
        "| Suricata (`platform/detections/suricata/`) | `metadata:` pairs, Emerging Threats style, one tactic and technique pair per technique | "
        "`mitre_tactic_id TA0107, mitre_tactic_name Inhibit_Response_Function, mitre_technique_id T0816, mitre_technique_name Device_Restart/Shutdown` |",
        "| Sigma (`platform/detections/sigma/`) | `tags:`; a rule with any ATT&CK for ICS technique also carries `attack.ics`, "
        "and may carry Enterprise techniques beside it when the behaviour is the same on an engineering workstation | "
        "`attack.execution`, `attack.t1059.001`, `attack.ics`, `attack.t1701.001` |",
        "| YARA (`platform/detections/yara/`) | `meta:` | `mitre_attack = \"T1505.003\"`, `mitre_domain = \"enterprise\"` |",
        "",
        "`platform/tests/test_attack_tags.py` checks every tag against MITRE's data in `platform/detections/attack/` "
        "(written by `scripts/attack_data.py`): the technique exists in that domain and is not deprecated or revoked, "
        "names match, and each tactic belongs to its technique. The rule factory (`rulefactory/`) tags the rules it drafts the same way.",
        "",
        "A technique counted here means at least one rule looks for it, not that every way of carrying it out is detected. "
        "The community rule sets on the platform add much wider coverage.",
    ]
    for domain in DOMAINS:
        data = reference[domain]
        lines += ["", f"## {TITLE[domain]} coverage by tactic", ""]
        tactics = sorted(data["tactics"].items(), key=lambda item: item[1]["order"])
        for short, tactic in tactics:
            rows = [(t, names) for t, names in covers[domain].items() if short in data["techniques"][t]["tactics"]]
            if not rows:
                continue
            lines += [f"### {tactic['name']} ({tactic['id']})", "", "| Technique | Name | Rules |", "| --- | --- | --- |"]
            for technique, names in rows:
                name = data["techniques"][technique]["name"]
                if "." in technique:
                    name = f"{data['techniques'][technique.split('.')[0]]['name']}: {name}"
                lines.append(f"| {technique} | {_cell(name)} | {_cell('; '.join(names))} |")
            lines.append("")
        if lines[-1] == "":
            lines.pop()
        if domain == "ics":
            lines += ics_gap_lines(covers[domain], data)
    lines += validation_lines or []
    lines += ["", "## ATT&CK data", "",
              "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. "
              "See [NOTICE.md](../../NOTICE.md).", ""]
    return "\n".join(lines)


def ics_gap_lines(covered: dict, data: dict) -> list[str]:
    """The ICS techniques no rule carries, by tactic. Why each is open, and what the
    platform offers instead, is in docs/ICS-COVERAGE.md."""
    missing = [t for t in data["techniques"] if t not in covered]
    lines = ["", "## ICS techniques with no TechDetechtives rule", "",
             f"{len(covered)} of {len(data['techniques'])} ICS techniques and sub-techniques have a rule; these "
             f"{len(missing)} do not. Why each one is open, and what the platform offers instead, is in "
             "[ICS-COVERAGE.md](../ICS-COVERAGE.md).", "",
             "| Tactic | Techniques without a rule |", "| --- | --- |"]
    for short, tactic in sorted(data["tactics"].items(), key=lambda item: item[1]["order"]):
        gaps = sorted(t for t in missing if short in data["techniques"][t]["tactics"])
        total = sum(1 for t in data["techniques"].values() if short in t["tactics"])
        cell = ", ".join(f"{t} {data['techniques'][t]['name']}" for t in gaps) or "none"
        lines.append(f"| {tactic['name']} ({total - len(gaps)} of {total} covered) | {_cell(cell)} |")
    return lines


def generate() -> dict[Path, str]:
    reference = load_reference()
    covers = coverage(all_rules(), reference)
    files = {}
    for domain in DOMAINS:
        files[OUT / f"techdetechtives-{domain}.json"] = json.dumps(layer(domain, covers[domain], reference),
                                                                    indent=2, ensure_ascii=False) + "\n"
    validation = validation_data.load_validation()
    atomics = validation_data.load_atomics()
    status = validation_status(covers["enterprise"], reference["enterprise"], validation, atomics)
    files[OUT / "techdetechtives-validation.json"] = json.dumps(validation_layer(status, reference, atomics),
                                                                indent=2, ensure_ascii=False) + "\n"
    files[OUT / "README.md"] = readme(covers, reference, validation_readme(status, reference, atomics, validation), len(status))
    return files


def main(argv: list[str]) -> int:
    check = "--check" in argv[1:]
    if any(a not in ("--check",) for a in argv[1:]):
        print(__doc__.strip())
        return 2
    stale = []
    for path, text in generate().items():
        current = path.read_text(encoding="utf-8") if path.is_file() else None
        if current == text:
            continue
        if check:
            stale.append(path.relative_to(ROOT))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path.relative_to(ROOT)}")
    if stale:
        for path in stale:
            print(f"out of date: {path}")
        print("run: python3 scripts/attack_layers.py")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

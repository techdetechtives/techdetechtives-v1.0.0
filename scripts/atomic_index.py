#!/usr/bin/env python3
# TechDetechtives: index of the Atomic Red Team tests for Windows and Linux.
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""Write platform/detections/attack/atomics.json from a local Atomic Red Team
checkout (https://github.com/redcanaryco/atomic-red-team, Red Canary, MIT
licence). Only ART's CSV indexes are read: technique, test name, test GUID
and executor, for the windows and linux platforms. See NOTICE.md.

ART technique IDs that ATT&CK (platform/detections/attack/enterprise.json)
has revoked are filed under the technique that replaced them, with the ART ID
kept in "art_technique" (Invoke-AtomicTest needs it). IDs that cannot be
mapped are listed in "unmapped" and printed.

The script also pins the checkout's commit in platform/detections/validation.yml
(atomic_red_team.commit) and in upstream.lock (the atomic-red-team line).

Usage:
  git clone --depth 1 --filter=blob:none --sparse https://github.com/redcanaryco/atomic-red-team /tmp/art
  git -C /tmp/art sparse-checkout set --no-cone /atomics/Indexes/Indexes-CSV/ /LICENSE.txt
  python3 scripts/atomic_index.py /tmp/art [--commit <sha>] [--date YYYY-MM-DD]

--commit and --date are needed only when the checkout is not a git repository.
Then run python3 scripts/validation_plan.py and python3 scripts/attack_layers.py.
Standard library only.
"""
from __future__ import annotations

import csv
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "platform/detections/attack/atomics.json"
REFERENCE = ROOT / "platform/detections/attack/enterprise.json"
VALIDATION = ROOT / "platform/detections/validation.yml"
LOCK = ROOT / "upstream.lock"
PLATFORMS = ("windows", "linux")
REPOSITORY = "https://github.com/redcanaryco/atomic-red-team"
TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
GUID = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


def resolve(technique: str, reference: dict) -> str | None:
    """The current ATT&CK technique for an ART technique ID, following revocations."""
    seen = set()
    while technique not in reference["techniques"]:
        gone = reference["retired"].get(technique)
        if not gone or not gone.get("replaced_by") or technique in seen:
            return None
        seen.add(technique)
        technique = gone["replaced_by"]
    return technique


def read_index(checkout: Path, reference: dict) -> tuple[dict, dict, list]:
    techniques: dict = {}
    remapped: dict = {}
    unmapped: set = set()
    for platform in PLATFORMS:
        path = checkout / "atomics/Indexes/Indexes-CSV" / f"{platform}-index.csv"
        seen = set()
        with path.open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                art_id = row["Technique #"].strip()
                guid = row["Test GUID"].strip().lower()
                if (art_id, guid) in seen:      # the same test is listed once per tactic
                    continue
                seen.add((art_id, guid))
                if not TECHNIQUE.match(art_id) or not GUID.match(guid):
                    raise ValueError(f"{path.name}: unexpected row {row}")
                current = resolve(art_id, reference)
                if current is None:
                    unmapped.add(art_id)
                    continue
                entry = {"guid": guid, "name": row["Test Name"].strip(), "platform": platform,
                         "executor": row["Executor Name"].strip(), "_number": int(row["Test #"])}
                if current != art_id:
                    remapped[art_id] = current
                    entry["art_technique"] = art_id
                techniques.setdefault(current, []).append(entry)
    for tests in techniques.values():
        tests.sort(key=lambda t: (PLATFORMS.index(t["platform"]), t.get("art_technique", ""), t["_number"], t["guid"]))
        for test in tests:
            del test["_number"]
    return dict(sorted(techniques.items())), dict(sorted(remapped.items())), sorted(unmapped)


def dumps(data: dict) -> str:
    """atomics.json text: one test per line, so changes read well in a diff."""
    head = {key: value for key, value in data.items() if key != "techniques"}
    lines = ["{"]
    for key, value in head.items():
        lines.append(f" {json.dumps(key)}: {json.dumps(value, ensure_ascii=False)},")
    lines.append(' "techniques": {')
    items = list(data["techniques"].items())
    for position, (technique, tests) in enumerate(items):
        lines.append(f"  {json.dumps(technique)}: [")
        for index, test in enumerate(tests):
            comma = "," if index < len(tests) - 1 else ""
            lines.append("   " + json.dumps(test, ensure_ascii=False) + comma)
        lines.append("  ]" + ("," if position < len(items) - 1 else ""))
    lines += [" }", "}", ""]
    return "\n".join(lines)


def build(checkout: Path, commit: str, reference: dict) -> dict:
    techniques, remapped, unmapped = read_index(checkout, reference)
    return {
        "source": REPOSITORY,
        "art_commit": commit,
        "notice": "Test names and GUIDs from Atomic Red Team's index, Copyright (c) 2018 Red Canary, Inc., MIT licence (licenses/MIT-atomic-red-team.txt).",
        "attack_version": reference["version"],
        "platforms": list(PLATFORMS),
        "remapped": remapped,
        "unmapped": unmapped,
        "techniques": techniques,
    }


def pin(commit: str, date: str) -> list[str]:
    """Write the commit into validation.yml and upstream.lock; return what changed."""
    changed = []
    text = VALIDATION.read_text(encoding="utf-8")
    new = re.sub(r"(?m)^(atomic_red_team:\n(?:  .*\n)*?  commit: )[0-9a-f]{40}$", lambda m: m.group(1) + commit, text)
    if new != text:
        VALIDATION.write_text(new, encoding="utf-8")
        changed.append(str(VALIDATION.relative_to(ROOT)))
    lines = LOCK.read_text(encoding="utf-8").splitlines(keepends=True)
    for number, line in enumerate(lines):
        if line.startswith("atomic-red-team|"):
            parts = line.rstrip("\n").split("|")
            parts[3] = commit
            parts[4] = re.sub(r"^\S+", date, parts[4]) if date else parts[4]
            replacement = "|".join(parts) + "\n"
            if replacement != line:
                lines[number] = replacement
                changed.append(str(LOCK.relative_to(ROOT)))
    LOCK.write_text("".join(lines), encoding="utf-8")
    return changed


def _git(checkout: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(checkout), *args], check=True, capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def main(argv: list[str]) -> int:
    args = argv[1:]
    options = {}
    for name in ("--commit", "--date"):
        if name in args:
            position = args.index(name)
            options[name] = args[position + 1] if position + 1 < len(args) else ""
            del args[position:position + 2]
    if len(args) != 1 or args[0].startswith("-"):
        print(__doc__.strip())
        return 2
    checkout = Path(args[0])
    commit = options.get("--commit") or _git(checkout, "rev-parse", "HEAD")
    date = options.get("--date") or _git(checkout, "log", "-1", "--format=%cs")
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        print("cannot tell the checkout's commit; pass --commit <40-character sha>")
        return 2
    reference = json.loads(REFERENCE.read_text(encoding="utf-8"))
    data = build(checkout, commit, reference)
    OUT.write_text(dumps(data), encoding="utf-8")
    count = sum(len(tests) for tests in data["techniques"].values())
    print(f"wrote {OUT.relative_to(ROOT)}: {len(data['techniques'])} techniques, {count} tests (windows and linux), ART {commit[:12]}")
    for old, new in data["remapped"].items():
        print(f"  ART {old} is revoked in ATT&CK {reference['version']}; filed under {new}")
    for old in data["unmapped"]:
        gone = reference["retired"].get(old)
        why = f"{gone['status']} without a replacement" if gone else "not in ATT&CK"
        print(f"  ART {old} left out: {why} {reference['version']}")
    for path in pin(commit, date):
        print(f"pinned {commit[:12]} in {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

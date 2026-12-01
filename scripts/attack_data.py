#!/usr/bin/env python3
# TechDetechtives: compact MITRE ATT&CK reference data for the rule checks.
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""Write platform/detections/attack/enterprise.json and ics.json from MITRE's
STIX bundles (https://github.com/mitre-attack/attack-stix-data).

Each file holds the ATT&CK version, every current technique with its name and
tactics, the tactics in matrix order, and the techniques MITRE has retired
(deprecated or revoked) so a check can say why an ID is no longer valid. The
ATT&CK data is MITRE's; see NOTICE.md.

Usage:
  git clone --depth 1 --filter=blob:none --sparse \\
      https://github.com/mitre-attack/attack-stix-data /tmp/attack
  git -C /tmp/attack sparse-checkout set --no-cone \\
      /enterprise-attack/enterprise-attack.json /ics-attack/ics-attack.json
  python3 scripts/attack_data.py /tmp/attack

Then run python3 scripts/attack_layers.py to refresh the Navigator layers.
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "platform/detections/attack"
DOMAINS = {
    # output name: (bundle path inside the clone, kill chain name)
    "enterprise": ("enterprise-attack/enterprise-attack.json", "mitre-attack"),
    "ics": ("ics-attack/ics-attack.json", "mitre-ics-attack"),
}


def attack_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def retired(obj: dict) -> bool:
    return bool(obj.get("revoked") or obj.get("x_mitre_deprecated"))


def compact(bundle: dict, kill_chain: str) -> dict:
    objects = bundle["objects"]
    collection = next(o for o in objects if o["type"] == "x-mitre-collection")
    by_ref = {o["id"]: o for o in objects}

    tactic_objects = {o["id"]: o for o in objects if o["type"] == "x-mitre-tactic" and not retired(o)}
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix" and not retired(o))
    order = [ref for ref in matrix["tactic_refs"] if ref in tactic_objects]
    order += sorted(set(tactic_objects) - set(order))
    tactics = {}
    for position, ref in enumerate(order, 1):
        tactic = tactic_objects[ref]
        tactics[tactic["x_mitre_shortname"]] = {"id": attack_id(tactic), "name": tactic["name"], "order": position}

    revoked_by = {}
    for rel in objects:
        if rel["type"] == "relationship" and rel.get("relationship_type") == "revoked-by":
            target = by_ref.get(rel["target_ref"])
            if target:
                revoked_by[rel["source_ref"]] = attack_id(target)

    techniques, gone = {}, {}
    for obj in objects:
        if obj["type"] != "attack-pattern":
            continue
        tid = attack_id(obj)
        if not tid:
            continue
        if retired(obj):
            entry = {"name": obj["name"], "status": "revoked" if obj.get("revoked") else "deprecated"}
            if obj["id"] in revoked_by:
                entry["replaced_by"] = revoked_by[obj["id"]]
            gone[tid] = entry
            continue
        phases = sorted({p["phase_name"] for p in obj.get("kill_chain_phases", [])
                         if p.get("kill_chain_name") == kill_chain},
                        key=lambda name: tactics.get(name, {}).get("order", 99))
        techniques[tid] = {"name": obj["name"], "tactics": phases}
    for tid in list(gone):
        if tid in techniques:  # an ID re-used by a current technique stays current
            del gone[tid]

    return {
        "attack": "MITRE ATT&CK " + collection["name"].replace(" ATT&CK", ""),
        "version": collection["x_mitre_version"],
        "source": "https://github.com/mitre-attack/attack-stix-data",
        "notice": "© 2026 The MITRE Corporation. This work is reproduced and distributed "
                  "with the permission of The MITRE Corporation.",
        "tactics": tactics,
        "techniques": dict(sorted(techniques.items())),
        "retired": dict(sorted(gone.items())),
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if len(argv) == 2 else 2
    source = pathlib.Path(argv[1])
    OUT.mkdir(parents=True, exist_ok=True)
    for name, (relative, kill_chain) in DOMAINS.items():
        bundle = json.loads((source / relative).read_text(encoding="utf-8"))
        data = compact(bundle, kill_chain)
        target = OUT / f"{name}.json"
        target.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"{target.relative_to(ROOT)}: ATT&CK {data['version']}, "
              f"{len(data['techniques'])} techniques, {len(data['tactics'])} tactics")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

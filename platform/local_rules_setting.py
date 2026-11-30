#!/usr/bin/env python3
# TechDetechtives: make the platform enable locally added Sigma and YARA rules on import.
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""Security Onion only auto-enables rules from its own rulesets. This adds the
local Sigma and YARA rulesets (where the TechDetechtives rules are installed) to
the two settings that control that, in the platform's local settings file.

    local_rules_setting.py enable  LOCAL_SETTINGS DEFAULT_SETTINGS [--backup-dir DIR] [--state FILE]
    local_rules_setting.py disable LOCAL_SETTINGS DEFAULT_SETTINGS [--backup-dir DIR] [--state FILE]
    local_rules_setting.py status  LOCAL_SETTINGS DEFAULT_SETTINGS

LOCAL_SETTINGS   /opt/so/saltstack/local/pillar/soc/soc_soc.sls
DEFAULT_SETTINGS /opt/so/saltstack/default/salt/soc/defaults.yaml (read only)

The same settings can be changed by hand in the console under Administration,
Configuration. Rules that were imported before the change stay as they are.

A local value replaces the platform's default, so "enable" writes the value in
effect plus the local rulesets. The state file remembers exactly what "enable"
added and what each value was before, so that "disable" takes out only that,
and removes a local value "enable" created even when a platform upgrade has
changed the default since (as long as nobody edited the value in between).
Without a state file (settings enabled by an older version), "disable" compares
with the current default instead.
"""

import copy
import json
import os
import shutil
import sys
import time

import yaml

MODULES = ("soc", "config", "server", "modules")
SIGMA = MODULES + ("elastalertengine", "enabledSigmaRules")
YARA = MODULES + ("strelkaengine", "autoEnabledYaraRules")
SIGMA_RULESET = "local-sigma"
YARA_RULESET = "local-yara"
MARKER = "# TechDetechtives - local rules"
BLOCK = "\n".join([
    MARKER,
    '- ruleset: ["%s"]' % SIGMA_RULESET,
    '  level: ["critical", "high", "medium", "low", "informational"]',
    '  product: ["*"]',
    '  category: ["*"]',
    '  service: ["*"]',
])


def load(path, required):
    if not os.path.exists(path):
        if required:
            sys.exit("ERROR: %s not found" % path)
        return {}
    with open(path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle.read())
    if data is None:
        return {}
    if not isinstance(data, dict):
        sys.exit("ERROR: %s is not a settings file (expected a mapping at the top level)" % path)
    return data


def dig(data, path):
    for key in path:
        if not isinstance(data, dict) or key not in data:
            return None
        data = data[key]
    return data


def put(data, path, value):
    for key in path[:-1]:
        if not isinstance(data.get(key), dict):
            data[key] = {}
        data = data[key]
    data[path[-1]] = value


def drop(data, path):
    """Remove a key, then any parents left empty, so the default applies again."""
    chain = [data]
    for key in path[:-1]:
        nxt = chain[-1].get(key) if isinstance(chain[-1], dict) else None
        if not isinstance(nxt, dict):
            return
        chain.append(nxt)
    chain[-1].pop(path[-1], None)
    for depth in range(len(path) - 2, -1, -1):
        if chain[depth + 1] == {}:
            chain[depth].pop(path[depth], None)
        else:
            break


def sigma_roles(defaults):
    roles = dig(defaults, SIGMA)
    if not isinstance(roles, dict) or not roles:
        sys.exit("ERROR: the Sigma auto-enable setting was not found in the platform defaults; "
                 "this platform version stores it differently, so nothing was changed")
    return roles


def without_block(text):
    lines, out, skip = text.split("\n"), [], 0
    for line in lines:
        if line.strip() == MARKER:
            skip = len(BLOCK.split("\n")) - 1
            continue
        if skip:
            skip -= 1
            continue
        out.append(line)
    return "\n".join(out).rstrip("\n")


def state(local, defaults):
    """What is in effect now: {setting name: enabled?}."""
    result = {}
    for role, default_text in sigma_roles(defaults).items():
        text = dig(local, SIGMA + (role,))
        text = default_text if text is None else text
        result["sigma:" + role] = SIGMA_RULESET in str(text or "")
    current = dig(local, YARA)
    current = dig(defaults, YARA) if current is None else current
    result["yara"] = YARA_RULESET in (current or [])
    return result


def enable(local, defaults, added=None):
    """Adds the local rulesets. Records in `added` what was added and what each
    value was before: {"sigma": {role: {"created": bool, "before": text}},
    "yara": {"created": bool, "before": list}}. "created" means there was no
    local value, so the value written is the default plus our entry."""
    added = {} if added is None else added
    for role, default_text in sigma_roles(defaults).items():
        text = dig(local, SIGMA + (role,))
        created = text is None
        text = default_text if text is None else text
        text = str(text or "")
        if SIGMA_RULESET not in text:
            put(local, SIGMA + (role,), (text.rstrip("\n") + "\n" if text.strip() else "") + BLOCK)
            added.setdefault("sigma", {})[role] = {"created": created, "before": text}
    current = dig(local, YARA)
    created = current is None
    current = dig(defaults, YARA) if current is None else current
    current = list(current or [])
    if YARA_RULESET not in current:
        put(local, YARA, current + [YARA_RULESET])
        added["yara"] = {"created": created, "before": current}
    return local


def disable(local, defaults, added=None):
    """Takes out what enable added. With `added` (from the state file) only the
    recorded additions are touched; without it, the current default decides."""
    sigma_added = None if added is None else added.get("sigma", {})
    for role, default_text in sigma_roles(defaults).items():
        text = dig(local, SIGMA + (role,))
        if text is None:
            continue
        if sigma_added is not None and role not in sigma_added:
            continue                                        # not changed by enable
        cleaned = without_block(str(text))
        if sigma_added is not None:
            remove = sigma_added[role].get("created") and cleaned.strip() == str(sigma_added[role].get("before") or "").strip()
        else:
            remove = cleaned.strip() == str(default_text or "").strip()
        if remove:
            drop(local, SIGMA + (role,))
        else:
            put(local, SIGMA + (role,), cleaned)
    current = dig(local, YARA)
    yara_added = None if added is None else added.get("yara")
    if current is not None and (added is None or yara_added is not None):
        cleaned = [item for item in current if item != YARA_RULESET]
        if yara_added is not None:
            remove = yara_added.get("created") and cleaned == list(yara_added.get("before") or [])
        else:
            remove = cleaned == list(dig(defaults, YARA) or [])
        if remove:
            drop(local, YARA)
        else:
            put(local, YARA, cleaned)
    return local


def read_state(path):
    """What an earlier "enable" added, or None when there is no usable record."""
    try:
        with open(path, encoding="utf-8") as handle:
            value = json.load(handle).get("added")
        return value if isinstance(value, dict) else None
    except (OSError, ValueError, AttributeError):
        return None


def write_state(path, added):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"added": added}, handle, indent=1)


def save(path, data, backup_dir):
    if backup_dir and os.path.exists(path):
        os.makedirs(backup_dir, exist_ok=True)
        shutil.copy2(path, os.path.join(backup_dir, os.path.basename(path) + "." + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())))
    existed = os.path.exists(path)
    temporary = path + ".td-new"
    with open(temporary, "w", encoding="utf-8") as handle:
        yaml.safe_dump(data, handle, default_flow_style=False)
    yaml.safe_load(open(temporary, encoding="utf-8").read())      # must read back cleanly before it replaces anything
    if existed:
        shutil.copymode(path, temporary)
        stat = os.stat(path)
        try:
            os.chown(temporary, stat.st_uid, stat.st_gid)
        except PermissionError:
            pass
    os.replace(temporary, path)


def main(argv):
    if len(argv) < 4 or argv[1] not in ("enable", "disable", "status"):
        sys.exit(__doc__)
    command, local_path, defaults_path = argv[1:4]
    backup_dir = argv[argv.index("--backup-dir") + 1] if "--backup-dir" in argv else ""
    state_path = argv[argv.index("--state") + 1] if "--state" in argv else ""
    defaults = load(defaults_path, required=True)
    local = load(local_path, required=False)
    before = copy.deepcopy(local)
    if command == "status":
        now = state(local, defaults)
        for name, on in sorted(now.items()):
            print("%s: %s" % (name, "local rules enabled on import" if on else "local rules not enabled on import"))
        return 0 if all(now.values()) else 1
    recorded = read_state(state_path) if state_path else None
    if command == "enable":
        added = copy.deepcopy(recorded) if recorded is not None else {}
        local = enable(local, defaults, added)
    else:
        local = disable(local, defaults, recorded)
    if local != before:
        save(local_path, local, backup_dir)
    if state_path:
        if command == "enable" and local != before:
            write_state(state_path, added)
        elif command == "disable" and os.path.exists(state_path):
            os.remove(state_path)
    print("no change needed" if local == before else "updated %s" % local_path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

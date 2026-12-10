# TechDetechtives threat intelligence: put the intel file into Security Onion.
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""Security Onion reads Zeek intelligence from one local file on the manager,
/opt/so/saltstack/local/salt/zeek/policy/intel/intel.dat, and copies it to every
sensor. Its own policy loads frameworks/intel/do_notice, so an indicator marked
meta.do_notice T becomes a Zeek notice (Intel::Notice), which the TechDetechtives
Sigma rule "Threat Intelligence Match" turns into an alert.

install keeps whatever else is in that file: the TechDetechtives indicators sit
between two marker lines and are replaced as a block each time. The file's own
#fields line decides the columns. revert takes the block out. A copy of the file
is kept before each change."""
from __future__ import annotations

import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

BEGIN = "# TechDetechtives intel begin (written by td-intel install; do not edit by hand)"
END = "# TechDetechtives intel end"
DEFAULT_FIELDS = ["indicator", "indicator_type", "meta.source", "meta.do_notice"]
OURS = ["indicator", "indicator_type", "meta.source", "meta.desc", "meta.do_notice"]


def so_paths() -> tuple[Path, Path, Path]:
    local = Path(os.environ.get("TD_SO_LOCAL", "/opt/so/saltstack/local")) / "salt/zeek/policy/intel"
    default = Path(os.environ.get("TD_SO_DEFAULT", "/opt/so/saltstack/default")) / "salt/zeek/policy/intel"
    backup = Path(os.environ.get("TD_BACKUP_ROOT", "/nsm/backup/techdetechtives")) / "intel"
    return local, default, backup


def _split(text: str) -> tuple[list[str], list[str]]:
    """The file without our block, and its #fields columns."""
    kept, inside = [], False
    for line in text.splitlines():
        if line == BEGIN:
            inside = True
            continue
        if line == END:
            inside = False
            continue
        if not inside and line.strip():
            kept.append(line.rstrip())
    fields = DEFAULT_FIELDS
    for line in kept:
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            break
    else:
        kept.insert(0, "#fields\t" + "\t".join(DEFAULT_FIELDS))
    return kept, fields


def _rows(built: Path) -> list[dict]:
    rows = []
    for line in built.read_text().splitlines():
        if line and not line.startswith("#"):
            rows.append(dict(zip(OURS, line.split("\t"))))
    return rows


def merge(current: str, built: Path) -> str:
    kept, fields = _split(current)
    if "indicator" not in fields or "indicator_type" not in fields:
        raise ValueError("the intel file's #fields line has no indicator or indicator_type column")
    block = [BEGIN] + ["\t".join(row.get(f, "-") for f in fields) for row in _rows(built)] + [END]
    return "\n".join(kept + block) + "\n"


def remove(current: str) -> str:
    kept, _ = _split(current)
    return "\n".join(kept) + "\n"


def _backup(path: Path, backup: Path) -> None:
    if path.exists():
        backup.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        shutil.copy2(path, backup / f"intel.dat.{stamp}")
        old = sorted(backup.glob("intel.dat.*"))[:-10]       # keep the last ten
        for item in old:
            item.unlink()


def _owner(path: Path) -> None:
    if os.geteuid() == 0:
        try:
            shutil.chown(path, "socore", "socore")
        except (LookupError, PermissionError, OSError):
            pass


def install(built: Path, dry_run: bool = False, apply: bool = False) -> str:
    local, default, backup = so_paths()
    if not built.exists():
        raise FileNotFoundError(f"{built} not found: run td-intel build first")
    target = local / "intel.dat"
    if not local.parent.parent.parent.exists():
        raise FileNotFoundError(f"{local.parent.parent.parent} not found: run this on the Security Onion manager")
    copied = []
    if not target.exists() and default.is_dir():
        for item in default.iterdir():                     # intel.dat and __load__.zeek, as the platform's docs say
            if item.is_file() and not (local / item.name).exists():
                copied.append(item.name)
                if not dry_run:
                    local.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(item, local / item.name)
                    _owner(local / item.name)
    current = target.read_text() if target.exists() else (default / "intel.dat").read_text() if (default / "intel.dat").exists() else ""
    text = merge(current, built)
    count = len(_rows(built))
    if dry_run:
        return f"would write {count} indicators into {target}" + (f" (after copying {', '.join(copied)})" if copied else "")
    _backup(target, backup)
    temporary = target.with_suffix(".td-part")
    temporary.write_text(text)
    _owner(temporary)
    os.replace(temporary, target)
    message = f"wrote {count} indicators into {target}"
    if apply:
        subprocess.run(["salt", "-C", "I@zeek:enabled:true", "state.apply", "zeek", "queue=True"], check=True)
        message += "; Zeek settings applied"
    else:
        message += "; the platform applies it within a few minutes (or: sudo salt -C 'I@zeek:enabled:true' state.apply zeek)"
    return message


def revert(dry_run: bool = False) -> str:
    local, _, backup = so_paths()
    target = local / "intel.dat"
    if not target.exists() or BEGIN not in target.read_text():
        return "no TechDetechtives indicators in the platform's intel file"
    if dry_run:
        return f"would remove the TechDetechtives block from {target}"
    _backup(target, backup)
    target.write_text(remove(target.read_text()))
    return f"removed the TechDetechtives block from {target}"

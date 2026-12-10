# TechDetechtives threat intelligence: command line.
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import VERSION, build as build_mod, catalog, install as install_mod, lookup as lookup_mod, sync

log = logging.getLogger("td-intel")


def cmd_sources(args) -> int:
    root = catalog.home()
    for s in catalog.load():
        if args.kind and s.kind != args.kind:
            continue
        age = s.age_hours(root)
        state = ("off" if not s.enabled else s.not_ready() or
                 ("your file" if s.is_local_file else "not mirrored" if age is None else
                  "STALE" if s.is_stale(root) else f"{age:.0f} h old"))
        print(f"{s.id:26} {s.kind:10} {state:28} {s.licence}")
        if args.verbose:
            print(f"{'':26} {s.about}")
    return 0


def cmd_sync(args) -> int:
    sources = catalog.select(catalog.load(), args.source, {args.kind} if args.kind else None)
    failed = 0
    for source in sources:
        try:
            print(f"{source.id:26} {sync.fetch_source(source, force=args.force)}")
        except sync.Offline as error:
            print(f"td-intel: {error}", file=sys.stderr)
            return 2
        except Exception as error:  # noqa: BLE001  one source failing keeps its last good copy
            failed += 1
            print(f"{source.id:26} FAILED, last good copy kept: {str(error)[:200]}")
    return 1 if failed else 0


def cmd_bundle(args) -> int:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%MZ")
    output = Path(args.output or catalog.home() / "bundles" / f"td-intel-{stamp}.tar.gz")
    sync.bundle(output, ids=args.source)
    print(f"{output}\n{output}.sha256\nCarry both to the other machine and run: td-intel import {output.name}")
    return 0


def cmd_import(args) -> int:
    count = sync.import_bundle(Path(args.bundle))
    print(f"imported {count} files; now run: td-intel build")
    return 0


def cmd_build(args) -> int:
    report = build_mod.build(catalog.select(catalog.load()))
    for sid, line in report["sources"].items():
        detail = f"{line.get('kept', line.get('records', ''))}" if line.get("status") == "used" else ""
        print(f"{sid:26} {line.get('status', ''):40} {detail}")
    out = report["outputs"]
    print(f"\nzeek intel: {out['zeek']['indicators']} indicators ({out['zeek']['alerting']} alert on a match)")
    print(f"firewall:   {out['firewall']['ipv4']} IPv4 and {out['firewall']['ipv6']} IPv6 entries")
    print(f"dns (RPZ):  {out['dns']['domains']} domains")
    print(f"lookup:     {out['lookup']['indicators']} indicators, {out['lookup']['vulns']} CVEs")
    print(f"written to  {catalog.home() / 'out'}")
    return 0


def cmd_install(args) -> int:
    if args.revert:
        print(install_mod.revert(args.dry_run))
    else:
        print(install_mod.install(catalog.home() / "out" / "zeek" / "intel.dat", args.dry_run, args.apply))
    return 0


def cmd_lookup(args) -> int:
    results = []
    for value in args.value:
        answer = lookup_mod.local(value)
        if args.online:
            answer["online"] = lookup_mod.online(answer["type"], answer["value"], args.service)
        results.append(answer)
    print(json.dumps(results if len(results) > 1 else results[0], indent=2, default=str))
    return 0 if all(r.get("known") for r in results) else 3


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="td-intel", description="TechDetechtives threat intelligence: offline mirror of block lists, feeds and rule sets, with optional online lookups. See intel/README.md.")
    p.add_argument("--version", action="version", version=VERSION)
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sources", help="list the sources and their state")
    s.add_argument("--kind", choices=sorted(catalog.KINDS))
    s.set_defaults(run=cmd_sources)
    s = sub.add_parser("sync", help="download the enabled sources into the mirror (needs internet)")
    s.add_argument("source", nargs="*", help="only these (by id; also works for sources that are off)")
    s.add_argument("--kind", choices=sorted(catalog.KINDS))
    s.add_argument("--force", action="store_true", help="ignore each source's minimum interval")
    s.set_defaults(run=cmd_sync)
    s = sub.add_parser("bundle", help="pack the mirror into one checked file for a machine without internet")
    s.add_argument("source", nargs="*")
    s.add_argument("-o", "--output")
    s.set_defaults(run=cmd_bundle)
    s = sub.add_parser("import", help="unpack a bundle into this machine's mirror (checks every file first)")
    s.add_argument("bundle")
    s.set_defaults(run=cmd_import)
    s = sub.add_parser("build", help="make the platform, firewall and DNS lists and the lookup database")
    s.set_defaults(run=cmd_build)
    s = sub.add_parser("install", help="on the Security Onion manager: put the indicators into Zeek's intel file")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--apply", action="store_true", help="also push the change to the sensors now (salt)")
    s.add_argument("--revert", action="store_true", help="take the TechDetechtives indicators out again")
    s.set_defaults(run=cmd_install)
    s = sub.add_parser("lookup", help="is an address, network, domain, URL, hash or CVE known?")
    s.add_argument("value", nargs="+")
    s.add_argument("--online", action="store_true", help="also ask the configured outside services (sends the value to them)")
    s.add_argument("--service", action="append", choices=sorted(lookup_mod.SERVICES), help="only this service (repeatable)")
    s.set_defaults(run=cmd_lookup)
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="td-intel: %(message)s")
    try:
        return args.run(args)
    except (FileNotFoundError, ValueError) as error:
        print(f"td-intel: {error}", file=sys.stderr)
        return 2

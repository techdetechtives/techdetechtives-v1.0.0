# TechDetechtives threat intelligence: from the mirror to usable lists (no internet needed).
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""build reads every enabled source from the mirror and writes, under
$TD_INTEL_HOME/out/:

    zeek/intel.dat          for the platform's Zeek intelligence framework
    firewall/ipv4.txt       one address or network per line (pfSense/OPNsense URL
    firewall/ipv6.txt       table aliases, MikroTik, ipset, most firewalls)
    firewall/td-blocklist.nft   an nftables table with two named sets
    dns/rpz.zone            a response policy zone (BIND, Unbound, PowerDNS, Knot)
    indicators.csv          everything, with its sources, for analysts
    intel.sqlite            the lookup database (td-intel lookup)
    report.json             counts per source, what was left out and why

Guards, in order: values that do not parse are dropped (parsers.py); private,
loopback, link-local, multicast and other reserved addresses are dropped;
networks wider than /8 (IPv4) or /16 (IPv6) are dropped; anything on the
allowlist (intel/allowlist.txt and TD_INTEL_ALLOWLIST) is dropped; a mirrored
copy older than its source's max_age_days is not used at all."""
from __future__ import annotations

import csv
import ipaddress
import json
import logging
import os
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from . import VERSION
from .catalog import CONFIDENCE, INTEL, Source, home, utcnow
from .parsers import Indicator, indicators, normalise, vulns

log = logging.getLogger("td-intel")
MIN_PREFIX = {4: 8, 6: 16}
ZEEK_TYPES = {"ip": "Intel::ADDR", "cidr": "Intel::SUBNET", "domain": "Intel::DOMAIN", "url": "Intel::URL",
              "md5": "Intel::FILE_HASH", "sha1": "Intel::FILE_HASH", "sha256": "Intel::FILE_HASH"}
SPECIAL_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")]
SPECIAL_V6 = [ipaddress.ip_network(n) for n in (
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "fc00::/7",
    "fe80::/10", "ff00::/8")]


@dataclass
class Entry:
    value: str
    type: str
    sources: set = field(default_factory=set)
    uses: set = field(default_factory=set)
    notice: bool = False
    confidence: int = 0
    notes: list = field(default_factory=list)

    def add(self, source: Source, note: str) -> None:
        self.sources.add(source.id)
        self.uses.update(source.use)
        self.notice = self.notice or source.notice
        self.confidence = max(self.confidence, CONFIDENCE.get(source.confidence, 1))
        if note and note not in self.notes and len(self.notes) < 3:
            self.notes.append(note)

    @property
    def confidence_name(self) -> str:
        return {3: "high", 2: "medium", 1: "low"}.get(self.confidence, "low")


# --- the allowlist and the guards -----------------------------------------------------
class Allowlist:
    def __init__(self, lines: Iterable[str] = ()):
        self.networks: list = []
        self.domains: set = set()
        self.exact: set = set()
        for raw in lines:
            value = raw.split("#")[0].strip()
            if not value:
                continue
            found = normalise(value)
            if not found:
                log.warning("allowlist: cannot read %r", value)
            elif found.type in ("ip", "cidr"):
                self.networks.append(ipaddress.ip_network(found.value, strict=False))
            elif found.type == "domain":
                self.domains.add(found.value)
            else:
                self.exact.add(found.value)

    @classmethod
    def load(cls) -> "Allowlist":
        lines: list = []
        for path in [INTEL / "allowlist.txt"] + [Path(p) for p in os.environ.get("TD_INTEL_ALLOWLIST", "").split(":") if p]:
            if path.exists():
                lines += path.read_text().splitlines()
        return cls(lines)

    def why_dropped(self, item: Indicator) -> str:
        if item.type in ("ip", "cidr"):
            net = ipaddress.ip_network(item.value, strict=False)
            special = SPECIAL_V4 if net.version == 4 else SPECIAL_V6
            if any(net.overlaps(s) for s in special):
                return "reserved or private range"
            if net.prefixlen < MIN_PREFIX[net.version]:
                return "network too wide"
            if any(net.version == a.version and net.overlaps(a) for a in self.networks):
                return "allowlisted"
            return ""
        if item.type == "domain":
            parts = item.value.split(".")
            if any(".".join(parts[i:]) in self.domains for i in range(len(parts))):
                return "allowlisted"
            return ""
        if item.type == "url":
            host = item.value.split("://", 1)[1].split("/", 1)[0].split("@")[-1].rsplit(":", 1)[0].strip("[]").lower()
            inner = normalise(host)
            if inner and inner.type in ("ip", "domain"):
                reason = self.why_dropped(inner)
                if reason:
                    return reason
            return "allowlisted" if item.value in self.exact else ""
        return "allowlisted" if item.value in self.exact else ""


# --- reading the mirror ---------------------------------------------------------------
def collect(sources: list[Source], root: Path, allow: Allowlist, report: dict) -> dict:
    found: dict[str, Entry] = {}
    for source in sources:
        if source.kind != "indicators":
            continue
        line = report["sources"].setdefault(source.id, {})
        reason = source.not_ready() if not source.is_local_file else ""
        path = source.data_file(root)
        if reason:
            line["status"] = f"skipped: {reason}"
            continue
        if not path.exists():
            line["status"] = "not mirrored yet (run sync, or import a bundle)"
            continue
        if source.is_stale(root):
            line["status"] = f"too old to use (older than {source.max_age_days:g} days): sync again"
            continue
        kept = dropped = 0
        reasons: dict[str, int] = {}
        try:
            items = list(indicators(source, path.read_bytes()))
        except (ValueError, KeyError, TypeError) as error:
            line["status"] = f"could not read: {error}"
            continue
        for item in items:
            why = allow.why_dropped(item)
            if why:
                dropped += 1
                reasons[why] = reasons.get(why, 0) + 1
                continue
            entry = found.setdefault(f"{item.type}:{item.value}", Entry(item.value, item.type))
            entry.add(source, item.note)
            kept += 1
        line.update(status="used", kept=kept, dropped=dropped, dropped_why=reasons,
                    fetched_at=(source.record(root).get("fetched_at") if not source.is_local_file else "your file"))
    return found


def collect_vulns(sources: list[Source], root: Path, report: dict) -> dict:
    found: dict[str, dict] = {}
    for source in sources:
        if source.kind != "vulns":
            continue
        path = source.data_file(root)
        line = report["sources"].setdefault(source.id, {})
        if not path.exists():
            line["status"] = "not mirrored yet"
            continue
        count = 0
        for vuln in vulns(source, path.read_bytes()):
            record = found.setdefault(vuln.cve, {"cve": vuln.cve})
            for key, value in vars(vuln).items():
                if value not in (None, "", False) and key != "cve":
                    record[key] = value
            count += 1
        line.update(status="used", records=count, fetched_at=source.record(root).get("fetched_at"))
    return found


# --- writing --------------------------------------------------------------------------
def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".part")
    temporary.write_text(text)
    os.replace(temporary, path)


def zeek_value(entry: Entry) -> Optional[str]:
    """Zeek compares URLs without the scheme (host/path), and needs no tabs or spaces."""
    value = entry.value
    if entry.type == "url":
        value = value.split("://", 1)[1]
    if any(ch.isspace() for ch in value) or not value:
        return None
    return value


def zeek_lines(entries: list[Entry], limit: int) -> list[tuple]:
    chosen = [e for e in entries if "zeek" in e.uses]
    chosen.sort(key=lambda e: (-e.confidence, not e.notice, e.type, e.value))
    rows = []
    for entry in chosen[:limit]:
        value = zeek_value(entry)
        if value:
            source = "TechDetechtives:" + ",".join(sorted(entry.sources)) + f" ({entry.confidence_name})"
            desc = "; ".join(entry.notes)[:200].replace("\t", " ") or "-"
            rows.append((value, ZEEK_TYPES[entry.type], source, desc, "T" if entry.notice else "F"))
    return rows


def write_zeek(rows: list[tuple], path: Path) -> None:
    lines = ["#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.do_notice"]
    lines += ["\t".join(row) for row in rows]
    _write(path, "\n".join(lines) + "\n")


def write_firewall(entries: list[Entry], folder: Path, stamp: str) -> dict:
    nets = {4: [], 6: []}
    for entry in entries:
        if "firewall" in entry.uses and entry.type in ("ip", "cidr"):
            net = ipaddress.ip_network(entry.value, strict=False)
            nets[net.version].append(net)
    collapsed = {v: list(ipaddress.collapse_addresses(n)) for v, n in nets.items()}
    header = (f"# TechDetechtives block list, built {stamp}. Sources keep their own terms; see intel/sources.yml.\n"
              "# Spamhaus DROP data (c) The Spamhaus Project, used under the DROP terms.\n")
    for version, name in ((4, "ipv4.txt"), (6, "ipv6.txt")):
        body = "\n".join(str(n) for n in collapsed[version])
        _write(folder / name, header + body + ("\n" if body else ""))
    nft = ["# Load with: nft -f td-blocklist.nft  (replaces the table each time)",
           "table inet td_blocklist", "delete table inet td_blocklist", "table inet td_blocklist {"]
    for version, family in ((4, "ipv4_addr"), (6, "ipv6_addr")):
        nft.append(f"  set bad_v{version} {{\n    type {family}\n    flags interval\n    auto-merge")
        if collapsed[version]:
            nft.append("    elements = {\n      " + ",\n      ".join(str(n) for n in collapsed[version]) + "\n    }")
        nft.append("  }")
    nft += ["  chain input {", "    type filter hook input priority -10; policy accept;",
            "    ip saddr @bad_v4 counter drop", "    ip6 saddr @bad_v6 counter drop", "  }",
            "  chain forward {", "    type filter hook forward priority -10; policy accept;",
            "    ip saddr @bad_v4 counter drop", "    ip daddr @bad_v4 counter drop",
            "    ip6 saddr @bad_v6 counter drop", "    ip6 daddr @bad_v6 counter drop", "  }",
            "  chain output {", "    type filter hook output priority -10; policy accept;",
            "    ip daddr @bad_v4 counter drop", "    ip6 daddr @bad_v6 counter drop", "  }", "}"]
    _write(folder / "td-blocklist.nft", "\n".join(nft) + "\n")
    return {"ipv4": len(collapsed[4]), "ipv6": len(collapsed[6])}


def write_rpz(entries: list[Entry], path: Path) -> int:
    domains = sorted({e.value for e in entries if "dns" in e.uses and e.type == "domain"} |
                     {e.value.split("://", 1)[1].split("/", 1)[0].split("@")[-1].rsplit(":", 1)[0].lower()
                      for e in entries if "dns" in e.uses and e.type == "url" and e.confidence >= 3})
    domains = [d for d in domains if normalise(d, "domain")]
    serial = datetime.now(timezone.utc).strftime("%y%m%d%H%M")
    lines = ["$TTL 300", f"@ IN SOA localhost. root.localhost. {serial} 3600 600 86400 300", "@ IN NS localhost.", ";"
             " TechDetechtives: answers NXDOMAIN for each listed name and its subdomains"]
    for domain in domains:
        lines += [f"{domain} CNAME .", f"*.{domain} CNAME ."]
    _write(path, "\n".join(lines) + "\n")
    return len(domains)


def write_csv(entries: list[Entry], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as handle:
        out = csv.writer(handle)
        out.writerow(["value", "type", "confidence", "alert", "sources", "uses", "notes"])
        for e in sorted(entries, key=lambda e: (e.type, e.value)):
            out.writerow([e.value, e.type, e.confidence_name, "yes" if e.notice else "no",
                          " ".join(sorted(e.sources)), " ".join(sorted(e.uses)), "; ".join(e.notes)])


def write_db(entries: list[Entry], vuln_records: dict, path: Path) -> None:
    temporary = path.with_suffix(".part")
    if temporary.exists():
        temporary.unlink()
    db = sqlite3.connect(temporary)
    db.executescript("""
        CREATE TABLE indicators (value TEXT, type TEXT, confidence TEXT, notice INTEGER, sources TEXT, notes TEXT,
                                 PRIMARY KEY (type, value));
        CREATE TABLE networks (network TEXT PRIMARY KEY, version INTEGER, first INTEGER, last INTEGER,
                               confidence TEXT, sources TEXT, notes TEXT);
        CREATE INDEX networks_range ON networks (version, first, last);
        CREATE TABLE vulns (cve TEXT PRIMARY KEY, kev INTEGER, kev_added TEXT, ransomware INTEGER, title TEXT,
                            epss REAL, percentile REAL);
        CREATE TABLE info (key TEXT PRIMARY KEY, value TEXT);""")
    for e in entries:
        notes = "; ".join(e.notes)
        sources = " ".join(sorted(e.sources))
        if e.type == "cidr":
            net = ipaddress.ip_network(e.value)
            # 128-bit integers do not fit SQLite's INTEGER: store IPv6 by its first 64 bits.
            shift = 64 if net.version == 6 else 0
            db.execute("INSERT INTO networks VALUES (?,?,?,?,?,?,?)",
                       (e.value, net.version, int(net.network_address) >> shift, int(net.broadcast_address) >> shift,
                        e.confidence_name, sources, notes))
        else:
            db.execute("INSERT INTO indicators VALUES (?,?,?,?,?,?)",
                       (e.value, e.type, e.confidence_name, int(e.notice), sources, notes))
    for v in vuln_records.values():
        db.execute("INSERT INTO vulns VALUES (?,?,?,?,?,?,?)",
                   (v["cve"], int(v.get("kev", False)), v.get("kev_added", ""), int(v.get("ransomware", False)),
                    v.get("title", ""), v.get("epss"), v.get("percentile")))
    db.execute("INSERT INTO info VALUES ('built_at', ?)", (utcnow(),))
    db.execute("INSERT INTO info VALUES ('version', ?)", (VERSION,))
    db.commit()
    db.close()
    os.replace(temporary, path)


def build(sources: list[Source], root: Optional[Path] = None, out: Optional[Path] = None) -> dict:
    root = root or home()
    out = out or root / "out"
    stamp = utcnow()
    report: dict = {"built_at": stamp, "sources": {}, "outputs": {}}
    entries = list(collect(sources, root, Allowlist.load(), report).values())
    vuln_records = collect_vulns(sources, root, report)
    limit = int(os.environ.get("TD_INTEL_ZEEK_MAX", "300000"))
    rows = zeek_lines(entries, limit)
    write_zeek(rows, out / "zeek" / "intel.dat")
    report["outputs"]["zeek"] = {"indicators": len(rows), "alerting": sum(1 for r in rows if r[4] == "T"),
                                 "limit": limit}
    report["outputs"]["firewall"] = write_firewall(entries, out / "firewall", stamp)
    report["outputs"]["dns"] = {"domains": write_rpz(entries, out / "dns" / "rpz.zone")}
    write_csv(entries, out / "indicators.csv")
    write_db(entries, vuln_records, root / "intel.sqlite")
    report["outputs"]["lookup"] = {"indicators": len(entries), "vulns": len(vuln_records)}
    _write(out / "report.json", json.dumps(report, indent=2))
    return report


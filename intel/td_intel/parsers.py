# TechDetechtives threat intelligence: read each source's format.
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""Each parser takes the mirrored bytes and yields Indicator or Vuln records.
Values are checked and normalised here; anything that does not parse as what it
claims to be is dropped, never passed on to Zeek or a firewall."""
from __future__ import annotations

import csv
import gzip
import io
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Iterator, Optional

HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
HEX = re.compile(r"^[0-9a-f]+$")
DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{0,62}$")
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


@dataclass(frozen=True)
class Indicator:
    value: str
    type: str           # ip, cidr, domain, url, md5, sha1, sha256
    note: str = ""


@dataclass(frozen=True)
class Vuln:
    cve: str
    kev: bool = False
    kev_added: str = ""
    ransomware: bool = False
    title: str = ""
    epss: Optional[float] = None
    percentile: Optional[float] = None


# --- values ------------------------------------------------------------------
def normalise(value: str, kind: str = "", note: str = "") -> Optional[Indicator]:
    """One value, of a given or guessed type, made canonical; None if it is not valid."""
    value = (value or "").strip().strip('"').strip()
    if not value or any(ch.isspace() for ch in value):
        return None
    kind = (kind or guess(value)).lower()
    try:
        if kind in ("ip", "cidr"):
            if "/" in value:
                net = ipaddress.ip_network(value, strict=False)
                if net.num_addresses == 1:
                    return Indicator(str(net.network_address), "ip", note)
                return Indicator(str(net), "cidr", note)
            host = value.rsplit(":", 1)[0] if value.count(":") == 1 else value   # 1.2.3.4:443
            return Indicator(str(ipaddress.ip_address(host.strip("[]"))), "ip", note)
        if kind == "domain":
            domain = value.lower().rstrip(".")
            if domain.startswith("*."):
                domain = domain[2:]
            domain = domain.encode("idna").decode("ascii") if not domain.isascii() else domain
            return Indicator(domain, "domain", note) if DOMAIN.match(domain) else None
        if kind == "url":
            if not re.match(r"^[a-z][a-z0-9+.-]*://", value, re.I):
                return None
            return Indicator(value, "url", note)
        if kind in ("md5", "sha1", "sha256", "hash"):
            digest = value.lower()
            wanted = HASH_TYPES.get(len(digest))
            if not wanted or not HEX.match(digest) or (kind != "hash" and kind != wanted):
                return None
            return Indicator(digest, wanted, note)
    except (ValueError, UnicodeError):
        return None
    return None


def guess(value: str) -> str:
    if "://" in value:
        return "url"
    if HEX.match(value.lower()) and len(value) in HASH_TYPES:
        return "hash"
    try:
        if "/" in value:
            ipaddress.ip_network(value, strict=False)
            return "cidr"
        ipaddress.ip_address(value.rsplit(":", 1)[0] if value.count(":") == 1 else value)
        return "ip"
    except ValueError:
        pass
    return "domain"


def _text(data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return data.decode("utf-8", errors="replace")


def _lines(data: bytes) -> Iterator[tuple[str, str]]:
    """Value and note for each line; "#" and ";" start comments (blocklist convention)."""
    for line in _text(data).splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        value, _, note = line.partition("#")
        value = value.split(";")[0].strip().split()[0] if value.strip() else ""
        if value:
            yield value, note.strip()


# --- indicator formats ---------------------------------------------------------
def parse_lines(data: bytes, types: list[str]) -> Iterator[Indicator]:
    for value, note in _lines(data):
        for kind in types or [""]:
            found = normalise(value, kind, note)
            if found:
                yield found
                break


def parse_auto(data: bytes, _types=None) -> Iterator[Indicator]:
    yield from parse_lines(data, [])


def parse_csv(data: bytes, value_column: str, type_column: str = "") -> Iterator[Indicator]:
    """A CSV with a header row; the type column holds STIX-like names (IPv4-Addr, Domain-Name, ...)."""
    names = {"ipv4-addr": "ip", "ipv6-addr": "ip", "ipv4": "ip", "ipv6": "ip", "ip": "ip",
             "domain-name": "domain", "domain": "domain", "hostname": "domain", "url": "url",
             "md5": "md5", "sha-1": "sha1", "sha1": "sha1", "sha-256": "sha256", "sha256": "sha256",
             "stixfile": "hash", "file": "hash", "cidr": "cidr"}
    for row in csv.DictReader(io.StringIO(_text(data))):
        kind = names.get((row.get(type_column) or "").strip().lower(), "") if type_column else ""
        found = normalise(row.get(value_column, ""), kind)
        if found:
            yield found


def parse_spamhaus_json(data: bytes, _types=None) -> Iterator[Indicator]:
    """One JSON object per line; the last line is metadata ({"type": "metadata", ...})."""
    for line in _text(data).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if "cidr" in entry:
            found = normalise(entry["cidr"], "cidr", f"Spamhaus {entry.get('sblid', 'DROP')}")
            if found:
                yield found


def parse_threatfox_json(data: bytes, _types=None) -> Iterator[Indicator]:
    """ThreatFox API get_iocs: ioc_type ip:port, domain, url, md5_hash, sha256_hash."""
    body = json.loads(_text(data))
    kinds = {"ip:port": "ip", "domain": "domain", "url": "url", "md5_hash": "md5",
             "sha1_hash": "sha1", "sha256_hash": "sha256"}
    for entry in body.get("data") or []:
        if not isinstance(entry, dict):
            continue
        kind = kinds.get(entry.get("ioc_type", ""))
        note = " ".join(part for part in (entry.get("malware_printable"), entry.get("threat_type")) if part)
        found = normalise(entry.get("ioc", ""), kind or "", note) if kind else None
        if found:
            yield found


def parse_urlhaus_csv(data: bytes, _types=None) -> Iterator[Indicator]:
    """URLhaus export: commented header; id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter."""
    rows = csv.reader(line for line in _text(data).splitlines() if line and not line.startswith("#"))
    for row in rows:
        if len(row) > 2:
            status = row[3] if len(row) > 3 else ""
            if status and status != "online":
                continue
            found = normalise(row[2], "url", row[5] if len(row) > 5 else "")
            if found:
                yield found


def parse_bazaar_json(data: bytes, _types=None) -> Iterator[Indicator]:
    body = json.loads(_text(data))
    for entry in body.get("data") or []:
        if isinstance(entry, dict):
            found = normalise(entry.get("sha256_hash", ""), "sha256", entry.get("signature") or "")
            if found:
                yield found


def parse_loldrivers_json(data: bytes, _types=None) -> Iterator[Indicator]:
    for driver in json.loads(_text(data)):
        category = driver.get("Category", "driver")
        for sample in driver.get("KnownVulnerableSamples") or []:
            name = sample.get("OriginalFilename") or sample.get("Filename") or ""
            for kind in ("SHA256", "SHA1", "MD5"):
                found = normalise(sample.get(kind) or "", kind.lower(), f"LOLDrivers {category} {name}".strip())
                if found:
                    yield found


def parse_misp_json(data: bytes, _types=None) -> Iterator[Indicator]:
    body = json.loads(_text(data))
    attributes = (body.get("response") or {}).get("Attribute") or []
    kinds = {"ip-dst": "ip", "ip-src": "ip", "domain": "domain", "hostname": "domain", "url": "url",
             "md5": "md5", "sha1": "sha1", "sha256": "sha256", "ip-dst|port": "ip", "ip-src|port": "ip",
             "filename|md5": "md5", "filename|sha1": "sha1", "filename|sha256": "sha256"}
    for attribute in attributes:
        kind = kinds.get(attribute.get("type", ""))
        if not kind:
            continue
        value = attribute.get("value", "")
        if "|" in attribute.get("type", ""):
            value = value.split("|")[0] if attribute["type"].startswith("ip-") else value.split("|")[-1]
        note = f"MISP event {attribute.get('event_id', '')}".strip()
        found = normalise(value, kind, note)
        if found:
            yield found


def parse_otx_json(data: bytes, _types=None) -> Iterator[Indicator]:
    body = json.loads(_text(data))
    kinds = {"IPv4": "ip", "IPv6": "ip", "domain": "domain", "hostname": "domain", "URL": "url",
             "FileHash-MD5": "md5", "FileHash-SHA1": "sha1", "FileHash-SHA256": "sha256", "CIDR": "cidr"}
    for pulse in body.get("results") or []:
        for item in pulse.get("indicators") or []:
            kind = kinds.get(item.get("type", ""))
            if kind and item.get("is_active", 1):
                found = normalise(item.get("indicator", ""), kind, f"OTX {pulse.get('name', '')}"[:120])
                if found:
                    yield found


INDICATOR_PARSERS = {
    "lines": parse_lines, "auto": parse_auto, "spamhaus-json": parse_spamhaus_json,
    "threatfox-json": parse_threatfox_json, "urlhaus-csv": parse_urlhaus_csv, "bazaar-json": parse_bazaar_json,
    "loldrivers-json": parse_loldrivers_json, "misp-json": parse_misp_json, "otx-json": parse_otx_json,
}


def indicators(source, data: bytes) -> Iterator[Indicator]:
    if source.format == "csv":
        return parse_csv(data, source.csv_value_column or "value", source.csv_type_column)
    return INDICATOR_PARSERS[source.format](data, source.types)


# --- vulnerability formats ---------------------------------------------------------
def parse_kev_json(data: bytes) -> Iterator[Vuln]:
    for entry in json.loads(_text(data)).get("vulnerabilities") or []:
        cve = (entry.get("cveID") or "").upper()
        if CVE.match(cve):
            yield Vuln(cve, kev=True, kev_added=entry.get("dateAdded", ""),
                       ransomware=entry.get("knownRansomwareCampaignUse", "").lower() == "known",
                       title=" ".join(p for p in (entry.get("vendorProject"), entry.get("product"),
                                                  "-", entry.get("vulnerabilityName")) if p))


def parse_epss_csv(data: bytes) -> Iterator[Vuln]:
    """#model_version:...,score_date:...  then  cve,epss,percentile."""
    lines = [line for line in _text(data).splitlines() if line and not line.startswith("#")]
    for row in csv.DictReader(lines):
        cve = (row.get("cve") or "").upper()
        try:
            if CVE.match(cve):
                yield Vuln(cve, epss=float(row["epss"]), percentile=float(row["percentile"]))
        except (KeyError, ValueError):
            continue


VULN_PARSERS = {"kev-json": parse_kev_json, "epss-csv": parse_epss_csv}


def vulns(source, data: bytes) -> Iterator[Vuln]:
    return VULN_PARSERS[source.format](data)

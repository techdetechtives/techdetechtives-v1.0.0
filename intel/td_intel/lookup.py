# TechDetechtives threat intelligence: is this known? (local first, online if asked)
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""lookup answers from the local database first, with no network at all. With
--online it also asks the outside services you have configured. That sends the
value you look up to them, so:

  * it is off unless asked for each time (--online), and TD_INTEL_OFFLINE=1
    turns it off completely;
  * private and reserved addresses are never sent anywhere;
  * each service is only asked when its key is set (Shodan InternetDB and the
    GreyNoise community API need none and are asked when listed in
    TD_INTEL_ONLINE, which by default lists every service).
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import sqlite3
import urllib.parse
from pathlib import Path
from typing import Callable, Optional

from .build import SPECIAL_V4, SPECIAL_V6
from .catalog import home
from .parsers import CVE, normalise
from .sync import http, offline


def local(value: str, root: Optional[Path] = None) -> dict:
    """Matches in the local database: the value itself, networks containing an
    address, parent domains of a domain, the host of a URL; or a CVE's KEV and EPSS data."""
    path = (root or home()) / "intel.sqlite"
    if not path.exists():
        raise FileNotFoundError(f"{path} not found: run td-intel build first")
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        value = value.strip()
        if CVE.match(value.upper()):
            row = db.execute("SELECT * FROM vulns WHERE cve = ?", (value.upper(),)).fetchone()
            return {"value": value.upper(), "type": "cve", "known": bool(row), "vuln": dict(row) if row else None}
        item = normalise(value)
        if not item:
            raise ValueError(f"not an address, network, domain, URL, hash or CVE: {value}")
        matches = []
        candidates = [(item.type, item.value)]
        host = None
        if item.type == "url":
            host = normalise(item.value.split("://", 1)[1].split("/", 1)[0].split("@")[-1].rsplit(":", 1)[0].strip("[]"))
            if host:
                candidates.append((host.type, host.value))
        domain = item if item.type == "domain" else host if host and host.type == "domain" else None
        if domain:
            parts = domain.value.split(".")
            candidates += [("domain", ".".join(parts[i:])) for i in range(1, len(parts) - 1)]
        if item.type in ("md5", "sha1", "sha256"):
            candidates = [(item.type, item.value)]
        for kind, candidate in candidates:
            for row in db.execute("SELECT * FROM indicators WHERE type = ? AND value = ?", (kind, candidate)):
                matches.append(dict(row))
        address = item if item.type in ("ip", "cidr") else host if host and host.type == "ip" else None
        if address:
            net = ipaddress.ip_network(address.value, strict=False)
            shift = 64 if net.version == 6 else 0
            first, last = int(net.network_address) >> shift, int(net.broadcast_address) >> shift
            for row in db.execute("SELECT * FROM networks WHERE version = ? AND first <= ? AND last >= ?",
                                  (net.version, first, last)):
                if net.subnet_of(ipaddress.ip_network(row["network"])):
                    matches.append({"value": row["network"], "type": "cidr", **{k: row[k] for k in ("confidence", "sources", "notes")}})
        built = db.execute("SELECT value FROM info WHERE key = 'built_at'").fetchone()
        return {"value": item.value, "type": item.type, "known": bool(matches), "matches": matches,
                "database_built": built[0] if built else ""}
    finally:
        db.close()


# --- online services -------------------------------------------------------------------
def _get(url: str, headers: Optional[dict] = None) -> dict:
    body, _, _ = http(url, {"Accept": "application/json", **(headers or {})}, timeout=20, tries=1)
    return json.loads(body) if body else {}


def _post(url: str, payload: dict, headers: Optional[dict] = None) -> dict:
    body, _, _ = http(url, {"Content-Type": "application/json", "Accept": "application/json", **(headers or {})},
                      json.dumps(payload).encode(), "POST", timeout=20, tries=1)
    return json.loads(body) if body else {}


def _env(name: str) -> str:
    return os.environ.get(name, "").strip()


def abuseipdb(kind: str, value: str) -> Optional[dict]:
    if kind != "ip" or not _env("TD_INTEL_ABUSEIPDB_KEY"):
        return None
    data = _get("https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": value, "maxAgeInDays": 90}),
                {"Key": _env("TD_INTEL_ABUSEIPDB_KEY")}).get("data", {})
    return {k: data.get(k) for k in ("abuseConfidenceScore", "totalReports", "lastReportedAt", "countryCode", "isp", "usageType")}


def greynoise(kind: str, value: str) -> Optional[dict]:
    if kind != "ip":
        return None
    headers = {"key": _env("TD_INTEL_GREYNOISE_KEY")} if _env("TD_INTEL_GREYNOISE_KEY") else {}
    try:
        data = _get(f"https://api.greynoise.io/v3/community/{value}", headers)
    except Exception as error:  # noqa: BLE001  404 means "not seen", which is an answer
        if getattr(error, "code", None) == 404:
            return {"noise": False, "riot": False, "message": "not seen scanning the internet"}
        raise
    return {k: data.get(k) for k in ("classification", "noise", "riot", "name", "last_seen")}


def internetdb(kind: str, value: str) -> Optional[dict]:
    if kind != "ip":
        return None
    try:
        data = _get(f"https://internetdb.shodan.io/{value}")
    except Exception as error:  # noqa: BLE001
        if getattr(error, "code", None) == 404:
            return {"message": "no open ports recorded"}
        raise
    return {k: data.get(k) for k in ("ports", "vulns", "tags", "hostnames", "cpes")}


def virustotal(kind: str, value: str) -> Optional[dict]:
    key = _env("TD_INTEL_VT_KEY")
    if not key:
        return None
    if kind == "url":
        path = "urls/" + base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
    else:
        path = {"ip": "ip_addresses", "domain": "domains", "md5": "files", "sha1": "files", "sha256": "files"}.get(kind)
        if not path:
            return None
        path += "/" + value
    attributes = _get(f"https://www.virustotal.com/api/v3/{path}", {"x-apikey": key}).get("data", {}).get("attributes", {})
    return {"last_analysis_stats": attributes.get("last_analysis_stats"), "reputation": attributes.get("reputation"),
            "names": (attributes.get("names") or [])[:3] or None}


def otx(kind: str, value: str) -> Optional[dict]:
    key = _env("TD_INTEL_OTX_KEY")
    section = {"domain": "domain", "url": "url", "md5": "file", "sha1": "file", "sha256": "file"}.get(kind)
    if kind == "ip":
        section = "IPv6" if ":" in value else "IPv4"
    if not key or not section:
        return None
    data = _get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{urllib.parse.quote(value, safe='')}/general",
                {"X-OTX-API-KEY": key})
    pulses = (data.get("pulse_info") or {})
    return {"pulses": pulses.get("count"), "names": [p.get("name") for p in (pulses.get("pulses") or [])[:3]]}


def threatfox(kind: str, value: str) -> Optional[dict]:
    key = _env("TD_INTEL_ABUSECH_KEY")
    if not key or kind == "cidr":
        return None
    query = {"query": "search_hash", "hash": value} if kind in ("md5", "sha1", "sha256") else {"query": "search_ioc", "search_term": value}
    data = _post("https://threatfox-api.abuse.ch/api/v1/", query, {"Auth-Key": key})
    hits = data.get("data") if isinstance(data.get("data"), list) else []
    return {"status": data.get("query_status"), "hits": len(hits),
            "malware": sorted({h.get("malware_printable") for h in hits if h.get("malware_printable")})[:5]}


def misp(kind: str, value: str) -> Optional[dict]:
    url, key = _env("TD_INTEL_MISP_URL"), _env("TD_INTEL_MISP_KEY")
    if not url or not key:
        return None
    data = _post(url.rstrip("/") + "/attributes/restSearch", {"returnFormat": "json", "value": value, "limit": 20},
                 {"Authorization": key})
    attributes = (data.get("response") or {}).get("Attribute") or []
    return {"attributes": len(attributes), "events": sorted({a.get("event_id") for a in attributes})[:10]}


def epss_online(kind: str, value: str) -> Optional[dict]:
    if kind != "cve":
        return None
    data = _get("https://api.first.org/data/v1/epss?cve=" + value)
    rows = data.get("data") or []
    return rows[0] if rows else {"message": "no EPSS score"}


SERVICES: dict[str, Callable] = {"abuseipdb": abuseipdb, "greynoise": greynoise, "internetdb": internetdb,
                                 "virustotal": virustotal, "otx": otx, "threatfox": threatfox, "misp": misp,
                                 "epss": epss_online}


def is_private(kind: str, value: str) -> bool:
    if kind not in ("ip", "cidr"):
        return False
    net = ipaddress.ip_network(value, strict=False)
    return any(net.overlaps(s) for s in (SPECIAL_V4 if net.version == 4 else SPECIAL_V6))


def online(kind: str, value: str, services: Optional[list[str]] = None) -> dict:
    if offline():
        return {"_": "TD_INTEL_OFFLINE is set: no outside lookups"}
    if is_private(kind, value):
        return {"_": "private or reserved address: not sent to any outside service"}
    wanted = services or [s.strip() for s in _env("TD_INTEL_ONLINE").split(",") if s.strip()] or list(SERVICES)
    answers = {}
    for name in wanted:
        service = SERVICES.get(name)
        if not service:
            answers[name] = {"error": "unknown service"}
            continue
        try:
            answer = service(kind, value)
        except Exception as error:  # noqa: BLE001  one service failing must not hide the others
            answer = {"error": str(error)[:200]}
        if answer is not None:
            answers[name] = answer
    return answers

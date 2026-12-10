# TechDetechtives threat intelligence: the source catalogue (intel/sources.yml).
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import yaml

INTEL = Path(__file__).resolve().parents[1]
CATALOGUE = INTEL / "sources.yml"

KINDS = {"indicators", "vulns", "rules"}
USES = {"zeek", "firewall", "dns", "lookup"}
CONFIDENCE = {"high": 3, "medium": 2, "low": 1}
FORMATS = {
    "indicators": {"lines", "auto", "csv", "spamhaus-json", "threatfox-json", "urlhaus-csv", "bazaar-json",
                   "loldrivers-json", "misp-json", "otx-json"},
    "vulns": {"kev-json", "epss-csv"},
    "rules": {"git", "zip", "tar.gz"},
}
LINE_TYPES = {"ip", "cidr", "domain", "url", "md5", "sha1", "sha256"}


def home() -> Path:
    """Where the mirror, the lookup database and the outputs live."""
    path = Path(os.environ.get("TD_INTEL_HOME") or Path.home() / ".local" / "share" / "td-intel")
    path.mkdir(parents=True, exist_ok=True)
    return path


@dataclass
class Source:
    id: str
    kind: str
    format: str
    url: str = ""
    url_env: str = ""
    path: str = ""
    file: str = ""
    method: str = "GET"
    body: Optional[dict] = None
    form: Optional[dict] = None
    types: list = field(default_factory=list)
    csv_value_column: str = ""
    csv_type_column: str = ""
    key_env: str = ""
    key_header: str = ""
    key_prefix: str = ""
    pages: int = 1
    enabled: bool = False
    use: list = field(default_factory=list)
    notice: bool = False
    confidence: str = "medium"
    every_hours: float = 24
    max_age_days: float = 7
    licence: str = ""
    about: str = ""

    # --- settings -------------------------------------------------------
    @property
    def key(self) -> str:
        return os.environ.get(self.key_env, "").strip() if self.key_env else ""

    @property
    def is_local_file(self) -> bool:
        return bool(self.file)

    def address(self, since: str = "") -> str:
        """The download address, with the key filled in where the address carries it."""
        base = os.environ.get(self.url_env, "").strip().rstrip("/") if self.url_env else self.url
        if not base:
            return ""
        url = base + self.path
        if "{key}" in url:
            url = url.replace("{key}", self.key)
        return url.replace("{since}", since)

    def shown_address(self) -> str:
        """The address with any key hidden, for logs and the mirror's record."""
        url = self.address()
        return url.replace(self.key, "<key>") if self.key else url

    def headers(self) -> dict:
        if self.key and self.key_header:
            return {self.key_header: self.key_prefix + self.key}
        return {}

    def not_ready(self) -> str:
        """Why this source cannot be used now, or "" when it can."""
        if self.is_local_file:
            return ""
        if self.url_env and not os.environ.get(self.url_env, "").strip():
            return f"set {self.url_env}"
        if self.key_env and not self.key:
            return f"set {self.key_env}"
        return ""

    # --- the mirror -------------------------------------------------------
    def mirror(self, root: Optional[Path] = None) -> Path:
        return (root or home()) / "mirror" / self.id

    def data_file(self, root: Optional[Path] = None) -> Path:
        if self.is_local_file:
            return Path(os.environ.get("TD_INTEL_LOCAL") or INTEL / self.file)
        return self.mirror(root) / "data"

    def record(self, root: Optional[Path] = None) -> dict:
        path = self.mirror(root) / "meta.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def fetched_at(self, root: Optional[Path] = None) -> Optional[datetime]:
        stamp = self.record(root).get("fetched_at")
        return datetime.fromisoformat(stamp) if stamp else None

    def age_hours(self, root: Optional[Path] = None) -> Optional[float]:
        when = self.fetched_at(root)
        if not when:
            return None
        return (datetime.now(timezone.utc) - when).total_seconds() / 3600

    def is_due(self, root: Optional[Path] = None) -> bool:
        age = self.age_hours(root)
        return age is None or age >= self.every_hours

    def is_stale(self, root: Optional[Path] = None) -> bool:
        if self.is_local_file or self.kind == "rules":
            return False
        age = self.age_hours(root)
        return age is None or age > self.max_age_days * 24


def _check(entry: dict) -> list[str]:
    problems = []
    sid = entry.get("id", "?")
    kind = entry.get("kind")
    if kind not in KINDS:
        problems.append(f"{sid}: kind must be one of {sorted(KINDS)}")
        return problems
    if entry.get("format") not in FORMATS[kind]:
        problems.append(f"{sid}: format {entry.get('format')!r} is not one of {sorted(FORMATS[kind])}")
    if not (entry.get("url") or entry.get("url_env") or entry.get("file")):
        problems.append(f"{sid}: needs url, url_env or file")
    if not entry.get("licence"):
        problems.append(f"{sid}: needs a licence line")
    for use in entry.get("use", []):
        if use not in USES:
            problems.append(f"{sid}: unknown use {use!r}")
    if kind == "indicators" and entry.get("confidence", "medium") not in CONFIDENCE:
        problems.append(f"{sid}: confidence must be high, medium or low")
    for kind_ in entry.get("types", []):
        if kind_ not in LINE_TYPES:
            problems.append(f"{sid}: unknown type {kind_!r}")
    if entry.get("format") == "lines" and not entry.get("types"):
        problems.append(f"{sid}: format lines needs types")
    if entry.get("url", "").startswith("http://"):
        problems.append(f"{sid}: use https")
    return problems


def load(path: Path = CATALOGUE) -> list[Source]:
    data = yaml.safe_load(path.read_text()) or {}
    entries = data.get("sources") or []
    problems, seen = [], set()
    for entry in entries:
        problems += _check(entry)
        if entry.get("id") in seen:
            problems.append(f"{entry.get('id')}: listed twice")
        seen.add(entry.get("id"))
    if problems:
        raise ValueError("sources.yml: " + "; ".join(problems))
    known = set(Source.__dataclass_fields__)
    return [Source(**{k: v for k, v in entry.items() if k in known}) for entry in entries]


def select(sources: list[Source], ids: Optional[list[str]] = None, kinds: Optional[set] = None,
           include_disabled: bool = False) -> list[Source]:
    if ids:
        unknown = set(ids) - {s.id for s in sources}
        if unknown:
            raise ValueError("unknown source: " + ", ".join(sorted(unknown)))
        chosen = [s for s in sources if s.id in ids]
    else:
        chosen = [s for s in sources if s.enabled or include_disabled]
    return [s for s in chosen if not kinds or s.kind in kinds]


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def since(days: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")


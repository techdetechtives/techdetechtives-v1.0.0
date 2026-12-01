#!/usr/bin/env python3
# TechDetechtives: did the Atomic Red Team tests raise the alerts they should?
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""Read the results file written by lab/validation/run-atomics.ps1, look on
the platform for the alerts each test should (or should not) have raised,
and print a pass/fail table.

Runs on the analytics machine. It connects like the alert forwarder and the
workbench: Elasticsearch on the platform, the read-only key, TLS checked
against the platform's CA. Settings come from the environment or from
config/techdetechtives.env:

  TD_ES_HOST (and TD_ES_PORT), or TD_ES_URL   the platform's Elasticsearch
  TD_ES_API_KEY                               read-only key (platform/create-readonly-key.sh)
  TD_ES_CA_CERT                               the platform's CA; /certs/<name> is also looked
                                              for in analytics/certs/, where the containers get it
  TD_ES_ASSERT_HOSTNAME                       false only when connecting by IP address

An alert matches a test when it carries the "alert" tag, its rule.name is
the title of a rule paired with the test, it falls between one minute before
the test started and five minutes after it ended, and it names the test
machine: host.name for endpoint rules, one of the machine's addresses for
network rules (Suricata, Zeek notices).

Usage:
  python3 scripts/validation_check.py results.json
  python3 scripts/validation_check.py results.json --update [--platform-version "Security Onion 3.3.0"]

--update writes the result into platform/detections/validation.yml: for a
passed test, confirmed: "<date> <platform version>"; for a failed one,
confirmed: "no" and last_failure: "<date> <platform version>: <what was
seen>". Tests that were not run, or whose window has not closed yet, are
left alone. Exit status: 0 all passed, 1 a test failed, 2 a usage or
connection problem. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "ticketing/forwarder"))
import validation_data  # noqa: E402
from td_forwarder import ConfigError, HttpError, _flag, _ssl_context, field, http_json, iso, parse_time  # noqa: E402

BEFORE = timedelta(minutes=1)
AFTER = timedelta(minutes=5)
MAX_ALERTS = 1000
ADDRESS_FIELDS = ("source.ip", "destination.ip", "client.ip", "server.ip", "host.ip", "related.ip")


# ------------------------------------------------------------------ settings
def read_env_file(path: Path) -> dict:
    values = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, _, value = line.partition("=")
                values[key.strip()] = value.strip().strip("'\"")
    return values


class Settings:
    def __init__(self, env: dict, index: str = "logs-*") -> None:
        host = env.get("TD_ES_HOST", "").strip()
        port = env.get("TD_ES_PORT", "9200").strip() or "9200"
        self.es_url = env.get("TD_ES_URL", "").strip().rstrip("/") or (f"https://{host}:{port}" if host else "")
        self.es_api_key = env.get("TD_ES_API_KEY", "").strip()
        ca = env.get("TD_ES_CA_CERT", "").strip()
        if ca and not Path(ca).is_file() and ca.startswith("/certs/") and (ROOT / "analytics/certs" / ca[7:]).is_file():
            ca = str(ROOT / "analytics/certs" / ca[7:])
        self.es_ca_cert = ca
        self.es_assert_hostname = _flag(env.get("TD_ES_ASSERT_HOSTNAME"), True)
        self.index = index
        missing = [name for name, value in (("TD_ES_HOST or TD_ES_URL", self.es_url), ("TD_ES_API_KEY", self.es_api_key)) if not value]
        if missing:
            raise ConfigError("missing settings: " + ", ".join(missing) + " (environment or config/techdetechtives.env)")


def settings_from(env_file: Path, index: str) -> Settings:
    env = read_env_file(env_file)
    env.update({key: value for key, value in os.environ.items() if key.startswith("TD_")})
    return Settings(env, index)


# ------------------------------------------------------------------ platform
class Alerts:
    """Read-only search of the platform's alerts."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.headers = {"Authorization": f"ApiKey {settings.es_api_key}"}
        self.context = _ssl_context(settings.es_url, settings.es_ca_cert, settings.es_assert_hostname)

    def between(self, since: datetime, until: datetime) -> list[dict]:
        index = urllib.parse.quote(self.settings.index, safe="*,-_.")
        url = f"{self.settings.es_url}/{index}/_search?ignore_unavailable=true&allow_no_indices=true"
        body = {
            "size": MAX_ALERTS,
            "sort": [{"@timestamp": {"order": "asc", "unmapped_type": "date"}}],
            "query": {"bool": {"filter": [
                {"match": {"tags": "alert"}},
                {"range": {"@timestamp": {"gte": iso(since), "lte": iso(until)}}},
            ]}},
        }
        result = http_json("POST", url, self.headers, body, context=self.context)
        hits = result.get("hits", {}).get("hits", [])
        if len(hits) >= MAX_ALERTS:
            print(f"warning: more than {MAX_ALERTS} alerts between {iso(since)} and {iso(until)}; only the first were read",
                  file=sys.stderr)
        return [hit.get("_source") or {} for hit in hits]


# ------------------------------------------------------------------ matching
def _names(value: Any) -> list[str]:
    if value is None:
        return []
    return [str(item) for item in value] if isinstance(value, list) else [str(value)]


def _norm(text: str) -> str:
    return " ".join(text.split()).casefold()


def _short(host: str) -> str:
    return host.casefold().split(".")[0]


def matching(alerts: list[dict], rule: dict, host: str, addresses: list[str]) -> list[dict]:
    titles = {_norm(title) for title in rule.get("titles") or []}
    found = []
    for alert in alerts:
        if not titles & {_norm(name) for name in _names(field(alert, "rule.name"))}:
            continue
        if rule.get("seen_by") == "network":
            seen = {value for name in ADDRESS_FIELDS for value in _names(field(alert, name))}
            if addresses and not seen & set(addresses):
                continue
        elif host and _short(host) not in {_short(name) for name in _names(field(alert, "host.name"))}:
            continue
        found.append(alert)
    return found


def evaluate(results: dict, alerts: Alerts, now: Optional[datetime] = None) -> list[dict]:
    """One row per (test, rule): result PASS, FAIL, WAIT (window still open) or NOT RUN."""
    now = now or datetime.now(timezone.utc)
    host = str(results.get("host") or "")
    addresses = [str(a) for a in results.get("host_addresses") or []]
    rows = []
    for test in results.get("tests") or []:
        start, end = parse_time(test.get("start_utc")), parse_time(test.get("end_utc"))
        ran = test.get("status") == "ran" and start and end
        found_alerts: list[dict] = []
        window_open = False
        if ran:
            since, until = start - BEFORE, end + AFTER
            window_open = until > now
            found_alerts = alerts.between(since, until)
        for rule in test.get("rules") or []:
            row = {"guid": test.get("guid"), "technique": test.get("technique"), "name": test.get("name"),
                   "ref": rule.get("ref"), "rule": rule.get("rule"), "expect": rule.get("expect"),
                   "start_utc": test.get("start_utc"), "end_utc": test.get("end_utc"), "alerts": 0}
            if not ran:
                row["result"] = "NOT RUN"
                row["detail"] = test.get("message") or test.get("status") or "not run"
            else:
                hits = matching(found_alerts, rule, host, addresses)
                row["alerts"] = len(hits)
                if rule.get("expect") == "alert":
                    passed = bool(hits)
                    row["detail"] = f"{len(hits)} alert(s)" if hits else "no matching alert"
                else:
                    passed = not hits
                    row["detail"] = "quiet, as expected" if passed else f"{len(hits)} alert(s) where none was expected"
                # Until the window closes only an expected alert is final.
                final = not window_open or (rule.get("expect") == "alert" and hits)
                row["result"] = ("PASS" if passed else "FAIL") if final else "WAIT"
                if row["result"] == "WAIT":
                    row["detail"] += f"; window open until {iso(end + AFTER)}, check again then"
            rows.append(row)
    return rows


def table(rows: list[dict]) -> str:
    headers = ("Result", "Technique", "Test", "Rule", "Expect", "Detail")
    data = [(r["result"], str(r["technique"]), f"{str(r['guid'])[:8]} {r['name']}"[:48],
             str(r["rule"]).removeprefix("sigma/techdetechtives_").removesuffix(".yml")[:44],
             str(r["expect"]), r["detail"]) for r in rows]
    widths = [max(len(h), *(len(row[i]) for row in data)) if data else len(h) for i, h in enumerate(headers)]
    lines = ["  ".join(h.ljust(w) for h, w in zip(headers, widths)), "  ".join("-" * w for w in widths)]
    lines += ["  ".join(c.ljust(w) for c, w in zip(row, widths)) for row in data]
    counts = {name: sum(r["result"] == name for r in rows) for name in ("PASS", "FAIL", "WAIT", "NOT RUN")}
    lines.append("")
    lines.append(", ".join(f"{count} {name.lower()}" for name, count in counts.items()))
    return "\n".join(lines)


# ------------------------------------------------------------------ writing validation.yml
def _entries(lines: list[str]) -> list[tuple[int, int]]:
    """(start, end) line ranges of the top-level list entries ('  - rule: ...')."""
    starts = [i for i, line in enumerate(lines) if line.startswith("  - rule: ")]
    bounds = []
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else len(lines)
        for i in range(start + 1, end):
            if lines[i] and not lines[i].startswith((" ", "#")):
                end = i
                break
        bounds.append((start, end))
    return bounds


def locate(lines: list[str], ref: str) -> tuple[int, int, int] | None:
    """(start, end, indent) of the test item named by a plan reference."""
    rule, _, guid = ref.rpartition("#")
    sids: list[str] = []
    if rule.startswith("suricata/"):
        rule, _, sid_text = rule.partition(":")
        sids = sid_text.split(",")
    for start, end in _entries(lines):
        if lines[start].split(": ", 1)[1].strip() != rule:
            continue
        guid_line = next((i for i in range(start, end) if re.match(rf"^\s+guid: {re.escape(guid)}\s*$", lines[i])), None)
        if guid_line is None:
            continue
        if sids:
            sid_line = next((lines[i] for i in range(start, end) if re.match(r"^    sid: ", lines[i])), "")
            if re.findall(r"\d+", sid_line) != sids:
                continue
            return start, end, 4
        item = next(i for i in range(guid_line, start, -1) if re.match(r"^\s+- kind: ", lines[i]))
        indent = len(lines[item]) - len(lines[item].lstrip(" ")) + 2
        item_end = next((i for i in range(item + 1, end)
                         if lines[i].strip() and len(lines[i]) - len(lines[i].lstrip(" ")) < indent), end)
        return item, item_end, indent
    return None


def _quoted(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)


def update(text: str, rows: list[dict], stamp: str) -> tuple[str, list[str]]:
    """validation.yml text with the results written in, and what was changed."""
    lines = text.split("\n")
    changed = []
    by_ref: dict = {}
    for row in rows:
        if row["result"] in ("PASS", "FAIL"):
            by_ref.setdefault(row["ref"], []).append(row)
    for ref, ref_rows in by_ref.items():
        where = locate(lines, ref)
        if where is None:
            changed.append(f"not found in validation.yml: {ref}")
            continue
        start, end, indent = where
        pad = " " * indent
        passed = all(r["result"] == "PASS" for r in ref_rows)
        confirmed = next((i for i in range(start, end) if lines[i].startswith(pad + "confirmed:")), None)
        failure = next((i for i in range(start, end) if lines[i].startswith(pad + "last_failure:")), None)
        new_confirmed = f"{pad}confirmed: {_quoted(stamp) if passed else _quoted('no')}"
        if confirmed is None:
            continue
        lines[confirmed] = new_confirmed
        if passed:
            if failure is not None:
                del lines[failure]
            changed.append(f"confirmed {ref}")
        else:
            detail = "; ".join(r["detail"] for r in ref_rows if r["result"] == "FAIL")
            note = f"{pad}last_failure: {_quoted(f'{stamp}: {detail}')}"
            if failure is not None:
                lines[failure] = note
            else:
                lines.insert(confirmed + 1, note)
            changed.append(f"failed {ref}")
    return "\n".join(lines), changed


# ------------------------------------------------------------------ main
def main(argv: Optional[list[str]] = None, alerts: Optional[Alerts] = None, now: Optional[datetime] = None) -> int:
    parser = argparse.ArgumentParser(description="Check the platform for the alerts of a lab run of Atomic Red Team tests.")
    parser.add_argument("results", type=Path, help="results file written by lab/validation/run-atomics.ps1")
    parser.add_argument("--update", action="store_true", help="write the results into validation.yml")
    parser.add_argument("--platform-version", default="", help='text after the date in "confirmed" (default: "TechDetechtives <VERSION>")')
    parser.add_argument("--validation", type=Path, default=validation_data.VALIDATION, help=argparse.SUPPRESS)
    parser.add_argument("--env-file", type=Path, default=ROOT / "config/techdetechtives.env")
    parser.add_argument("--index", default="logs-*", help="index pattern to search (default logs-*, as the forwarder)")
    parser.add_argument("--json", action="store_true", help="print the rows as JSON instead of a table")
    args = parser.parse_args(argv)

    try:
        results = json.loads(args.results.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"cannot read {args.results}: {error}", file=sys.stderr)
        return 2
    if not results.get("execute"):
        print("this results file is from a dry run: nothing was executed", file=sys.stderr)
        return 2
    try:
        alerts = alerts or Alerts(settings_from(args.env_file, args.index))
        rows = evaluate(results, alerts, now)
    except (ConfigError, HttpError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    print(json.dumps(rows, indent=1) if args.json else table(rows))
    if args.update:
        version = args.platform_version or "TechDetechtives " + (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        stamp = f"{(now or datetime.now(timezone.utc)).strftime('%Y-%m-%d')} {version}"
        text, changed = update(args.validation.read_text(encoding="utf-8"), rows, stamp)
        validation_data.parse_yaml_subset(text)          # refuse to write a file that no longer reads
        args.validation.write_text(text, encoding="utf-8")
        for line in changed:
            print(f"validation.yml: {line}")
    return 1 if any(row["result"] == "FAIL" for row in rows) else 0


if __name__ == "__main__":
    sys.exit(main())

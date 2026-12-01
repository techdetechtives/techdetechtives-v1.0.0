# TechDetechtives validation checker tests: a stand-in for the platform.
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""A small HTTP server that answers the one Elasticsearch request
scripts/validation_check.py makes: a search of alerts filtered by tag and time,
oldest first. Same idea as network/tests/fake_platform.py. It is a test
double, not an Elasticsearch emulator."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def lookup(document: dict, dotted: str):
    current = document
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def millis(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp() * 1000


def matches(document: dict, clause: dict) -> bool:
    if "match" in clause:
        (field, wanted), = clause["match"].items()
        actual = lookup(document, field)
        return wanted in actual if isinstance(actual, list) else actual == wanted
    if "range" in clause:
        (field, bounds), = clause["range"].items()
        actual = lookup(document, field)
        if actual is None:
            return False
        moment = millis(actual)
        return all(test(moment, millis(bounds[name])) for name, test in (
            ("gt", lambda a, b: a > b), ("gte", lambda a, b: a >= b), ("lt", lambda a, b: a < b), ("lte", lambda a, b: a <= b))
            if name in bounds)
    if "bool" in clause:
        return all(matches(document, part) for part in clause["bool"].get("filter", []))
    raise ValueError(f"query clause not handled by the stand-in: {clause}")


class FakeAlertPlatform:
    def __init__(self) -> None:
        self.documents: list[dict] = []
        self.requests: list[tuple[str, str, dict]] = []
        self.api_key = "read-key"
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def alert(self, when: str, rule: str, host: str = "", tags=("alert",), **fields) -> None:
        """fields use dotted names: alert('2026-..', 'Title', 'win-victim', **{'source.ip': '10.0.0.1'})"""
        document: dict = {"@timestamp": when, "tags": list(tags), "rule": {"name": rule}}
        if host:
            document["host"] = {"name": host}
        for dotted, value in fields.items():
            current = document
            parts = dotted.split(".")
            for part in parts[:-1]:
                current = current.setdefault(part, {})
            current[parts[-1]] = value
        self.documents.append(document)

    def search(self, body: dict) -> dict:
        found = [d for d in self.documents if matches(d, body.get("query") or {"bool": {"filter": []}})]
        found.sort(key=lambda d: millis(d["@timestamp"]))
        found = found[:body.get("size", 10)]
        return {"timed_out": False, "hits": {"total": {"value": len(found)},
                                             "hits": [{"_id": str(i), "_source": d} for i, d in enumerate(found)]}}

    def _handler(self):
        platform = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _answer(self, status: int, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                platform.requests.append(("POST", self.path, body))
                if self.headers.get("Authorization") != f"ApiKey {platform.api_key}":
                    self._answer(401, {"error": "unauthorized"})
                    return
                if "/_search" not in self.path:
                    self._answer(404, {"error": "not handled by the stand-in"})
                    return
                self._answer(200, platform.search(body))

        return Handler

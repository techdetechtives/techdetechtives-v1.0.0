#!/usr/bin/env python3
# TechDetechtives: read platform/detections/validation.yml and atomics.json.
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""Shared by scripts/attack_layers.py, scripts/validation_plan.py,
scripts/validation_check.py and platform/tests/test_validation.py.

validation.yml is read with a small reader for the part of YAML that file
uses (block mappings and lists, plain and quoted scalars, folded and literal
text, one-line [a, b] lists), so nothing here needs PyYAML. The tests compare
it with PyYAML where that is installed.

Standard library only.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DETECTIONS = ROOT / "platform/detections"
VALIDATION = DETECTIONS / "validation.yml"
ATOMICS = DETECTIONS / "attack/atomics.json"
ART_PLATFORMS = ("windows", "linux")
# Which ART platforms can produce what a rule of this validation.yml platform sees.
# Network rules see traffic, which a Windows or a Linux endpoint can send.
RULE_PLATFORMS = {"windows": ("windows",), "linux": ("linux",), "network": ("windows", "linux"), "ot": ()}
NETWORK_SECTIONS = ("network_checks", "web_network_checks", "ot_network_checks", "flood_network_checks")
GUID = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


# ------------------------------------------------------------------ YAML subset
class YamlSubsetError(ValueError):
    pass


def _strip_comment(text: str) -> str:
    quote = None
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "#" and (index == 0 or text[index - 1] in " \t"):
            return text[:index].rstrip()
    return text.rstrip()


def _scalar(text: str):
    text = _strip_comment(text).strip()
    if text == "":
        return None
    if text.startswith("'"):
        if not text.endswith("'") or len(text) < 2:
            raise YamlSubsetError(f"unterminated quoted text: {text}")
        return text[1:-1].replace("''", "'")
    if text.startswith('"'):
        try:
            return json.loads(text)
        except ValueError:
            raise YamlSubsetError(f"unsupported double-quoted text: {text}") from None
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [_scalar(part) for part in inner.split(",")] if inner else []
    if text.startswith(("{", "&", "*", "!", "|", ">")):
        raise YamlSubsetError(f"unsupported YAML: {text}")
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if text in ("true", "false"):
        return text == "true"
    if text in ("null", "~"):
        return None
    return text


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


class _Reader:
    def __init__(self, text: str) -> None:
        if "\t" in text:
            raise YamlSubsetError("tabs are not allowed")
        self.lines = text.splitlines()

    def _next(self, index: int) -> int:
        """Index of the next line with content (comments and blank lines skipped)."""
        while index < len(self.lines):
            stripped = self.lines[index].strip()
            if stripped and not stripped.startswith("#"):
                return index
            index += 1
        return index

    def block(self, index: int, indent: int):
        index = self._next(index)
        if index >= len(self.lines):
            return None, index
        line = self.lines[index]
        if line.lstrip().startswith("- ") or line.strip() == "-":
            return self.sequence(index, _indent(line))
        return self.mapping(index, _indent(line))

    def text_block(self, index: int, indent: int, style: str):
        collected = []
        block_indent = None
        while index < len(self.lines):
            line = self.lines[index]
            if line.strip() == "":
                collected.append("")
                index += 1
                continue
            if _indent(line) <= indent:
                break
            if block_indent is None:
                block_indent = _indent(line)
            collected.append(line[block_indent:])
            index += 1
        while collected and collected[-1] == "":
            collected.pop()
        if style.startswith("|"):
            return "\n".join(collected) + "\n", index
        paragraphs, current = [], []
        for line in collected:
            if line == "":
                paragraphs.append(" ".join(current))
                current = []
            else:
                current.append(line)
        paragraphs.append(" ".join(current))
        return "\n".join(paragraphs) + "\n", index

    def mapping(self, index: int, indent: int, first: str | None = None):
        result = {}
        while True:
            if first is None:
                index = self._next(index)
                if index >= len(self.lines):
                    break
                line = self.lines[index]
                if _indent(line) != indent or line.lstrip().startswith("- "):
                    if _indent(line) > indent:
                        raise YamlSubsetError(f"line {index + 1}: unexpected indentation")
                    break
                content = line.strip()
            else:
                content, first = first, None
            match = re.match(r"^([A-Za-z0-9_.\-]+):(?:\s+(.*))?$", content)
            if not match:
                raise YamlSubsetError(f"line {index + 1}: expected 'key: value', got: {content}")
            key, rest = match.group(1), _strip_comment(match.group(2) or "").strip()
            if key in result:
                raise YamlSubsetError(f"line {index + 1}: duplicate key {key}")
            index += 1
            if rest in (">", ">-", "|", "|-"):
                value, index = self.text_block(index, indent, rest)
                if rest.endswith("-"):
                    value = value.rstrip("\n")
            elif rest == "":
                following = self._next(index)
                if following < len(self.lines) and (
                        _indent(self.lines[following]) > indent
                        or (_indent(self.lines[following]) == indent and self.lines[following].lstrip().startswith("- "))):
                    value, index = self.block(following, indent)
                else:
                    value = None
            else:
                value = _scalar(rest)
            result[key] = value
        return result, index

    def sequence(self, index: int, indent: int):
        result = []
        while True:
            index = self._next(index)
            if index >= len(self.lines):
                break
            line = self.lines[index]
            if _indent(line) != indent or not (line.lstrip().startswith("- ") or line.strip() == "-"):
                break
            content = line.strip()[1:].strip()
            if content == "":
                value, index = self.block(index + 1, indent + 2)
            elif re.match(r"^[A-Za-z0-9_.\-]+:(\s|$)", content):
                value, index = self.mapping(index, indent + 2, first=content)
            else:
                value, index = _scalar(content), index + 1
            result.append(value)
        return result, index


def parse_yaml_subset(text: str):
    reader = _Reader(text)
    value, index = reader.block(0, 0)
    index = reader._next(index)
    if index < len(reader.lines):
        raise YamlSubsetError(f"line {index + 1}: not understood: {reader.lines[index].strip()}")
    return value


# ------------------------------------------------------------------ data
def load_validation(path: Path = VALIDATION) -> dict:
    return parse_yaml_subset(path.read_text(encoding="utf-8"))


def load_atomics(path: Path = ATOMICS) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def guid_index(atomics: dict) -> dict:
    """{guid: [{technique (ATT&CK), art_technique, platform, name, executor}]}"""
    index: dict = {}
    for technique, tests in atomics["techniques"].items():
        for test in tests:
            index.setdefault(test["guid"], []).append({
                "technique": technique, "art_technique": test.get("art_technique", technique),
                "platform": test["platform"], "name": test["name"], "executor": test["executor"]})
    return index


def tests_for(technique: str, platforms, atomics: dict) -> list[dict]:
    return [test for test in atomics["techniques"].get(technique, []) if test["platform"] in platforms]


def run_command(technique: str, guid: str, input_args: dict | None) -> str:
    """The Invoke-AtomicTest command for a test, as validation.yml writes it."""
    command = f"Invoke-AtomicTest {technique} -TestGuids {guid}"
    if input_args:
        pairs = "; ".join(f'"{key}" = "{value}"' for key, value in input_args.items())
        command += f" -InputArgs @{{ {pairs} }}"
    return command


def suricata_messages() -> dict:
    """{sid: msg} of the TechDetechtives Suricata rules."""
    found = {}
    for path in sorted((DETECTIONS / "suricata").glob("*.rules")):
        for line in path.read_text(encoding="utf-8").splitlines():
            sid = re.search(r"\bsid:(\d+);", line)
            msg = re.search(r'msg:"([^"]*)"', line)
            if sid and msg and not line.lstrip().startswith("#"):
                found[int(sid.group(1))] = msg.group(1)
    return found


def _sids(entry: dict) -> list[int]:
    value = entry.get("sid")
    return [int(v) for v in (value if isinstance(value, list) else [value]) if v is not None]


def atomic_pairings(validation: dict) -> list[dict]:
    """Every atomic test in validation.yml, with the rule it is paired with.

    Each item: {section, rule, ref, titles (alert names to look for), check_platform,
    platform (where the test runs), technique, guid, name, input_args, expect, confirmed}.
    `ref` names the rule and the test uniquely, for --update.
    """
    messages = suricata_messages()
    items = []
    for check in validation.get("checks") or []:
        for test in check.get("tests") or []:
            if test.get("kind") != "atomic":
                continue
            items.append(_pairing("checks", check["rule"], [check.get("title", "")], check.get("platform"), test))
    for section in NETWORK_SECTIONS:
        for entry in validation.get(section) or []:
            if entry.get("kind") != "atomic":
                continue
            sids = _sids(entry)
            titles = [messages.get(sid, f"sid {sid}") for sid in sids]
            rule = entry["rule"] + ":" + ",".join(str(s) for s in sids)
            items.append(_pairing(section, rule, titles, "network", entry))
    return items


def _pairing(section: str, rule: str, titles: list, check_platform, test: dict) -> dict:
    return {
        "section": section, "rule": rule, "ref": f"{rule}#{test.get('guid')}",
        "titles": titles, "check_platform": check_platform,
        "platform": test.get("platform") or check_platform,
        "technique": test.get("technique"), "guid": test.get("guid"), "name": test.get("name"),
        "input_args": test.get("input_args") or {}, "expect": test.get("expect"),
        "confirmed": test.get("confirmed"), "run": test.get("run"),
    }


def rule_names_paired(validation: dict) -> dict:
    """{attack_layers rule name: [atomic pairings that expect an alert]} for Sigma and Suricata rules."""
    sigma_names = {}
    for path in sorted((DETECTIONS / "sigma").glob("*.yml")):
        title = ""
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("title:"):
                title = line.split(":", 1)[1].strip().strip("'\"")
                break
        sigma_names[f"sigma/{path.name}"] = "Sigma: " + title.removeprefix("TechDetechtives - ")
    messages = suricata_messages()
    paired: dict = {}
    for item in atomic_pairings(validation):
        if item["expect"] != "alert":
            continue
        if item["section"] == "checks":
            names = [sigma_names.get(item["rule"])]
        else:
            sids = [int(s) for s in item["rule"].rsplit(":", 1)[1].split(",")]
            names = [f"Suricata {sid}: " + messages.get(sid, "?").removeprefix("TECHDETECHTIVES ") for sid in sids]
        for name in names:
            if name:
                paired.setdefault(name, []).append(item)
    return paired


def no_fit_reasons(validation: dict) -> dict:
    """{sigma/<file>: reason} for checks marked `atomic: none`."""
    return {check["rule"]: str(check.get("atomic_reason") or "").strip()
            for check in validation.get("checks") or [] if check.get("atomic") == "none"}

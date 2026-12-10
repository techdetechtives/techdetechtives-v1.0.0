# TechDetechtives threat intelligence: the local mirror (download, bundle, import).
# Copyright (c) 2026 TechDetechtives. MIT licence (see LICENSE).
"""sync downloads into $TD_INTEL_HOME/mirror/<source>/:

    data        the file as served (indicator and vulnerability sources, archives)
    meta.json   when, from where (key hidden), size, SHA-256, ETag, licence
    rules/      a rule set: a git checkout, or the unpacked archive

bundle packs the mirror (without git history) into one .tar.gz with a manifest
of SHA-256 sums; import checks every sum before anything is unpacked, so a
damaged or altered bundle changes nothing on the machine without internet."""
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Optional

from . import VERSION
from .catalog import Source, home, since, utcnow

log = logging.getLogger("td-intel")
USER_AGENT = f"TechDetechtives-intel/{VERSION} (+https://github.com/techdetechtives/techdetechtives-v1.0.0)"
MAX_BYTES = int(os.environ.get("TD_INTEL_MAX_BYTES", str(512 * 1024 * 1024)))


class Offline(RuntimeError):
    pass


def offline() -> bool:
    return os.environ.get("TD_INTEL_OFFLINE", "0").lower() in ("1", "true", "yes")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def http(url: str, headers: Optional[dict] = None, data: Optional[bytes] = None, method: str = "GET",
         timeout: int = 120, tries: int = 3) -> tuple[bytes, dict, int]:
    """Body, response headers and status. 304 Not Modified comes back as an empty body.
    Honours HTTPS_PROXY from the environment. Refuses everything in offline mode."""
    if offline():
        raise Offline("TD_INTEL_OFFLINE is set: no downloads on this machine (use bundle and import)")
    request = urllib.request.Request(url, data=data, method=method,
                                     headers={"User-Agent": USER_AGENT, **(headers or {})})
    context = ssl.create_default_context()
    last: Exception = RuntimeError("no attempt")
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
                body = response.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    raise ValueError(f"larger than TD_INTEL_MAX_BYTES ({MAX_BYTES})")
                return body, dict(response.headers), response.status
        except urllib.error.HTTPError as error:
            if error.code == 304:
                return b"", dict(error.headers), 304
            last = error
            if error.code not in (429, 500, 502, 503, 504):
                raise
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            last = error
        time.sleep(3 * (attempt + 1))
    raise last


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".part")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def _save_record(source: Source, root: Path, **extra) -> None:
    record = {"source": source.id, "url": source.shown_address(), "licence": source.licence,
              "fetched_at": utcnow(), **extra}
    _write(source.mirror(root) / "meta.json", json.dumps(record, indent=2).encode())


def fetch_source(source: Source, root: Optional[Path] = None, force: bool = False) -> str:
    """Bring one source's mirror up to date. Returns what happened, in a few words."""
    root = root or home()
    if source.is_local_file:
        return "your own file, nothing to download"
    reason = source.not_ready()
    if reason:
        return f"skipped: {reason}"
    if not force and not source.is_due(root):
        return f"fresh (fetched {source.age_hours(root):.1f} h ago, every {source.every_hours:g} h)"
    if source.format == "git":
        return _git(source, root)
    previous = source.record(root)
    headers = source.headers()
    if not force and (source.mirror(root) / "data").exists():
        if previous.get("etag"):
            headers["If-None-Match"] = previous["etag"]
        if previous.get("last_modified"):
            headers["If-Modified-Since"] = previous["last_modified"]
    body = None
    if source.body is not None:
        body = json.dumps(source.body).encode()
        headers["Content-Type"] = "application/json"
    elif source.form is not None:
        body = urllib.parse.urlencode(source.form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if source.format == "otx-json":
        data, response, status = _otx(source, headers)
    else:
        data, response, status = http(source.address(), headers, body, source.method)
    if status == 304:
        _save_record(source, root, **{k: v for k, v in previous.items() if k not in ("fetched_at", "url", "licence", "source")})
        return "unchanged since last time"
    _check_payload(source, data)
    target = source.mirror(root) / "data"
    _write(target, data)
    if source.format in ("zip", "tar.gz"):
        _unpack(source, target, source.mirror(root) / "rules")
    _save_record(source, root, bytes=len(data), sha256=sha256(target),
                 etag=response.get("ETag", ""), last_modified=response.get("Last-Modified", ""))
    return f"downloaded {len(data):,} bytes"


def _check_payload(source: Source, data: bytes) -> None:
    """Refuse an answer that is an error page instead of data, so a good mirror is never
    replaced by one that would empty every list."""
    if not data.strip():
        raise ValueError("empty answer")
    head = data[:512].lstrip().lower()
    if source.format in ("lines", "auto", "urlhaus-csv", "csv") and (head.startswith(b"<!doctype") or head.startswith(b"<html")):
        raise ValueError("got a web page instead of a list")
    if source.format.endswith("-json") and source.format != "spamhaus-json":
        try:
            body = json.loads(data)
        except ValueError as error:
            raise ValueError(f"not JSON: {error}") from None
        status = body.get("query_status") if isinstance(body, dict) else None
        if status and status not in ("ok", "no_results"):
            raise ValueError(f"the service answered {status!r}")


def _otx(source: Source, headers: dict) -> tuple[bytes, dict, int]:
    url = source.address(since(source.max_age_days))
    results = []
    response: dict = {}
    for _ in range(max(1, source.pages)):
        data, response, _status = http(url, headers)
        page = json.loads(data)
        results += page.get("results") or []
        url = page.get("next")
        if not url:
            break
    return json.dumps({"results": results}).encode(), response, 200


def _git(source: Source, root: Path) -> str:
    if offline():
        raise Offline("TD_INTEL_OFFLINE is set: no downloads on this machine (use bundle and import)")
    target = source.mirror(root) / "rules"
    git = ["git", "-c", "advice.detachedHead=false"]
    if (target / ".git").is_dir():
        subprocess.run(git + ["-C", str(target), "fetch", "--depth", "1", "--quiet", "origin"], check=True)
        subprocess.run(git + ["-C", str(target), "reset", "--hard", "--quiet", "FETCH_HEAD"], check=True)
    else:
        if target.exists():
            shutil.rmtree(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(git + ["clone", "--depth", "1", "--quiet", source.address(), str(target)], check=True)
    commit = subprocess.run(["git", "-C", str(target), "rev-parse", "HEAD"], check=True,
                            capture_output=True, text=True).stdout.strip()
    _save_record(source, root, commit=commit)
    return f"at commit {commit[:12]}"


def _safe_member(name: str) -> bool:
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts and name.strip() != ""


def _unpack(source: Source, archive: Path, target: Path) -> None:
    staging = Path(tempfile.mkdtemp(prefix=f"td-intel-{source.id}-", dir=target.parent))
    try:
        if source.format == "zip":
            with zipfile.ZipFile(archive) as bundle:
                for member in bundle.infolist():
                    if not _safe_member(member.filename):
                        raise ValueError(f"unsafe path in archive: {member.filename}")
                bundle.extractall(staging)
        else:
            with tarfile.open(archive, "r:gz") as bundle:
                members = [m for m in bundle.getmembers() if m.isfile() or m.isdir()]
                for member in members:
                    if not _safe_member(member.name):
                        raise ValueError(f"unsafe path in archive: {member.name}")
                bundle.extractall(staging, members=members, filter="data")
        if target.exists():
            shutil.rmtree(target)
        os.replace(staging, target)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


# --- moving the mirror to a machine without internet ----------------------------------
def bundle(output: Path, root: Optional[Path] = None, ids: Optional[list[str]] = None) -> Path:
    root = root or home()
    mirror = root / "mirror"
    if not mirror.is_dir():
        raise FileNotFoundError(f"nothing mirrored yet in {mirror}: run sync first")
    files = []
    for path in sorted(mirror.rglob("*")):
        relative = path.relative_to(root)
        if ".git" in relative.parts or not path.is_file() or path.suffix == ".part":
            continue
        if ids and relative.parts[1] not in ids:
            continue
        files.append(relative)
    manifest = {"made_at": utcnow(), "made_by": USER_AGENT,
                "files": {str(p): sha256(root / p) for p in files}}
    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output, "w:gz") as archive:
        data = json.dumps(manifest, indent=1).encode()
        info = tarfile.TarInfo("MANIFEST.json")
        info.size, info.mtime = len(data), int(time.time())
        archive.addfile(info, io.BytesIO(data))
        for path in files:
            archive.add(root / path, arcname=str(path), recursive=False)
    Path(str(output) + ".sha256").write_text(f"{sha256(output)}  {output.name}\n")
    return output


def import_bundle(archive_path: Path, root: Optional[Path] = None) -> int:
    """Check, then unpack, a bundle into this machine's mirror. Returns the number of files."""
    root = root or home()
    checksum = Path(str(archive_path) + ".sha256")
    if checksum.exists():
        wanted = checksum.read_text().split()[0]
        if sha256(archive_path) != wanted:
            raise ValueError(f"{archive_path.name} does not match {checksum.name}: damaged or altered")
    else:
        log.warning("no %s next to the bundle: only the manifest inside is checked", checksum.name)
    staging = Path(tempfile.mkdtemp(prefix="td-intel-import-", dir=root))
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            members = archive.getmembers()
            for member in members:
                if not (member.isfile() and _safe_member(member.name)):
                    raise ValueError(f"unexpected entry in bundle: {member.name}")
                if member.name != "MANIFEST.json" and not member.name.startswith("mirror/"):
                    raise ValueError(f"unexpected entry in bundle: {member.name}")
            archive.extractall(staging, members=members, filter="data")
        manifest = json.loads((staging / "MANIFEST.json").read_text())
        listed = manifest.get("files") or {}
        present = {str(p.relative_to(staging)) for p in staging.rglob("*") if p.is_file()} - {"MANIFEST.json"}
        if present != set(listed):
            raise ValueError("bundle contents do not match its manifest")
        for name, digest in listed.items():
            if sha256(staging / name) != digest:
                raise ValueError(f"{name}: checksum mismatch")
        sources = {Path(name).parts[1] for name in listed}
        for source_id in sources:
            target = root / "mirror" / source_id
            if target.exists():
                shutil.rmtree(target)
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(staging / "mirror" / source_id, target)
        return len(listed)
    finally:
        shutil.rmtree(staging, ignore_errors=True)

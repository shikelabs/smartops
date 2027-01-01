"""Convert frozen Vunnel OS and CISA KEV exports into an unsigned review file.

Run on the release machine before signing. This module neither queries hosts nor
downloads feeds. Do not interpret a missing fix or an ambiguous stream as safe.
"""
from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime
import hashlib
from pathlib import Path
import re
import sqlite3

from aiops_common.crypto import canonical_json
from center.backend.app.inspection.updates import MAX_BYTES, Manifest, decode

OS_SCHEMA = "https://raw.githubusercontent.com/anchore/vunnel/main/schema/vulnerability/os/"


def _read(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError
    with path.open("rb") as stream:
        return stream.read(MAX_BYTES + 1)


def known_exploited(raw: bytes) -> dict:
    doc = decode(raw)
    items = doc["vulnerabilities"]
    released = datetime.fromisoformat(doc["dateReleased"])
    if (released.tzinfo is None or type(doc["count"]) is not int or not isinstance(items, list)
            or len(items) != doc["count"] or not items):
        raise ValueError
    return {"catalog_version": doc["catalogVersion"], "released_at": int(released.timestamp()),
            "sha256": hashlib.sha256(raw).hexdigest(), "cves": sorted(item["cveID"] for item in items)}


def _records(path: Path):
    # Vunnel writes an envelope per JSON file or one SQLite results.db per provider.
    if path.is_symlink():
        raise ValueError
    if path.is_dir():
        for file in sorted(path.rglob("*.json")):
            yield None, _read(file)
    elif path.suffix == ".db":
        # immutable readers cannot see pending WAL records. Only use a closed snapshot.
        if not path.is_file() or any(Path(str(path) + ext).exists() for ext in ("-wal", "-journal")):
            raise ValueError
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_BYTES)
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='results'").fetchone():
                raise ValueError
            for key, value in db.execute("SELECT id, record FROM results ORDER BY id"):
                yield key, value.encode() if isinstance(value, str) else value
    else:
        yield None, _read(path)


def _notices(record: dict, namespace: str):
    rpm = namespace.startswith("rhel:")
    schema = OS_SCHEMA + ("schema-1.1.2.json" if rpm else "schema-1.1.0.json")
    if set(record) != {"item", "schema", "identifier"} or record["schema"] != schema:
        raise ValueError
    vuln = record["item"]["Vulnerability"]
    if record["identifier"] != (vuln["NamespaceName"] + "/" + vuln["Name"]).lower():
        raise ValueError
    if vuln["NamespaceName"] != namespace or vuln["Metadata"].get("Withdrawn"):
        return
    name = vuln["Name"]
    cves = {c["Name"] for c in vuln["Metadata"].get("CVE") or []}
    if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,16}", name):
        cves.add(name)
    severity = vuln["Severity"].lower()
    known = severity in {"critical", "high", "medium", "moderate", "low", "negligible"}
    severity = {"moderate": "medium", "negligible": "low"}.get(severity, severity)
    by_package = {}
    for fix in vuln["FixedIn"]:
        if fix["NamespaceName"] != namespace or fix["VersionFormat"] != ("rpm" if rpm else "dpkg"):
            raise ValueError
        version = fix["Version"]
        if not isinstance(version, str):
            raise ValueError
        # Ubuntu and Debian emit 0 for an explicit clearance. Never infer it for RPM.
        status = "review"
        scoped = any(fix.get(k) for k in ("Advisories", "Module", "VulnerableRange"))
        if not scoped and version == "0" and not rpm:
            status = "not_affected"
        elif not scoped and known and version.lower() not in {"", "none", "unknown", "0", "0:0"}:
            status = "affected"
        per_arch = by_package.setdefault(fix["Name"], {})
        per_arch.setdefault(fix.get("Arch") or "all", set()).add(
            (status, version if status == "affected" else None)
        )
    for package, architectures in by_package.items():
        if "all" in architectures and len(architectures) > 1:
            architectures = {"all": {("review", None)}}
        for arch, options in architectures.items():
            # Never choose a highest build across competing maintenance streams.
            status, fix = next(iter(options)) if len(options) == 1 else ("review", None)
            yield {"advisory_id": name, "package": package, "arch": arch,
                   "cves": sorted(cves), "severity": severity if known else "medium",
                   "status": status, "fix": fix}


def prepare(base: dict, kev: bytes, sources: list[str]) -> dict:
    if "kev" in base:
        raise ValueError
    doc = {**base, "catalogs": [dict(c) for c in base["catalogs"]], "kev": known_exploited(kev)}
    catalogs = {c["distro"] + ":" + c["release"]: c for c in doc["catalogs"]}
    used = set()
    for source in sources:
        namespace, sep, filename = source.partition("=")
        if (not sep or not filename or namespace in used or namespace not in catalogs
                or not namespace.startswith(("debian:", "ubuntu:", "rhel:"))):
            raise ValueError
        used.add(namespace)
        catalog = catalogs[namespace]
        if "vendor_sha256" in catalog:
            raise ValueError
        digest = hashlib.sha256()
        notices = []
        for key, raw in _records(Path(filename)):
            record = decode(raw)
            if key is not None and key != record["identifier"]:
                raise ValueError
            digest.update(len(raw).to_bytes(8, "big"))
            digest.update(raw)
            notices.extend(_notices(record, namespace))
            if len(notices) > 140_000:
                raise ValueError
        if not notices:
            raise ValueError
        catalog["vendor_sha256"] = digest.hexdigest()
        catalog["notices"] = [*catalog["notices"], *notices]
    Manifest.model_validate(doc)
    return doc


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--kev", required=True, type=Path)
    parser.add_argument("--vunnel", action="append", default=[], metavar="DISTRO:RELEASE=PATH")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        doc = prepare(decode(_read(args.manifest)), _read(args.kev), args.vunnel)
        content = canonical_json(doc).encode() + b"\n"
        # Leave space for the outer envelope and the detached signature.
        if len(content) + 128 > MAX_BYTES:
            raise ValueError
        with args.output.open("xb") as stream:
            stream.write(content)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError, sqlite3.Error):
        parser.exit(2, "请核对公告来源、格式、大小和目标文件。 / Check source, format, size and destination.\n")


if __name__ == "__main__":
    main()

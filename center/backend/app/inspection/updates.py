"""Publisher data only. No commands, model prompts or customer inventory in update transport."""
from __future__ import annotations

from datetime import date, datetime, timezone
from functools import cmp_to_key
from http.client import HTTPException
import os
from pathlib import Path
import time
from typing import Annotated, Literal
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aiops_common.crypto import b64url_decode, b64url_encode, canonical_json, sha256_hex
from aiops_common.strict_json import object_from_bytes
from center.backend.app.inspection.versions import compare
from center.backend.app.models import SecurityAdvisory, SecurityUpdateSnapshot
from center.backend.app.services.audit import record_audit

MAX_BYTES = 32 * 1024 * 1024
VENDORS = {
    "ubuntu": "https://ubuntu.com/security/notices",
    "debian": "https://security-tracker.debian.org/tracker/",
    "rhel": "https://access.redhat.com/security/data",
    "rocky": "https://errata.rockylinux.org/",
    "almalinux": "https://errata.almalinux.org/",
}
# Release owners can change severity for these pre-registered local detections.
# Neither collection commands nor rule predicates are supplied by the archive.
TUNABLE = {"log_oom", "log_io", "log_kernel", "log_crash", "log_service", "log_readonly", "service_down",
           "cpu_high", "memory_high", "swap_high", "inode_high", "iowait_high", "disk_high", "log_clock"}
Severity = Literal["low", "medium", "high", "critical"]
Package = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9+_.-]{0,191}$")]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Cve = Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,16}$")]


class UpdateRejected(Exception):
    def __init__(self, reason: str = "invalid_snapshot", status: int = 422):
        self.reason = reason
        self.status = status
        super().__init__(reason)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Notice(Strict):
    advisory_id: str = Field(pattern=r"^[A-Z0-9][A-Z0-9_.:-]{2,79}$")
    cves: list[Cve] = Field(max_length=512)
    severity: Severity
    package: Package
    arch: str = Field(default="all", pattern=r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}$")
    status: Literal["affected", "not_affected", "review"]
    fix: str | None = Field(default=None, max_length=160)

    @model_validator(mode="after")
    def valid(self):
        if (len(self.cves) != len(set(self.cves))
                or self.fix is not None and self.status != "affected"):
            raise ValueError
        return self


class KnownExploited(Strict):
    catalog_version: str = Field(pattern=r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}[a-z0-9.-]{0,16}$")
    released_at: int = Field(gt=0)
    sha256: Digest
    cves: list[Cve] = Field(min_length=1, max_length=100_000)

    @model_validator(mode="after")
    def consistent(self):
        date.fromisoformat(self.catalog_version[:10].replace(".", "-"))
        if len(self.cves) != len(set(self.cves)):
            raise ValueError
        return self


class SupportWindow(Strict):
    """The distributor's support for a package interval [start, before)."""
    package: Package
    start: str = Field(min_length=1, max_length=160)
    before: str = Field(min_length=1, max_length=160)
    support_end: str


class Catalog(Strict):
    distro: Literal["debian", "ubuntu", "rhel", "rocky", "almalinux"]
    release: str = Field(pattern=r"^[0-9]+(\.[0-9]+)*$", max_length=32)
    support_end: str | None = None
    vendor_sha256: Digest | None = None
    lifecycle: list[SupportWindow] = Field(default_factory=list, max_length=10_000)
    notices: list[Notice] = Field(max_length=140_000)

    @model_validator(mode="after")
    def consistent(self):
        if self.support_end is not None and date.fromisoformat(self.support_end).isoformat() != self.support_end:
            raise ValueError
        manager = "deb" if self.distro in {"debian", "ubuntu"} else "rpm"
        windows = {}
        for window in self.lifecycle:
            if (date.fromisoformat(window.support_end).isoformat() != window.support_end
                    or compare(manager, window.start, window.before) >= 0):
                raise ValueError
            windows.setdefault(window.package, []).append(window)
        for intervals in windows.values():
            intervals.sort(key=cmp_to_key(lambda a, b: compare(manager, a.start, b.start)))
            if any(compare(manager, left.before, right.start) > 0
                   for left, right in zip(intervals, intervals[1:])):
                raise ValueError
        # Store validated intervals in package-manager order once, at import.
        # Signature verification and the digest use the original payload.
        self.lifecycle = [w for intervals in windows.values() for w in intervals]
        seen: dict[tuple[str, str], set[str]] = {}
        for notice in self.notices:
            arches = seen.setdefault((notice.advisory_id, notice.package), set())
            if notice.arch in arches or "all" in arches or (arches and notice.arch == "all"):
                raise ValueError
            arches.add(notice.arch)
            if notice.fix is not None:
                compare(manager, notice.fix, notice.fix)
        return self


class SeverityRule(Strict):
    rule_id: str
    severity: Severity


class Manifest(Strict):
    schema_id: Literal["wardfinch-security-v2"] = Field(alias="schema")
    kev: KnownExploited | None = None
    version: int = Field(gt=0, lt=2**31)
    issued_at: int = Field(gt=0)
    expires_at: int = Field(gt=0)
    rollback_of: int | None = Field(default=None, gt=0)
    catalogs: list[Catalog] = Field(min_length=1, max_length=128)
    rules: list[SeverityRule] = Field(default_factory=list, max_length=len(TUNABLE))

    @model_validator(mode="after")
    def valid(self):
        now = int(time.time())
        rules = {rule.rule_id for rule in self.rules}
        if self.kev and self.kev.released_at > self.issued_at:
            raise ValueError
        if (not self.issued_at <= now < self.expires_at <= self.issued_at + 90 * 86400
                or self.rollback_of is not None and self.rollback_of >= self.version
                or not rules <= TUNABLE or len(rules) != len(self.rules)
                or len({(c.distro, c.release) for c in self.catalogs}) != len(self.catalogs)):
            raise ValueError
        return self


def decode(raw: bytes) -> dict:
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError
    return object_from_bytes(raw)


def message(payload: dict) -> bytes:
    return ("wardfinch/security/v2\n" + canonical_json(payload)).encode()


def _pin_file():
    return Path(os.getenv("SMARTOPS_SECURITY_UPDATE_KEY_FILE", "/etc/wardfinch/trust/security-updates.pem"))


def verify(raw: bytes):
    try:
        document = decode(raw)
        if set(document) != {"payload", "signature"} or not isinstance(document["payload"], dict):
            raise ValueError
        payload, signature = document["payload"], document["signature"]
        if not isinstance(signature, str) or len(signature) != 86:
            raise ValueError
        key = serialization.load_pem_public_key(_pin_file().read_bytes())
        decoded = b64url_decode(signature)
        if not isinstance(key, Ed25519PublicKey) or b64url_encode(decoded) != signature:
            raise ValueError
        key.verify(decoded, message(payload))
        return Manifest.model_validate(payload), signature, sha256_hex(canonical_json(payload))
    except (FileNotFoundError, PermissionError):
        raise UpdateRejected("update_key_missing", 409) from None
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError, OSError, RecursionError, OverflowError):
        raise UpdateRejected() from None


def latest(db: Session):
    return db.scalar(select(SecurityUpdateSnapshot).order_by(SecurityUpdateSnapshot.version.desc()).limit(1))


def freshness(snapshot, now=None) -> str:
    if snapshot is None:
        return "missing"
    if not snapshot.issued_at <= (now or datetime.utcnow()) < snapshot.expires_at:
        return "expired"
    return "current"


def info(db: Session):
    snap = latest(db)
    data = {"status": freshness(snap), "online": bool(os.getenv("SMARTOPS_SECURITY_UPDATE_URL")),
            "key_installed": _pin_file().is_file(), "version": None, "catalogs": [], "kev": None}
    if snap:
        catalogs = [{**c, "lifecycle": len(c["lifecycle"])} for c in snap.manifest["catalogs"]]
        data.update(version=snap.version, source=snap.source, issued_at=snap.issued_at.isoformat() + "Z",
                    expires_at=snap.expires_at.isoformat() + "Z", installed_at=snap.installed_at.isoformat() + "Z",
                    catalogs=catalogs, kev=snap.manifest["kev"], rules=snap.manifest["rules"],
                    rollback_of=snap.manifest["rollback_of"])
    return data


def install(db: Session, raw: bytes, source: str) -> dict:
    payload, signature, digest = verify(raw)
    # Serialize competing importers, including the very first snapshot.
    if db.get_bind().dialect.name == "postgresql":
        from sqlalchemy import text
        db.execute(text("SELECT pg_advisory_xact_lock(483662331)"))
    previous = latest(db)
    if previous and previous.digest == digest:
        db.rollback()
        return info(db)
    if ((previous and (payload.version <= previous.version
                       or payload.issued_at < int(previous.issued_at.replace(tzinfo=timezone.utc).timestamp())))
            or payload.rollback_of is not None and (not previous or previous.version != payload.rollback_of)):
        raise UpdateRejected("update_conflict", 409)
    kev = set(payload.kev.cves) if payload.kev else set()
    meta = {"rollback_of": payload.rollback_of,
            "kev": (payload.kev.model_dump(exclude={"cves"}) | {"count": len(kev)}) if payload.kev else None,
            "rules": {rule.rule_id: rule.severity for rule in payload.rules},
            "catalogs": [{"distro": c.distro, "release": c.release, "support_end": c.support_end,
                          "vendor_sha256": c.vendor_sha256, "lifecycle": [w.model_dump() for w in c.lifecycle],
                          "notices": len(c.notices), "source": VENDORS[c.distro]} for c in payload.catalogs]}
    snapshot = SecurityUpdateSnapshot(
        version=payload.version, digest=digest, issued_at=datetime.utcfromtimestamp(payload.issued_at),
        expires_at=datetime.utcfromtimestamp(payload.expires_at), source=source, manifest=meta, signature=signature)
    try:
        db.add(snapshot)
        db.flush()
        for catalog in payload.catalogs:
            grouped = {}
            for notice in catalog.notices:
                item = notice.model_dump()
                item["kev_cves"] = [cve for cve in notice.cves if cve in kev]
                grouped.setdefault(notice.package, []).append(item)
            db.add_all(SecurityAdvisory(version=payload.version, distro=catalog.distro, release=catalog.release,
                                        package=name, notices=notices) for name, notices in grouped.items())
        record_audit(db, "inspection_update_installed", {"version": payload.version}, object_type="security_update",
                     object_id=str(payload.version), source="scheduler" if source == "scheduled" else "api")
        db.commit()
    except IntegrityError:
        db.rollback()
        raise UpdateRejected("update_conflict", 409) from None
    return info(db)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise UpdateRejected("update_fetch_failed", 502)


def download(url: str) -> bytes:
    try:
        with build_opener(_NoRedirect).open(Request(url, headers={"Accept": "application/json"}), timeout=15) as resp:
            return resp.read(MAX_BYTES + 1)
    except (HTTPException, OSError, URLError, ValueError):
        raise UpdateRejected("update_fetch_failed", 502) from None


def sync(db: Session, source="online"):
    url = os.getenv("SMARTOPS_SECURITY_UPDATE_URL", "")
    try:
        location = urlsplit(url)
        if (location.scheme != "https" or not location.hostname or location.username is not None
                or location.password is not None or location.query or location.fragment or "\\" in url
                or any(ord(c) <= 32 for c in url) or location.port == 0):
            raise ValueError
    except ValueError:
        raise UpdateRejected("update_url_missing", 409) from None
    # The endpoint is chosen by the deployment owner. Never add customer
    # credentials, local package names or installation identifiers.
    db.rollback()
    return install(db, download(url), source)

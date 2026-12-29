from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from aiops_common.crypto import b64url_decode, b64url_encode, canonical_json


LICENSE_HEADER = b64url_encode(canonical_json({"alg": "EdDSA", "typ": "AIopsLicense", "v": 2}).encode())


class LicenseTokenError(ValueError):
    pass


@dataclass(frozen=True)
class LicenseClaims:
    license_id: str
    customer_id: str
    partner_id: str
    installation_id: str
    max_assets: int
    enabled_features: list[str]
    allowed_modes: list[str]
    issued_at: datetime
    expires_at: datetime
    grace_period_days: int

    def to_payload(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["issued_at"] = self.issued_at.astimezone(timezone.utc).isoformat()
        payload["expires_at"] = self.expires_at.astimezone(timezone.utc).isoformat()
        return payload

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "LicenseClaims":
        return cls(
            license_id=payload["license_id"],
            customer_id=payload["customer_id"],
            partner_id=payload["partner_id"],
            installation_id=payload["installation_id"],
            max_assets=int(payload["max_assets"]),
            enabled_features=list(payload["enabled_features"]),
            allowed_modes=list(payload["allowed_modes"]),
            issued_at=_parse_datetime(payload["issued_at"]),
            expires_at=_parse_datetime(payload["expires_at"]),
            grace_period_days=int(payload["grace_period_days"]),
        )


@dataclass(frozen=True)
class LicenseState:
    status: str
    reason: str
    allowed_capabilities: frozenset[str]

    def can(self, capability: str) -> bool:
        return capability in self.allowed_capabilities


class LicensePolicy:
    def __init__(self, now: datetime | None = None, heartbeat_timeout: timedelta = timedelta(hours=24)) -> None:
        self.now = now or datetime.now(timezone.utc)
        self.heartbeat_timeout = heartbeat_timeout

    def evaluate(self, claims: LicenseClaims, last_heartbeat_at: datetime | None) -> LicenseState:
        if self.now > claims.expires_at:
            return LicenseState("read_only", "license_expired", frozenset({"read"}))

        if last_heartbeat_at is None:
            return LicenseState("grace", "heartbeat_missing", frozenset({"read", "collection", "weekly_report"}))

        heartbeat_age = self.now - last_heartbeat_at
        if heartbeat_age <= self.heartbeat_timeout:
            return LicenseState("active", "heartbeat_ok", frozenset({"read", *claims.enabled_features, "asset_write"}))

        grace_limit = self.heartbeat_timeout + timedelta(days=claims.grace_period_days)
        if heartbeat_age <= grace_limit:
            return LicenseState("grace", "heartbeat_late", frozenset({"read", "collection", "weekly_report"}))

        return LicenseState("read_only", "grace_period_exceeded", frozenset({"read"}))


def trusted_license_keys() -> list[Ed25519PublicKey]:
    """Read the locally pinned key set on each authorization so removal takes effect immediately."""
    try:
        path = Path(os.environ["SMARTOPS_LICENSE_PUBLIC_KEY_FILE"])
        with path.open("rb") as handle:
            data = handle.read(8193).strip()
        if not data or len(data) > 8192:
            raise ValueError
        keys = []
        while data:
            pem, end, data = data.partition(b"-----END PUBLIC KEY-----")
            if not end or not pem.startswith(b"-----BEGIN PUBLIC KEY-----") or len(keys) >= 8:
                raise ValueError
            key = serialization.load_pem_public_key(pem + end)
            if not isinstance(key, Ed25519PublicKey):
                raise ValueError
            keys.append(key)
            data = data.strip()
        return keys
    except (KeyError, OSError, ValueError, TypeError, UnsupportedAlgorithm):
        raise LicenseTokenError("license verification keys unavailable") from None


def verify_license_token(token: str, *, now: datetime | None = None) -> LicenseClaims:
    if not isinstance(token, str) or len(token) > 32768:
        raise LicenseTokenError("invalid license token format")
    try:
        header, payload, encoded = token.split(".")
        message = f"{header}.{payload}".encode("ascii")
        signature = b64url_decode(encoded)
        if header != LICENSE_HEADER or b64url_encode(signature) != encoded:
            raise ValueError
    except (ValueError, UnicodeError):
        raise LicenseTokenError("invalid license token format") from None
    for key in trusted_license_keys():
        try:
            key.verify(signature, message)
            break
        except InvalidSignature:
            continue
    else:
        raise LicenseTokenError("invalid license token signature")
    try:
        claims = LicenseClaims.from_payload(json.loads(b64url_decode(payload)))
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        raise LicenseTokenError("invalid license token payload") from None
    current = now or datetime.now(timezone.utc)
    if current > claims.expires_at or current + timedelta(minutes=5) < claims.issued_at:
        raise LicenseTokenError("license token expired or not yet valid")
    return claims


def _parse_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


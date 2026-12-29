from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from aiops_common.crypto import canonical_json, sha256_hex
from aiops_common.license import LicenseClaims, LicensePolicy, LicenseState
from center.backend.app.services.licenses import LicenseStatusRepository


@dataclass(frozen=True)
class InstallationLicense:
    """One request-local decision. Never hold a signed token or a database row."""

    state: LicenseState
    claims: LicenseClaims | None = None
    heartbeat_at: datetime | None = None


class GuardClient:
    def __init__(self, endpoint: str = "unix:///var/run/smartops-guard.sock") -> None:
        self.endpoint = endpoint

    def check_feature(self, license_status: str, feature_name: str) -> bool:
        if license_status == "active":
            return feature_name in {"read", "collection", "weekly_report", "asset_write", "ai_analysis", "playbook_execution"}
        if license_status == "grace":
            return feature_name in {"read", "collection", "weekly_report"}
        return feature_name == "read"

    def check_persisted_feature(self, session: Session, feature_name: str) -> bool:
        return self.authorized_claims(session, feature_name) is not None

    def authorized_claims(
        self, session: Session, feature_name: str, *additional: str,
    ) -> LicenseClaims | None:
        current = self.current(session)
        if all(
            current.state.can(name) and self.check_feature(current.state.status, name)
            for name in (feature_name, *additional)
        ):
            return current.claims
        return None

    def authorization_scope(self, session: Session, capability: str) -> str | None:
        """Bind a cached decision to a licensed installation without persisting credentials."""
        claims = self.authorized_claims(session, capability)
        if claims is None:
            return None
        return sha256_hex(canonical_json([
            claims.customer_id, claims.partner_id, claims.installation_id, claims.license_id,
        ]))

    @staticmethod
    def current(session: Session) -> InstallationLicense:
        record = LicenseStatusRepository(session).latest()
        read = frozenset({"read"})
        if record is None:
            return InstallationLicense(LicenseState("unlicensed", "license_missing", read))
        invalid = InstallationLicense(LicenseState("read_only", "license_invalid", read))
        try:
            claims, _ = LicenseStatusRepository.verify_installation(record)
            now = datetime.now(timezone.utc)
            heartbeat_at = _as_utc(record.last_heartbeat_at)
            if heartbeat_at and heartbeat_at > now + timedelta(minutes=5):
                return invalid
            policy = LicensePolicy(now=now, heartbeat_timeout=timedelta(hours=24))
            evaluated = policy.evaluate(claims, heartbeat_at)
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
            return invalid
        # An explicit Cloud restriction is an upper bound, even with a fresh local heartbeat.
        if record.status not in {"active", "grace"}:
            evaluated = LicenseState("read_only", "license_inactive", read)
        elif record.status == "grace" and evaluated.status == "active":
            evaluated = LicenseState("grace", "license_grace", frozenset({"read", "collection", "weekly_report"}))
        return InstallationLicense(evaluated, claims, heartbeat_at)


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)

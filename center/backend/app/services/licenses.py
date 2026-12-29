from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Protocol
from urllib import request
from urllib.error import HTTPError

from sqlalchemy.orm import Session
from sqlalchemy import select, update

from aiops_common.diagnosis_instructions import DIAGNOSIS_VERSIONS
from aiops_common.license import LicenseClaims, LicenseTokenError, verify_license_token

from center.backend.app.models import LicenseStatus
from center.backend.app.schemas import LicenseKeyActivateRequest
from center.backend.app.services.audit import record_audit
from center.backend.app.services.credentials import decrypt_secret_ref, encrypt_secret_ref


class CloudLicenseActivationError(Exception):
    def __init__(self, detail: str, status_code: int = 502) -> None:
        super().__init__(detail)
        self.status_code = status_code


class CloudLicenseActivator(Protocol):
    def activate(self, payload: LicenseKeyActivateRequest) -> str:
        ...


class HTTPCloudLicenseActivator:
    def __init__(self, cloud_url: str, timeout_seconds: int = 15) -> None:
        self.cloud_url = cloud_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    def activate(self, payload: LicenseKeyActivateRequest) -> str:
        url = f"{self.cloud_url}/api/cloud/installations/activate"
        body = json.dumps(payload.model_dump()).encode("utf-8")
        http_request = request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with request.urlopen(http_request, timeout=self.timeout_seconds) as response:
                response_payload = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            raise CloudLicenseActivationError("云端未接受本次激活，请核对许可与激活码。", status_code=exc.code) from None
        except (OSError, ValueError):
            raise CloudLicenseActivationError("云端激活服务不可用，请检查连接和服务状态。") from None

        if not isinstance(response_payload, dict):
            raise CloudLicenseActivationError("云端激活响应格式无效。")
        token = response_payload.get("signed_license_token")
        if not isinstance(token, str) or not token:
            raise CloudLicenseActivationError("云端激活响应缺少已签名的许可。")
        return token


def store_signed_license(session: Session, token: str) -> LicenseClaims:
    claims = verify_license_token(token)
    LicenseStatusRepository(session).upsert(
        claims, "active", datetime.now(timezone.utc), signed_license_token=token,
    )
    return claims


class LicenseStatusRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def upsert(
        self,
        claims: LicenseClaims,
        status: str,
        last_heartbeat_at: datetime | None,
        signed_license_token: str | None = None,
        *,
        supports_diagnosis_locale: bool = False,
    ) -> LicenseStatus:
        record = self.session.get(LicenseStatus, claims.installation_id)
        if record is None:
            record = LicenseStatus(
                installation_id=claims.installation_id,
                license_id=claims.license_id,
                status=status,
                last_heartbeat_at=last_heartbeat_at,
                token_payload=claims.to_payload(),
                encrypted_license_token=encrypt_secret_ref(signed_license_token) if signed_license_token else None,
            )
            self.session.add(record)
        else:
            record.license_id = claims.license_id
            record.status = status
            record.last_heartbeat_at = last_heartbeat_at
            record.token_payload = claims.to_payload()
            if signed_license_token:
                record.encrypted_license_token = encrypt_secret_ref(signed_license_token)
        record.supports_diagnosis_locale = supports_diagnosis_locale and status == "active"
        record_audit(
            self.session,
            "license_status_updated",
            {"license_id": claims.license_id, "installation_id": claims.installation_id, "status": status},
            object_type="license",
            object_id=claims.license_id,
        )
        self.session.commit()
        self.session.refresh(record)
        return record

    def apply_heartbeat(
        self, claims: LicenseClaims, *, previous_status: str, previous_time: datetime | None,
        status: str, heartbeat_at: datetime | None, supports_diagnosis_locale: bool,
    ) -> bool:
        """Update only the installation that initiated this call. Leave its signed claims untouched."""
        latest_id = (
            select(LicenseStatus.installation_id)
            .order_by(LicenseStatus.last_heartbeat_at.desc().nullslast(), LicenseStatus.installation_id)
            .limit(1).correlate(None).scalar_subquery()
        )
        saved = self.session.scalar(
            update(LicenseStatus)
            .where(
                LicenseStatus.installation_id == latest_id,
                LicenseStatus.installation_id == claims.installation_id,
                LicenseStatus.license_id == claims.license_id,
                LicenseStatus.status == previous_status,
                LicenseStatus.last_heartbeat_at == previous_time,
            )
            .values(status=status, last_heartbeat_at=heartbeat_at,
                    supports_diagnosis_locale=supports_diagnosis_locale and status == "active")
            .execution_options(synchronize_session=False)
            .returning(LicenseStatus.installation_id)
        )
        if saved is None:
            self.session.rollback()
            return False
        record_audit(
            self.session, "license_status_updated",
            {"license_id": claims.license_id, "installation_id": claims.installation_id, "status": status},
            object_type="license", object_id=claims.license_id,
        )
        self.session.commit()
        return True

    def diagnosis_locale(self) -> str | None:
        """One installation language for new diagnoses, independent of the viewer."""
        locale = os.getenv("SMARTOPS_DIAGNOSIS_LOCALE", "")
        if locale not in DIAGNOSIS_VERSIONS:
            return None
        record = self.latest()
        if record is None or record.status != "active" or not record.supports_diagnosis_locale:
            return None
        return locale

    @staticmethod
    def verify_installation(record: LicenseStatus) -> tuple[LicenseClaims, str]:
        """Verify the encrypted grant and its denormalized fields before any use."""
        if not record.encrypted_license_token:
            raise LicenseTokenError("installation token missing")
        token = decrypt_secret_ref(record.encrypted_license_token)
        claims = verify_license_token(token)
        if (
            claims.to_payload() != record.token_payload
            or claims.installation_id != record.installation_id
            or claims.license_id != record.license_id
        ):
            raise LicenseTokenError("installation claims mismatch")
        return claims, token

    def get_signed_license_token(self, installation_id: str) -> str | None:
        record = self.session.get(LicenseStatus, installation_id)
        if record is None or not record.encrypted_license_token:
            return None
        try:
            return self.verify_installation(record)[1]
        except (ValueError, TypeError, AttributeError):
            return None

    def latest(self) -> LicenseStatus | None:
        # A scheduler heartbeat can revoke a record already in a long-lived worker session.
        return self.session.scalar(
            select(LicenseStatus)
            .order_by(LicenseStatus.last_heartbeat_at.desc().nullslast(), LicenseStatus.installation_id)
            .limit(1)
            .execution_options(populate_existing=True)
        )

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Protocol
from urllib import request
from urllib.error import HTTPError, URLError

from sqlalchemy.orm import Session

from aiops_common.diagnosis_instructions import DIAGNOSIS_LOCALE_CAPABILITY
from aiops_common.license import LicenseClaims
from center.backend.app.services.assets import AssetRepository
from center.backend.app.services.licenses import LicenseStatusRepository


CloudHeartbeatTransport = Callable[[str, dict[str, str], dict[str, Any], int], dict[str, Any]]


class CloudHeartbeatError(RuntimeError):
    status_code = 502


class HeartbeatDenied(CloudHeartbeatError):
    status_code = 403


class HeartbeatConflict(CloudHeartbeatError):
    status_code = 409


class HeartbeatNotActivated(CloudHeartbeatError):
    status_code = 400


@dataclass(frozen=True)
class CloudHeartbeatResult:
    status: str
    last_heartbeat_at: str
    supports_diagnosis_locale: bool = False


class CloudHeartbeatClient(Protocol):
    def send(
        self,
        installation_id: str,
        signed_token: str,
        asset_count: int,
        center_version: str,
        enabled_features: list[str],
    ) -> CloudHeartbeatResult:
        ...


class HTTPCloudHeartbeatClient:
    def __init__(
        self,
        cloud_url: str,
        timeout_seconds: int = 15,
        transport: CloudHeartbeatTransport | None = None,
    ) -> None:
        self.cloud_url = cloud_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.transport = transport or _urllib_transport

    def send(
        self,
        installation_id: str,
        signed_token: str,
        asset_count: int,
        center_version: str,
        enabled_features: list[str],
    ) -> CloudHeartbeatResult:
        payload = {
            "asset_count": asset_count,
            "center_version": center_version,
            "enabled_features": enabled_features,
        }
        try:
            response = self.transport(
                f"{self.cloud_url}/api/cloud/installations/{installation_id}/heartbeat",
                {"Authorization": f"Bearer {signed_token}", "Content-Type": "application/json"},
                payload,
                self.timeout_seconds,
            )
        except HTTPError as exc:
            if exc.code in {401, 403}:
                raise HeartbeatDenied("云端已拒绝当前安装授权，已切换为只读。") from None
            raise CloudHeartbeatError(f"云端心跳返回 HTTP {exc.code}") from None
        except (URLError, OSError, TimeoutError):
            raise CloudHeartbeatError("云端心跳连接失败") from None
        except (UnicodeError, json.JSONDecodeError):
            raise CloudHeartbeatError("云端心跳响应格式无效") from None
        if not isinstance(response, dict) or response.get("installation_id", installation_id) != installation_id:
            raise CloudHeartbeatError("云端心跳响应与当前安装不匹配")
        status = response.get("heartbeat_status")
        heartbeat_at = response.get("last_heartbeat_at")
        if not isinstance(status, str) or not isinstance(heartbeat_at, str):
            raise CloudHeartbeatError("云端心跳响应格式无效")
        capabilities = response.get("ai_capabilities")
        return CloudHeartbeatResult(
            status=status,
            last_heartbeat_at=heartbeat_at,
            supports_diagnosis_locale=isinstance(capabilities, list) and DIAGNOSIS_LOCALE_CAPABILITY in capabilities,
        )


def _urllib_transport(url: str, headers: dict[str, str], payload: dict[str, Any], timeout: int) -> dict[str, Any]:
    http_request = request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with request.urlopen(http_request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def refresh_heartbeat(session: Session, client: CloudHeartbeatClient, center_version: str) -> CloudHeartbeatResult:
    """Shared by the scheduler and the console. A rejected token is not an outage."""
    repository = LicenseStatusRepository(session)
    record = repository.latest()
    if record is None:
        raise HeartbeatNotActivated("本地中心尚未激活许可证")
    try:
        claims = LicenseClaims.from_payload(record.token_payload)
    except (KeyError, TypeError, ValueError, AttributeError):
        raise HeartbeatConflict("本地授权记录无效") from None
    if claims.installation_id != record.installation_id or claims.license_id != record.license_id:
        raise HeartbeatConflict("本地授权记录不匹配")
    signed_token = repository.get_signed_license_token(claims.installation_id)
    if not signed_token:
        raise HeartbeatConflict("本地安装令牌缺失，请重新激活许可证")
    previous_status, previous_time = record.status, record.last_heartbeat_at
    asset_count = AssetRepository(session).count()
    session.commit()

    def save(status: str, at: datetime | None, localized: bool = False) -> None:
        current = repository.latest()
        if (current is None or current.token_payload != claims.to_payload()
                or not repository.apply_heartbeat(
                    claims, previous_status=previous_status, previous_time=previous_time,
                    status=status, heartbeat_at=at, supports_diagnosis_locale=localized,
                )):
            raise HeartbeatConflict("授权记录已变化，请刷新后重试")

    try:
        result = client.send(
            installation_id=claims.installation_id, signed_token=signed_token,
            asset_count=asset_count, center_version=center_version, enabled_features=list(claims.enabled_features),
        )
    except HeartbeatDenied:
        save("read_only", previous_time)
        raise
    try:
        heartbeat_at = datetime.fromisoformat(result.last_heartbeat_at.replace("Z", "+00:00"))
    except (TypeError, ValueError, AttributeError):
        raise CloudHeartbeatError("云端心跳时间无效") from None
    if heartbeat_at.tzinfo is None:
        heartbeat_at = heartbeat_at.replace(tzinfo=timezone.utc)
    status = result.status if result.status in {"active", "grace"} else "read_only"
    save(status, heartbeat_at.astimezone(timezone.utc), result.supports_diagnosis_locale)
    return result

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from datetime import datetime

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aiops_common.auth import hash_password, hash_session_token, new_session_token, session_expiry, verify_password
from aiops_common.mfa import LoginRequest, MfaPolicy, verify_factor
from cloud.backend.app.db.session import get_session
from cloud.backend.app.models import CloudAdminUser, CloudAuditLog, CloudAuthSession


CLOUD_SESSION_COOKIE = "smartops_cloud_session"


def _audit_mfa(session: Session, user_id: int, event: str) -> None:
    session.add(CloudAuditLog(event_type=event, payload={"user_id": user_id}))


def _configured_login(username: str, password: str) -> bool:
    expected = os.getenv("SMARTOPS_CLOUD_ADMIN_PASSWORD", "")
    return bool(expected) and username == os.getenv("SMARTOPS_CLOUD_ADMIN_USERNAME", "cloud-admin") and secrets.compare_digest(
        password.encode(), expected.encode()
    )


MFA = MfaPolicy("cloud", CloudAdminUser, CloudAuthSession, _audit_mfa, _configured_login)


@dataclass(frozen=True)
class AuthenticatedCloudUser:
    id: int
    username: str

    def response(self) -> dict[str, str]:
        return {"username": self.username, "role": "cloud_admin", "role_label": "内部管理员"}


def authenticate(payload: LoginRequest, session: Session) -> tuple[AuthenticatedCloudUser, str]:
    configured_username = payload.username
    configured_password = payload.password.get_secret_value()
    if not _configured_login(configured_username, configured_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户名或密码错误")

    user = session.scalar(select(CloudAdminUser).where(CloudAdminUser.username == configured_username).with_for_update())
    if user is None:
        user = CloudAdminUser(username=configured_username, password_hash=hash_password(configured_password))
        session.add(user)
        session.flush()
    else:
        verify_factor(session, MFA, user, payload.otp.get_secret_value() if payload.otp else None)
        if not verify_password(user.password_hash, configured_password):
            user.password_hash = hash_password(configured_password)
            session.execute(delete(CloudAuthSession).where(CloudAuthSession.user_id == user.id))
        user.is_active = True

    session.execute(delete(CloudAuthSession).where(CloudAuthSession.expires_at <= datetime.utcnow()))
    token = new_session_token()
    session.add(
        CloudAuthSession(
            token_hash=hash_session_token(token),
            mfa_revision=user.mfa_revision,
            user_id=user.id,
            expires_at=session_expiry(_session_ttl_hours()),
        )
    )
    session.commit()
    return AuthenticatedCloudUser(user.id, user.username), token


def logout(request: Request, session: Session) -> None:
    token = request.cookies.get(CLOUD_SESSION_COOKIE)
    if token:
        session.execute(delete(CloudAuthSession).where(CloudAuthSession.token_hash == hash_session_token(token)))
        session.commit()


def require_cloud_access(request: Request, session: Session = Depends(get_session)) -> AuthenticatedCloudUser | None:
    if os.getenv("SMARTOPS_AUTH_DISABLED", "0") == "1" or _is_machine_path(request.url.path):
        return None
    current = _current_user(request, session)
    if current is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="请先登录 玄雀 WardFinch 云授权后台")
    request.state.current_user = current
    return current


def current_user(request: Request, session: Session) -> AuthenticatedCloudUser:
    current = _current_user(request, session)
    if current is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="请先登录 玄雀 WardFinch 云授权后台")
    return current


def _current_user(request: Request, session: Session) -> AuthenticatedCloudUser | None:
    token = request.cookies.get(CLOUD_SESSION_COOKIE)
    if not token:
        return None
    row = session.execute(
        select(CloudAuthSession, CloudAdminUser)
        .join(CloudAdminUser, CloudAdminUser.id == CloudAuthSession.user_id)
        .where(CloudAuthSession.token_hash == hash_session_token(token), CloudAdminUser.is_active.is_(True))
    ).one_or_none()
    if row is None:
        return None
    auth_session, user = row
    if auth_session.expires_at <= datetime.utcnow() or auth_session.mfa_revision != user.mfa_revision:
        session.delete(auth_session)
        session.commit()
        return None
    return AuthenticatedCloudUser(user.id, user.username)


def cookie_settings() -> dict[str, object]:
    return {
        "httponly": True,
        "secure": os.getenv("SMARTOPS_SECURE_COOKIES", "0") == "1",
        "samesite": "strict",
        "max_age": _session_ttl_hours() * 3600,
        "path": "/",
    }


def _session_ttl_hours() -> int:
    try:
        return max(1, int(os.getenv("SMARTOPS_SESSION_TTL_HOURS", "8")))
    except ValueError:
        return 8


def _is_machine_path(path: str) -> bool:
    return (
        path in {"/health", "/api/auth/login", "/api/cloud/installations/activate", "/api/cloud/ai/analyze", "/v1/responses"}
        or (path.startswith("/api/cloud/installations/") and path.endswith("/heartbeat"))
    )

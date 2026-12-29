"""Per-account authenticator checks shared by the two independent consoles."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable
from dataclasses import dataclass
import os
import time
from typing import Literal

from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor import InvalidToken
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from fastapi import HTTPException
from pydantic import BaseModel, SecretStr
from sqlalchemy import BigInteger, Integer, String, delete, select, update
from sqlalchemy.orm import Mapped, Session, mapped_column

from aiops_common.auth import verify_password
from aiops_common.secret_envelope import SecretEnvelopeError, open_secret, seal_secret

Service = Literal["center", "cloud"]
INTERVAL = 30
ATTEMPTS = 5
COOLDOWN = 300


class LoginRequest(BaseModel):
    username: str
    password: SecretStr
    otp: SecretStr | None = None


class MfaAccount:
    encrypted_totp: Mapped[str | None] = mapped_column(String(512))
    totp_step: Mapped[int | None] = mapped_column(Integer)
    totp_failures: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    totp_retry_at: Mapped[int | None] = mapped_column(BigInteger)
    mfa_revision: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)


@dataclass(frozen=True)
class MfaPolicy:
    service: Service
    users: type[MfaAccount]
    sessions: type
    audit: Callable[[Session, int, str], None]
    accepts_login: Callable[[str, str], bool] | None = None


def _now() -> int:
    return int(time.time())


def _key(service: Service) -> str:
    key = os.getenv(f"SMARTOPS_{service.upper()}_ENCRYPTION_KEY")
    if not key:
        # Never let the Cloud envelope helper fall back to a Center key.
        raise SecretEnvelopeError("Missing service encryption key")
    return key


def _seed(service: Service, user: MfaAccount) -> bytes:
    try:
        if not user.encrypted_totp or not user.encrypted_totp.startswith("enc:v2:"):
            raise ValueError
        packet = open_secret(user.encrypted_totp, _key(service))
        prefix = f"totp:{service}:{user.id}:"
        if not packet.startswith(prefix):
            raise ValueError
        secret = base64.b32decode(packet[len(prefix) :])
        if len(secret) != 20:
            raise ValueError
        return secret
    except (ValueError, binascii.Error):
        raise HTTPException(503, "mfa_unavailable") from None


def factor_ready(service: Service, user: MfaAccount) -> bool:
    """Check enrollment without consuming a code or returning authenticator material."""
    if user.mfa_revision < 1:
        return False
    try:
        _seed(service, user)
    except HTTPException:
        return False
    return True


def _step(seed: bytes, code: str, now: int) -> int | None:
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    # Use the authenticator app's standard six-digit, 30-second profile.
    totp = TOTP(seed, 6, SHA1(), INTERVAL)
    for step in (now // INTERVAL, now // INTERVAL - 1, now // INTERVAL + 1):
        try:
            totp.verify(code.encode("ascii"), step * INTERVAL)
            return step
        except InvalidToken:
            continue
    return None


def _throttled(seconds: int) -> HTTPException:
    return HTTPException(429, "mfa_throttled", headers={"Retry-After": str(seconds)})


def verify_factor(session: Session, policy: MfaPolicy, user: MfaAccount, code: str | None) -> None:
    """Call after password verification while holding the account row lock.

    Success is committed atomically with the new session or local factor change.
    Failed checks persist a bounded counter and a reason, never the submitted code.
    """
    if user.encrypted_totp is None:
        return
    now = _now()
    if user.totp_retry_at and user.totp_retry_at > now:
        raise _throttled(user.totp_retry_at - now)
    if not code:
        raise HTTPException(428, "mfa_required")
    step = _step(_seed(policy.service, user), code, now)
    valid = step is not None and (user.totp_step is None or step > user.totp_step)
    failures = 0 if valid else (0 if user.totp_retry_at else user.totp_failures) + 1
    locked = failures >= ATTEMPTS
    account = type(user)
    # Include the previous step and counter so a stale concurrent submission
    # cannot consume the same step twice, even on engines without row locks.
    result = session.execute(
        update(account)
        .where(
            account.id == user.id,
            account.mfa_revision == user.mfa_revision,
            account.totp_step == user.totp_step,
            account.totp_failures == user.totp_failures,
            account.totp_retry_at == user.totp_retry_at,
        )
        .values(
            totp_step=step if valid else user.totp_step,
            totp_failures=failures,
            totp_retry_at=now + COOLDOWN if locked else None,
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        session.rollback()
        raise HTTPException(403, "mfa_invalid")
    if valid:
        policy.audit(session, user.id, "mfa_verified")
        return
    policy.audit(session, user.id, "mfa_throttled" if locked else "mfa_rejected")
    session.commit()
    if locked:
        raise _throttled(COOLDOWN)
    raise HTTPException(403, "mfa_invalid")


def configure(
    session: Session,
    policy: MfaPolicy,
    *,
    username: str,
    password: str,
    seed: bytes | None,
    confirmation: str = "",
    current: str | None = None,
) -> None:
    """Local console only. No HTTP endpoint accepts or returns enrollment data."""
    User, AuthSession = policy.users, policy.sessions
    service = policy.service
    user = session.scalar(
        select(User).where(User.username == username).with_for_update().execution_options(populate_existing=True)
    )
    if not user or not user.is_active or not verify_password(user.password_hash, password):
        raise HTTPException(401, "sign_in_denied")
    if policy.accepts_login is not None and not policy.accepts_login(username, password):
        raise HTTPException(401, "sign_in_denied")
    enrolled = user.encrypted_totp is not None
    if not enrolled and (seed is None or current is not None):
        raise HTTPException(409, "mfa_not_enabled")
    if seed is not None:
        if len(seed) != 20 or (step := _step(seed, confirmation, _now())) is None:
            raise HTTPException(400, "mfa_confirmation_invalid")
        try:
            encrypted = seal_secret(
                f"totp:{service}:{user.id}:" + base64.b32encode(seed).decode("ascii"), _key(service)
            )
        except SecretEnvelopeError:
            raise HTTPException(503, "mfa_unavailable") from None
    else:
        encrypted, step = None, None
    verify_factor(session, policy, user, current)
    changed = session.execute(
        update(User)
        .where(User.id == user.id, User.mfa_revision == user.mfa_revision)
        .values(
            encrypted_totp=encrypted,
            totp_step=step,
            totp_failures=0,
            totp_retry_at=None,
            mfa_revision=User.mfa_revision + 1,
        )
        .execution_options(synchronize_session=False)
    )
    if changed.rowcount != 1:
        session.rollback()
        raise HTTPException(409, "mfa_changed")
    session.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
    event = "mfa_disabled" if seed is None else ("mfa_rotated" if enrolled else "mfa_enabled")
    policy.audit(session, user.id, event)
    session.commit()

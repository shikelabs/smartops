"""Checks shared by approval, queue consumers and remote dispatch."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.agents.modes import configured_agent_runtime_mode
from center.backend.app.models import ApprovalRequest, Asset, AssetCredentialBinding, Credential, User


REVIEW_TTL = timedelta(minutes=30)


def require_remote_writes() -> None:
    if configured_agent_runtime_mode() != "active" or os.getenv("SMARTOPS_REMOTE_WRITES_ENABLED") != "1":
        raise ValueError("远程变更已禁用，请检查运行阶段和变更开关。")


def require_requester(session: Session, user_id: int | None) -> User:
    user = session.get(User, user_id, populate_existing=True) if user_id is not None else None
    if user is None or not user.is_active or user.role not in {"operations_user", "system_admin"}:
        raise PermissionError("需要有效的本地中心申请人。")
    return user


def require_administrator(session: Session, user_id: int | None) -> User:
    actor = require_requester(session, user_id)
    if actor.role != "system_admin":
        raise PermissionError("仅系统管理员可以处理此请求。")
    return actor


def require_independent_decision(
    session: Session, approval: ApprovalRequest, decider_id: int | None,
) -> None:
    actor = require_administrator(session, decider_id)
    if actor.id == approval.requested_by_user_id:
        raise PermissionError("申请人不能审批自己的请求。")
    require_requester(session, approval.requested_by_user_id)


def require_current_review(approval: ApprovalRequest) -> None:
    created = approval.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    if not timedelta(0) <= datetime.now(timezone.utc) - created < REVIEW_TTL:
        raise ValueError("审批已过期，请重新申请。")


def review_hash(approval: ApprovalRequest) -> str:
    """Optimistic concurrency check for the reviewed operation. This conveys no authority."""
    return sha256_hex(canonical_json({
        "approval_request_id": approval.approval_request_id,
        "incident_id": approval.incident_id,
        "requested_by_user_id": approval.requested_by_user_id,
        "playbook_id": approval.playbook_id,
        "capability_id": approval.capability_id,
        "risk_level": approval.risk_level,
        "params": approval.params,
        "plan_id": approval.plan_id,
        "plan_hash": approval.plan_hash,
        "policy_hash": approval.policy_hash,
        "snapshot": approval.action_snapshot,
    }))


def target_fingerprint(session: Session, targets: list[str]) -> str | None:
    """Bind routing and credential references, without reading any credential material."""
    if len(targets) != 1:
        return None
    asset = session.get(Asset, targets[0], populate_existing=True)
    if asset is None:
        return None
    bindings = session.execute(
        select(AssetCredentialBinding.binding_id, AssetCredentialBinding.credential_id,
               AssetCredentialBinding.protocol, AssetCredentialBinding.is_default, AssetCredentialBinding.updated_at)
        .where(AssetCredentialBinding.asset_id == asset.asset_id)
        .order_by(AssetCredentialBinding.binding_id)
    ).all()
    reference = next((b for b in bindings if b.protocol == "ssh" and b.is_default), None)
    credential_id = reference.credential_id if reference else asset.credential_id if not bindings else None
    revision = session.scalar(
        select(Credential.updated_at).where(Credential.credential_id == credential_id, Credential.is_active.is_(True))
    ) if credential_id else None
    return sha256_hex(canonical_json({
        "asset": [asset.asset_id, asset.hostname, asset.ip, asset.ssh_port, asset.asset_type, asset.os_type,
                  asset.platform_id, asset.created_at.isoformat()],
        "binding": [reference.binding_id, reference.updated_at.isoformat()] if reference else None,
        "reference": credential_id,
        "revision": revision.isoformat() if revision else None,
    }))


def require_dispatch_authority(session: Session, approval: ApprovalRequest) -> None:
    """Recheck live identities and policy at dispatch, including already queued work."""
    if approval.risk_level == "R0":
        if not approval.plan_id or approval.channel_id != "policy":
            raise ValueError("缺少只读策略授权。")
        return
    require_remote_writes()
    require_current_review(approval)
    if approval.status != "approved" or approval.decided_at is None or approval.risk_level not in {"R1", "R2"}:
        raise ValueError("缺少有效的人工审批。")
    try:
        require_independent_decision(session, approval, approval.decided_by_user_id)
    except PermissionError as exc:
        raise ValueError("审批身份已失效。") from exc
    if not (approval.action_snapshot or {}).get("target_fingerprint"):
        raise ValueError("审批缺少目标绑定，请重新申请。")

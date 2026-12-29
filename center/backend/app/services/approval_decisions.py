"""Authenticated decisions with one database commit, followed by recoverable delivery."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import update
from sqlalchemy.orm import Session

from center.backend.app.action.authority import (
    require_current_review, require_independent_decision, require_remote_writes, review_hash,
)
from center.backend.app.agents.approval import _extract_asset_ids
from center.backend.app.agents.execution_risk import decide_execution_plan
from center.backend.app.agents.modes import effective_session_runtime_mode
from center.backend.app.agents.repository import AgentRuntimeRepository, TERMINAL_SESSION_STATUSES
from center.backend.app.models import AgentSession, AgentTask, ApprovalRequest
from center.backend.app.services.audit import record_audit
from center.backend.app.services.incidents import ApprovalRepository


class StaleReview(ValueError):
    pass


def _queue_shortcut(session: Session, approval: ApprovalRequest) -> AgentTask:
    repository = AgentRuntimeRepository(session)
    targets = _extract_asset_ids(approval.params)
    if approval.risk_level != "R1" or not approval.playbook_id or len(targets) != 1:
        raise ValueError("快捷审批仅支持单个目标的 R1 操作。")
    if approval.agent_task_id:
        previous = session.get(AgentTask, approval.agent_task_id, populate_existing=True)
        runtime = session.get(AgentSession, previous.session_id, populate_existing=True) if previous else None
        if (runtime is None or previous.agent_type != "approval" or runtime.status in TERMINAL_SESSION_STATUSES
                or effective_session_runtime_mode(runtime.runtime_mode) != "active"):
            raise ValueError("原审批会话已失效。")
    else:
        runtime = repository.create_session(
            kind="operator_execution", goal="执行已审批的事件操作", trigger_source="console",
            asset_ids=targets, runtime_mode="active", commit=False,
        )
    return repository.enqueue_task(
        runtime.session_id, "execution_verification", "复核审批范围并执行已注册操作",
        {
            "workflow_kind": "legacy_approval",
            "approval_request_id": approval.approval_request_id,
            "action_run_id": f"act_{approval.approval_request_id}",
            "actor_user_id": approval.decided_by_user_id,
        },
        f"execution:{approval.approval_request_id}", max_attempts=1, commit=False,
    )


def decide_in_console(
    session: Session, approval_id: str, *, approve: bool, actor_id: int | None, reviewed: str,
) -> str | None:
    """Return the durable task ID for publication. Reject stale snapshots and conflicting decisions."""
    approval = session.get(ApprovalRequest, approval_id, populate_existing=True, with_for_update=True)
    if approval is None:
        raise LookupError("审批请求不存在。")
    require_independent_decision(session, approval, actor_id)
    if approval.status != "pending":
        raise ValueError("审批已处理，不能重复处理。")
    if reviewed.removeprefix('"').removesuffix('"') != review_hash(approval):
        raise StaleReview("请刷新后重新核对审批内容。")
    if approve:
        require_remote_writes()
        require_current_review(approval)
        ApprovalRepository(session).verify_pending(approval)
        if not approval.action_snapshot.get("target_fingerprint"):
            raise ValueError("审批缺少目标绑定，请重新申请。")
    decision = "approved" if approve else "rejected"
    applied = session.scalar(
        update(ApprovalRequest)
        .where(ApprovalRequest.approval_request_id == approval_id, ApprovalRequest.status == "pending",
               ApprovalRequest.updated_at == approval.updated_at)
        .values(status=decision, decided_at=datetime.now(timezone.utc), decided_by_user_id=actor_id)
        .returning(ApprovalRequest.approval_request_id)
        .execution_options(synchronize_session=False)
    )
    if not applied:
        raise ValueError("审批已处理或已变更。")
    session.refresh(approval)
    queued = None
    if approval.plan_id:
        queued = decide_execution_plan(session, approval)
    elif approve:
        queued = _queue_shortcut(session, approval)
    if approval.agent_task_id and not AgentRuntimeRepository(session).finalize_external_task(
        approval.agent_task_id, succeeded=approve,
        output_summary={"approval_request_id": approval_id, "status": decision},
        finalize_session=not approve, commit=False,
    ):
        raise ValueError("审批任务已失效。")
    record_audit(
        session, "approval_status_changed",
        {"approval_request_id": approval_id, "status": decision,
         "requested_by_user_id": approval.requested_by_user_id, "decided_by_user_id": actor_id,
         "review_hash": review_hash(approval)},
        source="console", object_type="approval_request", object_id=approval_id,
    )
    task_id = queued.task_id if queued else None
    session.commit()
    return task_id

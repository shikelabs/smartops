"""Agent action worker. Claim once, recheck permissions and leases before dispatch.

An unconfirmed remote write is quarantined with its asset. No write retries.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from center.backend.app.action.authority import require_dispatch_authority
from center.backend.app.action.playbook_executor import (
    CommandResult,
    execute_playbook,
    unavailable_playbook_executor,
)
from center.backend.app.action.execution_capabilities import execute_capability
from center.backend.app.agents.execution import _verify_approval_snapshot, finalize_execution_task, verify_grant_scope
from center.backend.app.agents.modes import action_agents_take_over, configured_agent_runtime_mode
from center.backend.app.agents.repository import TERMINAL_SESSION_STATUSES
from center.backend.app.db.session import SessionLocal
from center.backend.app.services.smtp_notifications import enqueue_policy_email
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import (
    ActionRun,
    AgentSession,
    AgentTask,
    ApprovalRequest as ApprovalRequestModel,
    AssetActionLease,
    ExecutionGrant,
    ExecutionPlanSnapshot,
    ExecutionTask,
)
from center.backend.app.services.audit import record_audit
from center.backend.app.ssh.executor import AsyncSSHRemoteRunner, DatabaseSSHCommandExecutor
from center.backend.app.worker import queue_handler

try:
    import dramatiq
    from dramatiq.brokers.redis import RedisBroker
except ModuleNotFoundError:  # pragma: no cover
    dramatiq = None
    RedisBroker = None


# 租约默认有效期（秒）
DEFAULT_LEASE_TTL_SECONDS = 300
# 执行超时默认值（秒）—— 单个命令级别
DEFAULT_COMMAND_TIMEOUT_SECONDS = 120


@dataclass(frozen=True)
class AcquiredAssetLeases:
    leases: list[AssetActionLease]
    lease_token: str


def run_action_task_worker(
    action_run_id: str,
    *,
    session_factory: Any = SessionLocal,
    guard_client: GuardClient | None = None,
    ssh_runner: Any = None,
) -> dict[str, Any]:
    """actions worker 的主入口函数。

    独立于 Dramatiq actor，便于测试时直接调用。
    返回 {"action_run_id": ..., "status": ...}。
    """
    guard = guard_client or GuardClient()
    runner = ssh_runner or AsyncSSHRemoteRunner()
    with session_factory() as session:
        return _execute_action_run(session, action_run_id, guard, runner)


def _execute_action_run(
    session: Session,
    action_run_id: str,
    guard: GuardClient,
    ssh_runner: Any,
) -> dict[str, Any]:
    # A failed or duplicate claim has no authority to fail another worker's action.
    action = session.scalar(
        update(ActionRun)
        .where(ActionRun.action_run_id == action_run_id, ActionRun.status == "queued")
        .values(status="running", started_at=datetime.now(timezone.utc))
        .returning(ActionRun)
        .execution_options(populate_existing=True)
    )
    if action is None:
        existing = session.get(ActionRun, action_run_id, populate_existing=True)
        if existing is None:
            raise ValueError(f"action run not found: {action_run_id}")
        return {"action_run_id": action_run_id, "status": existing.status}
    session.commit()

    acquired = None
    phase = "precheck"
    dispatched = False

    def track_phase(value: str) -> None:
        nonlocal phase
        phase = value

    try:
        approval = _authorized_approval(session, action, guard)
        targets = _extract_asset_ids_from_approval(approval)
        if len(targets) != 1 or not targets[0]:
            raise ValueError("one approved target is required")
        # Freeze the exact input used to render commands. Refreshing an ORM object
        # must not silently change the approved command or its target mid-run.
        snapshot = approval.action_snapshot
        params = _playbook_params(approval.params or {})
        acquired = _acquire_asset_leases(session, action_run_id, targets)
        execute = _build_playbook_executor(session, targets, ssh_runner)

        def checked_executor(command: str, timeout: int) -> CommandResult:
            nonlocal dispatched
            current = _lock_running_action(session, action_run_id)
            latest = _authorized_approval(session, current, guard)
            if latest.action_snapshot != snapshot:
                raise ValueError("approval changed during execution")
            _renew_leases(session, acquired)
            # Release database locks before a potentially slow remote operation.
            session.commit()
            if phase in {"execute", "postcheck"}:
                dispatched = True
            try:
                return execute(command, timeout)
            except Exception:
                if not dispatched:
                    return CommandResult(command, "", "SSH precheck failed", 1)
                # Transport exceptions can contain commands, credentials or remote text.
                raise ValueError("remote command could not be confirmed") from None

        execute_steps = execute_capability if approval.capability_id else execute_playbook
        summary = execute_steps(
            approval.capability_id or approval.playbook_id or "",
            params=params,
            executor=checked_executor,
            phase_callback=track_phase,
        )
        status = str(summary.get("status", "failed"))
        if status not in {"success", "failed", "uncertain"}:
            status = "uncertain" if dispatched else "failed"
        _lock_running_action(session, action_run_id)
        _renew_leases(session, acquired)
        _finish_action(session, action, acquired, status, list(summary.get("steps") or []))
    except Exception:
        session.rollback()
        current = session.get(ActionRun, action_run_id, populate_existing=True, with_for_update=True)
        if current is None:
            raise
        if current.status != "running":
            # Cancellation and manual reconciliation take precedence over stale results.
            return {"action_run_id": action_run_id, "status": current.status}
        status = "uncertain" if dispatched else "failed"
        _finish_action(session, current, acquired, status, [], unconfirmed_phase=phase if dispatched else None)
        if not dispatched:
            finalize_execution_task(session, action_run_id, status)
            raise
    finalize_execution_task(session, action_run_id, status)
    return {"action_run_id": action_run_id, "status": status}


def _lock_running_action(session: Session, action_run_id: str) -> ActionRun:
    action = session.get(ActionRun, action_run_id, populate_existing=True, with_for_update=True)
    if action is None or action.status != "running":
        raise ValueError("action no longer running")
    return action


def _authorized_approval(session: Session, action: ActionRun, guard: GuardClient) -> ApprovalRequestModel:
    if not action_agents_take_over(configured_agent_runtime_mode()):
        raise ValueError("agent dispatch disabled for this runtime mode")
    if action.session_id:
        runtime = session.get(AgentSession, action.session_id, populate_existing=True)
        if runtime is None or runtime.runtime_mode != "active" or runtime.status in TERMINAL_SESSION_STATUSES:
            raise ValueError("agent session does not allow this runtime mode")
        task = session.get(AgentTask, action.agent_task_id, populate_existing=True) if action.agent_task_id else None
        if (task is None or task.session_id != runtime.session_id or task.status != "waiting_external"
                or task.agent_type != "execution_verification"):
            raise ValueError("agent task is no longer waiting for execution")
    approval = session.get(ApprovalRequestModel, action.approval_request_id, populate_existing=True)
    if approval is None or approval.status != "approved":
        raise ValueError("action no longer approved")
    if not action.session_id or not action.agent_task_id:
        raise ValueError("unbound action is not eligible for dispatch")
    if not approval.plan_id and (
        action.action_run_id != f"act_{approval.approval_request_id}"
        or task.input_refs.get("action_run_id") != action.action_run_id
        or task.input_refs.get("approval_request_id") != approval.approval_request_id
        or task.input_refs.get("actor_user_id") != approval.decided_by_user_id
    ):
        raise ValueError("approval does not match queued action")
    if approval.plan_id or action.plan_id or action.grant_id:
        grant = session.get(ExecutionGrant, action.grant_id, populate_existing=True) if action.grant_id else None
        if (grant is None or grant.status != "consumed" or grant.consumed_at is None
                or _as_utc(grant.expires_at) <= datetime.now(timezone.utc)
                or not action.session_id or action.plan_id != grant.plan_id
                or action.action_run_id != f"act_{grant.grant_id.removeprefix('grant_')[:48]}"):
            raise ValueError("execution grant is unavailable or expired")
        record = session.get(ExecutionTask, grant.execution_task_id, populate_existing=True)
        plan = session.get(ExecutionPlanSnapshot, grant.plan_id, populate_existing=True)
        if (record is None or record.status != "executing" or record.agent_session_id != action.session_id
                or plan is None):
            raise ValueError("execution grant task is no longer executing")
        verify_grant_scope(session, record, plan, grant, approval)
    if not guard.check_persisted_feature(session, "playbook_execution"):
        raise ValueError("license does not permit playbook execution")
    _verify_approval_snapshot(approval, session)
    require_dispatch_authority(session, approval)
    return approval


def _acquire_asset_leases(
    session: Session,
    action_run_id: str,
    asset_ids: list[str],
    ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS,
) -> AcquiredAssetLeases:
    """Acquire the full target set in order. An expired timer never resolves an unknown write."""
    now = datetime.now(timezone.utc)
    token = uuid4().hex
    acquired: list[AssetActionLease] = []
    try:
        for asset_id in sorted(set(asset_ids)):
            previous = session.get(AssetActionLease, asset_id, with_for_update=True, populate_existing=True)
            assignment = {
                "action_run_id": action_run_id,
                "lease_token": token,
                "state": "active",
                "expires_at": now + timedelta(seconds=ttl_seconds),
                "heartbeat_at": now,
            }
            if previous is None:
                lease = AssetActionLease(asset_id=asset_id, fence_token=1, **assignment)
                session.add(lease)
                session.flush()
            else:
                if previous.state != "released":
                    owner = session.get(ActionRun, previous.action_run_id, populate_existing=True)
                    if (previous.state != "active" or owner is None
                            or owner.status not in {"success", "failed", "cancelled"}):
                        raise ValueError(f"asset {asset_id} is locked by action {previous.action_run_id}")
                # SQLite ignores FOR UPDATE. A previously released lease may
                # already have been claimed since this worker read the row.
                lease = session.scalar(
                    update(AssetActionLease).where(
                        AssetActionLease.asset_id == asset_id,
                        AssetActionLease.fence_token == previous.fence_token,
                        AssetActionLease.lease_token == previous.lease_token,
                        AssetActionLease.action_run_id == previous.action_run_id,
                        AssetActionLease.state == previous.state,
                    ).values(**assignment, fence_token=AssetActionLease.fence_token + 1)
                    .returning(AssetActionLease)
                    .execution_options(synchronize_session=False, populate_existing=True)
                )
                if lease is None:
                    raise ValueError("asset is locked by another action")
            acquired.append(lease)
        session.commit()
    except IntegrityError as error:
        session.rollback()
        raise ValueError("asset is locked by another action") from error
    except Exception:
        session.rollback()
        raise
    return AcquiredAssetLeases(acquired, token)


def _owned_leases(leases: list[AssetActionLease], token: str):
    return update(AssetActionLease).where(
        AssetActionLease.asset_id.in_([lease.asset_id for lease in leases]),
        AssetActionLease.lease_token == token,
        AssetActionLease.state == "active",
    )


def _renew_leases(session: Session, acquired: AcquiredAssetLeases) -> None:
    now = datetime.now(timezone.utc)
    result = session.execute(
        _owned_leases(acquired.leases, acquired.lease_token)
        .where(AssetActionLease.expires_at > now)
        .values(heartbeat_at=now, expires_at=now + timedelta(seconds=DEFAULT_LEASE_TTL_SECONDS))
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != len(acquired.leases):
        raise ValueError("action lease expired or ownership changed")


def _release_leases(session: Session, leases: list[AssetActionLease], lease_token: str) -> None:
    """Conditional release for the delegated executor. A stale owner cannot lift quarantine."""
    session.execute(_owned_leases(leases, lease_token).values(state="released"))
    session.commit()


def _finish_action(
    session: Session,
    action: ActionRun,
    acquired: AcquiredAssetLeases | None,
    status: str,
    steps: list[Any],
    *,
    unconfirmed_phase: str | None = None,
) -> None:
    """Commit outcome, lease transition and audit in one transaction under the action lock."""
    uncertain = status == "uncertain"
    action.status = status
    action.ended_at = datetime.now(timezone.utc)
    action.stdout = action.stderr = None
    action.output_redacted = True
    action.exit_code = None if uncertain else (0 if status == "success" else 1)
    action.verification_result = _build_verification_result(status, steps)
    if uncertain and unconfirmed_phase:
        confirmed = unconfirmed_phase == "postcheck"
        action.verification_result = {
            "status": "not_verified",
            "unconfirmed_phase": unconfirmed_phase,
            "execution_confirmed": confirmed,
            "summary": "命令已执行，恢复情况待核实" if confirmed else "执行结果待核实",
            "checks": [],
        }
    if action.grant_id:
        action.result_summary = ({"status": "uncertain", "checks": []} if uncertain
                                 else _safe_action_result_summary(status, steps))
    if acquired is not None:
        session.execute(
            _owned_leases(acquired.leases, acquired.lease_token)
            .values(state="uncertain" if uncertain else "released")
        )
    record_audit(
        session,
        "agent_execution_uncertain" if uncertain else "agent_execution_completed",
        {
            "action_run_id": action.action_run_id,
            "approval_request_id": action.approval_request_id,
            "asset_ids": [lease.asset_id for lease in acquired.leases] if acquired else [],
            "status": status,
            "unconfirmed_phase": unconfirmed_phase,
        },
        source="agent",
        result=status,
        summary="执行结果不确定，资产已隔离，需管理员手动确认" if uncertain else None,
    )
    label = {"success": "成功", "uncertain": "待现场复核"}.get(status, "失败")
    enqueue_policy_email(
        session,
        "action_result",
        f"玄雀 WardFinch 执行{label} · {action.action_run_id}",
        f"执行记录 {action.action_run_id} 的结果为{label}。请登录本地中心查看验证详情。",
        english=lambda: (
            f"WardFinch Execution result · {action.action_run_id}",
            f"Execution {action.action_run_id} is {status}. Review verification details in Center.",
            None,
        ),
        idempotency_key=f"action_result:{action.action_run_id}:{status}",
    )
    session.commit()


# ---------------------------------------------------------------------------
# SSH 执行器构建
# ---------------------------------------------------------------------------


def _build_playbook_executor(
    session: Session,
    asset_ids: list[str],
    ssh_runner: Any,
):
    """构建 PlaybookCommandExecutor，将命令分发到目标资产。

    若 snapshots 中有 asset_id，连接到对应资产执行；
    否则返回 unavailable_playbook_executor。
    """
    if not asset_ids:
        return unavailable_playbook_executor
    ssh_executor = DatabaseSSHCommandExecutor(session, ssh_runner)

    def run(command: str, timeout: int):
        # 本执行器仅接受一个已复核的目标。
        asset_id = asset_ids[0]
        output = ssh_executor(asset_id, command, timeout)
        if output.outcome_unknown:
            raise ValueError("SSH command outcome unknown")
        return CommandResult(
            command=command,
            stdout=output.stdout,
            stderr=output.stderr,
            exit_code=output.exit_code,
        )

    return run


# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------


def _extract_asset_ids_from_approval(approval: ApprovalRequestModel) -> list[str]:
    """从审批记录中提取资产 ID 列表。

    优先从 action_snapshot 读取（审批时冻结），否则从 params 读取。
    """
    snapshot = approval.action_snapshot
    if isinstance(snapshot, dict):
        asset_ids = snapshot.get("asset_ids")
        if isinstance(asset_ids, list):
            return [str(aid) for aid in asset_ids]
    params = approval.params or {}
    asset_id = params.get("asset_id") or params.get("target_asset_id")
    if asset_id:
        return [str(asset_id)]
    asset_ids = params.get("asset_ids")
    if isinstance(asset_ids, list):
        return [str(aid) for aid in asset_ids]
    return []


def _playbook_params(params: dict[str, Any]) -> dict[str, str]:
    """过滤资产标识字段，只保留 Playbook 实际参数。"""
    return {
        str(key): str(value)
        for key, value in params.items()
        if key not in {"asset_id", "target_asset_id", "asset_ids"}
    }


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _build_verification_result(
    status: str,
    steps: list[Any],
) -> dict[str, Any]:
    """构建 verification_result，包含每步的检查结果。"""
    checks = [
        _step_to_check(step)
        for step in steps
        if isinstance(step, dict)
    ]
    passed = sum(1 for check in checks if check["status"] == "success")
    total = len(checks)
    if total == 0:
        return {"status": "not_verified", "summary": "尚未执行验证", "checks": []}
    return {
        "status": "success" if status == "success" and passed == total else "failed",
        "summary": f"{passed} 项检查通过" if passed == total else f"{passed}/{total} 项检查通过",
        "checks": checks,
    }


def _step_to_check(step: dict[str, Any]) -> dict[str, str]:
    exit_code = int(step.get("exit_code") or 0)
    return {
        "name": _check_name(str(step.get("command") or "")),
        "status": "success" if exit_code == 0 else "failed",
        "message": "检查通过" if exit_code == 0 else f"检查失败，退出码 {exit_code}",
    }


def _safe_action_result_summary(status: str, steps: list[Any]) -> dict[str, Any]:
    filesystems: list[dict[str, str]] = []
    directory_entries: list[str] = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        command = str(step.get("command") or "")
        if command.startswith("df "):
            lines = str(step.get("stdout") or "").splitlines()[1:21]
            for line in lines:
                columns = line.split()
                if len(columns) < 6:
                    continue
                filesystems.append(
                    {
                        "filesystem": columns[0][:128],
                        "size": columns[1][:32],
                        "used": columns[2][:32],
                        "available": columns[3][:32],
                        "use_percent": columns[4][:16],
                        "mountpoint": columns[-1][:256],
                    }
                )
        if command.startswith("find ") and " -mindepth 1 -maxdepth 1 " in command:
            directory_entries.extend(
                line[:255]
                for line in str(step.get("stdout") or "").splitlines()[:200]
                if line and not any(character in line for character in ("\r", "\x00"))
            )
    return {
        "status": "success" if status == "success" else "failed",
        "check_count": len([step for step in steps if isinstance(step, dict)]),
        "filesystems": filesystems,
        "directory_entries": directory_entries,
    }


def _check_name(command: str) -> str:
    if "command -v" in command:
        return "命令可用性"
    if "nginx -t" in command or "caddy validate" in command:
        return "配置检测"
    if "systemctl reload" in command:
        return "服务重载"
    if "systemctl restart" in command:
        return "服务重启"
    if "systemctl is-active" in command:
        return "服务状态"
    return "命令执行"


# ---------------------------------------------------------------------------
# Dramatiq actor 和 enqueue 函数
# ---------------------------------------------------------------------------


def execute_action_task_message(
    action_run_id: str,
) -> dict[str, Any]:
    """Dramatiq actor 的消息处理入口。

    从 Session 工厂创建独立会话，委托给 worker 主函数。
    """
    return run_action_task_worker(action_run_id)


def configure_action_broker(
    *,
    dramatiq_module: Any | None = None,
    redis_broker_type: Any | None = None,
) -> Any | None:
    """配置 agent-actions 队列的 Redis broker。

    与 agent-runtime 队列共享同一个 Redis，但使用独立的队列隔离执行任务。
    """
    broker_module = dramatiq if dramatiq_module is None else dramatiq_module
    broker_type = RedisBroker if redis_broker_type is None else redis_broker_type
    if broker_module is None or broker_type is None:
        return None
    broker = broker_type(url=os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    broker_module.set_broker(broker)
    return broker


def enqueue_action_task(action_run_id: str) -> None:
    """投递执行任务到 agent-actions 队列。"""
    send = getattr(run_action_task_message, "send", None)
    if send is None:
        raise RuntimeError("agent-actions queue is not configured")
    send(action_run_id)


action_broker = configure_action_broker()

if dramatiq is not None:
    run_action_task_message = dramatiq.actor(
        queue_handler(execute_action_task_message),
        queue_name="agent-actions",
        max_retries=0,  # 写操作禁止自动重试
    )
else:
    run_action_task_message = execute_action_task_message


__all__ = [
    "AcquiredAssetLeases",
    "configure_action_broker",
    "enqueue_action_task",
    "execute_action_task_message",
    "run_action_task_message",
    "run_action_task_worker",
]

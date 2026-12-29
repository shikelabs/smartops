from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Callable
import urllib.error
import urllib.request

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from aiops_common.crypto import canonical_json, sha256_hex
from aiops_common.safe_text import assert_no_secret_material
from center.backend.app.action.execution_capabilities import is_codex_agent_tool
from center.backend.app.agents.mcp_adapter import MCPBoundContext
from center.backend.app.agents.mcp_capability import issue_mcp_capability
from center.backend.app.agents.model_client import MAX_CALLS_PER_SESSION
from center.backend.app.agents.repository import AgentRuntimeRepository, ClaimedAgentTask
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import ActionRun, AgentCodexRun, AssetActionLease, ExecutionGrant, ExecutionPlanSnapshot, ExecutionTask
from center.backend.app.services.licenses import LicenseStatusRepository
from center.backend.app.services.execution_workflow import ExecutionWorkflowRepository


class CodexExecutionError(RuntimeError):
    def __init__(self, detail: str, *, category: str = "codex_execution_failed", retryable: bool = False) -> None:
        super().__init__(detail)
        self.detail = detail
        self.category = category
        self.retryable = retryable


_Transport = Callable[[str, dict[str, str], dict[str, Any], int], dict[str, Any]]


class CodexExecutionClient:
    def __init__(self, session: Session, *, transport: _Transport | None = None) -> None:
        self.session = session
        self.transport = transport or _default_transport

    def run(
        self,
        task: ClaimedAgentTask,
        record: ExecutionTask,
        plan: ExecutionPlanSnapshot,
        grant: ExecutionGrant,
    ) -> dict[str, Any]:
        claims = GuardClient().authorized_claims(self.session, "ai_analysis", "playbook_execution")
        if claims is None:
            raise CodexExecutionError("当前许可不允许托管执行", category="license_inactive")
        installation_token = LicenseStatusRepository(self.session).get_signed_license_token(
            claims.installation_id
        )
        if not installation_token:
            raise CodexExecutionError("本地许可证令牌不存在", category="license_token_missing")
        capability = issue_mcp_capability(
            MCPBoundContext(
                session_id=task.session_id,
                task_id=task.task_id,
                execution_task_id=record.execution_task_id,
                plan_id=plan.plan_id,
                grant_id=grant.grant_id,
            ),
            lifetime_seconds=min(grant.timeout_seconds, 900),
        )
        request_id = f"exec_{grant.grant_id.removeprefix('grant_')[:48]}"
        safe_payload = {
            "request_id": request_id,
            "execution_task_id": record.execution_task_id,
            "plan_id": plan.plan_id,
            "grant_id": grant.grant_id,
            "objective": plan.objective,
            "steps": list(plan.steps or []),
            "allowed_tools": list(grant.allowed_tools or []),
            "verification_rules": list(plan.verification_rules or []),
            "stop_conditions": list(plan.stop_conditions or []),
        }
        assert_no_secret_material(safe_payload, path="codex_execution_request")
        repository = AgentRuntimeRepository(self.session)
        if not repository.reserve_model_call(task.session_id, max_calls=MAX_CALLS_PER_SESSION):
            raise CodexExecutionError(
                f"模型调用次数已达上限（{MAX_CALLS_PER_SESSION}次）",
                category="budget_exhausted",
            )
        context_hash = sha256_hex(canonical_json(safe_payload))
        workflow = ExecutionWorkflowRepository(self.session)
        codex_run, _ = workflow.start_codex_run(
            record.execution_task_id,
            phase="execution",
            model_alias=os.getenv("SMARTOPS_CODEX_MODEL", "gpt-5.4"),
            context_hash=context_hash,
            agent_task_id=task.task_id,
        )
        codex_run.status = "running"
        codex_run.started_at = datetime.now(timezone.utc)
        self.session.commit()
        try:
            response = self.transport(
                f"{os.getenv('SMARTOPS_CODEX_RUNTIME_URL', 'http://center-codex-runtime:8090').rstrip('/')}/api/codex/execute",
                {
                    "Authorization": f"Bearer {installation_token}",
                    "X-SmartOps-MCP-Capability": capability,
                    "Content-Type": "application/json",
                },
                safe_payload,
                max(30, min(grant.timeout_seconds, 900)),
            )
        except urllib.error.HTTPError as exc:
            if self._mark_scope_replan_run(record, grant, codex_run):
                raise CodexExecutionError(
                    "Codex 请求超出原授权范围，任务已重新规划",
                    category="approval_scope_exceeded",
                    retryable=False,
                ) from exc
            category = "codex_runtime_rejected"
            # A transport rejection can arrive after MCP has dispatched a tool.
            # Only retire an unused grant as a definitive rejection.
            rejected = 400 <= exc.code < 500 and exc.code not in {408, 429}
            if not rejected or not self._retire_unused_grant(grant):
                self._mark_uncertain(record, task, plan, grant, codex_run, category)
            else:
                self._mark_failed(record, task, codex_run, category)
            raise CodexExecutionError(
                "Codex 执行运行时请求失败",
                category=category,
                retryable=False,
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if self._mark_scope_replan_run(record, grant, codex_run):
                raise CodexExecutionError(
                    "Codex 请求超出原授权范围，任务已重新规划",
                    category="approval_scope_exceeded",
                    retryable=False,
                ) from exc
            self._mark_uncertain(
                record,
                task,
                plan,
                grant,
                codex_run,
                "codex_runtime_unavailable",
            )
            raise CodexExecutionError(
                "Codex 执行运行时不可用",
                category="codex_runtime_unavailable",
                retryable=False,
            ) from exc
        except (ValueError, CodexExecutionError) as exc:
            if self._mark_scope_replan_run(record, grant, codex_run):
                raise CodexExecutionError(
                    "Codex 请求超出原授权范围，任务已重新规划",
                    category="approval_scope_exceeded",
                    retryable=False,
                ) from exc
            if isinstance(exc, CodexExecutionError):
                self._mark_uncertain(record, task, plan, grant, codex_run, exc.category)
                raise
            self._mark_uncertain(record, task, plan, grant, codex_run, "invalid_response")
            raise CodexExecutionError("Codex 执行响应无效", category="invalid_response") from None
        if not _valid_execution_response(response, request_id):
            if self._mark_scope_replan_run(record, grant, codex_run):
                raise CodexExecutionError(
                    "Codex 请求超出原授权范围，任务已重新规划",
                    category="approval_scope_exceeded",
                    retryable=False,
                )
            self._mark_uncertain(record, task, plan, grant, codex_run, "invalid_response")
            raise CodexExecutionError("Codex 执行响应无效", category="invalid_response")
        self.session.expire_all()
        action = self.session.scalar(
            select(ActionRun)
            .where(ActionRun.grant_id == grant.grant_id)
            .order_by(ActionRun.created_at.desc())
            .limit(1)
        )
        if action is None:
            if self._mark_scope_replan_run(record, grant, codex_run):
                raise CodexExecutionError(
                    "Codex 请求超出原授权范围，任务已重新规划",
                    category="approval_scope_exceeded",
                    retryable=False,
                )
            self._mark_uncertain(record, task, plan, grant, codex_run, "required_tool_not_called")
            raise CodexExecutionError("Codex 未创建获批 ActionRun", category="required_tool_not_called")
        if action.status == "uncertain" or record.status == "uncertain":
            self._mark_uncertain(record, task, plan, grant, codex_run, "delegated_result_unknown")
            raise CodexExecutionError("执行结果待人工复核", category="delegated_result_unknown")
        result = response["result"]
        if is_codex_agent_tool(record.capability_id):
            result_status = str((action.result_summary or {}).get("status") or "failed")
            action.status = "success" if result_status == "success" else "failed"
            action.ended_at = datetime.now(timezone.utc)
            grant.status = "consumed"
            grant.consumed_at = datetime.now(timezone.utc)
            record.status = "completed" if action.status == "success" else "failed"
            record.current_phase = "completed"
            record.failure_category = None if action.status == "success" else "codex_tool_failed"
            record.version += 1
            self.session.commit()
            ExecutionWorkflowRepository(self.session).append_event(
                record.execution_task_id,
                producer="execution_verification",
                event_type="execution.completed" if action.status == "success" else "execution.failed",
                payload={
                    "action_run_id": action.action_run_id,
                    "grant_id": grant.grant_id,
                    "status": action.status,
                },
                correlation_id=record.execution_task_id,
                causation_id=task.task_id,
            )
        safe_result = {
            "action_run_id": action.action_run_id,
            "approval_request_id": action.approval_request_id,
            "status": action.status,
            "summary": str(result.get("summary") or "已提交获批执行任务")[:1000],
            "tool_call_count": result["tool_call_count"],
        }
        assert_no_secret_material(safe_result, path="codex_execution_response")
        codex_run = self.session.get(AgentCodexRun, codex_run.codex_run_id)
        if codex_run is not None:
            codex_run.thread_id = str(response.get("thread_id") or "")[:128] or None
            codex_run.turn_id = str(response.get("turn_id") or "")[:128] or None
            codex_run.status = "completed"
            codex_run.token_usage = {
                key: value
                for key, value in dict(response.get("usage") or {}).items()
                if key in {"prompt_tokens", "completion_tokens", "total_tokens"}
                and isinstance(value, int)
            }
            codex_run.ended_at = datetime.now(timezone.utc)
            self.session.commit()
        return safe_result

    def _mark_scope_replan_run(
        self,
        record: ExecutionTask,
        grant: ExecutionGrant,
        codex_run: AgentCodexRun,
    ) -> bool:
        self.session.expire_all()
        persisted = self.session.get(ExecutionTask, record.execution_task_id)
        if (
            persisted is None
            or persisted.status != "planning_queued"
            or persisted.failure_category != "approval_scope_exceeded"
        ):
            return False
        action = self.session.scalar(
            select(ActionRun)
            .where(ActionRun.grant_id == grant.grant_id)
            .order_by(ActionRun.created_at.desc())
            .limit(1)
        )
        if action is not None:
            return False
        run = self.session.get(AgentCodexRun, codex_run.codex_run_id)
        if run is not None:
            run.status = "failed"
            run.error_category = "approval_scope_exceeded"
            run.ended_at = datetime.now(timezone.utc)
            self.session.commit()
        return True

    def _retire_unused_grant(self, grant: ExecutionGrant) -> bool:
        retired = self.session.scalar(
            update(ExecutionGrant)
            .where(
                ExecutionGrant.grant_id == grant.grant_id,
                ExecutionGrant.status == "active",
                ExecutionGrant.tool_call_count == 0,
                ~select(ActionRun.action_run_id).where(ActionRun.grant_id == grant.grant_id).exists(),
            )
            .values(status="revoked")
            .execution_options(synchronize_session=False)
            .returning(ExecutionGrant.grant_id)
        )
        return retired is not None

    def _mark_failed(
        self,
        record: ExecutionTask,
        task: ClaimedAgentTask,
        codex_run: AgentCodexRun,
        category: str,
    ) -> None:
        persisted = self.session.get(ExecutionTask, record.execution_task_id)
        run = self.session.get(AgentCodexRun, codex_run.codex_run_id)
        if persisted is not None:
            persisted.status = "failed"
            persisted.current_phase = "completed"
            persisted.failure_category = category[:64]
            persisted.version += 1
        if run is not None:
            run.status = "failed"
            run.error_category = category[:64]
            run.ended_at = datetime.now(timezone.utc)
        self.session.commit()
        ExecutionWorkflowRepository(self.session).append_event(
            record.execution_task_id,
            producer="execution_verification",
            event_type="execution.failed",
            payload={"error_category": category[:64]},
            correlation_id=record.execution_task_id,
            causation_id=task.task_id,
        )

    def _mark_uncertain(
        self,
        record: ExecutionTask,
        task: ClaimedAgentTask,
        plan: ExecutionPlanSnapshot,
        grant: ExecutionGrant,
        codex_run: AgentCodexRun,
        category: str,
    ) -> None:
        self.session.rollback()
        persisted = self.session.get(ExecutionTask, record.execution_task_id)
        persisted_grant = self.session.get(ExecutionGrant, grant.grant_id)
        run = self.session.get(AgentCodexRun, codex_run.codex_run_id)
        action = self.session.scalar(
            select(ActionRun)
            .where(ActionRun.grant_id == grant.grant_id)
            .order_by(ActionRun.created_at.desc())
            .limit(1)
        )
        tool_invoked = action is not None
        verification_result = {
            "status": "uncertain" if tool_invoked else "not_executed",
            "summary": (
                "Codex 执行链路中断，工具结果无法确认"
                if tool_invoked
                else "Codex 执行运行时请求失败，未获得可确认的工具输出"
            ),
            "checks": [],
        }
        if action is None:
            action = ActionRun(
                action_run_id=f"act_{grant.grant_id.removeprefix('grant_')[:48]}",
                approval_request_id=str(grant.approval_request_id or ""),
                session_id=task.session_id,
                plan_id=plan.plan_id,
                grant_id=grant.grant_id,
                agent_task_id=task.task_id,
                status="uncertain",
                verification_result=verification_result,
                result_summary={
                    "status": "uncertain",
                    "error_category": category[:64],
                    "tool_invoked": False,
                },
                output_redacted=True,
                ended_at=datetime.now(timezone.utc),
            )
            self.session.add(action)
        else:
            self.session.execute(
                update(AssetActionLease)
                .where(
                    AssetActionLease.action_run_id == action.action_run_id,
                    AssetActionLease.state == "active",
                )
                .values(state="uncertain")
            )
            action.status = "uncertain"
            action.verification_result = verification_result
            action.result_summary = {
                "status": "uncertain",
                "error_category": category[:64],
                "tool_invoked": True,
            }
            action.output_redacted = True
            action.ended_at = datetime.now(timezone.utc)
        if persisted is not None:
            persisted.status = "uncertain"
            persisted.current_phase = "completed"
            persisted.failure_category = category[:64]
            persisted.version += 1
        if persisted_grant is not None:
            persisted_grant.status = "consumed"
            persisted_grant.consumed_at = datetime.now(timezone.utc)
        if run is not None:
            run.status = "uncertain"
            run.error_category = category[:64]
            run.ended_at = datetime.now(timezone.utc)
        self.session.commit()
        ExecutionWorkflowRepository(self.session).append_event(
            record.execution_task_id,
            producer="execution_verification",
            event_type="execution.uncertain",
            payload={"action_run_id": action.action_run_id, "error_category": category[:64]},
            correlation_id=record.execution_task_id,
            causation_id=task.task_id,
        )


def _valid_execution_response(response: object, request_id: str) -> bool:
    """Validate the fields that can reach durable state before completing the action."""
    if not isinstance(response, dict) or response.get("request_id") != request_id:
        return False
    result = response.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("summary"), str):
        return False
    count = result.get("tool_call_count")
    if type(count) is not int or count < 1:
        return False
    if not isinstance(response.get("usage", {}), dict):
        return False
    ids = [response.get(key) for key in ("thread_id", "turn_id")]
    if any(value is not None and not isinstance(value, str) for value in ids):
        return False
    try:
        assert_no_secret_material([result["summary"], *ids], path="codex_execution_response")
    except ValueError:
        return False
    return True


def _default_transport(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout: int,
) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        method="POST",
        headers=headers,
        data=json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        value = json.loads(response.read().decode("utf-8"))
    if not isinstance(value, dict):
        raise CodexExecutionError("Codex 执行响应无效", category="invalid_response")
    return value


__all__ = ["CodexExecutionClient", "CodexExecutionError"]

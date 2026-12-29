from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops_common.agent_contracts import RiskProposal
from aiops_common.crypto import canonical_json, sha256_hex
from aiops_common.safe_text import assert_no_secret_material
from center.backend.app.action.authority import require_remote_writes
from center.backend.app.action.playbook_executor import load_registered_playbook
from center.backend.app.action.execution_capabilities import (
    CODEX_AGENT_TOOL_NAME,
    CODEX_EXECUTION_TOOL_NAMES,
    build_codex_agent_snapshot,
    build_execution_tool_snapshot,
    get_execution_capability,
    is_codex_agent_tool,
)
from center.backend.app.agents.approval import ApprovalAgentRequest, build_approval_snapshot
from center.backend.app.agents.model_client import AgentModelClient
from center.backend.app.agents.modes import effective_session_runtime_mode
from center.backend.app.agents.repository import AgentRuntimeRepository, ClaimedAgentTask, TERMINAL_SESSION_STATUSES
from center.backend.app.agents.runtime import AgentDispatchResult
from center.backend.app.models import (
    AgentCodexRun,
    AgentSession,
    AgentTask,
    ApprovalRequest,
    ExecutionGrant,
    ExecutionPlanSnapshot,
    ExecutionTask,
    RiskAssessment,
)
from center.backend.app.schemas import ApprovalRequestCreate
from center.backend.app.services.audit import record_audit
from center.backend.app.services.execution_workflow import ExecutionWorkflowRepository
from center.backend.app.services.incidents import ApprovalRepository, bind_approval_license
from center.backend.app.services.risk_policies import (
    DEFAULT_POLICY_HASH,
    DEFAULT_POLICY_VERSION,
    RiskPolicySnapshot,
    active_policy_snapshot,
    default_policy_snapshot,
    level_policy,
    policy_snapshot_by_hash,
)


RISK_ORDER = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}
POLICY_VERSION = DEFAULT_POLICY_VERSION
POLICY_DOCUMENT = {
    "risk_order": ["R0", "R1", "R2", "R3"],
    "r0": "auto_authorize_read_only",
    "r1": "approval_required_by_default",
    "r2": "system_admin_approval_required",
    "r3": "blocked",
}
POLICY_HASH = DEFAULT_POLICY_HASH


@dataclass(frozen=True)
class RiskPolicyResult:
    effective_risk: str
    factors: dict[str, str]
    policy_version: str
    policy_hash: str


class RiskPolicyEngine:
    def __init__(self, snapshot: RiskPolicySnapshot | None = None) -> None:
        self.snapshot = snapshot or default_policy_snapshot()

    @classmethod
    def from_session(cls, session: Session) -> RiskPolicyEngine:
        return cls(active_policy_snapshot(session))

    def assess(
        self,
        *,
        suggested_risk: str,
        tool_risk: str,
        capability_risk: str | None = None,
        playbook_risk: str | None = None,
        command_policy_risk: str,
        asset_criticality_risk: str,
        actor_permission_risk: str,
        asset_count: int = 1,
    ) -> RiskPolicyResult:
        registered_risk = capability_risk or playbook_risk
        if registered_risk is None:
            raise ValueError("risk policy requires a registered capability risk")
        factors = {
            "suggested_risk": suggested_risk,
            "tool_registry_risk": tool_risk,
            "capability_risk": registered_risk,
            "command_policy_risk": command_policy_risk,
            "asset_criticality_risk": asset_criticality_risk,
            "actor_permission_risk": actor_permission_risk,
        }
        if any(value not in RISK_ORDER for value in factors.values()):
            raise ValueError("risk policy received an unknown risk level")
        effective = max(factors.values(), key=RISK_ORDER.__getitem__)
        effective = self._apply_asset_scope(effective, asset_count)
        return RiskPolicyResult(
            effective_risk=effective,
            factors=factors,
            policy_version=self.snapshot.version,
            policy_hash=self.snapshot.policy_hash,
        )

    def _apply_asset_scope(self, effective_risk: str, asset_count: int) -> str:
        if asset_count < 1:
            raise ValueError("risk policy requires at least one target asset")
        level = effective_risk
        while level != "R3":
            configured = level_policy(self.snapshot.document, level)
            if asset_count <= int(configured["max_assets"]):
                return level
            level = f"R{RISK_ORDER[level] + 1}"
        return "R3"


class ExecutionRiskApprovalAgent:
    """Phase 2: model advice plus deterministic risk and approval policy."""

    def __init__(
        self,
        session: Session,
        *,
        model_client: AgentModelClient | Callable[[str], AgentModelClient | None] | None = None,
        task_enqueuer: Callable[[str], None] | None = None,
    ) -> None:
        self.session = session
        self.model_client = model_client
        self.task_enqueuer = task_enqueuer

    def run(self, task: ClaimedAgentTask) -> AgentDispatchResult:
        if task.agent_type != "approval":
            raise ValueError("execution risk assessment requires the approval agent type")
        runtime = self.session.get(AgentSession, task.session_id, populate_existing=True)
        if (runtime is None or runtime.runtime_mode not in {"shadow", "diagnosis", "active"}
                or effective_session_runtime_mode(runtime.runtime_mode) != runtime.runtime_mode):
            raise ValueError("execution risk assessment is disabled for this runtime mode")
        execution_task_id = str(task.input_refs.get("execution_task_id") or "")
        plan_id = str(task.input_refs.get("plan_id") or "")
        record = self.session.get(ExecutionTask, execution_task_id)
        plan = self.session.get(ExecutionPlanSnapshot, plan_id)
        if record is None or plan is None or plan.execution_task_id != execution_task_id:
            raise ValueError("execution risk task references are invalid")
        if record.active_plan_id != plan.plan_id:
            raise ValueError("execution risk task does not reference the active plan")

        existing = self.session.scalar(
            select(RiskAssessment).where(
                RiskAssessment.execution_task_id == execution_task_id,
                RiskAssessment.plan_hash == plan.plan_hash,
                RiskAssessment.policy_hash == POLICY_HASH,
            )
        )
        if existing is not None:
            return self._resume_existing(task, runtime, record, plan, existing)

        repository = ExecutionWorkflowRepository(self.session)
        record = repository.transition_task(
            execution_task_id,
            expected_version=record.version,
            from_statuses=("planned",),
            target_status="risk_assessing",
            current_phase="risk",
        )
        repository.append_event(
            execution_task_id,
            producer="approval",
            event_type="risk.started",
            payload={"plan_id": plan.plan_id},
            correlation_id=execution_task_id,
            causation_id=task.task_id,
        )
        context = self._risk_context(record, plan)
        context_hash = sha256_hex(canonical_json(context))
        codex_run, _ = repository.start_codex_run(
            execution_task_id,
            phase="risk",
            model_alias="smartops-managed-risk-v1",
            context_hash=context_hash,
            agent_task_id=task.task_id,
        )
        codex_run.status = "running"
        codex_run.started_at = datetime.now(timezone.utc)
        self.session.commit()

        model = self._resolve_model_client(task.session_id)
        if model is None:
            proposal = RiskProposal(
                suggested_risk=record.risk_level or "R3",
                risk_reasons=["模型风险服务不可用，采用确定性基础风险"],
                affected_assets=list(plan.asset_ids),
                change_scope="按不可变计划范围执行",
                possible_failures=["上游风险建议不可用"],
                required_approval_role=(
                    "system_admin" if record.risk_level in {"R2", "R3"} else "operations_user"
                ),
            )
        else:
            proposal = model.call(
                workload="execution_risk_assessment",
                request_id=codex_run.codex_run_id,
                context=context,
                response_type=RiskProposal,
            )
            if not isinstance(proposal, RiskProposal):
                proposal = RiskProposal.model_validate(proposal)
        assert_no_secret_material(proposal, path="execution_risk_proposal")
        if not set(proposal.affected_assets).issubset(set(plan.asset_ids)):
            raise ValueError("risk proposal referenced assets outside the plan")

        capability_risk = record.risk_level or "R3"
        tool_names = [str(item.get("tool_name")) for item in (plan.tool_intents or [])]
        if is_codex_agent_tool(record.capability_id):
            tool_risk = capability_risk
        elif record.capability_id:
            tool_risks = [get_execution_capability(name).risk_level for name in tool_names]
            tool_risk = max(tool_risks, key=RISK_ORDER.__getitem__) if tool_risks else "R3"
        else:
            tool_risk = (
                "R0"
                if tool_names and all(name == "execution.observe.v1" for name in tool_names)
                else capability_risk
            )
        command_policy_risk = "R0" if plan.required_privilege == "read" else capability_risk
        policy = RiskPolicyEngine.from_session(self.session).assess(
            suggested_risk=proposal.suggested_risk,
            tool_risk=tool_risk,
            capability_risk=capability_risk,
            command_policy_risk=command_policy_risk,
            asset_criticality_risk="R0",
            actor_permission_risk="R0",
            asset_count=len(plan.asset_ids),
        )
        assessment = RiskAssessment(
            risk_assessment_id=f"risk_{uuid4().hex}",
            execution_task_id=execution_task_id,
            plan_id=plan.plan_id,
            plan_hash=plan.plan_hash,
            suggested_risk=proposal.suggested_risk,
            effective_risk=policy.effective_risk,
            proposal=proposal.model_dump(mode="json"),
            factors=policy.factors,
            policy_version=policy.policy_version,
            policy_hash=policy.policy_hash,
            context_hash=context_hash,
            created_by_run_id=codex_run.codex_run_id,
        )
        self.session.add(assessment)
        codex_run.status = "completed"
        codex_run.ended_at = datetime.now(timezone.utc)
        record.risk_level = policy.effective_risk
        self.session.commit()
        repository.append_event(
            execution_task_id,
            producer="approval",
            event_type="risk.completed",
            payload={
                "risk_assessment_id": assessment.risk_assessment_id,
                "suggested_risk": assessment.suggested_risk,
                "effective_risk": assessment.effective_risk,
                "risk_reasons": list(proposal.risk_reasons),
            },
            correlation_id=execution_task_id,
            causation_id=task.task_id,
        )
        return self._apply_policy(task, runtime, record, plan, assessment)

    def _apply_policy(
        self,
        task: ClaimedAgentTask,
        runtime: AgentSession,
        record: ExecutionTask,
        plan: ExecutionPlanSnapshot,
        assessment: RiskAssessment,
    ) -> AgentDispatchResult:
        if runtime.runtime_mode == "shadow" or (runtime.runtime_mode == "diagnosis" and assessment.effective_risk == "R0"):
            record.status = "planned"
            record.current_phase = "risk"
            record.version += 1
            self.session.commit()
            return AgentDispatchResult.completed(
                {
                    "execution_task_id": record.execution_task_id,
                    "outcome": f"{runtime.runtime_mode}_assessed",
                    "risk_level": assessment.effective_risk,
                }
            )
        generic_write = is_codex_agent_tool(record.capability_id) and (
            assessment.effective_risk != "R0" or plan.required_privilege != "read"
        )
        if generic_write or assessment.effective_risk == "R3" or (
            runtime.runtime_mode == "diagnosis" and assessment.effective_risk != "R0"
        ):
            record.status = "blocked"
            record.current_phase = "risk"
            record.failure_category = (
                "unregistered_write" if generic_write else "risk_r3_blocked"
                if assessment.effective_risk == "R3"
                else "diagnosis_mode_write_blocked"
            )
            record.version += 1
            self.session.commit()
            ExecutionWorkflowRepository(self.session).append_event(
                record.execution_task_id,
                producer="approval",
                event_type="execution.blocked",
                payload={"risk_level": assessment.effective_risk, "reason": record.failure_category},
                correlation_id=record.execution_task_id,
                causation_id=task.task_id,
            )
            return AgentDispatchResult.completed(
                {
                    "execution_task_id": record.execution_task_id,
                    "outcome": "blocked",
                    "risk_level": assessment.effective_risk,
                }
            )
        if assessment.effective_risk == "R0":
            approval = self._create_auto_approval(task, record, plan, assessment)
            grant = issue_execution_grant(
                self.session,
                record=record,
                plan=plan,
                assessment=assessment,
                issued_by="risk_policy:auto",
                approval=approval,
            )
            execution_task = queue_granted_execution(self.session, record, plan, grant)
            ExecutionWorkflowRepository(self.session).append_event(
                record.execution_task_id,
                producer="approval",
                event_type="execution.authorized",
                payload={"grant_id": grant.grant_id, "risk_level": "R0"},
                correlation_id=record.execution_task_id,
                causation_id=task.task_id,
            )
            if self.task_enqueuer is not None:
                from center.backend.app.scheduler.agents import publish_agent_task

                publish_agent_task(self.session, execution_task.task_id, self.task_enqueuer)
            return AgentDispatchResult.completed(
                {
                    "execution_task_id": record.execution_task_id,
                    "outcome": "auto_authorized",
                    "risk_level": "R0",
                    "grant_id": grant.grant_id,
                    "execution_agent_task_id": execution_task.task_id,
                }
            )
        return self._create_approval(task, record, plan, assessment)

    def _create_auto_approval(
        self,
        task: ClaimedAgentTask,
        record: ExecutionTask,
        plan: ExecutionPlanSnapshot,
        assessment: RiskAssessment,
    ) -> ApprovalRequest:
        existing = self.session.scalar(
            select(ApprovalRequest).where(
                ApprovalRequest.incident_id == record.execution_task_id,
                ApprovalRequest.plan_id == plan.plan_id,
                ApprovalRequest.status == "approved",
            )
        )
        if existing is not None:
            return existing
        params = dict((plan.command_scope or {}).get("validated_params") or {})
        if not record.capability_id:
            params["asset_id"] = plan.asset_ids[0]
            snapshot_request = ApprovalAgentRequest(
                incident_id=record.execution_task_id,
                playbook_id=record.playbook_id or "",
                risk_level="R1",
                params=params,
                channel_id="policy",
                approval_group="自动授权策略",
                evidence_revision=plan.evidence_revision or 1,
                actor_user_id=record.requested_by_user_id,
            )
            approval = ApprovalRequest(
                approval_request_id=ApprovalRepository(self.session).next_approval_id(),
                incident_id=record.execution_task_id,
                playbook_id=record.playbook_id or "",
                risk_level="R0",
                status="approved",
                channel_id="policy",
                approval_group="自动授权策略",
                requested_by_user_id=record.requested_by_user_id,
                agent_task_id=task.task_id,
                plan_id=plan.plan_id,
                plan_hash=plan.plan_hash,
                policy_version=assessment.policy_version,
                policy_hash=assessment.policy_hash,
                params=params,
                action_snapshot=bind_approval_license(self.session, build_approval_snapshot(snapshot_request).model_dump(mode="json")),
                decided_at=datetime.now(timezone.utc),
            )
            self.session.add(approval)
            record.approval_request_id = approval.approval_request_id
            self.session.flush()
            self.session.refresh(approval)
            return approval
        tool_name = _plan_tool_name(plan)
        if is_codex_agent_tool(tool_name):
            snapshot = build_codex_agent_snapshot(
                execution_task_id=record.execution_task_id,
                plan_id=plan.plan_id,
                plan_hash=plan.plan_hash,
                asset_ids=[str(value) for value in plan.asset_ids],
                risk_level="R0",
                max_privilege=plan.required_privilege,
            )
            approval = ApprovalRequest(
                approval_request_id=ApprovalRepository(self.session).next_approval_id(),
                incident_id=record.execution_task_id,
                playbook_id=None,
                capability_id=tool_name,
                risk_level="R0",
                status="approved",
                channel_id="policy",
                approval_group="自动授权策略",
                requested_by_user_id=record.requested_by_user_id,
                agent_task_id=task.task_id,
                plan_id=plan.plan_id,
                plan_hash=plan.plan_hash,
                policy_version=assessment.policy_version,
                policy_hash=assessment.policy_hash,
                params={"asset_id": plan.asset_ids[0]},
                action_snapshot=bind_approval_license(self.session, snapshot.model_dump(mode="json")),
                decided_at=datetime.now(timezone.utc),
            )
            self.session.add(approval)
            record.approval_request_id = approval.approval_request_id
            self.session.flush()
            self.session.refresh(approval)
            return approval
        snapshot = build_execution_tool_snapshot(
            execution_task_id=record.execution_task_id,
            plan_id=plan.plan_id,
            plan_hash=plan.plan_hash,
            tool_name=tool_name,
            params=params,
            asset_ids=[str(value) for value in plan.asset_ids],
            risk_level="R0",
        )
        approval_params = {"asset_id": plan.asset_ids[0], **params}
        approval = ApprovalRequest(
            approval_request_id=ApprovalRepository(self.session).next_approval_id(),
            incident_id=record.execution_task_id,
            playbook_id=None,
            capability_id=tool_name,
            risk_level="R0",
            status="approved",
            channel_id="policy",
            approval_group="自动授权策略",
            requested_by_user_id=record.requested_by_user_id,
            agent_task_id=task.task_id,
            plan_id=plan.plan_id,
            plan_hash=plan.plan_hash,
            policy_version=assessment.policy_version,
            policy_hash=assessment.policy_hash,
            params=approval_params,
            action_snapshot=bind_approval_license(self.session, snapshot.model_dump(mode="json")),
            decided_at=datetime.now(timezone.utc),
        )
        self.session.add(approval)
        record.approval_request_id = approval.approval_request_id
        self.session.flush()
        self.session.refresh(approval)
        return approval

    def _create_approval(
        self,
        task: ClaimedAgentTask,
        record: ExecutionTask,
        plan: ExecutionPlanSnapshot,
        assessment: RiskAssessment,
    ) -> AgentDispatchResult:
        params = dict((plan.command_scope or {}).get("validated_params") or {})
        if not record.capability_id:
            params["asset_id"] = plan.asset_ids[0]
            request = ApprovalAgentRequest(
                incident_id=record.execution_task_id,
                playbook_id=record.playbook_id or "",
                risk_level=assessment.effective_risk,
                params=params,
                channel_id="console",
                approval_group="系统管理员" if assessment.effective_risk == "R2" else "运维审批组",
                evidence_revision=plan.evidence_revision or 1,
                actor_user_id=record.requested_by_user_id,
            )
            snapshot = build_approval_snapshot(request)
            approval = ApprovalRepository(self.session).create(
                ApprovalRepository(self.session).next_approval_id(),
                record.execution_task_id,
                ApprovalRequestCreate(
                    playbook_id=request.playbook_id,
                    risk_level="R2" if assessment.effective_risk == "R2" else "R1",
                    channel_id=request.channel_id,
                    approval_group=request.approval_group,
                    params=request.params,
                    action_snapshot=snapshot.model_dump(mode="json"),
                ),
                requested_by_user_id=record.requested_by_user_id,
                agent_task_id=task.task_id,
                commit=False,
            )
            approval.plan_id = plan.plan_id
            approval.plan_hash = plan.plan_hash
            approval.policy_version = assessment.policy_version
            approval.policy_hash = assessment.policy_hash
            record.approval_request_id = approval.approval_request_id
            record.status = "pending_approval"
            record.current_phase = "approval"
            record.version += 1
            self.session.commit()
            ExecutionWorkflowRepository(self.session).append_event(
                record.execution_task_id,
                producer="approval",
                event_type="approval.requested",
                payload={
                    "approval_request_id": approval.approval_request_id,
                    "risk_level": assessment.effective_risk,
                    "plan_id": plan.plan_id,
                },
                correlation_id=record.execution_task_id,
                causation_id=task.task_id,
            )
            return AgentDispatchResult.waiting_external(
                {
                    "execution_task_id": record.execution_task_id,
                    "outcome": "pending_approval",
                    "risk_level": assessment.effective_risk,
                    "approval_request_id": approval.approval_request_id,
                }
            )
        tool_name = _plan_tool_name(plan)
        if is_codex_agent_tool(tool_name):
            snapshot = build_codex_agent_snapshot(
                execution_task_id=record.execution_task_id,
                plan_id=plan.plan_id,
                plan_hash=plan.plan_hash,
                asset_ids=[str(value) for value in plan.asset_ids],
                risk_level=assessment.effective_risk,
                max_privilege=plan.required_privilege,
            )
            approval = ApprovalRepository(self.session).create(
                ApprovalRepository(self.session).next_approval_id(),
                record.execution_task_id,
                ApprovalRequestCreate(
                    capability_id=tool_name,
                    risk_level="R2" if assessment.effective_risk == "R2" else "R1",
                    channel_id="console",
                    approval_group="系统管理员" if assessment.effective_risk == "R2" else "运维审批组",
                    params={"asset_id": plan.asset_ids[0]},
                    action_snapshot=snapshot.model_dump(mode="json"),
                ),
                requested_by_user_id=record.requested_by_user_id,
                agent_task_id=task.task_id,
                commit=False,
            )
            approval.plan_id = plan.plan_id
            approval.plan_hash = plan.plan_hash
            approval.policy_version = assessment.policy_version
            approval.policy_hash = assessment.policy_hash
            record.approval_request_id = approval.approval_request_id
            record.status = "pending_approval"
            record.current_phase = "approval"
            record.version += 1
            self.session.commit()
            ExecutionWorkflowRepository(self.session).append_event(
                record.execution_task_id,
                producer="approval",
                event_type="approval.requested",
                payload={
                    "approval_request_id": approval.approval_request_id,
                    "risk_level": assessment.effective_risk,
                    "plan_id": plan.plan_id,
                },
                correlation_id=record.execution_task_id,
                causation_id=task.task_id,
            )
            return AgentDispatchResult.waiting_external(
                {
                    "execution_task_id": record.execution_task_id,
                    "outcome": "pending_approval",
                    "risk_level": assessment.effective_risk,
                    "approval_request_id": approval.approval_request_id,
                }
            )
        snapshot = build_execution_tool_snapshot(
            execution_task_id=record.execution_task_id,
            plan_id=plan.plan_id,
            plan_hash=plan.plan_hash,
            tool_name=tool_name,
            params=params,
            asset_ids=[str(value) for value in plan.asset_ids],
            risk_level=assessment.effective_risk,
        )
        approval_params = {"asset_id": plan.asset_ids[0], **params}
        approval = ApprovalRepository(self.session).create(
            ApprovalRepository(self.session).next_approval_id(),
            record.execution_task_id,
            ApprovalRequestCreate(
                capability_id=tool_name,
                risk_level="R2" if assessment.effective_risk == "R2" else "R1",
                channel_id="console",
                approval_group="系统管理员" if assessment.effective_risk == "R2" else "运维审批组",
                params=approval_params,
                action_snapshot=snapshot.model_dump(mode="json"),
            ),
            requested_by_user_id=record.requested_by_user_id,
            agent_task_id=task.task_id,
            commit=False,
        )
        approval.plan_id = plan.plan_id
        approval.plan_hash = plan.plan_hash
        approval.policy_version = assessment.policy_version
        approval.policy_hash = assessment.policy_hash
        record.approval_request_id = approval.approval_request_id
        record.status = "pending_approval"
        record.current_phase = "approval"
        record.version += 1
        self.session.commit()
        ExecutionWorkflowRepository(self.session).append_event(
            record.execution_task_id,
            producer="approval",
            event_type="approval.requested",
            payload={
                "approval_request_id": approval.approval_request_id,
                "risk_level": assessment.effective_risk,
                "plan_id": plan.plan_id,
            },
            correlation_id=record.execution_task_id,
            causation_id=task.task_id,
        )
        return AgentDispatchResult.waiting_external(
            {
                "execution_task_id": record.execution_task_id,
                "outcome": "pending_approval",
                "risk_level": assessment.effective_risk,
                "approval_request_id": approval.approval_request_id,
            }
        )

    def _resume_existing(
        self,
        task: ClaimedAgentTask,
        runtime: AgentSession,
        record: ExecutionTask,
        plan: ExecutionPlanSnapshot,
        assessment: RiskAssessment,
    ) -> AgentDispatchResult:
        if record.status in {"pending_approval", "execution_queued", "blocked"}:
            return AgentDispatchResult.completed(
                {
                    "execution_task_id": record.execution_task_id,
                    "outcome": record.status,
                    "risk_level": assessment.effective_risk,
                    "replayed": True,
                }
            )
        return self._apply_policy(task, runtime, record, plan, assessment)

    def _risk_context(self, record: ExecutionTask, plan: ExecutionPlanSnapshot) -> dict[str, Any]:
        context = {
            "execution_task_id": record.execution_task_id,
            "plan": {
                "plan_id": plan.plan_id,
                "plan_hash": plan.plan_hash,
                "objective": plan.objective,
                "asset_ids": list(plan.asset_ids),
                "steps": list(plan.steps),
                "tool_intents": list(plan.tool_intents),
                "command_scope": dict(plan.command_scope),
                "required_privilege": plan.required_privilege,
                "verification_rules": list(plan.verification_rules),
            },
            "deterministic_baseline": {"capability_risk": record.risk_level or "R3"},
            "output_contract": {
                "affected_assets": {
                    "allowed_exact_values": list(plan.asset_ids),
                    "copy_ids_verbatim": True,
                    "forbid_labels_or_hostnames": True,
                }
            },
        }
        assert_no_secret_material(context, path="execution_risk_context")
        return context

    def _resolve_model_client(self, session_id: str) -> AgentModelClient | None:
        if callable(self.model_client) and not hasattr(self.model_client, "call"):
            return self.model_client(session_id)
        return self.model_client  # type: ignore[return-value]


def issue_execution_grant(
    session: Session,
    *,
    record: ExecutionTask,
    plan: ExecutionPlanSnapshot,
    assessment: RiskAssessment,
    issued_by: str,
    approval: ApprovalRequest | None = None,
) -> ExecutionGrant:
    runtime = session.get(AgentSession, record.agent_session_id, populate_existing=True) if record.agent_session_id else None
    if (runtime is None or runtime.status in TERMINAL_SESSION_STATUSES
            or effective_session_runtime_mode(runtime.runtime_mode) != "active"):
        raise ValueError("execution grant is disabled for this runtime mode")
    if assessment.effective_risk != "R0":
        require_remote_writes()
    if assessment.policy_hash != active_policy_snapshot(session).policy_hash:
        raise ValueError("风险策略已变化，请重新评估。")
    now = datetime.now(timezone.utc)
    policy = policy_snapshot_by_hash(session, assessment.policy_hash)
    limits = level_policy(policy.document, assessment.effective_risk)
    tool_names = sorted({str(item["tool_name"]) for item in (plan.tool_intents or [])})
    codex_agent_execution = is_codex_agent_tool(record.capability_id)
    if codex_agent_execution:
        if plan.required_privilege != "read" or assessment.effective_risk != "R0":
            raise ValueError("通用工具仅允许只读检查。")
        tool_names = list(CODEX_EXECUTION_TOOL_NAMES)
    if not record.capability_id:
        tool_names = sorted(set(tool_names) | {"execution.verify.v1"})
    params = dict((plan.command_scope or {}).get("validated_params") or {})
    network_targets = [str(params["target"])] if params.get("target") else []
    if codex_agent_execution:
        allowed_paths = []
        allowed_commands = []
    elif record.capability_id:
        capability = get_execution_capability(_plan_tool_name(plan))
        if (capability.tool_name != record.capability_id or capability.required_privilege != plan.required_privilege
                or RISK_ORDER[assessment.effective_risk] < RISK_ORDER[capability.risk_level]):
            raise ValueError("已注册操作的权限或风险范围已变化。")
        allowed_paths = [str(params["path"])] if params.get("path") else []
        allowed_commands = [step.command for step in capability.render_commands(params)]
    else:
        if not record.playbook_id or record.playbook_id != (plan.command_scope or {}).get("playbook_id"):
            raise ValueError("受控操作范围不一致。")
        allowed_paths = []
        allowed_commands = load_registered_playbook(record.playbook_id).render_commands(params)
    default_max_tool_calls = 16 if codex_agent_execution else 1 if record.capability_id else 4
    max_tool_calls = min(default_max_tool_calls, int(limits["max_tool_calls"]))
    grant_ttl_minutes = min(15, int(limits["grant_ttl_minutes"]))
    grant = ExecutionGrant(
        grant_id=f"grant_{uuid4().hex}",
        execution_task_id=record.execution_task_id,
        plan_id=plan.plan_id,
        plan_hash=plan.plan_hash,
        risk_assessment_id=assessment.risk_assessment_id,
        asset_ids=list(plan.asset_ids),
        allowed_tools=tool_names,
        allowed_commands=allowed_commands,
        allowed_paths=allowed_paths,
        allowed_network_targets=network_targets,
        max_privilege=plan.required_privilege,
        max_tool_calls=max_tool_calls,
        timeout_seconds=300,
        expires_at=now + timedelta(minutes=grant_ttl_minutes),
        issued_by=issued_by,
        approval_request_id=approval.approval_request_id if approval else None,
        created_at=now,
        status="active",
    )
    grant.grant_hash = _grant_digest(grant, assessment)
    existing = session.scalar(select(ExecutionGrant).where(ExecutionGrant.grant_hash == grant.grant_hash))
    if existing is not None:
        return existing
    session.add(grant)
    record_audit(
        session,
        "execution_grant_issued",
        {
            "grant_id": grant.grant_id,
            "execution_task_id": record.execution_task_id,
            "plan_id": plan.plan_id,
            "risk_level": assessment.effective_risk,
        },
        source="agent",
        object_type="execution_grant",
        object_id=grant.grant_id,
        result="success",
        risk_level=assessment.effective_risk,
        summary="已生成一次性执行授权",
    )
    session.flush()
    return grant


def _grant_digest(grant: ExecutionGrant, assessment: RiskAssessment) -> str:
    # Exclude the mutable receipt and counters. Expiry is bounded by the frozen policy below.
    payload = {
        field: getattr(grant, field)
        for field in (
            "execution_task_id", "plan_id", "plan_hash", "risk_assessment_id", "asset_ids", "allowed_tools",
            "allowed_commands", "allowed_paths", "allowed_network_targets", "max_privilege", "max_tool_calls",
            "timeout_seconds", "issued_by", "approval_request_id",
        )
    }
    payload.update(policy_version=assessment.policy_version, policy_hash=assessment.policy_hash)
    assert_no_secret_material(payload, path="execution_grant")
    return sha256_hex(canonical_json(payload))


def verify_grant_terms(session: Session, grant: ExecutionGrant, approval: ApprovalRequest) -> None:
    assessment = session.get(RiskAssessment, grant.risk_assessment_id, populate_existing=True) if grant.risk_assessment_id else None
    current = active_policy_snapshot(session)
    if (
        assessment is None or assessment.plan_id != grant.plan_id or assessment.plan_hash != grant.plan_hash
        or assessment.execution_task_id != grant.execution_task_id or assessment.effective_risk != approval.risk_level
        or assessment.policy_version != approval.policy_version or approval.policy_version != current.version
        or assessment.policy_hash != approval.policy_hash or approval.policy_hash != current.policy_hash
        or grant.grant_hash != _grant_digest(grant, assessment)
    ):
        raise ValueError("执行授权或风险策略已变化，请重新评估。")
    limits = level_policy(current.document, assessment.effective_risk)
    duration = timedelta(minutes=min(15, int(limits["grant_ttl_minutes"])))
    if (
        not 0 <= grant.tool_call_count <= grant.max_tool_calls <= int(limits["max_tool_calls"])
        or grant.max_tool_calls < 1 or len(grant.asset_ids) > int(limits["max_assets"])
        or grant.expires_at - grant.created_at != duration
        or grant.timeout_seconds <= 0 or grant.timeout_seconds > 300
    ):
        raise ValueError("执行授权期限或预算已变化，请重新评估。")


def _plan_tool_name(plan: ExecutionPlanSnapshot) -> str:
    names = [str(item.get("tool_name") or "") for item in (plan.tool_intents or [])]
    names = [name for name in names if name]
    if len(names) != 1:
        raise ValueError("不可变计划必须且只能选择一个已注册执行工具")
    if names[0] == CODEX_AGENT_TOOL_NAME and (plan.command_scope or {}).get("execution_mode") == "codex_agent":
        return names[0]
    capability_id = str((plan.command_scope or {}).get("capability_id") or "")
    if capability_id != names[0]:
        raise ValueError("不可变计划的执行工具范围不一致")
    return names[0]


def queue_granted_execution(
    session: Session, record: ExecutionTask, plan: ExecutionPlanSnapshot, grant: ExecutionGrant,
) -> AgentTask:
    """Both policy and human decisions persist the same one-attempt task before publication."""
    if grant.status != "active" or record.active_plan_id != grant.plan_id or plan.plan_id != grant.plan_id:
        raise ValueError("执行授权无效。")
    queued = AgentRuntimeRepository(session).enqueue_task(
        record.agent_session_id or "",
        "execution_verification",
        "按不可变授权执行并验证任务",
        {
            "workflow_kind": "operator_execution",
            "execution_task_id": record.execution_task_id,
            "plan_id": plan.plan_id,
            "grant_id": grant.grant_id,
        },
        f"execution-run:{record.execution_task_id}:{grant.grant_hash}",
        max_attempts=1,
        commit=False,
    )
    record.status = "execution_queued"
    record.current_phase = "execution"
    record.version += 1
    session.flush()
    return queued


def decide_execution_plan(session: Session, approval: ApprovalRequest) -> AgentTask | None:
    """Apply the claimed console decision inside the caller's transaction."""
    record = session.get(ExecutionTask, approval.incident_id, with_for_update=True, populate_existing=True)
    if (
        record is None or record.status != "pending_approval"
        or record.active_plan_id != approval.plan_id
        or record.approval_request_id != approval.approval_request_id
        or record.requested_by_user_id != approval.requested_by_user_id
        or not record.agent_session_id or not approval.agent_task_id
    ):
        raise ValueError("审批绑定的任务或计划已失效。")
    previous = session.get(AgentTask, approval.agent_task_id, populate_existing=True)
    if (previous is None or previous.session_id != record.agent_session_id
            or previous.agent_type != "approval" or previous.status != "waiting_external"
            or previous.input_refs.get("plan_id") != approval.plan_id
            or previous.input_refs.get("execution_task_id") != record.execution_task_id):
        raise ValueError("审批任务已失效。")
    queued = None
    details = {"approval_request_id": approval.approval_request_id, "decision": approval.status}
    if approval.status == "approved":
        plan = session.get(ExecutionPlanSnapshot, approval.plan_id, populate_existing=True)
        assessment = session.scalar(
            select(RiskAssessment).where(
                RiskAssessment.execution_task_id == approval.incident_id,
                RiskAssessment.plan_id == approval.plan_id,
                RiskAssessment.plan_hash == approval.plan_hash,
                RiskAssessment.policy_hash == approval.policy_hash,
                RiskAssessment.policy_version == approval.policy_version,
                RiskAssessment.effective_risk == approval.risk_level,
            )
        )
        if (plan is None or assessment is None or plan.plan_hash != approval.plan_hash
                or plan.execution_task_id != record.execution_task_id
                or approval.risk_level not in {"R1", "R2"}):
            raise ValueError("审批绑定的计划或风险策略已失效。")
        grant = issue_execution_grant(
            session, record=record, plan=plan, assessment=assessment,
            issued_by=f"user:{approval.decided_by_user_id}", approval=approval,
        )
        queued = queue_granted_execution(session, record, plan, grant)
        details["grant_id"] = grant.grant_id
    else:
        record.status = "rejected"
        record.current_phase = "completed"
        record.version += 1
        for grant in session.scalars(select(ExecutionGrant).where(
            ExecutionGrant.execution_task_id == record.execution_task_id, ExecutionGrant.status == "active",
        )):
            grant.status = "revoked"
    ExecutionWorkflowRepository(session).append_event(
        record.execution_task_id, producer="approval", event_type="approval.decided",
        payload=details, correlation_id=record.execution_task_id, causation_id=approval.agent_task_id,
        commit=False,
    )
    return queued


__all__ = [
    "ExecutionRiskApprovalAgent",
    "POLICY_HASH",
    "POLICY_VERSION",
    "RiskPolicyEngine",
    "RiskPolicyResult",
    "decide_execution_plan",
    "issue_execution_grant",
]

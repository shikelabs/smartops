from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any

from pydantic import Field
from sqlalchemy import select

from aiops_common.agent_contracts import DiagnosisResult
from aiops_common.ai_context import AIDataPolicy
from aiops_common.safe_text import assert_no_secret_material
from center.backend.app.agents.contracts import AgentEventEnvelope
from center.backend.app.agents.diagnosis_context import (
    DiagnosisContext,
    DiagnosisContextBuilder,
    DiagnosisRequest,
)
from center.backend.app.agents.model_client import AgentModelClient
from center.backend.app.agents.modes import effective_session_runtime_mode
from center.backend.app.agents.repository import AgentRuntimeRepository, ClaimedAgentTask
from center.backend.app.agents.runtime import AgentDispatchResult
from center.backend.app.agents.tool_registry import ToolRegistry
from center.backend.app.agents.tools import ToolDefinition, ToolExecutionContext, ToolResult
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import AgentSession, AgentTask, Incident
from center.backend.app.services.auth_log_windows import authentication_target_is_current
from center.backend.app.services.diagnosis_analyses import DiagnosisAnalysisRepository


class DiagnosisPolicyError(ValueError):
    category = "diagnosis_policy_violation"
    retryable = False


class _DiagnosisExecutionContext(ToolExecutionContext):
    # This worker's lease is local only, never part of tool inputs or audit.
    lease_token: str = Field(exclude=True, repr=False)


class DiagnosisAgent:
    def __init__(
        self,
        session: Any,
        *,
        model_client: AgentModelClient | Callable[[str], AgentModelClient | None] | None = None,
        context_builder: DiagnosisContextBuilder | None = None,
    ) -> None:
        self.session = session
        self.model_client = model_client
        self.context_builder = context_builder or DiagnosisContextBuilder(session)
        self.tool_registry = ToolRegistry(session)
        self.tool_registry.register(
            ToolDefinition(
                name="diagnosis.analyze",
                version="v1",
                description="基于受控证据生成结构化诊断，不创建审批或执行操作",
                risk_level="R0",
                side_effect=False,
                allowed_agents=frozenset({"diagnosis"}),
                required_roles=frozenset(),
                timeout_seconds=90,
                idempotent=True,
                audit_category="agent.diagnosis.analyze",
            ),
            input_schema=DiagnosisRequest,
            handler=self._analyze,
            safe_summary=self._safe_summary,
        )

    def run(self, task: ClaimedAgentTask) -> AgentDispatchResult:
        if task.agent_type != "diagnosis":
            raise ValueError("diagnosis agent received a task for another agent")
        runtime_session = self.session.get(AgentSession, task.session_id)
        if runtime_session is None or effective_session_runtime_mode(runtime_session.runtime_mode) not in {"diagnosis", "active"}:
            raise ValueError("diagnosis agent takeover is disabled for this runtime mode")
        result = self.tool_registry.invoke(
            "diagnosis.analyze.v1",
            _DiagnosisExecutionContext(
                lease_token=task.lease_token,
                session_id=task.session_id,
                task_id=task.task_id,
                step_id=task.step_id,
                agent_type="diagnosis",
                actor_user_id=None,
                actor_role=None,
                idempotency_key=task.task_id,
                expected_risk_level="R0",
            ),
            task.input_refs,
        )
        output_summary = dict(result.output_summary)
        self._publish_result_event(task, output_summary)
        return AgentDispatchResult.completed(output_summary)

    def _analyze(
        self,
        context: _DiagnosisExecutionContext,
        request: DiagnosisRequest,
        _timeout_seconds: int,
    ) -> dict[str, Any]:
        self._check_claim(context, request)
        incident = self.session.get(Incident, request.incident_id, populate_existing=True)
        if incident is None or incident.status != "open":
            raise DiagnosisPolicyError("diagnosis requires an open incident")
        if (incident.evidence_revision != request.evidence_revision
                or not authentication_target_is_current(self.session, incident)):
            return {
                "outcome": "stale",
                "incident_id": request.incident_id,
                "analysis_id": None,
                "evidence_revision": request.evidence_revision,
                "diagnosis_round": request.diagnosis_round,
                "is_final": False,
                "needs_action": False,
                "severity": incident.severity,
                "confidence": 0.0,
                "recommended_playbook_ids": [],
                "requested_observation": None,
            }

        guard = GuardClient()
        license_scope = guard.authorization_scope(self.session, "ai_analysis")
        if license_scope is None:
            raise DiagnosisPolicyError("diagnosis license unavailable")
        diagnosis_context = self.context_builder.build(
            request,
            session_id=context.session_id,
            data_policy=AIDataPolicy(request.data_policy),
        )
        request_id = f"aireq:{context.task_id}"
        model_client = self._resolve_model_client(context.session_id)
        repository = DiagnosisAnalysisRepository(self.session)
        analysis = repository.replay(request, diagnosis_context, context.task_id, request_id)
        if analysis is None:
            result = model_client.call(
                workload="incident_diagnosis",
                request_id=request_id,
                context=diagnosis_context.model_dump(mode="json"),
                response_type=DiagnosisResult,
            )
            if not isinstance(result, DiagnosisResult):
                result = DiagnosisResult.model_validate(result)
            self._validate_result(result, diagnosis_context)
            assert_no_secret_material(result.model_dump(mode="json"), path="diagnosis_result")

        # A model call can outlive the license, lease, rollout stage, or evidence.
        # Take short locks only after the remote call has returned.
        if callable(self.model_client):
            self._resolve_model_client(context.session_id)
        if license_scope != guard.authorization_scope(self.session, "ai_analysis"):
            raise DiagnosisPolicyError("diagnosis license scope changed")
        self._check_claim(context, request, lock=True)
        current = self.session.scalar(
            select(Incident.incident_id).where(
                Incident.incident_id == request.incident_id,
                Incident.evidence_revision == request.evidence_revision,
                Incident.status == "open",
            ).with_for_update()
        )
        if current is None or not authentication_target_is_current(self.session, incident):
            raise DiagnosisPolicyError("diagnosis evidence is no longer current")
        if analysis is None:
            analysis = repository.persist(
                request,
                result,
                context=diagnosis_context,
                task_id=context.task_id,
                request_id=request_id,
                is_final=result.requested_observation is None,
                license_scope=license_scope,
            )
        # Even on a race, the persisted decision is the single authoritative result.
        result = repository.result(analysis)
        self._validate_result(result, diagnosis_context)
        assert_no_secret_material(result.model_dump(mode="json"), path="diagnosis_result")
        is_final = analysis.is_final
        if not is_final:
            outcome = "observation_requested"
        else:
            outcome = "final_actionable" if result.needs_action else "final_no_action"
        requested_observation = result.requested_observation
        return {
            "outcome": outcome,
            "incident_id": request.incident_id,
            "analysis_id": analysis.analysis_id,
            "evidence_revision": request.evidence_revision,
            "diagnosis_round": request.diagnosis_round,
            "is_final": is_final,
            "needs_action": bool(result.needs_action),
            "severity": result.severity,
            "confidence": result.confidence,
            "recommended_playbook_ids": [
                item.playbook_id for item in result.recommended_playbooks
            ],
            "requested_observation": (
                {
                    "template_id": requested_observation.template_id,
                    "asset_ids": requested_observation.asset_ids,
                }
                if requested_observation is not None
                else None
            ),
        }

    def _check_claim(
        self, context: _DiagnosisExecutionContext, request: DiagnosisRequest, *, lock: bool = False
    ) -> None:
        statement = (
            select(AgentTask.input_refs, AgentSession.runtime_mode)
            .join(AgentSession, AgentTask.session_id == AgentSession.session_id)
            .where(
                AgentTask.task_id == context.task_id,
                AgentTask.session_id == context.session_id,
                AgentTask.status == "running",
                AgentTask.lease_token == context.lease_token,
                AgentTask.lease_expires_at >= datetime.now(timezone.utc),
                AgentSession.incident_id == request.incident_id,
                AgentSession.status == "running",
            )
        )
        claim = self.session.execute(statement.with_for_update() if lock else statement).one_or_none()
        if (
            claim is None
            or effective_session_runtime_mode(claim.runtime_mode) not in {"diagnosis", "active"}
            or DiagnosisRequest.model_validate(claim.input_refs) != request
        ):
            raise DiagnosisPolicyError("diagnosis task is no longer authorized")

    def _resolve_model_client(
        self,
        session_id: str,
    ) -> AgentModelClient:
        if self.model_client is None:
            raise DiagnosisPolicyError("diagnosis model client is unavailable")
        if callable(self.model_client):
            client = self.model_client(session_id)
            if client is None:
                raise DiagnosisPolicyError("diagnosis model client is unavailable for this session")
            return client
        return self.model_client

    @staticmethod
    def _safe_summary(output: dict[str, Any]) -> ToolResult:
        object_refs = {"incident_id": str(output["incident_id"])}
        if output.get("analysis_id"):
            object_refs["analysis_id"] = str(output["analysis_id"])
        return ToolResult(
            status="success",
            output_summary={
                "outcome": output["outcome"],
                "incident_id": output["incident_id"],
                "analysis_id": output.get("analysis_id"),
                "evidence_revision": output["evidence_revision"],
                "diagnosis_round": output["diagnosis_round"],
                "is_final": output["is_final"],
                "needs_action": output["needs_action"],
                "severity": output["severity"],
                "confidence": output["confidence"],
                "recommended_playbook_ids": output["recommended_playbook_ids"],
                "requested_observation": output.get("requested_observation"),
            },
            object_refs=object_refs,
        )

    @staticmethod
    def _validate_result(result: DiagnosisResult, context: DiagnosisContext) -> None:
        dynamic = context.dynamic_evidence
        allowed_evidence = {
            str(item["evidence_id"]) for item in dynamic.get("events", [])
        }
        cited = [item.evidence_id for item in result.evidence]
        if len(cited) != len(set(cited)):
            raise DiagnosisPolicyError("diagnosis contains duplicate evidence references")
        unknown_evidence = sorted(set(cited) - allowed_evidence)
        if unknown_evidence:
            raise DiagnosisPolicyError("diagnosis references evidence outside the supplied context")

        assets = {str(item["asset_id"]): str(item["asset_type"]) for item in dynamic.get("assets", [])}
        templates = {
            str(item["template_id"]): item
            for item in context.capabilities.get("observation_templates", [])
        }
        playbooks = {
            str(item["playbook_id"]): item
            for item in context.capabilities.get("playbooks", [])
        }

        observation = result.requested_observation
        if observation is not None:
            template = templates.get(observation.template_id)
            if template is None:
                raise DiagnosisPolicyError("diagnosis requested an unregistered observation template")
            if not observation.asset_ids or not set(observation.asset_ids).issubset(assets):
                raise DiagnosisPolicyError("diagnosis requested observation outside the incident asset scope")
            target_types = set(template.get("target_asset_types") or [])
            if any(assets[asset_id] not in target_types for asset_id in observation.asset_ids):
                raise DiagnosisPolicyError("observation template is incompatible with a requested asset")
            if result.needs_action or result.recommended_playbooks:
                raise DiagnosisPolicyError("observation request cannot also authorize remediation")

        recommended_ids = [item.playbook_id for item in result.recommended_playbooks]
        if len(recommended_ids) != len(set(recommended_ids)):
            raise DiagnosisPolicyError("diagnosis contains duplicate Playbook recommendations")
        for recommendation in result.recommended_playbooks:
            metadata = playbooks.get(recommendation.playbook_id)
            if metadata is None:
                raise DiagnosisPolicyError("diagnosis recommended an unregistered or incompatible Playbook")
            schemas = metadata.get("params") or {}
            if set(recommendation.params) - set(schemas):
                raise DiagnosisPolicyError("diagnosis supplied an undeclared Playbook parameter")
            for name, value in recommendation.params.items():
                allowed = set((schemas.get(name) or {}).get("allowed") or [])
                if allowed and value not in allowed:
                    raise DiagnosisPolicyError("diagnosis supplied a Playbook parameter outside its allowlist")
        suggested_playbooks = {
            item.playbook_id
            for item in result.suggested_actions
            if item.kind == "playbook" and item.playbook_id is not None
        }
        if not suggested_playbooks.issubset(set(recommended_ids)):
            raise DiagnosisPolicyError("suggested Playbook is not present in recommended_playbooks")
        if result.needs_action and (not result.evidence or not result.recommended_playbooks):
            raise DiagnosisPolicyError("actionable diagnosis requires evidence and a registered Playbook")
        if not result.needs_action and result.recommended_playbooks:
            raise DiagnosisPolicyError("non-actionable diagnosis cannot recommend a Playbook")

    def _publish_result_event(
        self,
        task: ClaimedAgentTask,
        output: dict[str, Any],
    ) -> None:
        event_type = {
            "stale": "diagnosis.stale",
            "observation_requested": "diagnosis.observation_requested",
            "final_actionable": "diagnosis.completed",
            "final_no_action": "diagnosis.completed",
            "evidence_insufficient": "diagnosis.blocked",
        }[str(output["outcome"])]
        event_key = f"{task.task_id}:{event_type}".encode("utf-8")
        payload = {
            "task_id": task.task_id,
            "incident_id": output["incident_id"],
            "analysis_id": output.get("analysis_id"),
            "outcome": output["outcome"],
            "evidence_revision": output["evidence_revision"],
            "diagnosis_round": output["diagnosis_round"],
            "is_final": output["is_final"],
            "needs_action": output["needs_action"],
            "severity": output["severity"],
            "confidence": output["confidence"],
            "recommended_playbook_ids": output["recommended_playbook_ids"],
            "requested_observation": output.get("requested_observation"),
        }
        AgentRuntimeRepository(self.session).append_event(
            AgentEventEnvelope(
                event_id=f"agevt_{sha256(event_key).hexdigest()[:32]}",
                session_id=task.session_id,
                event_type=event_type,
                producer="diagnosis",
                correlation_id=str(output["incident_id"]),
                causation_id=task.task_id,
                payload=payload,
            )
        )


__all__ = ["DiagnosisAgent", "DiagnosisPolicyError", "DiagnosisRequest"]

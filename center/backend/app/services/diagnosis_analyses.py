from __future__ import annotations

from hashlib import sha256
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aiops_common.agent_contracts import DiagnosisResult
from aiops_common.crypto import canonical_json
from aiops_common.safe_text import assert_no_secret_material
from center.backend.app.agents.diagnosis_context import DiagnosisContext, DiagnosisRequest
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import AIAnalysisRecord, AgentSession, AgentStep, AgentTask
from center.backend.app.services.audit import record_audit


class DiagnosisAnalysisRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    @staticmethod
    def _context_hash(context: DiagnosisContext) -> str:
        return sha256(canonical_json(context.model_dump(mode="json")).encode("utf-8")).hexdigest()

    def replay(
        self, request: DiagnosisRequest, context: DiagnosisContext, task_id: str, request_id: str
    ) -> AIAnalysisRecord | None:
        """Look up only this task's result, with the same outbound scope and evidence."""
        record = self.session.scalar(
            select(AIAnalysisRecord).where(
                (AIAnalysisRecord.request_id == request_id) | (AIAnalysisRecord.agent_task_id == task_id)
            ).execution_options(populate_existing=True)
        )
        if record is None:
            return None
        audit = record.request_audit or {}
        if (
            record.agent_task_id != task_id
            or record.request_id != request_id
            or record.incident_id != request.incident_id
            or record.evidence_revision != request.evidence_revision
            or record.diagnosis_round != request.diagnosis_round
            or record.data_policy != request.data_policy
            or record.prompt_version != context.prompt_version
            or not audit.get("license_scope")
            or audit["license_scope"] != GuardClient().authorization_scope(self.session, "ai_analysis")
            or audit.get("request_id") != request_id
            or audit.get("workload") != "incident_diagnosis"
            or audit.get("data_policy") != request.data_policy
            or audit.get("prompt_version") != context.prompt_version
            or audit.get("context_hash") != self._context_hash(context)
        ):
            raise ValueError("diagnosis request id was reused with different provenance")
        self.result(record).validate_references(context.dynamic_evidence)
        return record

    @staticmethod
    def result(record: AIAnalysisRecord) -> DiagnosisResult:
        payload = dict(record.response_payload)
        if payload.pop("incident_id", None) != record.incident_id:
            raise ValueError("diagnosis incident mismatch")
        approval = payload.pop("approval_required", None)
        human = payload.pop("need_human_approval", None)
        result = DiagnosisResult.model_validate(payload)
        actionable = bool(record.is_final and result.needs_action and result.recommended_playbooks)
        if (
            record.is_final != (result.requested_observation is None)
            or human is not actionable or approval is not actionable
        ):
            raise ValueError("inconsistent diagnosis result")
        return result

    def persist(
        self,
        request: DiagnosisRequest,
        result: DiagnosisResult,
        *,
        context: DiagnosisContext,
        task_id: str,
        step_id: str,
        request_id: str,
        is_final: bool,
        license_scope: str,
        latency_ms: int,
    ) -> AIAnalysisRecord:
        existing = self.replay(request, context, task_id, request_id)
        if existing is not None:
            return existing

        response_payload = result.model_dump(mode="json")
        approval_required = bool(
            is_final and result.needs_action and result.recommended_playbooks
        )
        response_payload.update(
            {
                "incident_id": request.incident_id,
                "need_human_approval": approval_required,
                "approval_required": approval_required,
            }
        )
        calls, decision = self.session.execute(
            select(AgentSession.model_call_count, AgentStep.decision)
            .select_from(AgentSession)
            .join(AgentTask, AgentTask.session_id == AgentSession.session_id)
            .join(AgentStep, (AgentStep.task_id == AgentTask.task_id) & (AgentStep.step_id == step_id))
            .where(AgentTask.task_id == task_id)
        ).one()
        usage = next((item.get("total_tokens") for item in reversed((decision or {}).get("model_calls", []))
                      if item.get("request_id") == request_id and item.get("result") == "success"), None)
        request_audit = {
            "latency_ms": latency_ms,
            "session_model_calls": calls,
            **context.outbound_audit,
            "request_id": request_id,
            "license_scope": license_scope,
            "context_hash": self._context_hash(context),
            "workload": "incident_diagnosis",
            "prompt_version": context.prompt_version,
        }
        if type(usage) is int and usage >= 0:
            request_audit["total_tokens"] = usage
        assert_no_secret_material(response_payload, path="diagnosis_analysis.response_payload")
        assert_no_secret_material(request_audit, path="diagnosis_analysis.request_audit")

        record = AIAnalysisRecord(
            analysis_id=f"analysis_{uuid4().hex[:20]}",
            incident_id=request.incident_id,
            data_policy=str(context.outbound_audit["data_policy"]),
            request_audit=request_audit,
            response_payload=response_payload,
            agent_task_id=task_id,
            evidence_revision=request.evidence_revision,
            diagnosis_round=request.diagnosis_round,
            request_id=request_id,
            is_final=is_final,
            prompt_version=context.prompt_version,
        )
        self.session.add(record)
        record_audit(
            self.session,
            "agent_diagnosis_analysis_created",
            {
                "analysis_id": record.analysis_id,
                "incident_id": request.incident_id,
                "task_id": task_id,
                "evidence_revision": request.evidence_revision,
                "diagnosis_round": request.diagnosis_round,
                "is_final": is_final,
            },
            source="agent_runtime",
            object_type="ai_analysis",
            object_id=record.analysis_id,
            result="success",
            risk_level="R0",
            summary="诊断 Agent 已生成结构化分析",
        )
        try:
            self.session.commit()
        except IntegrityError:
            self.session.rollback()
            existing = self.replay(request, context, task_id, request_id)
            if existing is None:
                raise
            return existing
        self.session.refresh(record)
        return record

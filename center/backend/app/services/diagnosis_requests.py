"""Authenticated console requests for incident diagnosis."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from center.backend.app.agents.diagnosis_context import DiagnosisContextBuilder, DiagnosisRequest
from center.backend.app.agents.model_client import MAX_CALLS_PER_SESSION
from center.backend.app.agents.modes import configured_agent_runtime_mode, effective_session_runtime_mode
from center.backend.app.agents.repository import ACTIVE_TASK_STATUSES, TERMINAL_SESSION_STATUSES, AgentRuntimeRepository
from center.backend.app.agents.supervisor_repository import MAX_FOLLOWUP_ROUNDS, ensure_supervisor_state
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import AIAnalysisRecord, AgentSession, AgentSupervisorState, AgentTask, Incident
from center.backend.app.services.diagnosis_analyses import DiagnosisAnalysisRepository
from center.backend.app.services.incidents import IncidentRepository, analysis_to_dict
from center.backend.app.services.manual_analysis import AnalysisConflict


def request_diagnosis(
    session: Session,
    incident: Incident,
    *,
    data_policy: str = "strict",
    source: str = "manual",
    runtime_mode: str | None = None,
) -> dict[str, Any]:
    mode = effective_session_runtime_mode(runtime_mode) if runtime_mode else configured_agent_runtime_mode()
    if mode not in {"diagnosis", "active"} or not GuardClient().authorized_claims(session, "ai_analysis"):
        raise AnalysisConflict("诊断暂不可用，请检查当前阶段及授权。")
    if incident.status != "open":
        raise AnalysisConflict("事件已关闭，无法继续分析。")
    existing = IncidentRepository(session).latest_final_analysis(incident)
    if existing is not None and existing.agent_task_id:
        owner = session.get(AgentTask, existing.agent_task_id)
        if owner is None or existing.data_policy != data_policy:
            raise AnalysisConflict("当前证据已有其他数据策略的分析，请在事件详情中核对。")
        try:
            request = DiagnosisRequest.model_validate(owner.input_refs)
            context = DiagnosisContextBuilder(session).build(request)
            records = DiagnosisAnalysisRepository(session)
            if records.replay(request, context, owner.task_id, f"aireq:{owner.task_id}") is None:
                raise ValueError("missing analysis")
            records.result(existing)
        except ValueError:
            raise AnalysisConflict("分析依据已变化，请更新巡检证据后重新分析。") from None
        return analysis_to_dict(existing)

    runtime = AgentRuntimeRepository(session)
    agent_session = runtime.diagnosis_session(
        incident.incident_id, incident.evidence_revision, incident.asset_ids or [], mode, source
    )
    if agent_session.status in TERMINAL_SESSION_STATUSES:
        raise AnalysisConflict("本轮诊断已停止，请核对任务记录或更新巡检证据。")
    ensure_supervisor_state(session, agent_session.session_id)
    task = runtime.enqueue_task(
        session_id=agent_session.session_id,
        agent_type="diagnosis",
        objective=f"诊断事件 {incident.incident_id}",
        input_refs={
            "incident_id": incident.incident_id,
            "evidence_revision": incident.evidence_revision,
            "diagnosis_round": 0,
            "data_policy": data_policy,
        },
        idempotency_key=(
            f"session:{agent_session.session_id}:incident:{incident.incident_id}:"
            f"revision:{incident.evidence_revision}:diagnosis:0"
        ),
    )
    if task.input_refs.get("data_policy", "strict") != data_policy:
        raise AnalysisConflict("当前证据正在按其他数据策略分析，未扩大数据范围。")
    if task.status not in ACTIVE_TASK_STATUSES and task.status != "succeeded":
        raise AnalysisConflict("本轮诊断已停止，请核对任务记录或更新巡检证据。")
    # The queued payload keeps the LatestAnalysis response contract so the
    # console renders a "分析中" state instead of a misleading "无需审批".
    return {
        "incident_id": incident.incident_id,
        "status": "queued",
        "message": "诊断已受理，后台分析进行中",
        "diagnosis_task_id": task.task_id,
        "analysis_id": "",
        "summary": "AI 分析进行中，结果生成后将在事件详情中呈现。",
        "severity": incident.severity,
        "confidence": None,
        "possible_causes": [],
        "evidence": [],
        "suggested_actions": [],
        "recommended_playbooks": [],
        "need_human_approval": False,
        "approval_required": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def _latest_diagnoses(session: Session, incident_ids: list[str] | None = None):
    """Share the same live evidence and latest-task selection for the brief and incident details."""
    final = select(AIAnalysisRecord.analysis_id).where(
        AIAnalysisRecord.incident_id == Incident.incident_id,
        AIAnalysisRecord.evidence_revision == Incident.evidence_revision,
        AIAnalysisRecord.is_final.is_(True),
    ).exists()
    query = (
        select(
            AgentSession.incident_id, AgentSession.evidence_revision, AgentSession.model_call_count,
            AgentSession.status.label("session_status"), AgentTask.status, AgentTask.error_category,
            AgentSupervisorState.stage, AgentSupervisorState.diagnosis_round, AgentSupervisorState.max_diagnosis_rounds,
            Incident.severity, Incident.updated_at,
            func.row_number().over(
                partition_by=AgentSession.incident_id,
                order_by=(AgentTask.created_at.desc(), AgentTask.task_id.desc()),
            ).label("position"),
        ).join_from(AgentSession, AgentTask, AgentSession.session_id == AgentTask.session_id)
        .outerjoin(AgentSupervisorState, AgentSupervisorState.session_id == AgentSession.session_id)
        .join(Incident, Incident.incident_id == AgentSession.incident_id)
        .where(
            Incident.status == "open", ~final,
            AgentSession.evidence_revision == Incident.evidence_revision,
            AgentSession.runtime_mode.in_({"diagnosis", "active"}),
            AgentTask.agent_type == "diagnosis",
        )
    )
    if incident_ids is not None:
        query = query.where(AgentSession.incident_id.in_(incident_ids))
    latest = query.subquery()
    return session.execute(select(latest).where(latest.c.position == 1).order_by(
        case({"critical": 4, "high": 3, "medium": 2, "low": 1}, value=latest.c.severity, else_=0).desc(),
        latest.c.updated_at.desc(), latest.c.incident_id,
    ))


def _diagnosis_state(task: Any, allowed: bool) -> str:
    if not allowed:
        return "unavailable"
    if task.error_category == "budget_exhausted":
        return "budget_exhausted"
    if (task.session_status in TERMINAL_SESSION_STATUSES or task.stage == "blocked"
            or task.status in {"failed", "cancelled"}):
        return "failed"
    if task.stage == "observing":
        return "observing"
    if task.status in {"queued", "retryable"}:
        return "queued"
    return "running"


def investigation_summary(session: Session) -> dict[str, Any]:
    """Count incidents, never follow-up rounds. Link to just one current revision."""
    result = {"active": 0, "observing": 0, "blocked": 0, "focus": None}
    if configured_agent_runtime_mode() not in {"diagnosis", "active"}:
        return result
    allowed = GuardClient().check_persisted_feature(session, "ai_analysis")
    for task in _latest_diagnoses(session):
        state = _diagnosis_state(task, allowed)
        if result["focus"] is None:
            result["focus"] = {"incident_id": task.incident_id, "evidence_revision": task.evidence_revision}
        if state in {"queued", "running", "observing"}:
            result["active"] += 1
            result["observing"] += int(state == "observing")
        else:
            result["blocked"] += 1
    return result


def attach_diagnosis_progress(session: Session, items: list[dict[str, Any]]) -> None:
    """Project the latest workflow into bounded public values. Never expose errors or prompts."""
    pending = {item["incident_id"]: item for item in items if item["status"] == "open" and not item.get("latest_analysis")}
    if not pending or configured_agent_runtime_mode() not in {"diagnosis", "active"}:
        return
    allowed = GuardClient().check_persisted_feature(session, "ai_analysis")
    for task in _latest_diagnoses(session, list(pending)):
        item = pending.get(task.incident_id)
        if item is None or item.get("evidence_revision") != task.evidence_revision:
            continue
        item["diagnosis"] = {
            "state": _diagnosis_state(task, allowed), "model_calls": task.model_call_count,
            "max_model_calls": MAX_CALLS_PER_SESSION,
            "followup_round": task.diagnosis_round or 0,
            "max_followup_rounds": task.max_diagnosis_rounds if task.max_diagnosis_rounds is not None else MAX_FOLLOWUP_ROUNDS,
        }

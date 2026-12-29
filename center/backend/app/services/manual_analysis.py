"""Bounded, synchronous analysis for the off and shadow compatibility path."""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Any
from uuid import uuid4

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aiops_common.ai_context import AIDataPolicy, build_incident_context
from aiops_common.crypto import canonical_json
from aiops_common.diagnosis_instructions import DIAGNOSIS_VERSIONS
from aiops_common.safe_text import assert_no_secret_material
from center.backend.app.analyzer.provider import AIAnalysisProvider, AIProviderError, SmartOpsManagedAIProvider
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import AIAnalysisRecord, Incident, LogEvent
from center.backend.app.services.auth_log_windows import authentication_target_is_current
from center.backend.app.services.audit import record_audit
from center.backend.app.services.licenses import LicenseStatusRepository
from center.backend.app.services.log_evidence import as_rule_event

MANUAL_CONTRACT = "manual-analysis-v1"
# The compatibility provider uses a 30-second timeout. Abandoned reservations expire
# without authorizing their previous owner to save a late response.
RESERVATION_TTL = timedelta(minutes=5)


class AnalysisConflict(AIProviderError):
    pass


def _scope(session: Session) -> str:
    scope = GuardClient().authorization_scope(session, "ai_analysis")
    if scope is None:
        raise AIProviderError("当前许可不允许 AI 分析。")
    return scope


def _validate(value: Any) -> None:
    try:
        assert_no_secret_material(value, path="manual_analysis")
    except ValueError:
        raise AIProviderError("分析数据未通过安全检查。") from None


def _context(session: Session, incident: Incident, policy: str, provider: AIAnalysisProvider):
    evidence = incident.evidence if isinstance(incident.evidence, dict) else {}
    events = session.scalars(
        select(LogEvent).where(
            LogEvent.event_id.in_(evidence.get("event_ids") or []),
            LogEvent.asset_id.in_(incident.asset_ids or []),
        ).order_by(LogEvent.timestamp, LogEvent.event_id)
    )
    context, outbound = build_incident_context(
        incident_id=incident.incident_id, title=incident.title, asset_ids=incident.asset_ids or [],
        events=[as_rule_event(event) for event in events], policy=AIDataPolicy(policy),
    )
    audit = {**provider.audit_metadata(), **asdict(outbound)}
    if isinstance(provider, SmartOpsManagedAIProvider):
        locale = LicenseStatusRepository(session).diagnosis_locale()
        if locale:
            context["prompt_version"] = audit["prompt_version"] = DIAGNOSIS_VERSIONS[locale]
    _validate([context, audit])
    return context, audit


def analyze(session: Session, incident: Incident, policy: str, provider: AIAnalysisProvider) -> dict[str, Any]:
    from center.backend.app.services.incidents import IncidentRepository, analysis_requires_approval

    scope = _scope(session)
    if incident.status != "open":
        raise AnalysisConflict("事件已关闭，无法继续分析。")
    incident_id, revision = incident.incident_id, incident.evidence_revision
    context, audit = _context(session, incident, policy, provider)
    digest = sha256(canonical_json({
        "contract": MANUAL_CONTRACT, "scope": scope, "revision": revision,
        "policy": policy, "outbound": context, "audit": audit,
    }).encode()).hexdigest()
    audit.update(context_hash=digest, license_scope=scope)

    def require_current(*, lock: bool = False) -> None:
        current = select(Incident.incident_id).where(
            Incident.incident_id == incident_id, Incident.status == "open", Incident.evidence_revision == revision,
        )
        if (session.scalar(current.with_for_update() if lock else current) is None
                or not authentication_target_is_current(session, incident)):
            raise AnalysisConflict("事件或证据已更新，请刷新后重新分析。")

    def cached_result() -> dict[str, Any] | None:
        latest = IncidentRepository(session).latest_final_analysis(incident)
        if (
            latest is not None and latest.agent_task_id is None and latest.evidence_revision == revision
            and latest.prompt_version == MANUAL_CONTRACT and latest.data_policy == policy
            and latest.request_audit == audit and latest.response_payload.get("incident_id") == incident_id
        ):
            require_current()
            _validate(latest.response_payload)
            return dict(latest.response_payload)
        return None

    if result := cached_result():
        return result

    # One short-lived, non-final row per revision. No row lock is held over HTTP.
    key = "pending:" + sha256(canonical_json([incident_id, revision]).encode()).hexdigest()
    owner = "analysis_" + uuid4().hex
    pending = (AIAnalysisRecord.request_id == key, AIAnalysisRecord.is_final.is_(False))
    session.execute(delete(AIAnalysisRecord).where(
        *pending, AIAnalysisRecord.created_at < datetime.utcnow() - RESERVATION_TTL,
    ).execution_options(synchronize_session=False))
    session.add(AIAnalysisRecord(
        analysis_id=owner, incident_id=incident_id, evidence_revision=revision, data_policy=policy,
        request_id=key, is_final=False, prompt_version=MANUAL_CONTRACT, request_audit=audit,
        response_payload={},
    ))
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise AnalysisConflict("当前证据正在分析，请稍后刷新。") from None

    owned = (*pending, AIAnalysisRecord.analysis_id == owner)
    try:
        # A faster worker may have finished after our first lookup and released the key.
        if _scope(session) != scope:
            raise AnalysisConflict("授权范围已变化，请刷新后重新分析。")
        if result := cached_result():
            session.execute(delete(AIAnalysisRecord).where(*owned).execution_options(synchronize_session=False))
            session.commit()
            return result
        require_current()
        if session.scalar(select(AIAnalysisRecord.analysis_id).where(
            *owned, AIAnalysisRecord.created_at >= datetime.utcnow() - RESERVATION_TTL,
        )) is None:
            raise AnalysisConflict("分析任务已失效，请刷新事件。")
        session.commit()
        response = provider.analyze(context)
        if not isinstance(response, dict) or not isinstance(response.get("summary"), str) or not response["summary"].strip():
            raise AIProviderError("AI 未提供有效摘要。")
        _validate(response)
        if _scope(session) != scope:
            raise AnalysisConflict("授权范围已变化，请刷新后重新分析。")
        require_current(lock=True)
        now = datetime.utcnow()
        result = {**response, "incident_id": incident_id, "data_policy": policy, "created_at": now.isoformat()}
        result["approval_required"] = analysis_requires_approval(result)
        saved = session.scalar(
            update(AIAnalysisRecord).where(*owned, AIAnalysisRecord.created_at >= now - RESERVATION_TTL)
            .values(response_payload=result, request_id=None, is_final=True, created_at=now)
            .execution_options(synchronize_session=False).returning(AIAnalysisRecord.analysis_id)
        )
        if not saved:
            raise AnalysisConflict("分析任务已失效，请刷新事件。")
        record_audit(session, "ai_analysis_created", {
            "incident_id": incident_id, "data_policy": policy,
            "sent_raw_event_count": audit["sent_raw_event_count"], "provider": audit.get("provider"),
        })
        session.commit()
        return result
    except Exception:
        session.rollback()
        session.execute(delete(AIAnalysisRecord).where(*owned).execution_options(synchronize_session=False))
        session.commit()
        raise

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.orm import Session

from aiops_common.license import LicenseClaims, LicenseState
from aiops_common.rules import default_rules
from aiops_common.safe_text import redact_secret_material
from center.backend.app.action.authority import REVIEW_TTL
from center.backend.app.services.collection_jobs import validate_collection_schedule
from center.backend.app.services.diagnosis_requests import investigation_summary
from center.backend.app.services.host_baselines import baseline_summary
from center.backend.app.services.listener_scope import listener_summary
from center.backend.app.services.login_investigation import review_for_evidence
from center.backend.app.services.security_coverage import identity_coverage
from center.backend.app.services.incidents import IncidentRepository
from center.backend.app.models import (
    AIAnalysisRecord,
    ActionRun,
    ApprovalRequest,
    Asset,
    CollectionJob,
    CollectionRun,
    Incident,
    LogEvent,
    NotificationOutboxDelivery,
    SystemAuditLog,
)


def build_center_dashboard(
    session: Session,
    license_state: LicenseState,
    claims: LicenseClaims | None,
    last_heartbeat_at: datetime | None,
) -> dict[str, Any]:
    asset_total = _count(session, Asset)
    runs = _count_by(session, CollectionRun.status)
    collection_total = sum(runs.values())
    completed = collection_total - runs.get("queued", 0) - runs.get("running", 0)
    collection_success = runs.get("success", 0)
    collection_failed = completed - collection_success
    incident_total = _count(session, Incident)
    open_count, urgent_count = _open_incidents(session)
    pending_approvals = _pending_approvals(session, datetime.now(timezone.utc))
    action_total = _count(session, ActionRun)
    successful_actions = _count_where(session, ActionRun, ActionRun.status == "success")
    verified_actions = _count_where(session, ActionRun, ActionRun.exit_code.is_not(None))
    audit_events = _count(session, SystemAuditLog)

    return {
        "license": {
            "status": license_state.status,
            "reason": license_state.reason,
            "license_id": claims.license_id if claims else None,
            "installation_id": claims.installation_id if claims else None,
            "max_assets": claims.max_assets if claims else None,
            "enabled_features": claims.enabled_features if claims else [],
            "allowed_modes": claims.allowed_modes if claims else [],
            "last_heartbeat_at": _iso(last_heartbeat_at),
        },
        "asset_summary": {
            "total": asset_total,
            "limit": claims.max_assets if claims else None,
            "by_type": _count_by(session, Asset.asset_type),
            "by_health": _count_by(session, Asset.health_status),
        },
        "collection_summary": {
            "total_runs": collection_total,
            "success_runs": collection_success,
            "failed_runs": collection_failed,
            "health_percent": _percent(collection_success, completed) if completed else None,
        },
        "incident_summary": {
            "total": incident_total,
            "open": open_count,
            "urgent": urgent_count,
            "by_severity": _count_by(session, Incident.severity),
            "by_status": _count_by(session, Incident.status),
        },
        "approval_summary": {
            "total": _count(session, ApprovalRequest),
            "pending": pending_approvals,
            "by_status": _count_by(session, ApprovalRequest.status),
        },
        "action_summary": {
            "total": action_total,
            "success": successful_actions,
            "failed": _count_where(session, ActionRun, ActionRun.status != "success"),
            "success_rate": _percent(successful_actions, action_total),
        },
        "loop_summary": {
            "collection_runs": collection_total,
            "detected_incidents": incident_total,
            "ai_analyses": _count_where(session, AIAnalysisRecord, AIAnalysisRecord.is_final.is_(True)),
            "pending_approvals": pending_approvals,
            "executed_actions": action_total,
            "verified_actions": verified_actions,
            "audit_events": audit_events,
        },
        "recent_items": _recent_items(session),
    }


def _recent_items(session: Session) -> list[dict[str, Any]]:
    incidents = list(session.scalars(select(Incident)))
    incidents.sort(key=lambda item: (-_severity_rank(item.severity), item.incident_id))
    analyses_by_incident = IncidentRepository(session).latest_analyses_by_incident()
    approvals_by_incident = _latest_approval_by_incident(session)
    actions_by_approval = _latest_action_by_approval(session)

    return [
        _recent_incident_item(
            incident,
            analyses_by_incident.get(incident.incident_id),
            approvals_by_incident.get(incident.incident_id),
            actions_by_approval,
        )
        for incident in incidents[:8]
    ]


def _recent_incident_item(
    incident: Incident,
    analysis: AIAnalysisRecord | None,
    approval: ApprovalRequest | None,
    actions_by_approval: dict[str, ActionRun],
) -> dict[str, Any]:
    action_run = actions_by_approval.get(approval.approval_request_id) if approval else None
    verification_result = action_run.verification_result if action_run and isinstance(action_run.verification_result, dict) else {}
    return {
            "type": "incident",
            "id": incident.incident_id,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "asset_ids": incident.asset_ids or [],
            "ai_summary": _analysis_summary(analysis),
            "approval_request_id": approval.approval_request_id if approval else None,
            "approval_status": approval.status if approval else None,
            "playbook_id": approval.playbook_id if approval else None,
            "action_run_id": action_run.action_run_id if action_run else None,
            "action_status": action_run.status if action_run else None,
            "verification_status": verification_result.get("status"),
            "verification_summary": verification_result.get("summary"),
    }


def _latest_approval_by_incident(session: Session) -> dict[str, ApprovalRequest]:
    result: dict[str, ApprovalRequest] = {}
    records = session.scalars(select(ApprovalRequest).order_by(ApprovalRequest.approval_request_id.desc()))
    for record in records:
        result.setdefault(record.incident_id, record)
    return result


def _latest_action_by_approval(session: Session) -> dict[str, ActionRun]:
    result: dict[str, ActionRun] = {}
    records = session.scalars(select(ActionRun).order_by(ActionRun.action_run_id.desc()))
    for record in records:
        result.setdefault(record.approval_request_id, record)
    return result


def _analysis_summary(analysis: AIAnalysisRecord | None) -> str | None:
    if analysis is None or not isinstance(analysis.response_payload, dict):
        return None
    summary = analysis.response_payload.get("summary")
    return str(summary) if summary is not None else None


def _count(session: Session, model: Any) -> int:
    return int(session.scalar(select(func.count()).select_from(model)) or 0)


def _count_where(session: Session, model: Any, predicate: Any) -> int:
    return int(session.scalar(select(func.count()).select_from(model).where(predicate)) or 0)


def _count_by(session: Session, column: Any) -> dict[str, int]:
    rows = session.execute(select(column, func.count()).group_by(column).order_by(column)).all()
    return {str(value or "unknown"): int(count) for value, count in rows}


def _percent(part: int, total: int) -> int:
    if total == 0:
        return 0
    return round(part / total * 100)


def _severity_rank(severity: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(severity, 0)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _missing_logs(run_id: Any):
    # Linux log fallbacks deliberately return exit code zero when no source is readable.
    return (
        select(LogEvent.event_id)
        .where(
            LogEvent.collection_run_id == run_id,
            LogEvent.source_type.in_(("system_log", "auth_log")),
            LogEvent.message.startswith("SMARTOPS_NO_LOG_SOURCE:", autoescape=True),
        )
        .exists()
        .label("missing_logs")
    )


def _current_success(row: Any, now: datetime, targets: set[str]) -> bool:
    # A skipped firing advances next_run_at without creating a new run.
    if not row.ended_at or not row.created_at or not _utc(row.created_at) <= _utc(row.ended_at) <= now:
        return False
    try:
        following = validate_collection_schedule(row.schedule, row.timezone, after=_utc(row.ended_at))
    except (ValueError, OverflowError):
        return False
    if not following or following <= now:
        return False
    # A matching total alone cannot distinguish two assignments of the same size.
    results = row.asset_results
    if not isinstance(results, list) or len(results) != len(targets):
        return False
    return {
        item["asset_id"] for item in results
        if isinstance(item, dict) and isinstance(item.get("asset_id"), str)
        and item.get("status") == "success" and not item.get("failed_command_count")
    } == targets


def _schedule_coverage(session: Session, now: datetime) -> dict[str, Any]:
    # A manual run must not obscure a failed or missing scheduled check.
    ranked = (
        select(
            CollectionRun.job_id,
            CollectionRun.run_id,
            func.row_number()
            .over(
                partition_by=CollectionRun.job_id,
                order_by=(CollectionRun.created_at.desc(), CollectionRun.run_id.desc()),
            )
            .label("position"),
        )
        .where(CollectionRun.trigger_source == "schedule")
        .subquery()
    )
    latest = (
        select(
            CollectionJob.asset_ids,
            CollectionJob.next_run_at,
            CollectionJob.schedule,
            CollectionJob.timezone,
            CollectionRun.status,
            CollectionRun.ended_at,
            CollectionRun.created_at,
            CollectionRun.asset_results,
            CollectionRun.success_assets,
            CollectionRun.failed_assets,
            CollectionRun.total_assets,
            _missing_logs(ranked.c.run_id),
        )
        .select_from(CollectionJob)
        .outerjoin(
            ranked,
            (ranked.c.job_id == CollectionJob.job_id) & (ranked.c.position == 1),
        )
        .outerjoin(CollectionRun, CollectionRun.run_id == ranked.c.run_id)
        .where(CollectionJob.enabled.is_(True), CollectionJob.schedule != "manual")
    )
    assets = set(session.scalars(select(Asset.asset_id)))
    scheduled: set[str] = set()
    counts = dict(completed=0, incomplete=0, waiting=0, running=0, overdue=0)
    next_at = None
    for row in session.execute(latest):
        targets = set(row.asset_ids or [])
        scheduled.update(targets)
        due = _utc(row.next_run_at) if row.next_run_at else None
        if due and due > now and (next_at is None or due < next_at):
            next_at = due
        if due is None or due <= now:
            counts["overdue"] += 1
        elif row.status is None:
            counts["waiting"] += 1
        elif row.status in {"running", "queued"}:
            counts["running"] += 1
        elif (
            row.status == "success"
            and not row.missing_logs
            and not row.failed_assets
            and targets
            and targets <= assets
            and row.total_assets == row.success_assets == len(targets)
            and _current_success(row, now, targets)
        ):
            counts["completed"] += 1
        else:
            counts["incomplete"] += 1
    return {
        "assets": len(assets),
        "scheduled": len(assets & scheduled),
        "jobs": sum(counts.values()),
        **counts,
        "next_at": _iso(next_at),
    }


def _priority_details(session: Session, priority: Any) -> dict[str, Any]:
    # A partial diagnosis or a previous evidence revision cannot explain this alert.
    analysis = session.scalar(
        select(AIAnalysisRecord.response_payload)
        .where(
            AIAnalysisRecord.incident_id == priority.incident_id,
            AIAnalysisRecord.is_final.is_(True),
            AIAnalysisRecord.evidence_revision == priority.evidence_revision,
        )
        .order_by(AIAnalysisRecord.created_at.desc(), AIAnalysisRecord.analysis_id.desc())
        .limit(1)
    )
    summary = analysis.get("summary") if isinstance(analysis, dict) else None
    evidence = priority.evidence if isinstance(priority.evidence, dict) else {}
    events = evidence.get("event_ids")
    rule_id = evidence.get("rule_id")
    review = review_for_evidence(evidence)
    return {
        "incident_id": priority.incident_id,
        "evidence_revision": priority.evidence_revision,
        **({"login_finding": review["finding"]} if review else {}),
        **({"rule_id": rule_id} if rule_id in [rule.id for rule in default_rules()] else {}),
        "title": redact_secret_material(priority.title)[:160],
        "severity": priority.severity,
        "asset_count": len(set(priority.asset_ids or [])),
        "updated_at": _utc(priority.updated_at).isoformat(),
        "evidence_count": len(events) if isinstance(events, list) else 0,
        "analysis": redact_secret_material(summary)[:240] if isinstance(summary, str) else None,
    }


def _identity_security(session: Session, now: datetime) -> dict[str, int]:
    identity = identity_coverage(session, now)
    return {
        "window_minutes": identity["window_minutes"],
        "recent_assets": identity["counts"]["recent"],
        "applicable": identity["applicable"],
        **{key: identity["counts"][key] for key in ("unassigned", "stale", "incomplete", "not_applicable")},
        "continuity_warnings": identity["continuity_warnings"],
        "open_incidents": identity["open_incidents"],
    }


def _recent_inspections(session: Session, trigger: str, count: int) -> list[dict[str, Any]]:
    """Return only aggregate outcomes. Manual feedback must not change scheduled coverage."""
    recent = (
        select(
            CollectionRun.run_id,
            CollectionRun.status,
            CollectionRun.created_at,
            CollectionRun.ended_at,
            CollectionRun.success_assets,
            CollectionRun.total_assets,
            CollectionRun.failed_assets,
        )
        .where(CollectionRun.trigger_source == trigger)
        .order_by(CollectionRun.created_at.desc(), CollectionRun.run_id.desc())
        .limit(count)
        .subquery()
    )
    activity = session.execute(
        select(recent, _missing_logs(recent.c.run_id)).order_by(
            recent.c.created_at.desc(), recent.c.run_id.desc()
        )
    ).all()
    results = []
    for run in activity:
        status = run.status
        if status == "success":
            if run.missing_logs:
                status = "missing_logs"
            elif not run.ended_at or not run.total_assets or run.failed_assets or run.total_assets != run.success_assets:
                status = "partial_failure"
        results.append({
            "status": status,
            "at": _utc(run.ended_at or run.created_at).isoformat(),
            "successful": run.success_assets,
            "total": run.total_assets,
        })
    return results


def _pending_approvals(session: Session, now: datetime) -> int:
    # Approval creation timestamps are stored as UTC without a zone.
    created_before = now.replace(tzinfo=None)
    revision = ApprovalRequest.action_snapshot["evidence_revision"].as_string()
    return session.scalar(
        select(func.count()).select_from(ApprovalRequest)
        .join(Incident, Incident.incident_id == ApprovalRequest.incident_id)
        .where(Incident.status == "open", ApprovalRequest.status == "pending",
               or_(revision.is_(None), cast(revision, String) == cast(Incident.evidence_revision, String)),
               ApprovalRequest.created_at > created_before - REVIEW_TTL, ApprovalRequest.created_at <= created_before)
    ) or 0


def _open_incidents(session: Session) -> tuple[int, int]:
    open_count, urgent_count = session.execute(
        select(func.count(), func.count(case((Incident.severity.in_(("critical", "high")), 1))))
        .select_from(Incident).where(Incident.status == "open")
    ).one()
    return open_count, urgent_count


def build_operations_brief(session: Session, license_state: LicenseState) -> dict[str, Any]:
    """Never forward raw evidence, action output or approval parameters."""
    now = datetime.now(timezone.utc)
    open_count, urgent_count = _open_incidents(session)
    priority = session.execute(
        select(
            Incident.title,
            Incident.severity,
            Incident.asset_ids,
            Incident.updated_at,
            Incident.incident_id,
            Incident.evidence_revision,
            Incident.evidence,
        )
        .where(Incident.status == "open")
        .order_by(
            case({"critical": 4, "high": 3, "medium": 2, "low": 1}, value=Incident.severity, else_=0).desc(),
            Incident.updated_at.desc(),
            Incident.incident_id,
        )
        .limit(1)
    ).first()
    manual = _recent_inspections(session, "manual", 1)
    delivered = session.scalar(
        select(func.max(NotificationOutboxDelivery.delivered_at)).where(
            NotificationOutboxDelivery.status == "delivered"
        )
    )
    return {
        "as_of": now.isoformat(),
        "license_status": license_state.status,
        "coverage": _schedule_coverage(session, now),
        "identity_security": _identity_security(session, now),
        "file_integrity": baseline_summary(session, now),
        "tcp_listeners": listener_summary(session, now),
        "open_incidents": open_count,
        "urgent_incidents": urgent_count,
        "investigations": investigation_summary(session),
        "priority": _priority_details(session, priority) if priority else None,
        "pending_approvals": _pending_approvals(session, now),
        "uncertain_actions": _count_where(session, ActionRun, ActionRun.status == "uncertain"),
        "last_im_delivery": _utc(delivered).isoformat() if delivered else None,
        "last_manual": manual[0] if manual else None,
        "activity": _recent_inspections(session, "schedule", 3),
    }

"""Human risk decisions and verified recovery reminders. No host access or action dispatch."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aiops_common.crypto import sha256_hex
from aiops_common.rules import default_rules
from center.backend.app.collector.templates import default_collection_templates
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import (
    ActionRun, ApprovalRequest, Asset, CollectionJob, CollectionRun, Incident, IncidentRiskReview, LogEvent,
)
from center.backend.app.services.auth_log_windows import authentication_target_is_current
from center.backend.app.services.audit import record_audit
from center.backend.app.services.baseline_scope import target_id
from center.backend.app.services.log_evidence import as_rule_event
from center.backend.app.services.notification_outbox import create_recovery_reminder, publish_notification_deliveries

if TYPE_CHECKING:
    from center.backend.app.schemas import RiskReviewDecision


class ReviewConflict(ValueError):
    """The version, scope, transition or verification evidence is no longer valid."""


class ReviewForbidden(PermissionError):
    """The installation no longer permits local risk administration."""


_TIMED = ("accepted", "false_positive", "waived")
_NEXT = {
    "investigating": ("confirmed", *_TIMED),
    "confirmed": ("pending_remediation", "investigating", *_TIMED),
    "pending_remediation": ("remediating", "investigating", *_TIMED),
    "remediating": ("verifying", "investigating"),
    "verifying": ("resolved", "remediating", "investigating"),
    **{state: ("investigating",) for state in _TIMED},
}
# Explicit reasons prevent free-form incident logs, names or credentials from entering the ledger.
_REASONS = {
    "investigating": "reassess", "confirmed": "evidence_checked", "pending_remediation": "work_planned",
    "remediating": "work_started", "verifying": "work_completed", "resolved": "verified",
    "accepted": "impact_accepted", "false_positive": "expected_activity", "waived": "temporary_control",
}
_RULES = {rule.id: rule for rule in default_rules()}
_TEMPLATES = {item["id"]: item for item in default_collection_templates()}
VERIFIABLE_RULES = frozenset({
    "nginx_service_inactive", "nginx_config_invalid", "caddy_service_inactive", "caddy_config_invalid",
})


def review_time() -> datetime:
    return datetime.now(timezone.utc)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _summary(incident: Incident, latest: IncidentRiskReview | None, now: datetime) -> dict[str, Any] | None:
    evidence = incident.evidence or {}
    if (not isinstance(evidence, dict) or not isinstance(evidence.get("rule_id"), str)
            or evidence["rule_id"] not in _RULES or len(incident.asset_ids or []) != 1):
        return None
    state, cause, expires = "investigating", None, None
    if incident.status == "resolved":
        state = "resolved"
    elif latest:
        if (latest.evidence_revision != incident.evidence_revision or latest.rule_id != evidence["rule_id"]
                or latest.rule_version != evidence.get("rule_version", 1) or latest.asset_id != incident.asset_ids[0]):
            cause = "new_evidence"
        elif latest.expires_at and _utc(latest.expires_at) <= now:
            cause = "expired"
        else:
            state = latest.state
            expires = _utc(latest.expires_at).isoformat() if latest.expires_at else None
    return {
        "state": state, "cause": cause, "version": latest.version if latest else 0,
        "evidence_revision": incident.evidence_revision, "expires_at": expires,
    }


def attach_review_summaries(session: Session, incidents: list[Incident], items: list[dict[str, Any]]) -> None:
    # One aggregate lookup for the entire incident table, independent of the number of risk records.
    last = select(
        IncidentRiskReview.incident_id, func.max(IncidentRiskReview.version).label("version")
    ).group_by(IncidentRiskReview.incident_id).subquery()
    rows = session.scalars(select(IncidentRiskReview).join(
        last, (last.c.incident_id == IncidentRiskReview.incident_id) & (last.c.version == IncidentRiskReview.version)
    ))
    latest = {row.incident_id: row for row in rows}
    now = review_time()
    for item, incident in zip(items, incidents, strict=True):
        summary = _summary(incident, latest.get(incident.incident_id), now)
        if summary:
            item["risk_review"] = summary


def _scope(session: Session, incident: Incident, latest: IncidentRiskReview | None) -> tuple[CollectionJob, str] | None:
    evidence = incident.evidence
    rule = _RULES[evidence["rule_id"]]
    if rule.version != evidence.get("rule_version", 1) or not evidence.get("collection_run_id"):
        return None
    origin = session.get(CollectionRun, evidence["collection_run_id"], populate_existing=True)
    if not origin or not authentication_target_is_current(session, incident):
        return None
    job = session.get(CollectionJob, origin.job_id, populate_existing=True)
    asset = session.get(Asset, incident.asset_ids[0], populate_existing=True)
    if not job or not job.enabled or not asset or asset.asset_id not in (job.asset_ids or []):
        return None
    template = _TEMPLATES.get(job.template_id)
    if (not template or asset.asset_type not in template["target_asset_types"]
            or not set(rule.source_types) <= {command["source_type"] for command in template["commands"]}
            or _utc(asset.created_at) > _utc(origin.started_at or origin.created_at)):
        return None
    target = target_id(asset)
    if latest and latest.evidence_revision == incident.evidence_revision and latest.target_id != target:
        return None
    return job, target


def _verification_run(
    session: Session, job: CollectionJob, latest: IncidentRiskReview, now: datetime,
) -> str | None:
    """Require a fresh positive observation. An empty log can never verify a recovery."""
    if latest.rule_id not in VERIFIABLE_RULES:
        return None
    run = session.scalar(
        select(CollectionRun).where(CollectionRun.job_id == job.job_id)
        .order_by(CollectionRun.created_at.desc(), CollectionRun.run_id.desc()).limit(1)
    )
    since = max(_utc(latest.reviewed_at), now - timedelta(hours=24))
    if (not run or run.status != "success" or not run.started_at or not run.ended_at
            or not since < _utc(run.started_at) <= _utc(run.ended_at) <= now):
        return None
    rule = _RULES[latest.rule_id]
    events = list(session.scalars(select(LogEvent).where(
        LogEvent.asset_id == latest.asset_id, LogEvent.collection_run_id == run.run_id,
        LogEvent.source_type.in_(rule.source_types),
    ).execution_options(populate_existing=True)))
    if not events or any(
        row.fingerprint != sha256_hex(f"{row.asset_id}:{row.source_type}:{row.message}")
        or rule.predicate(as_rule_event(row)) or not since < _utc(row.timestamp) <= now for row in events
    ):
        return None
    lines = [row.message.strip().lower() for row in events]
    codes = [line for line in lines if "smartops_exit_code" in line]
    if codes != ["smartops_exit_code=0"]:
        return None
    if latest.rule_id.endswith("_service_inactive"):
        valid = sorted(lines) == ["active", "smartops_exit_code=0"]
    elif latest.rule_id == "nginx_config_invalid":
        valid = any(line.startswith("nginx: ") and line.endswith(" test is successful") for line in lines)
    else:
        valid = "valid configuration" in lines
    return run.run_id if valid else None


def _unverified_actions(session: Session, incident_id: str) -> bool:
    return bool(session.scalar(select(ActionRun.action_run_id).join(
        ApprovalRequest, ApprovalRequest.approval_request_id == ActionRun.approval_request_id
    ).where(ApprovalRequest.incident_id == incident_id, ActionRun.status.in_(
        ("running", "uncertain", "queued")
    )).limit(1)))


def recovery_is_current(session: Session, incident: Incident, run_id: str | None) -> bool:
    """A queued reminder cannot outlive a reviewed, independently verified recovery."""
    if (not run_id or incident.status != "resolved" or not incident.resolved_at
            or not GuardClient().check_persisted_feature(session, "collection")
            or not isinstance(incident.evidence, dict) or len(incident.asset_ids or []) != 1
            or incident.evidence.get("rule_id") not in VERIFIABLE_RULES):
        return False
    last = list(session.scalars(select(IncidentRiskReview).where(
        IncidentRiskReview.incident_id == incident.incident_id,
    ).order_by(IncidentRiskReview.version.desc()).limit(2)))
    if len(last) != 2:
        return False
    resolved, prior = last
    if (resolved.state != "resolved" or resolved.reason != "verified" or resolved.verification_run_id != run_id
            or prior.state != "verifying" or prior.target_id != resolved.target_id
            or any(item.rule_id != incident.evidence["rule_id"] or item.asset_id != incident.asset_ids[0]
                   or item.evidence_revision != incident.evidence_revision for item in last)
            or _unverified_actions(session, incident.incident_id)):
        return False
    scope = _scope(session, incident, resolved)
    return bool(scope and _verification_run(session, scope[0], prior, review_time()) == run_id)


def _entry(row: IncidentRiskReview) -> dict[str, Any]:
    return {
        "version": row.version, "evidence_revision": row.evidence_revision, "state": row.state,
        "reason": row.reason, "rule_id": row.rule_id, "rule_version": row.rule_version,
        "actor_id": row.actor_id, "asset_id": row.asset_id, "reviewed_at": _utc(row.reviewed_at).isoformat(),
        "expires_at": _utc(row.expires_at).isoformat() if row.expires_at else None,
        "verification_run_id": row.verification_run_id,
    }


def _context(session: Session, incident: Incident, now: datetime) -> tuple[dict[str, Any], str | None]:
    history = list(session.scalars(
        select(IncidentRiskReview).where(IncidentRiskReview.incident_id == incident.incident_id)
        .order_by(IncidentRiskReview.version.desc()).limit(20)
    ))
    latest = history[0] if history else None
    summary = _summary(incident, latest, now)
    if not summary:
        raise ReviewConflict
    scope = _scope(session, incident, latest)
    allowed = scope and incident.status == "open" and GuardClient().authorized_claims(
        session, "asset_write", "collection"
    )
    choices = list(_NEXT.get(summary["state"], ())) if allowed else []
    verification = None
    if "resolved" in choices and latest and scope:
        verification = _verification_run(session, scope[0], latest, now)
        if not verification or _unverified_actions(session, incident.incident_id):
            choices.remove("resolved")
            verification = None
    return {
        **summary, "next_states": choices, "reasons": {state: _REASONS[state] for state in choices},
        "verification_run_id": verification, "history": [_entry(row) for row in history],
    }, scope[1] if scope else None


def review_detail(session: Session, incident: Incident) -> dict[str, Any]:
    return _context(session, incident, review_time())[0]


def record_decision(
    session: Session, incident_id: str, actor_id: int, decision: RiskReviewDecision,
) -> dict[str, Any]:
    incident = session.get(Incident, incident_id, with_for_update=True, populate_existing=True)
    if not incident or incident.status != "open" or decision.evidence_revision != incident.evidence_revision:
        raise ReviewConflict
    now = review_time()
    detail, target = _context(session, incident, now)
    if (not target or decision.expected_version != detail["version"]
            or decision.state not in detail["next_states"] or decision.reason != _REASONS[decision.state]
            or (decision.state == "resolved" and decision.verification_run_id != detail["verification_run_id"])):
        raise ReviewConflict
    if not GuardClient().authorized_claims(session, "asset_write", "collection"):
        raise ReviewForbidden
    expires = now + timedelta(days=decision.duration_days) if decision.duration_days else None
    row = IncidentRiskReview(
        incident_id=incident_id, version=decision.expected_version + 1, actor_id=actor_id,
        rule_id=incident.evidence["rule_id"], rule_version=incident.evidence.get("rule_version", 1),
        asset_id=incident.asset_ids[0], target_id=target, evidence_revision=incident.evidence_revision,
        state=decision.state, reason=decision.reason, expires_at=expires, reviewed_at=now,
        verification_run_id=decision.verification_run_id,
    )
    if decision.state == "resolved":
        incident.status = "resolved"
        incident.resolved_at = now
    session.add(row)
    record_audit(
        session, "incident_risk_reviewed", {"incident_id": incident_id, **_entry(row)},
        source="console", object_type="incident", object_id=incident_id,
        result="success", summary="管理员已记录事件风险复核",
    )
    deliveries = []
    try:
        if decision.state == "resolved":
            deliveries = create_recovery_reminder(session, incident, decision.verification_run_id)
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise ReviewConflict from exc
    if deliveries:
        publish_notification_deliveries(session, deliveries)
    return _entry(row)

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.im.webhook import PROVIDERS
from center.backend.app.models import (
    AgentTask,
    ApprovalRequest,
    IMChannel,
    Incident,
    InspectionDigest,
    NotificationOutboxDelivery,
    NotificationOutboxEvent,
)
from center.backend.app.services.audit import record_audit


DeliveryPublisher = Callable[[str], None]
PUBLISHABLE_DELIVERY_STATUSES = ("pending", "retryable")
MAX_ATTEMPTS = 4
_REASONS = {"new", "severity_upgrade", "approval", "recovery", "inspection"}
_STATUSES = {"pending", "queued", "sending", "retryable", "failed", "delivered", "superseded"}
_ERRORS = {
    "DeliveryTargetUnavailable": "target_unavailable",
    "QueueUnavailable": "queue_unavailable",
    "ClaimExpired": "claim_expired",
    "TimeoutError": "timeout",
    "ReminderSuperseded": "superseded",
}


def safe_failure(exc: Exception) -> str:
    # Third-party exception class names and text can both carry sensitive data.
    name = type(exc).__name__
    return name if name in {"TimeoutError", "RuntimeError", "ValueError", "ConnectionError", "IMWebhookError"} else "DeliveryError"


def delivery_history(session: Session, channel_id: str) -> list[dict]:
    # Project only approved fields. Do not return historical exception names verbatim.
    delivery = NotificationOutboxDelivery
    rows = session.execute(
        select(NotificationOutboxEvent.event_kind, delivery.status, delivery.attempts, delivery.last_error_type,
               delivery.created_at, delivery.updated_at, delivery.locale)
        .join(NotificationOutboxEvent, NotificationOutboxEvent.event_id == delivery.event_id)
        .where(delivery.channel_id == channel_id)
        .order_by(delivery.created_at.desc(), delivery.delivery_id.desc()).limit(30)
    )
    return [{
        "kind": row.event_kind if row.event_kind in _REASONS else "unknown",
        "status": row.status if row.status in _STATUSES else "unknown", "attempts": row.attempts,
        "locale": "en-US" if row.locale == "en-US" else "zh-CN",
        "error": _ERRORS.get(row.last_error_type, "provider_error") if row.last_error_type else None,
        "created_at": _as_utc(row.created_at).isoformat(), "updated_at": _as_utc(row.updated_at).isoformat(),
    } for row in rows]

def create_incident_notification_event(
    session: Session,
    *,
    incident_id: str,
    source_run_id: str,
    event_kind: str,
    severity: str,
) -> list[str]:
    if event_kind not in {"new", "severity_upgrade"}:
        raise ValueError("Unknown incident reminder")
    incident = session.get(Incident, incident_id, with_for_update=True)
    if incident is None or incident.status != "open":
        return []
    legacy = _stable_id("noe", incident_id, source_run_id, event_kind, severity)
    if session.get(NotificationOutboxEvent, legacy) is not None:
        return _existing_deliveries(session, legacy)
    return _record_event(session, incident, event_kind, severity, source_run_id=source_run_id)


def create_approval_reminder(session: Session, incident: Incident, approval: ApprovalRequest) -> list[str]:
    if (approval.channel_id in ("", "console", "policy") or approval.status != "pending"
            or approval.incident_id != incident.incident_id or incident.status != "open"
            or (approval.action_snapshot or {}).get("evidence_revision") != incident.evidence_revision):
        return []
    return _record_event(session, incident, "approval", approval.risk_level, approval=approval)


def create_recovery_reminder(session: Session, incident: Incident, verified_run_id: str) -> list[str]:
    if incident.status != "resolved" or not verified_run_id:
        raise ValueError("A verified resolution is required")
    return _record_event(session, incident, "recovery", "info", source_run_id=verified_run_id)


def _existing_deliveries(session: Session, event_id: str) -> list[str]:
    return list(session.scalars(
        select(NotificationOutboxDelivery.delivery_id).join(IMChannel)
        .where(NotificationOutboxDelivery.event_id == event_id, IMChannel.enabled.is_(True),
               IMChannel.channel_type.in_(PROVIDERS)).order_by(IMChannel.channel_id)
    ))


def _record_event(
    session: Session, incident: Incident, kind: str, severity: str, *,
    source_run_id: str | None = None, approval: ApprovalRequest | None = None,
) -> list[str]:
    # The incident is locked by the producer. A repeated batch cannot add new
    # destinations, change the source run or switch language on an old reminder.
    approval_id = approval.approval_request_id if approval else None
    identity = canonical_json([incident.incident_id, incident.evidence_revision, kind, approval_id])
    event_id = _stable_id("noe", identity)
    if session.get(NotificationOutboxEvent, event_id) is not None:
        return _existing_deliveries(session, event_id)
    query = select(IMChannel.channel_id, IMChannel.locale).where(
        IMChannel.enabled.is_(True), IMChannel.channel_type.in_(PROVIDERS)
    ).order_by(IMChannel.channel_id)
    if approval:
        query = query.where(IMChannel.channel_id == approval.channel_id)
    channels = session.execute(query).all()
    if approval and not channels:
        return []
    if approval:
        session.flush()
    session.add(NotificationOutboxEvent(
        event_id=event_id, incident_id=incident.incident_id, source_run_id=source_run_id,
        evidence_revision=incident.evidence_revision, approval_request_id=approval_id,
        event_kind=kind, severity=severity,
    ))
    session.flush()
    return _deliveries(session, event_id, channels)


def _deliveries(session: Session, event_id, channels):
    delivery_ids = []
    for channel_id, locale in channels:
        delivery_id = _stable_id("nod", event_id, channel_id)
        delivery_ids.append(delivery_id)
        session.add(NotificationOutboxDelivery(
            delivery_id=delivery_id, event_id=event_id, channel_id=channel_id, locale=locale, status="pending",
        ))
    if delivery_ids:
        session.flush()
    return delivery_ids


def create_inspection_digest(session: Session, run_id: str) -> list[str]:
    """Freeze the batch and language in the same transaction as the findings."""
    from center.backend.app.models import DetectionFinding
    from center.backend.app.services.im_channels import open_webhook_url

    event_id = _stable_id("noe", "inspection", run_id)
    session.flush()
    if session.get(InspectionDigest, run_id) is not None:
        return _existing_deliveries(session, event_id)
    rows = list(session.scalars(select(DetectionFinding).where(
        DetectionFinding.run_id == run_id, DetectionFinding.severity.in_(("high", "critical")),
        DetectionFinding.state == "open", DetectionFinding.evidence["revision_run"].as_string() == run_id,
    )))
    if not rows:
        return []
    session.add(InspectionDigest(run_id=run_id, findings={r.finding_id: r.revision for r in rows}))
    session.add(NotificationOutboxEvent(
        event_id=event_id, incident_id=None, source_run_id=run_id, event_kind="inspection",
        severity="critical" if any(r.severity == "critical" for r in rows) else "high",
    ))
    session.flush()
    channels = []
    seen = set()
    for channel in session.scalars(select(IMChannel).where(
        IMChannel.enabled.is_(True), IMChannel.channel_type.in_(PROVIDERS)
    ).order_by(IMChannel.channel_id)):
        # The ephemeral equality key is neither persisted nor returned. An invalid
        # channel must not prevent the local inspection from completing.
        try:
            key = sha256_hex(open_webhook_url(channel.webhook_url_encrypted))
        except Exception:
            key = "invalid-" + channel.channel_id
        identity = (channel.channel_type, channel.locale, key)
        if identity not in seen:
            seen.add(identity)
            channels.append((channel.channel_id, channel.locale))
    return _deliveries(session, event_id, channels)


def publish_approval_reminder(session: Session, approval_id: str) -> None:
    ids = list(session.scalars(
        select(NotificationOutboxDelivery.delivery_id).join(NotificationOutboxEvent)
        .where(NotificationOutboxEvent.approval_request_id == approval_id)
    ))
    publish_notification_deliveries(session, ids)


def delivery_ids_for_run(session: Session, source_run_id: str) -> list[str]:
    return list(
        session.scalars(
            select(NotificationOutboxDelivery.delivery_id)
            .join(NotificationOutboxEvent, NotificationOutboxEvent.event_id == NotificationOutboxDelivery.event_id)
            .where(NotificationOutboxEvent.source_run_id == source_run_id)
            .order_by(NotificationOutboxDelivery.delivery_id)
        )
    )


def publish_notification_deliveries(
    session: Session,
    delivery_ids: Iterable[str],
    *,
    publish: DeliveryPublisher | None = None,
    include_queued: bool = False,
    now: datetime | None = None,
) -> list[str]:
    publisher = publish or _enqueue_notification_delivery
    publishable_statuses = (*PUBLISHABLE_DELIVERY_STATUSES, "queued") if include_queued else PUBLISHABLE_DELIVERY_STATUSES
    queued_at = now or datetime.now(timezone.utc)
    queued: list[str] = []
    for delivery_id in delivery_ids:
        delivery = session.get(NotificationOutboxDelivery, delivery_id)
        if delivery is None or delivery.status not in publishable_statuses:
            continue
        attempts, prior = delivery.attempts, delivery.status
        try:
            publisher(delivery_id)
        except Exception as exc:
            session.rollback()
            _record_enqueue_failure(session, delivery_id, exc)
            continue

        try:
            marked = session.execute(
                update(NotificationOutboxDelivery)
                .where(
                    NotificationOutboxDelivery.delivery_id == delivery_id,
                    NotificationOutboxDelivery.status == prior,
                    NotificationOutboxDelivery.attempts == attempts,
                )
                .values(status="queued", updated_at=queued_at, last_error_type=None)
                .returning(NotificationOutboxDelivery.delivery_id)
            ).scalar_one_or_none()
            session.commit()
        except Exception as exc:
            session.rollback()
            _record_enqueue_failure(session, delivery_id, exc)
            continue
        if marked is not None:
            queued.append(delivery_id)
    return queued


def dispatch_notification_outbox(
    session: Session,
    now: datetime,
    publish: DeliveryPublisher,
    *,
    recovery_after_seconds: int = 120,
) -> list[str]:
    now_utc = _as_utc(now)
    cutoff = now_utc - timedelta(seconds=max(60, recovery_after_seconds))
    session.execute(
        update(NotificationOutboxDelivery)
        .where(
            NotificationOutboxDelivery.status == "sending",
            NotificationOutboxDelivery.updated_at <= cutoff,
            NotificationOutboxDelivery.attempts < MAX_ATTEMPTS,
        )
        .values(status="retryable", updated_at=now_utc, last_error_type="ClaimExpired")
    )
    session.execute(
        update(NotificationOutboxDelivery)
        .where(
            NotificationOutboxDelivery.status == "sending",
            NotificationOutboxDelivery.updated_at <= cutoff,
            NotificationOutboxDelivery.attempts >= MAX_ATTEMPTS,
        )
        .values(status="failed", updated_at=now_utc, last_error_type="ClaimExpired")
    )
    delivery_ids = list(
        session.scalars(
            select(NotificationOutboxDelivery.delivery_id)
            .join(NotificationOutboxEvent)
            .outerjoin(ApprovalRequest, ApprovalRequest.approval_request_id == NotificationOutboxEvent.approval_request_id)
            .outerjoin(AgentTask, AgentTask.task_id == ApprovalRequest.agent_task_id)
            .where(
                or_(AgentTask.status.is_(None), AgentTask.status.not_in(("queued", "running", "claimed", "retryable"))),
                or_(
                    NotificationOutboxDelivery.status.in_(PUBLISHABLE_DELIVERY_STATUSES),
                    (
                        (NotificationOutboxDelivery.status == "queued")
                        & (NotificationOutboxDelivery.updated_at <= cutoff)
                    ),
                )
            )
            .order_by(NotificationOutboxDelivery.delivery_id)
        )
    )
    session.commit()
    return publish_notification_deliveries(
        session,
        delivery_ids,
        publish=publish,
        include_queued=True,
        now=now_utc,
    )


def _record_enqueue_failure(session: Session, delivery_id: str, exc: Exception) -> None:
    try:
        delivery = session.get(NotificationOutboxDelivery, delivery_id)
        session.execute(
            update(NotificationOutboxDelivery)
            .where(NotificationOutboxDelivery.delivery_id == delivery_id,
                   NotificationOutboxDelivery.status.in_((*PUBLISHABLE_DELIVERY_STATUSES, "queued")))
            .values(last_error_type="QueueUnavailable")
        )
        record_audit(
            session,
            "incident_notification_enqueue_failed",
            {
                "delivery_id": delivery_id,
                "event_id": delivery.event_id if delivery is not None else None,
                "channel_id": delivery.channel_id if delivery is not None else None,
                "error_type": safe_failure(exc),
            },
            source="worker",
            result="failed",
            summary="事件通知入队失败",
        )
        session.commit()
    except Exception:
        session.rollback()


def _enqueue_notification_delivery(delivery_id: str) -> None:
    from center.backend.app.worker.notifications import enqueue_incident_notification

    enqueue_incident_notification(delivery_id)


def _stable_id(prefix: str, *parts: str) -> str:
    return f"{prefix}_{sha256_hex(':'.join(parts))[:60]}"


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


__all__ = [
    "DeliveryPublisher",
    "create_incident_notification_event",
    "create_approval_reminder",
    "create_recovery_reminder",
    "publish_approval_reminder",
    "delivery_history",
    "delivery_ids_for_run",
    "dispatch_notification_outbox",
    "publish_notification_deliveries",
]

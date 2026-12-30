from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone

from sqlalchemy import update
from sqlalchemy.orm import Session, sessionmaker

from center.backend.app.db.session import SessionLocal
from center.backend.app.agents.interaction import InteractionAgent
from center.backend.app.im.webhook import PROVIDERS, send_webhook
from center.backend.app.models import (
    AgentTask,
    ApprovalRequest,
    IMChannel,
    Incident,
    NotificationOutboxDelivery,
    NotificationOutboxEvent,
)
from center.backend.app.services.audit import record_audit
from center.backend.app.services.notification_outbox import MAX_ATTEMPTS, safe_failure
from center.backend.app.services.im_channels import open_signing_secret, open_webhook_url
from center.backend.app.worker import queue_handler

try:
    import dramatiq
except ModuleNotFoundError:  # pragma: no cover - local unit tests may omit worker dependencies.
    dramatiq = None


NotificationAdapter = Callable[[str, str, dict[str, str], str | None], None]
MAX_NOTIFICATION_DELIVERY_ATTEMPTS = MAX_ATTEMPTS
CLAIMABLE_DELIVERY_STATUSES = ("pending", "queued", "retryable")


class IncidentNotificationDeliveryError(RuntimeError):
    pass


def _current_kind(session: Session, event: NotificationOutboxEvent, incident: Incident, channel: IMChannel) -> str | None:
    if event.event_kind in {"new", "severity_upgrade"}:
        # A routine evidence refresh need not suppress the original open-incident alert.
        if incident.status == "open" and (event.evidence_revision is None or event.severity == incident.severity):
            return "incident"
        return None
    if event.evidence_revision != incident.evidence_revision:
        return None
    if event.event_kind == "recovery":
        from center.backend.app.services.risk_reviews import recovery_is_current

        return "recovery" if recovery_is_current(session, incident, event.source_run_id) else None
    if event.event_kind != "approval" or not event.approval_request_id:
        return None

    from center.backend.app.action.authority import require_current_review, require_remote_writes, require_requester
    from center.backend.app.services.incidents import ApprovalRepository

    approval = session.get(ApprovalRequest, event.approval_request_id)
    if (not approval or approval.incident_id != incident.incident_id or approval.channel_id != channel.channel_id
            or approval.risk_level != event.severity or approval.status != "pending" or incident.status != "open"):
        return None
    if approval.agent_task_id:
        task = session.get(AgentTask, approval.agent_task_id)
        if not task or task.status != "waiting_external":
            return None
    try:
        require_remote_writes()
        require_current_review(approval)
        require_requester(session, approval.requested_by_user_id)
        ApprovalRepository(session).verify_pending(approval)
    except (ValueError, PermissionError):
        return None
    return "approval"


def _inspection_message(session, event, locale):
    from center.backend.app.inspection.governance import scope, visible
    from center.backend.app.models import CollectionRun, DetectionFinding, InspectionDigest

    batch = session.get(InspectionDigest, event.source_run_id)
    run = session.get(CollectionRun, event.source_run_id)
    if not batch or not run or run.status not in {"success", "partial_failure"}:
        return None
    eligible = visible(scope(session)).where(
        DetectionFinding.finding_id.in_(batch.findings.keys()),
        DetectionFinding.state.in_(("open", "confirmed", "planned", "remediating", "verifying")),
        DetectionFinding.severity.in_(("critical", "high")),
    )
    active = [r for r in session.scalars(eligible) if batch.findings.get(r.finding_id) == r.revision
              and r.evidence.get("revision_run") == event.source_run_id]
    if not active:
        return None
    return InteractionAgent.inspection_reminder(
        locale=locale, severity="critical" if any(r.severity == "critical" for r in active) else "high",
        findings=len(active), hosts=len({r.asset_id for r in active}),
    )


def _finish(
    session: Session, delivery_id: str, attempt: int, status: str, *,
    fields: dict[str, str | None], error: str | None = None,
) -> dict[str, str]:
    # Bind both successful and failed receipts to the attempt that made the request.
    now = datetime.now(timezone.utc)
    updated = session.execute(
        update(NotificationOutboxDelivery)
        .where(
            NotificationOutboxDelivery.delivery_id == delivery_id,
            NotificationOutboxDelivery.status == "sending",
            NotificationOutboxDelivery.attempts == attempt,
        )
        .values(status=status, last_error_type=error, updated_at=now,
                delivered_at=now if status == "delivered" else None)
        .returning(NotificationOutboxDelivery.delivery_id)
    ).scalar_one_or_none()
    if not updated:
        session.rollback()
        return {"delivery_id": delivery_id, "status": "ignored"}
    if error:
        fields["error_type"] = error
    outcome, summary = {
        "delivered": ("sent", "群通知发送成功"),
        "superseded": ("superseded", "提醒已失效，未发送"),
    }.get(status, ("failed", "群通知发送失败"))
    record_audit(session, f"incident_notification_{outcome}", fields, source="worker",
                 result="failed" if outcome == "failed" else "success", summary=summary)
    session.commit()
    return {"delivery_id": delivery_id, "status": status}


def send_incident_notification(
    delivery_id: str,
    *,
    session_factory: sessionmaker[Session] = SessionLocal,
    adapter: NotificationAdapter = send_webhook,
) -> dict[str, str]:
    with session_factory() as session:
        now = datetime.now(timezone.utc)
        attempt = session.execute(
            update(NotificationOutboxDelivery)
            .where(
                NotificationOutboxDelivery.delivery_id == delivery_id,
                NotificationOutboxDelivery.status.in_(CLAIMABLE_DELIVERY_STATUSES),
                NotificationOutboxDelivery.attempts < MAX_NOTIFICATION_DELIVERY_ATTEMPTS,
            )
            .values(status="sending", attempts=NotificationOutboxDelivery.attempts + 1, claimed_at=now, updated_at=now)
            .returning(NotificationOutboxDelivery.attempts)
        ).scalar_one_or_none()
        if attempt is None:
            session.rollback()
            return {"delivery_id": delivery_id, "status": "ignored"}
        session.commit()

        delivery = session.get(NotificationOutboxDelivery, delivery_id)
        if not delivery or delivery.status != "sending" or delivery.attempts != attempt:
            return {"delivery_id": delivery_id, "status": "ignored"}
        event = session.get(NotificationOutboxEvent, delivery.event_id)
        channel = session.get(IMChannel, delivery.channel_id)
        incident = session.get(Incident, event.incident_id) if event and event.incident_id else None
        fields = {
            "delivery_id": delivery_id, "channel_id": channel.channel_id if channel else None,
            "channel_type": channel.channel_type if channel and channel.channel_type in PROVIDERS else None,
            "incident_id": incident.incident_id if incident else None,
        }
        is_inspection = event is not None and event.event_kind == "inspection"
        if (not event or not channel or (not is_inspection and not incident)
                or not channel.enabled or channel.channel_type not in PROVIDERS):
            return _finish(session, delivery_id, attempt, "failed", fields=fields, error="DeliveryTargetUnavailable")
        if is_inspection:
            message = _inspection_message(session, event, delivery.locale)
        else:
            kind = _current_kind(session, event, incident, channel)
            message = InteractionAgent.reminder(kind, locale=delivery.locale, risk_level=event.severity) if kind else None
        if message is None:
            return _finish(session, delivery_id, attempt, "superseded", fields=fields, error="ReminderSuperseded")

        provider = channel.channel_type
        endpoint, signing_key = channel.webhook_url_encrypted, channel.signing_secret_encrypted
        # Release the database connection before external I/O. A replacement
        # worker can complete while this attempt is waiting on the provider.
        session.commit()
        try:
            adapter(provider, open_webhook_url(endpoint), message, open_signing_secret(signing_key))
        except Exception as exc:
            status = "failed" if attempt >= MAX_NOTIFICATION_DELIVERY_ATTEMPTS else "retryable"
            result = _finish(session, delivery_id, attempt, status, fields=fields, error=safe_failure(exc))
            if result["status"] != "retryable":
                return result
            raise IncidentNotificationDeliveryError("incident notification delivery failed") from None

        return _finish(session, delivery_id, attempt, "delivered", fields=fields)


def execute_incident_notification_message(delivery_id: str) -> dict[str, str]:
    return send_incident_notification(delivery_id)


def enqueue_incident_notification(delivery_id: str) -> None:
    send = getattr(send_incident_notification_task, "send", None)
    if send is None:
        raise RuntimeError("incident notification queue is not configured")
    send(delivery_id)


if dramatiq is not None:
    send_incident_notification_task = dramatiq.actor(
        max_retries=3,
        min_backoff=1_000,
        max_backoff=10_000,
    )(queue_handler(execute_incident_notification_message))
else:
    send_incident_notification_task = execute_incident_notification_message


__all__ = [
    "IncidentNotificationDeliveryError",
    "enqueue_incident_notification",
    "execute_incident_notification_message",
    "send_incident_notification",
    "send_incident_notification_task",
]

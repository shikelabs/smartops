from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from center.backend.app.agents.modes import configured_agent_runtime_mode, observation_agent_takes_over
from center.backend.app.collector.runner import CollectionResult, CollectedLogEvent
from center.backend.app.models import CollectionJob, CollectionRun, Incident, LogEvent
from center.backend.app.services.auth_log_windows import record_auth_window
from center.backend.app.services.findings import project_finding
from center.backend.app.services.login_investigation import with_login_history
from center.backend.app.services.audit import record_audit
from center.backend.app.services.incidents import build_incidents_from_log_events
from center.backend.app.services.notification_outbox import (
    DeliveryPublisher,
    create_incident_notification_event,
    publish_notification_deliveries,
)
from center.backend.app.services.smtp_notifications import enqueue_policy_email


NotificationPublisher = DeliveryPublisher


def persist_collection_result(
    session: Session,
    job_id: str,
    result: CollectionResult,
    *,
    commit: bool = True,
    publish_notification: NotificationPublisher | None = None,
) -> list[Incident]:
    now = datetime.now(timezone.utc)
    run = session.get(CollectionRun, result.collection_run_id)
    # Completed runs normally contain all cited rows. Check those first to
    # avoid sending full log payloads back to the database on a replay.
    ingesting = run is None or run.status == "running"
    if run is None:
        run = CollectionRun(
            run_id=result.collection_run_id,
            job_id=job_id,
            status=result.status,
            started_at=_first_event_timestamp(result.events) or now,
            ended_at=now,
        )
        session.add(run)
    _store_log_events(session, result.events, ingesting=ingesting)

    incidents: list[Incident] = []
    delivery_ids: list[str] = []
    job = session.get(CollectionJob, job_id)
    if result.inspections and ingesting:
        from center.backend.app.inspection.engine import persist
        session.flush()
        persist(session, job, run, result)
    record_auth_window(session, job, run, result)
    investigate = (
        observation_agent_takes_over(configured_agent_runtime_mode())
        and job is not None and job.enabled and run.job_id == job_id
        and result.asset_id in (job.asset_ids or [])
    )
    events = with_login_history(session, run, result.events, {result.asset_id}) if investigate else result.events
    for finding in build_incidents_from_log_events(events):
        projection = project_finding(
            session, finding, run.run_id, events,
            investigate=investigate and finding.asset_ids == [result.asset_id],
        )
        incident, event_kind = projection.incident, projection.notification
        incidents.append(incident)
        if event_kind is not None:
            delivery_ids.extend(
                create_incident_notification_event(
                    session,
                    incident_id=incident.incident_id,
                    source_run_id=result.collection_run_id,
                    event_kind=event_kind,
                    severity=incident.severity,
                )
            )
            if incident.severity.lower() in {"high", "critical"}:
                severity_label = "严重" if incident.severity.lower() == "critical" else "高危"
                enqueue_policy_email(
                    session,
                    "high_incident",
                    f"玄雀 WardFinch {severity_label}事件：{incident.title}",
                    f"巡检发现{severity_label}事件 {incident.incident_id}，关联资产：{', '.join(incident.asset_ids or []) or '未识别'}。请登录本地中心查看分析与处置建议。",
                    english=lambda: (
                        f"WardFinch {incident.severity} risk · {incident.incident_id}",
                        f"Inspection flagged incident {incident.incident_id}. Review the evidence and next steps in Center.",
                        None,
                    ),
                    idempotency_key=f"high_incident:{incident.incident_id}:{result.collection_run_id}:{event_kind}:{incident.severity}",
                )
    record_audit(
        session,
        "collection_result_persisted",
        {
            "run_id": result.collection_run_id,
            "asset_id": result.asset_id,
            "status": result.status,
            "event_count": len(result.events),
            "incident_count": len(incidents),
        },
        source="worker",
        result="success" if result.status == "success" else "failed",
    )
    if commit and not session.info.get("defer_collection_result_commits"):
        session.commit()
        for incident in incidents:
            session.refresh(incident)
        publish_notification_deliveries(session, delivery_ids, publish=publish_notification)
    else:
        session.flush()
    return incidents


@contextmanager
def defer_collection_result_commits(session: Session) -> Iterator[None]:
    previous = session.info.get("defer_collection_result_commits")
    session.info["defer_collection_result_commits"] = True
    try:
        yield
    finally:
        if previous is None:
            session.info.pop("defer_collection_result_commits", None)
        else:
            session.info["defer_collection_result_commits"] = previous


def _event_identity(row: LogEvent | CollectedLogEvent) -> tuple:
    return row.collection_run_id, row.asset_id, row.source_type, row.fingerprint, row.message


def _event_values(key: str, event: CollectedLogEvent) -> dict:
    return dict(
        event_id=key,
        collection_run_id=event.collection_run_id,
        asset_id=event.asset_id,
        source_type=event.source_type,
        timestamp=event.timestamp,
        occurred_at=event.occurred_at,
        source_timezone=event.source_timezone,
        severity=event.severity,
        message=event.message,
        fingerprint=event.fingerprint,
        raw_block_path=event.raw_block_path,
    )


def _verify_existing(session: Session, pending: dict[str, CollectedLogEvent], keys: list[str]) -> None:
    rows = session.scalars(select(LogEvent).where(LogEvent.event_id.in_(keys)))
    for row in rows:
        if _event_identity(row) != _event_identity(pending.pop(row.event_id)):
            raise ValueError("Conflicting log event identity")


def _store_log_events(session: Session, events: list[CollectedLogEvent], *, ingesting: bool) -> None:
    # Autoflush is off. Compare pending duplicates as well as previously stored citations.
    unique: dict[str, CollectedLogEvent] = {}
    for event in events:
        key = event.event_id or f"{event.collection_run_id}_{event.source_type}_{event.fingerprint}"
        first = unique.setdefault(key, event)
        if first is not event and _event_identity(first) != _event_identity(event):
            raise ValueError("Conflicting log event identity")

    keys = list(unique)
    # Keep IN lists below SQLite's legacy parameter limit and bound the replay working set.
    batch_size = 500
    if keys and ingesting and session.get_bind().dialect.name == "postgresql":
        # An IN lookup planned on an empty table can rescan all previous hosts
        # in a long first run. Let the primary key arbitrate, then check only
        # conflicts. Never update the original observation or its citation.
        insert = pg_insert(LogEvent.__table__).on_conflict_do_nothing(
            index_elements=[LogEvent.event_id],
        ).returning(LogEvent.event_id)
        # Roll back earlier chunks on a late identity conflict, even when the
        # caller handles ValueError and continues in the outer transaction.
        with session.begin_nested():
            for start in range(0, len(keys), batch_size):
                batch = keys[start:start + batch_size]
                values = [_event_values(key, unique[key]) for key in batch]
                for key in session.scalars(insert, values):
                    del unique[key]
                conflicts = [key for key in batch if key in unique]
                if conflicts:
                    _verify_existing(session, unique, conflicts)
            if unique:
                raise ValueError("Conflicting log event identity")
        return

    for start in range(0, len(keys), batch_size):
        _verify_existing(session, unique, keys[start:start + batch_size])

    # A replay must not change the time or raw block backing an existing citation.
    for event_id, event in unique.items():
        session.add(LogEvent(**_event_values(event_id, event)))


def _first_event_timestamp(events: list[CollectedLogEvent]) -> datetime | None:
    if not events:
        return None
    first = events[0].timestamp
    if first.tzinfo is None:
        return first.replace(tzinfo=timezone.utc)
    return first

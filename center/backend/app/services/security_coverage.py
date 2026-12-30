"""Read-only identity evidence coverage for the brief and Security Center."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, load_only

from center.backend.app.models import Asset, AuthLogCheckpoint, CollectionJob, CollectionRun, Incident, LogEvent
from center.backend.app.services.auth_log_windows import CONTINUITY_WARNINGS
from center.backend.app.services.baseline_scope import target_id

WINDOW_MINUTES = 30
_STATUSES = ("recent", "incomplete", "stale", "unassigned", "not_applicable")


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def ranked_inspections(template_id: str):
    """Rank terminal runs for enabled jobs, including failed inspections."""
    return (
        select(
            CollectionRun.job_id, CollectionRun.run_id, CollectionRun.status, CollectionRun.created_at,
            func.row_number().over(
                partition_by=CollectionRun.job_id,
                order_by=(CollectionRun.created_at.desc(), CollectionRun.run_id.desc()),
            ).label("position"),
        )
        .join(CollectionJob, CollectionJob.job_id == CollectionRun.job_id)
        .where(
            CollectionJob.enabled.is_(True),
            CollectionJob.template_id == template_id,
            CollectionRun.status.not_in(("queued", "running")),
        )
        .subquery()
    )


def _latest_checks(session: Session, now: datetime):
    ranked = ranked_inspections("linux_basic_collect")
    latest = {row.job_id: row for row in session.execute(select(ranked).where(ranked.c.position == 1))}
    # Read only timestamps. Authentication messages, addresses and credentials
    # never leave local storage through this endpoint.
    observed = {
        (run_id, asset_id): _utc(at)
        for run_id, asset_id, at in session.execute(
            select(LogEvent.collection_run_id, LogEvent.asset_id, func.max(LogEvent.occurred_at))
            .join(ranked, ranked.c.run_id == LogEvent.collection_run_id)
            .where(
                ranked.c.position == 1,
                ranked.c.status == "success",
                LogEvent.source_type == "auth_log",
                LogEvent.source_timezone.is_not(None),
                LogEvent.occurred_at <= LogEvent.timestamp,
                LogEvent.timestamp <= now,
            )
            .group_by(LogEvent.collection_run_id, LogEvent.asset_id)
        )
    }
    checkpoints = {
        (row.run_id, row.asset_id): row
        for row in session.execute(
            select(AuthLogCheckpoint.run_id, AuthLogCheckpoint.asset_id, AuthLogCheckpoint.target_id,
                   AuthLogCheckpoint.continuity, AuthLogCheckpoint.new_records)
            .join(ranked, ranked.c.run_id == AuthLogCheckpoint.run_id)
            .where(ranked.c.position == 1, ranked.c.status == "success")
        )
    }
    return latest, observed, checkpoints


def identity_coverage(session: Session, now: datetime) -> dict[str, Any]:
    assignments: dict[str, list[str]] = defaultdict(list)
    for job_id, scope in session.execute(
        select(CollectionJob.job_id, CollectionJob.asset_ids)
        .where(CollectionJob.enabled.is_(True), CollectionJob.template_id == "linux_basic_collect")
    ):
        for asset_id in scope or []:
            assignments[asset_id].append(job_id)
    latest, observed, checkpoints = _latest_checks(session, now)
    risks = list(session.execute(
        select(Incident.incident_id, Incident.asset_ids, AuthLogCheckpoint.target_id)
        .outerjoin(AuthLogCheckpoint, and_(
            AuthLogCheckpoint.run_id == Incident.evidence["collection_run_id"].as_string(),
            AuthLogCheckpoint.asset_id == Incident.asset_ids[0].as_string(),
        ))
        .where(Incident.status == "open", Incident.evidence["rule_id"].as_string() == "ssh_failed_password")
    ))
    incident_ids = {asset_id: (key, target) for key, scope, target in risks for asset_id in scope or []}
    start = now - timedelta(minutes=WINDOW_MINUTES)
    rows = []
    counts: Counter[str] = Counter()
    hosts = select(Asset).options(load_only(
        Asset.asset_id, Asset.asset_type, Asset.ip, Asset.ssh_port, Asset.created_at,
    )).order_by(Asset.asset_id).execution_options(populate_existing=True)
    for asset in session.scalars(hosts):
        asset_id = asset.asset_id
        status, reason, at = "not_applicable", "other_type", None
        continuity, new_records = "unknown", None
        incident_id, incident_target = incident_ids.get(asset_id, (None, None))
        if asset.asset_type == "host_linux":
            target = target_id(asset)
            if incident_target and incident_target != target:
                incident_id = None
            jobs = assignments.get(asset_id, [])
            runs = [latest[key] for key in jobs if key in latest]
            status, reason = ("incomplete", "pending") if jobs else ("unassigned", "no_job")
            if runs:
                # Any current successful source suffices. Never count one host twice.
                changed = False
                chosen = None
                for run in sorted(runs, key=lambda row: (row.created_at, row.run_id), reverse=True):
                    key = (run.run_id, asset_id)
                    checkpoint = checkpoints.get(key)
                    if checkpoint is not None and checkpoint.target_id != target:
                        changed = True
                        continue
                    if key in observed and (at is None or observed[key] > at):
                        at, chosen = observed[key], checkpoint
                if chosen is not None:
                    continuity, new_records = chosen.continuity, chosen.new_records
                if at and at >= start:
                    status, reason = "recent", "observed"
                else:
                    last = max(runs, key=lambda run: (run.created_at, run.run_id))
                    if last.status != "success":
                        reason = "collection_failed"
                    elif at:
                        status, reason = "stale", "expired"
                    elif changed:
                        reason = "host_changed"
                    else:
                        reason = "missing_time"
        counts[status] += 1
        rows.append({
            "asset_id": asset_id, "status": status, "reason": reason,
            "last_observed_at": at.isoformat() if at else None,
            "incident_id": incident_id,
            "continuity": continuity, "new_records": new_records,
        })
    applicable = len(rows) - counts["not_applicable"]
    return {
        "window_minutes": WINDOW_MINUTES,
        "open_incidents": len(risks),
        "continuity_warnings": sum(row["continuity"] in CONTINUITY_WARNINGS for row in rows),
        "applicable": applicable,
        "coverage_percent": round(100 * counts["recent"] / applicable, 1) if applicable else None,
        "counts": {key: counts[key] for key in _STATUSES},
        "assets": rows,
    }


def security_coverage(session: Session) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    from center.backend.app.inspection.coverage import summary

    return {"as_of": now.isoformat(), "identity": identity_coverage(session, now), "inspections": summary(session)}

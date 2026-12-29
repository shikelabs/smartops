"""Read-only comparison of two adjacent TCP listener summaries from one enrolled host."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, load_only

from aiops_common.crypto import sha256_hex
from center.backend.app.collector import listeners
from center.backend.app.models import Asset, CollectionJob, LogEvent
from center.backend.app.services.baseline_scope import matches_binding
from center.backend.app.services.security_coverage import ranked_inspections


WINDOW_HOURS = 24


def _sample(run, rows: list[LogEvent]) -> tuple[datetime, dict[str, int]] | None:
    if not run or run.status != "success" or len(rows) != 1:
        return None
    event = rows[0]
    if event.fingerprint != sha256_hex(f"{event.asset_id}:{listeners.SOURCE}:{event.message}"):
        return None
    counts = listeners.parse_counts(event.message)
    if counts is None:
        return None
    at = event.timestamp
    return (at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at.astimezone(timezone.utc), counts)


def _rows(
    session: Session, now: datetime, *, assigned_only: bool = False, scope: set[str] | None = None,
) -> list[dict[str, Any]]:
    jobs = list(session.scalars(select(CollectionJob).where(
        CollectionJob.enabled.is_(True), CollectionJob.template_id == listeners.TEMPLATE_ID,
    ).execution_options(populate_existing=True)))
    if not jobs and assigned_only:
        return []
    query = select(Asset).where(Asset.asset_type == "host_linux").options(load_only(
        Asset.asset_id, Asset.asset_type, Asset.created_at, Asset.ssh_port, Asset.ip,
    )).order_by(Asset.asset_id)
    if assigned_only:
        query = query.where(Asset.asset_id.in_({key for job in jobs for key in job.asset_ids or []}))
    if scope is not None:
        query = query.where(Asset.asset_id.in_(scope))
    hosts = {asset.asset_id: asset for asset in session.scalars(query.execution_options(populate_existing=True))}
    # Choose the most recent completed job for this host. Do not compare runs
    # from different jobs or substitute older good evidence after a failure.
    latest: dict[str, str] = {}
    assigned: set[str] = set()
    samples: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    batches = defaultdict(list)
    if jobs:
        ranked = ranked_inspections(listeners.TEMPLATE_ID)
        for run in session.execute(select(ranked).where(ranked.c.position <= 2).order_by(ranked.c.position)):
            batches[run.job_id].append(run)
        for job in jobs:
            for key in job.asset_ids or []:
                if key not in hosts or not matches_binding(job, hosts[key]):
                    continue
                assigned.add(key)
                if not batches[job.job_id]:
                    continue
                newest = batches[job.job_id][0]
                prior = batches[latest[key]][0] if key in latest else None
                if not prior or (newest.created_at, newest.run_id) > (prior.created_at, prior.run_id):
                    latest[key] = job.job_id
        if latest:
            samples_query = select(LogEvent).where(
                LogEvent.source_type == listeners.SOURCE,
                LogEvent.collection_run_id.in_({run.run_id for job in latest.values() for run in batches[job]}),
                LogEvent.asset_id.in_(latest.keys()),
            )
            for row in session.scalars(samples_query.execution_options(populate_existing=True)):
                samples[row.collection_run_id, row.asset_id].append(row)

    start = now - timedelta(hours=WINDOW_HOURS)
    results = []
    for key in hosts:
        if assigned_only and key not in assigned:
            continue
        row = {
            "asset_id": key, "status": "incomplete" if key in assigned else "unassigned",
            "observed_at": None, "previous_at": None, "current": None, "previous": None,
        }
        results.append(row)
        if key not in latest:
            continue
        runs = batches[latest[key]]
        current = _sample(runs[0], samples[runs[0].run_id, key])
        if current is None or current[0] > now:
            continue
        row["observed_at"] = current[0].isoformat()
        if current[0] < start:
            row["status"] = "stale"
            continue
        row["current"] = current[1]
        if len(runs) == 1:
            row["status"] = "initial"
            continue
        previous = _sample(runs[1], samples[runs[1].run_id, key])
        if not previous or not start <= previous[0] < current[0]:
            row["status"] = "interrupted"
            continue
        row["previous_at"], row["previous"] = previous[0].isoformat(), previous[1]
        if scope is not None:
            row["citations"] = tuple(samples[run.run_id, key][0].event_id for run in reversed(runs))
        if current[1]["wildcard"] > previous[1]["wildcard"]:
            row["status"] = "wildcard_increase"
        else:
            row["status"] = "unchanged" if current[1] == previous[1] else "changed"
    return results


def listener_observations(session: Session, now: datetime, scope: set[str]) -> dict[str, tuple]:
    """Expose the change and its two citations locally, without socket information."""
    return {
        row["asset_id"]: (row["status"], row["observed_at"], row.get("citations", ()))
        for row in _rows(session, now, scope=scope, assigned_only=True)
    }


def listener_summary(session: Session, now: datetime) -> dict[str, int]:
    totals = Counter(row["status"] for row in _rows(session, now, assigned_only=True))
    return {
        "assigned": sum(totals.values()),
        "changed": totals["changed"] + totals["wildcard_increase"],
        "wildcard_increase": totals["wildcard_increase"],
        "incomplete": totals["incomplete"] + totals["stale"] + totals["interrupted"],
    }


def list_listeners(session: Session) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {"as_of": now.isoformat(), "window_hours": WINDOW_HOURS, "assets": _rows(session, now)}

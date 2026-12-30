"""Read-only checks of completed, scheduled inspections on one Center."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from math import ceil
from typing import Any

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from center.backend.app.collector.templates import LINUX_BASIC_COLLECT, NGINX_BASIC_COLLECT
from center.backend.app.models import ActionRun, Asset, CollectionJob, CollectionRun, LogEvent, SystemAuditLog

_HOSTS = 100
_WINDOWS = 24
_PERIOD = timedelta(minutes=5)
_TEMPLATES = {template["id"]: template for template in (LINUX_BASIC_COLLECT, NGINX_BASIC_COLLECT)}


def missing_log_source(run_id: Any):
    # Some Linux fallbacks return exit code zero when no source is readable.
    return select(LogEvent.event_id).where(
        LogEvent.collection_run_id == run_id,
        LogEvent.source_type.in_(("system_log", "auth_log")),
        LogEvent.message.startswith("SMARTOPS_NO_LOG_SOURCE:", autoescape=True),
    ).exists().label("missing_logs")


def all_targets_succeeded(row: Any, targets: set[str]) -> bool:
    # A matching total cannot distinguish two assignments of the same size.
    results = row.asset_results
    if (not targets or row.status != "success" or row.failed_assets != 0 or row.missing_logs
            or row.total_assets != len(targets) or row.success_assets != len(targets)
            or not isinstance(results, list) or len(results) != len(targets)):
        return False
    return {
        item["asset_id"] for item in results
        if isinstance(item, dict) and isinstance(item.get("asset_id"), str)
        and item.get("status") == "success" and item.get("failed_command_count", 0) == 0
    } == targets


def _utc(at: datetime) -> datetime:
    return at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at.astimezone(timezone.utc)


def _p95(values: list[int]) -> int | None:
    return sorted(values)[ceil(len(values) * .95) - 1] if values else None


def _targets(session: Session, job: CollectionJob) -> set[str]:
    if (not job.enabled or job.template_id not in _TEMPLATES or job.schedule.split() != "*/5 * * * *".split()
            or not isinstance(job.asset_ids, list) or len(job.asset_ids) != _HOSTS
            or not all(isinstance(key, str) for key in job.asset_ids)):
        return set()
    return set(session.scalars(select(Asset.asset_id).where(
        Asset.asset_id.in_(job.asset_ids), Asset.asset_type.in_(_TEMPLATES[job.template_id]["target_asset_types"]),
    )))


def _evidence_counts(session: Session, run_ids: set[str], sources: set[str]) -> dict[str, dict[str, Counter]]:
    """Check stored attribution without fetching log text or paths into the report."""
    # Leave room for one malformed batch before treating the whole result as unbounded.
    limit = (len(run_ids) + 1) * _HOSTS * len(sources)
    keys = (LogEvent.collection_run_id, LogEvent.asset_id, LogEvent.source_type)
    query = (select(*keys, func.count()).where(LogEvent.collection_run_id.in_(run_ids))
             .group_by(*keys).limit(limit + 1))
    counts = defaultdict(lambda: defaultdict(Counter))
    for index, (run_id, asset, source, size) in enumerate(session.execute(query)):
        if index == limit:
            return {}  # Extra groups make the bounded result ambiguous.
        counts[run_id][asset][source] = size
    return counts


def _valid_evidence(row: Any, evidence: dict[str, Counter], sources: set[str]) -> bool:
    if len(evidence) != _HOSTS:
        return False
    for item in row.asset_results:
        counts = evidence.get(item["asset_id"])
        if not counts or counts.keys() != sources:
            return False
        expected = {"command_count": len(sources), "failed_command_count": 0, "event_count": counts.total()}
        if any(type(item.get(key)) is not int or item[key] != value for key, value in expected.items()):
            return False
    return True


def _valid_receipt(row: Any) -> bool:
    data = row.payload
    wait = _utc(row.started_at) - _utc(row.created_at)
    duration = _utc(row.ended_at) - _utc(row.started_at)
    return (
        isinstance(data, dict) and data.get("run_id") == row.run_id
        and data.get("asset_count") == data.get("ssh_connection_count") == _HOSTS
        and all(type(data.get(key)) is int and data[key] >= 0
                for key in ("queued_count", "queue_wait_ms", "duration_ms", "asset_count", "ssh_connection_count"))
        and data["queue_wait_ms"] == int(wait.total_seconds() * 1000)
        and data["duration_ms"] <= ceil(duration.total_seconds() * 1000)
    )


def pilot_report(session: Session, job_id: str, now: datetime) -> dict[str, Any]:
    """Check 24 elapsed UTC windows. Bound reads and report only aggregates."""
    now = _utc(now)
    end = now.replace(minute=now.minute // 5 * 5, second=0, microsecond=0)
    start = end - _WINDOWS * _PERIOD
    job = session.get(CollectionJob, job_id)
    if not job or len(targets := _targets(session, job)) != _HOSTS:
        return {"passed": False, "scope_valid": False}
    # Collection and action timestamps are stored as UTC without a timezone.
    lower, upper = start.replace(tzinfo=None), end.replace(tzinfo=None)
    run, audit = CollectionRun, SystemAuditLog
    rows = session.execute(select(
        run.run_id, run.status, run.created_at, run.started_at, run.ended_at, run.asset_results,
        run.total_assets, run.success_assets, run.failed_assets, missing_log_source(run.run_id), audit.payload,
    ).outerjoin(audit, and_(
        audit.object_id == run.run_id, audit.object_type == "collection_run", audit.event_type == "collection_capacity",
        audit.result == "success", audit.source == "worker",
    )).where(
        run.job_id == job_id, run.trigger_source == "schedule", run.created_at >= lower, run.created_at < upper,
    ).order_by(run.created_at, run.run_id).limit(_WINDOWS + 2)).all()
    if len(rows) > _WINDOWS + 1:
        # More than one extra row. Do not infer missing slots from a truncated result.
        return {"passed": False, "scope_valid": True, "excess_runs_or_receipts": True}
    slots = defaultdict(list)
    for row in rows:
        slots[(_utc(row.created_at) - start) // _PERIOD].append(row)
    sources = {command["source_type"] for command in _TEMPLATES[job.template_id]["commands"]}
    evidence = _evidence_counts(session, {row.run_id for row in rows}, sources)
    counts = Counter()
    times, waits, queued = [], [], []
    for index in range(_WINDOWS):
        candidates = slots[index]
        if not candidates:
            counts["missing"] += 1
            continue
        if len(candidates) > 1:
            counts["duplicate"] += 1
            continue
        row = candidates[0]
        boundary = start + index * _PERIOD
        if (not row.started_at or not row.ended_at
                or not _utc(row.created_at) <= _utc(row.started_at) <= _utc(row.ended_at)
                or not all_targets_succeeded(row, targets) or not _valid_receipt(row)
                or not _valid_evidence(row, evidence.get(row.run_id, {}), sources)):
            counts["incomplete"] += 1
            continue
        elapsed = _utc(row.ended_at) - boundary
        if elapsed >= _PERIOD:
            counts["late"] += 1
            continue
        times.append(elapsed // timedelta(milliseconds=1))
        waits.append(row.payload["queue_wait_ms"])
        queued.append(row.payload["queued_count"])

    actions = session.scalar(select(func.count()).select_from(ActionRun).where(
        ActionRun.created_at < upper, or_(ActionRun.ended_at.is_(None), ActionRun.ended_at >= lower),
    ))
    return {
        "passed": len(times) == _WINDOWS and queued[-1] == 0 and actions == 0,
        "scope_valid": True, "from_utc": start.isoformat(), "until_utc": end.isoformat(),
        "completed": len(times), **{key: counts[key] for key in ("missing", "duplicate", "late", "incomplete")},
        "p95_ms": _p95(times), "max_ms": max(times, default=None), "p95_queue_ms": _p95(waits),
        "peak_queued": max(queued, default=None), "last_queued": queued[-1] if queued else None,
        "ssh_connections": len(times) * _HOSTS, "actions": actions,
    }

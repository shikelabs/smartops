"""Compare opt-in Linux file digests locally, with explicit human publication."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.collector import integrity
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import Asset, CollectionJob, HostBaselineVersion, LogEvent
from center.backend.app.services.audit import record_audit
from center.backend.app.services.baseline_scope import matches_binding, target_id
from center.backend.app.services.security_coverage import ranked_inspections

if TYPE_CHECKING:
    from center.backend.app.schemas import HostBaselineReview

WINDOW_HOURS = 24


class BaselineConflict(ValueError):
    """The displayed evidence or the approved version is no longer current."""


class BaselineForbidden(PermissionError):
    """An active license covering collection and asset changes is required."""


def _utc(at: datetime) -> datetime:
    return at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at.astimezone(timezone.utc)


@dataclass(frozen=True)
class _Assessment:
    public: dict[str, Any]
    target_id: str
    digests: dict[str, str] | None
    previous: HostBaselineVersion | None
    citations: tuple[str, ...] = ()


def _assess(
    asset: Asset, versions: list[HostBaselineVersion], assigned: bool, run: Any,
    events: list[LogEvent], now: datetime,
) -> _Assessment:
    target = target_id(asset)
    latest = versions[0] if versions else None
    version = latest.version if latest else 0
    comparable = [v for v in versions if v.target_id == target and v.source_type == integrity.SOURCE]
    current = comparable[0] if comparable and comparable[0] is latest else None
    valid_reference = current is None or integrity.valid_baseline(current.file_hashes)
    previous = (
        comparable[1] if current and valid_reference and len(comparable) == 2
        and integrity.valid_baseline(comparable[1].file_hashes) else None
    )
    row = {
        "asset_id": asset.asset_id, "version": version,
        "approved_at": _utc(current.approved_at).isoformat() if current else None,
        "previous_version": previous.version if previous else None,
        "status": "incomplete" if assigned else "unassigned",
        "run_id": run.run_id if run else None,
        "observed_at": None, "changed_files": [], "review_id": None,
    }
    unavailable = _Assessment(row, target, None, None)
    if not valid_reference or not run or run.status != "success" or not events or any(
        item.fingerprint != sha256_hex(f"{asset.asset_id}:{integrity.SOURCE}:{item.message}")
        for item in events
    ):
        return unavailable
    values = integrity.parse_digests([item.message for item in events])
    times = {_utc(item.timestamp) for item in events}
    if not values or len(times) != 1 or max(times) > now:
        return unavailable
    observed = times.pop()
    row["observed_at"] = observed.isoformat()
    if observed < now - timedelta(hours=WINDOW_HOURS):
        row["status"] = "stale"
        return unavailable
    row["review_id"] = sha256_hex(canonical_json([
        target, integrity.SOURCE, version, run.run_id, row["observed_at"], values,
    ]))
    if current is None:
        row["status"] = "candidate"
    else:
        row["changed_files"] = [path for path in integrity.FILES if current.file_hashes[path] != values[path]]
        row["status"] = "drift" if row["changed_files"] else "matched"
    citations = tuple(sorted(item.event_id for item in events)) if (
        current and current.run_id != run.run_id and _utc(current.approved_at) < observed
    ) else ()
    return _Assessment(row, target, values, previous, citations)


def _load(
    session: Session, now: datetime, asset_id: str | None = None, *, assigned_only: bool = False,
    scope: set[str] | None = None,
) -> list[_Assessment]:
    # The review path locks the asset. Competing publishers also share a composite unique key.
    asset_query = select(Asset).where(Asset.asset_type == "host_linux").order_by(Asset.asset_id)
    if asset_id is not None:
        asset_query = asset_query.where(Asset.asset_id == asset_id).with_for_update()
    if scope is not None:
        asset_query = asset_query.where(Asset.asset_id.in_(scope))
    job_query = select(CollectionJob).where(
        CollectionJob.template_id == integrity.TEMPLATE_ID, CollectionJob.enabled.is_(True),
    )
    jobs = None
    if assigned_only:
        jobs = list(session.scalars(job_query.execution_options(populate_existing=True)))
        targets = {key for job in jobs for key in job.asset_ids or []}
        if not targets:
            return []
        asset_query = asset_query.where(Asset.asset_id.in_(targets))
    assets = {asset.asset_id: asset for asset in session.scalars(asset_query.execution_options(populate_existing=True))}
    if not assets:
        return []
    if jobs is None:
        jobs = session.scalars(job_query.execution_options(populate_existing=True))
    ranked = ranked_inspections(integrity.TEMPLATE_ID)
    runs = {row.job_id: row for row in session.execute(select(ranked).where(ranked.c.position == 1))}
    assigned: set[str] = set()
    latest = {}
    for job in jobs:
        run = runs.get(job.job_id)
        for key in job.asset_ids or []:
            if key not in assets or not matches_binding(job, assets[key]):
                continue
            assigned.add(key)
            saved = latest.get(key)
            if run and (not saved or (run.created_at, run.run_id) > (saved.created_at, saved.run_id)):
                latest[key] = run

    events: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    if latest:
        evidence = select(LogEvent).where(
            LogEvent.source_type == integrity.SOURCE,
            LogEvent.collection_run_id.in_({run.run_id for run in latest.values()}),
            LogEvent.asset_id.in_(list(assets)),
        )
        for event in session.scalars(evidence.execution_options(populate_existing=True)):
            events[event.collection_run_id, event.asset_id].append(event)

    version = HostBaselineVersion
    recent = select(
        version.asset_id, version.version, func.row_number().over(
            partition_by=version.asset_id, order_by=version.version.desc(),
        ).label("position"),
    ).where(version.asset_id.in_(list(assets))).subquery()
    history: dict[str, list[HostBaselineVersion]] = defaultdict(list)
    query = (select(version).join(recent, (recent.c.asset_id == version.asset_id) & (recent.c.version == version.version))
             .where(recent.c.position <= 2).order_by(version.version.desc()))
    for record in session.scalars(query.execution_options(populate_existing=True)):
        history[record.asset_id].append(record)

    results = []
    for key, asset in assets.items():
        run = latest.get(key)
        rows = events.get((run.run_id, key), []) if run else []
        results.append(_assess(asset, history[key], key in assigned, run, rows, now))
    return results


def baseline_observations(session: Session, now: datetime, scope: set[str]) -> dict[str, tuple]:
    """An approved sample alone cannot also be independent counterevidence."""
    return {
        result.public["asset_id"]: (result.public["status"], result.public["observed_at"], result.citations)
        for result in _load(session, now, scope=scope, assigned_only=True)
    }


def baseline_summary(session: Session, now: datetime) -> dict[str, int]:
    """Count hosts once. The brief never receives evidence, paths or target identifiers."""
    statuses = Counter(item.public["status"] for item in _load(session, now, assigned_only=True))
    return {
        "assigned": sum(statuses.values()) - statuses["unassigned"],
        "changed": statuses["drift"],
        "awaiting_review": statuses["candidate"],
        "incomplete": statuses["incomplete"] + statuses["stale"],
    }


def list_baselines(session: Session) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {
        "as_of": now.isoformat(), "window_hours": WINDOW_HOURS, "files": list(integrity.FILES),
        "assets": [result.public for result in _load(session, now)],
    }


def review_baseline(session: Session, asset_id: str, request: HostBaselineReview, actor_id: int) -> dict[str, Any]:
    assessments = _load(session, datetime.now(timezone.utc), asset_id)
    if not assessments:
        raise BaselineConflict
    assessment = assessments[0]
    row = assessment.public
    if (not assessment.digests or request.expected_version != row["version"]
            or request.review_id != row["review_id"]):
        raise BaselineConflict
    source = assessment.previous if request.action == "restore" else None
    if request.action == "restore" and not source:
        raise BaselineConflict
    if request.action == "publish" and row["status"] not in {"candidate", "drift"}:
        raise BaselineConflict
    # The license or the underlying scope may have changed while waiting for the asset lock.
    if GuardClient().authorized_claims(session, "asset_write", "collection") is None:
        raise BaselineForbidden
    version = HostBaselineVersion(
        asset_id=asset_id, target_id=assessment.target_id, version=row["version"] + 1,
        source_type=integrity.SOURCE, actor_id=actor_id,
        run_id=source.run_id if source else row["run_id"],
        file_hashes=source.file_hashes if source else assessment.digests,
        restored_from=source.version if source else None,
    )
    session.add(version)
    record_audit(
        session, "host_baseline_reviewed",
        {"asset_id": asset_id, "action": request.action, "run_id": version.run_id,
         "version": version.version, "restored_from": version.restored_from},
        object_type="host_baseline", object_id=asset_id, result="success",
    )
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise BaselineConflict from exc
    return {"asset_id": asset_id, "version": version.version, "action": request.action}

"""Compare bounded Linux authentication log reads without exposing log text or skipping evidence."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session, load_only

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.collector.runner import CollectionResult
from center.backend.app.models import Asset, AuthLogCheckpoint, CollectionJob, CollectionRun, Incident
from center.backend.app.services.baseline_scope import target_id


CONTINUITY_WARNINGS = frozenset({"gap", "out_of_order", "ambiguous", "interrupted"})


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def matching_auth_targets(
    session: Session, run_id: str, asset_ids: set[str], *, allow_legacy: bool = False,
) -> set[str]:
    """Preserve legacy local processing, but never expand unbound cross-host correlations."""
    bindings = session.execute(
        select(AuthLogCheckpoint.asset_id, AuthLogCheckpoint.target_id, Asset)
        .outerjoin(Asset, Asset.asset_id == AuthLogCheckpoint.asset_id)
        .options(load_only(Asset.asset_id, Asset.asset_type, Asset.ip, Asset.ssh_port, Asset.created_at))
        .where(AuthLogCheckpoint.run_id == run_id, AuthLogCheckpoint.asset_id.in_(asset_ids))
        .execution_options(populate_existing=True)
    )
    allowed = set(asset_ids) if allow_legacy else set()
    for key, pinned, current in bindings:
        if current is not None and target_id(current) == pinned:
            allowed.add(key)
        else:
            allowed.discard(key)
    return allowed


def authentication_target_is_current(session: Session, incident: Incident) -> bool:
    """New decisions on sign-in findings require a currently assigned, bound source."""
    evidence = incident.evidence
    if not isinstance(evidence, dict) or evidence.get("rule_id") != "ssh_failed_password":
        return True
    run_id = evidence.get("collection_run_id")
    if not isinstance(run_id, str) or len(incident.asset_ids or []) != 1:
        return False
    asset_id = incident.asset_ids[0]
    assigned = session.scalar(
        select(CollectionJob.asset_ids)
        .join(CollectionRun, CollectionRun.job_id == CollectionJob.job_id)
        .where(CollectionRun.run_id == run_id, CollectionJob.enabled.is_(True),
               CollectionJob.template_id == "linux_basic_collect")
    )
    return asset_id in (assigned or []) and asset_id in matching_auth_targets(session, run_id, {asset_id})


def _previous(session: Session, run: CollectionRun, asset_id: str):
    """Do not jump over an unsuccessful batch to find a matching cursor."""
    return session.execute(
        select(CollectionRun.status, AuthLogCheckpoint)
        .select_from(CollectionRun)
        .outerjoin(AuthLogCheckpoint, and_(
            AuthLogCheckpoint.run_id == CollectionRun.run_id, AuthLogCheckpoint.asset_id == asset_id,
        ))
        .where(
            CollectionRun.job_id == run.job_id,
            or_(
                CollectionRun.created_at < run.created_at,
                and_(CollectionRun.created_at == run.created_at, CollectionRun.run_id < run.run_id),
            ),
        )
        .order_by(CollectionRun.created_at.desc(), CollectionRun.run_id.desc()).limit(1)
    ).first()


def _compare(previous, target: str, keys: list[str], digest: str) -> tuple[str, int | None]:
    if previous is None:
        return "initial", None
    status, prior = previous
    if status != "success":
        return "interrupted", None
    if prior is None or prior.target_id != target:
        return "initial", None
    if not prior.last_fingerprint:
        return "interrupted", None
    if prior.window_hash == digest:
        return "unchanged", 0
    count = keys.count(prior.last_fingerprint)
    if count == 0:
        return "gap", None
    if count > 1:
        return "ambiguous", None
    return "overlap", len(keys) - keys.index(prior.last_fingerprint) - 1


def record_auth_window(
    session: Session, job: CollectionJob | None, run: CollectionRun, result: CollectionResult,
) -> None:
    if (job is None or job.template_id != "linux_basic_collect" or run.job_id != job.job_id
            or result.asset_id not in (job.asset_ids or []) or result.status != "success"):
        return
    entries = [event for event in result.events if event.source_type == "auth_log"]
    if not entries or any(e.asset_id != result.asset_id or e.collection_run_id != run.run_id for e in entries):
        return
    asset = session.get(Asset, result.asset_id)
    if asset is None or asset.asset_type != "host_linux":
        return
    target = target_id(asset)
    keys = [sha256_hex(f"{e.asset_id}:{e.source_type}:{e.message}") for e in entries]
    digest = sha256_hex(canonical_json(keys))
    session.flush()
    existing = session.get(AuthLogCheckpoint, (run.run_id, result.asset_id))
    if existing is not None:
        # Re-delivery is not a new sampling interval. Do not advance the cursor twice.
        if existing.target_id != target:
            raise ValueError("Authentication log target changed during replay")
        if existing.window_hash != digest:
            existing.continuity, existing.last_fingerprint, existing.new_records = "ambiguous", None, None
        return

    state, delta, anchor = "unknown", None, None
    times = [
        _utc(e.occurred_at) for e in entries
        if e.occurred_at is not None and e.source_timezone and _utc(e.occurred_at) <= _utc(e.timestamp)
    ]
    if len(times) == len(entries):
        if any(left > right for left, right in zip(times, times[1:])):
            state = "out_of_order"
        elif keys.count(keys[-1]) > 1:
            state = "ambiguous"
        else:
            anchor = keys[-1]
            state, delta = _compare(_previous(session, run, result.asset_id), target, keys, digest)
    session.add(AuthLogCheckpoint(
        run_id=run.run_id, asset_id=result.asset_id, target_id=target, window_hash=digest,
        last_fingerprint=anchor, continuity=state, new_records=delta,
    ))
    session.flush()

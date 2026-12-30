"""Bind opt-in Linux inspections to the explicitly selected Linux asset generation and endpoint."""
from __future__ import annotations

from datetime import timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.collector import integrity, listeners
from center.backend.app.inspection.catalog import FLEET
from center.backend.app.models import Asset, CollectionJob


EXPLICIT_TEMPLATES = frozenset({integrity.TEMPLATE_ID, listeners.TEMPLATE_ID, *FLEET})


class InvalidBaselineTargets(ValueError):
    """Opt-in checks require explicit, distinct Linux host assignments."""


def target_id(asset: Asset) -> str:
    # Pin a concrete asset generation and endpoint without copying its address into the job.
    created = asset.created_at
    created = created.replace(tzinfo=timezone.utc) if created.tzinfo is None else created.astimezone(timezone.utc)
    return sha256_hex(canonical_json([
        asset.asset_id, asset.asset_type, asset.ip, asset.ssh_port, created.isoformat(),
    ]))


def _binding(asset: Asset, template_id: str) -> str:
    # Preserve existing file jobs. A different template requires a new assignment.
    target = target_id(asset)
    return target if template_id == integrity.TEMPLATE_ID else sha256_hex(canonical_json([template_id, target]))


def bind_targets(session: Session, asset_ids: list[str], template_id: str) -> dict[str, str]:
    if template_id not in EXPLICIT_TEMPLATES or not asset_ids or len(set(asset_ids)) != len(asset_ids):
        raise InvalidBaselineTargets
    hosts = session.scalars(select(Asset).where(Asset.asset_id.in_(asset_ids), Asset.asset_type == "host_linux"))
    targets = {item.asset_id: _binding(item, template_id) for item in hosts}
    if len(targets) != len(asset_ids):
        raise InvalidBaselineTargets
    return targets


def matches_binding(job: CollectionJob, asset: Asset) -> bool:
    return (
        isinstance(job.baseline_targets, dict)
        and job.baseline_targets.get(asset.asset_id) == _binding(asset, job.template_id)
    )


def authorized_target(job: CollectionJob, asset: Asset) -> bool:
    return bool(
        job.enabled and job.template_id in EXPLICIT_TEMPLATES and asset.asset_type == "host_linux"
        and asset.asset_id in (job.asset_ids or []) and matches_binding(job, asset)
    )

from __future__ import annotations

from datetime import datetime, timedelta
from uuid import uuid4
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.inspection.catalog import DEFAULT_TIERS, TIERS, VERSION
from center.backend.app.models import (
    Asset, CollectionJob, InspectionAssignment, InspectionProfile, InspectionPreview, InspectionReport,
)
from center.backend.app.services.audit import record_audit
from center.backend.app.services.baseline_scope import bind_targets, target_id
from center.backend.app.services.collection_jobs import validate_collection_schedule


class ProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    asset_ids: list[str] = Field(min_length=1, max_length=500)
    tiers: list[Literal["fast", "security", "software", "daily", "nginx", "caddy", "apache"]] = Field(
        default_factory=lambda: list(DEFAULT_TIERS), min_length=1, max_length=len(TIERS),
    )
    cpu_percent: int = Field(90, ge=1, le=100)
    memory_percent: int = Field(90, ge=1, le=100)
    inode_percent: int = Field(90, ge=1, le=100)
    swap_percent: int = Field(90, ge=1, le=100)
    iowait_percent: int = Field(30, ge=1, le=100)

    @model_validator(mode="after")
    def distinct(self):
        if (len(set(self.asset_ids)) != len(self.asset_ids) or len(set(self.tiers)) != len(self.tiers)
                or any(not key or len(key) > 64 for key in self.asset_ids)):
            raise ValueError("invalid inspection scope")
        return self


class CommitProfile(ProfileRequest):
    preview_id: str = Field(pattern=r"^[a-f0-9]{32}$")


def describe(profile: InspectionProfile) -> dict:
    return {"profile_id": profile.profile_id, **profile.config, "jobs": profile.jobs, "enabled": profile.enabled}


def _scope(db: Session, payload: ProfileRequest, *, lock: bool) -> tuple[dict, dict, str]:
    config = payload.model_dump(exclude={"preview_id"})
    statement = select(Asset).where(Asset.asset_id.in_(payload.asset_ids),
                                    Asset.asset_type == "host_linux").order_by(Asset.asset_id)
    assets = list(db.scalars(statement.with_for_update() if lock else statement))
    if len(assets) != len(payload.asset_ids):
        raise HTTPException(422, "inspection_linux_only")
    if db.scalar(select(InspectionAssignment.asset_id).where(
        InspectionAssignment.asset_id.in_(payload.asset_ids), InspectionAssignment.tier.in_(payload.tiers)
    ).limit(1)):
        raise HTTPException(409, "inspection_overlap")
    targets = {asset.asset_id: target_id(asset) for asset in assets}
    fingerprint = sha256_hex(canonical_json([VERSION, config, targets]))
    return config, targets, fingerprint


def preview(db: Session, payload: ProfileRequest, actor: int) -> dict:
    _, _, fingerprint = _scope(db, payload, lock=False)
    now = datetime.utcnow()
    db.execute(delete(InspectionPreview).where(InspectionPreview.expires_at <= now))
    item = InspectionPreview(preview_id=uuid4().hex, created_by=actor,
                             fingerprint=fingerprint, expires_at=now + timedelta(minutes=15))
    db.add(item)
    db.commit()
    return {
        "preview_id": item.preview_id, "expires_at": item.expires_at.isoformat() + "Z",
        "asset_count": len(payload.asset_ids), "version": VERSION,
        "tiers": [
            {"tier": name, "interval_minutes": spec.interval_minutes, "requires": spec.requires,
             "checks": spec.checks, "reads_per_run": len(payload.asset_ids) * len(spec.checks)}
            for name in payload.tiers if (spec := TIERS[name])
        ],
    }


def create_profile(db: Session, payload: CommitProfile, actor: int) -> dict:
    config, targets, fingerprint = _scope(db, payload, lock=True)
    used = db.execute(delete(InspectionPreview).where(
        InspectionPreview.preview_id == payload.preview_id, InspectionPreview.created_by == actor,
        InspectionPreview.fingerprint == fingerprint, InspectionPreview.expires_at > datetime.utcnow(),
    ).returning(InspectionPreview.preview_id)).scalar_one_or_none()
    if not used:
        raise HTTPException(409, "inspection_preview_changed")
    key = uuid4().hex
    jobs = {name: f"wf_{key}_{name}" for name in payload.tiers}
    profile = InspectionProfile(profile_id=key, config=config, jobs=jobs, created_by=actor)
    db.add(profile)
    for name, job_id in jobs.items():
        template_id = "linux_fleet_" + name
        schedule = TIERS[name].schedule(int(key[:8], 16))
        db.add(CollectionJob(
            job_id=job_id, name="WardFinch · " + name, asset_ids=payload.asset_ids,
            template_id=template_id, schedule=schedule, timezone="UTC",
            baseline_targets=bind_targets(db, payload.asset_ids, template_id),
            next_run_at=validate_collection_schedule(schedule, "UTC"), enabled=True,
        ))
    db.flush()
    db.add_all(InspectionAssignment(asset_id=asset_id, tier=name, profile_id=key,
                                   job_id=job_id, target_id=target)
               for name, job_id in jobs.items() for asset_id, target in targets.items())
    record_audit(db, "inspection_profile_created", {"asset_count": len(targets)},
                 object_type="inspection_profile", object_id=key)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "inspection_overlap") from None
    return describe(profile)


def disable_profile(db: Session, profile_id: str) -> dict:
    profile = db.get(InspectionProfile, profile_id, with_for_update=True)
    if profile is None:
        raise HTTPException(404, "inspection_profile_missing")
    if profile.enabled:
        for job in db.scalars(select(CollectionJob).where(CollectionJob.job_id.in_(profile.jobs.values()))
                              .order_by(CollectionJob.job_id).with_for_update()):
            job.enabled = False
            job.next_run_at = None
        profile.enabled = False
        db.execute(delete(InspectionReport).where(InspectionReport.job_id.in_(profile.jobs.values())))
        db.execute(delete(InspectionAssignment).where(InspectionAssignment.profile_id == profile_id))
        record_audit(db, "inspection_profile_disabled", {}, object_type="inspection_profile", object_id=profile_id)
        db.commit()
    return describe(profile)

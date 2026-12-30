"""Authenticated Center endpoints. No inventory leaves the local installation."""
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from center.backend.app.auth.service import AuthenticatedCenterUser, require_system_admin
from center.backend.app.db.session import get_session
from center.backend.app.inspection.profiles import CommitProfile, ProfileRequest, create_profile, describe, disable_profile, preview
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import Asset, InspectionProfile
from center.backend.app.inspection.engine import inventory_response


def _private(response: Response):
    response.headers["Cache-Control"] = "no-store"


def _administrator(actor: AuthenticatedCenterUser = Depends(require_system_admin),
                   db: Session = Depends(get_session)) -> int:
    if not GuardClient().check_persisted_feature(db, "collection"):
        raise HTTPException(403, "inspection_unlicensed")
    return actor.id


router = APIRouter(prefix="/api", dependencies=[Depends(_private)])


@router.get("/inspection/profiles")
def profiles(db: Session = Depends(get_session)) -> dict:
    return {"items": [describe(profile) for profile in db.scalars(
        select(InspectionProfile).order_by(InspectionProfile.created_at.desc())
    )]}


@router.post("/inspection/profiles/preview")
def preview_inspection(payload: ProfileRequest, db: Session = Depends(get_session),
                       actor: int = Depends(_administrator)) -> dict:
    return preview(db, payload, actor)


@router.post("/inspection/profiles", status_code=201)
def create_inspection(payload: CommitProfile, db: Session = Depends(get_session),
                      actor: int = Depends(_administrator)) -> dict:
    return create_profile(db, payload, actor)


@router.post("/inspection/profiles/{profile_id}/disable")
def stop_inspection(profile_id: str, db: Session = Depends(get_session),
                    actor: AuthenticatedCenterUser = Depends(require_system_admin)) -> dict:
    # Allow an administrator to withdraw an inspection even after a license expires.
    return disable_profile(db, profile_id)


def _host(db: Session, asset_id: str) -> Asset:
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, "asset_missing")
    return asset


@router.get("/assets/{asset_id}/software")
def software_inventory(asset_id: str, db: Session = Depends(get_session), q: str = Query("", max_length=192),
                       offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500)) -> dict:
    return inventory_response(db, _host(db, asset_id), q, offset, limit)

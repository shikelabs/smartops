"""Authenticated Center endpoints. No inventory leaves the local installation."""
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from center.backend.app.auth.service import AuthenticatedCenterUser, require_system_admin
from center.backend.app.db.session import get_session
from center.backend.app.inspection.profiles import CommitProfile, ProfileRequest, create_profile, describe, disable_profile, preview
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import InspectionProfile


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

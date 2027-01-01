"""Authenticated Center endpoints. No inventory leaves the local installation."""
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from starlette.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from center.backend.app.auth.service import AuthenticatedCenterUser, require_system_admin
from center.backend.app.db.session import get_session
from center.backend.app.inspection.profiles import CommitProfile, ProfileRequest, create_profile, describe, disable_profile, preview
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import Asset, InspectionProfile
from center.backend.app.inspection.engine import current_jobs, inventory_response
from center.backend.app.services.baseline_scope import target_id
from center.backend.app.inspection import advisories, baselines, coverage, governance, health, report_formats, reports, updates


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


@router.get("/assets/{asset_id}/inspection")
def inspection(asset_id: str, db: Session = Depends(get_session)) -> dict:
    return coverage.describe(db, _host(db, asset_id))


@router.get("/assets/{asset_id}/inspection/reports")
def inspection_reports(asset_id: str, db: Session = Depends(get_session)) -> dict:
    return reports.list_reports(db, _host(db, asset_id))


@router.post("/assets/{asset_id}/inspection/reports/{kind}")
async def import_report(asset_id: str, kind: str, request: Request, actor: int = Depends(_administrator),
                        db: Session = Depends(get_session)) -> dict:
    if kind not in reports.TIERS:
        raise HTTPException(404, "inspection_report_format")
    content_type = request.headers.get("content-type", "").partition(";")[0].lower().strip()
    if request.headers.get("content-encoding") or content_type not in {
        "application/json", "application/x-ndjson", "application/sarif+json", "application/vnd.cyclonedx+json",
    }:
        raise HTTPException(415, "inspection_report_format")
    contents = await _bounded_input(request, report_formats.MAX_BYTES)
    return await run_in_threadpool(
        reports.save, db, asset_id, kind, contents, request.headers.get("if-match"), actor,
    )


@router.post("/assets/{asset_id}/inspection/baselines/{check_id}", status_code=201)
def approve_baseline(asset_id: str, check_id: str, payload: baselines.Review, actor: int = Depends(_administrator),
                     db: Session = Depends(get_session)) -> dict:
    host = db.get(Asset, asset_id, with_for_update=True, populate_existing=True)
    if not host:
        raise HTTPException(404, "asset_missing")
    return baselines.review(db, host, check_id, payload, actor)


@router.get("/assets/{asset_id}/metrics")
def metrics(asset_id: str, db: Session = Depends(get_session), offset: int = Query(0, ge=0),
            limit: int = Query(72, ge=1, le=500)) -> dict:
    host = _host(db, asset_id)
    return health.history(db, target_id(host), current_jobs(db, host).get("fast"), limit, offset)


@router.get("/assets/{asset_id}/software")
def software_inventory(asset_id: str, db: Session = Depends(get_session), q: str = Query("", max_length=192),
                       offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500)) -> dict:
    return inventory_response(db, _host(db, asset_id), q, offset, limit)


@router.get("/assets/{asset_id}/advisories")
def software_advisories(asset_id: str, db: Session = Depends(get_session), scope: advisories.Scope = "all",
                        q: str = Query("", max_length=192), offset: int = Query(0, ge=0),
                        limit: int = Query(50, ge=1, le=500)) -> dict:
    host = _host(db, asset_id)
    return advisories.response(db, host, inventory_response(db, host, "", 0, 1), offset, limit, scope=scope, q=q)


@router.get("/security/updates")
def update_status(db: Session = Depends(get_session)) -> dict:
    return updates.info(db)


async def _bounded_input(request: Request, limit: int) -> bytes:
    buffer = bytearray()
    async for block in request.stream():
        if len(buffer) + len(block) > limit:
            raise HTTPException(413, "snapshot_too_large")
        buffer.extend(block)
    return bytes(buffer)


@router.post("/security/updates/import")
async def import_updates(request: Request, actor: int = Depends(_administrator),
                         db: Session = Depends(get_session)) -> dict:
    contents = await _bounded_input(request, updates.MAX_BYTES)
    try:
        return await run_in_threadpool(updates.install, db, contents, "offline")
    except updates.UpdateRejected as exc:
        raise HTTPException(exc.status, exc.reason) from None


@router.post("/security/updates/sync")
async def sync_updates(request: Request, actor: int = Depends(_administrator),
                       db: Session = Depends(get_session)) -> dict:
    async for block in request.stream():
        if block:
            raise HTTPException(422, "update_no_parameters")
    try:
        return await run_in_threadpool(updates.sync, db)
    except updates.UpdateRejected as exc:
        raise HTTPException(exc.status, exc.reason) from None


@router.get("/security/findings")
def findings(db: Session = Depends(get_session), asset_id: str | None = Query(None, min_length=1, max_length=64),
             severity: governance.Severity | None = None, state: governance.State | None = None,
             rule_id: str | None = Query(None, min_length=1, max_length=64), offset: int = Query(0, ge=0),
             limit: int = Query(50, ge=1, le=500)) -> dict:
    return governance.list_findings(db, asset_id, severity, state, limit, offset, rule_id)


@router.get("/security/findings/{finding_id}")
def finding_detail(finding_id: str, db: Session = Depends(get_session)) -> dict:
    return governance.detail(db, finding_id)


@router.post("/security/findings/{finding_id}/review", status_code=201)
def finding_review(finding_id: str, payload: governance.Decision, actor: int = Depends(_administrator),
                   db: Session = Depends(get_session)) -> dict:
    return governance.decide(db, finding_id, payload, actor)


@router.get("/security/inspection-report")
def inspection_report(days: int = 1, db: Session = Depends(get_session)) -> dict:
    return governance.report(db, days)

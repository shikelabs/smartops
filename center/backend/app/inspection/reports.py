"""Local, assignment-bound evidence. External reports never feed actions, findings or model context."""
from __future__ import annotations

from datetime import datetime, timedelta
from hashlib import sha256

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.inspection import coverage, report_formats
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import Asset, InspectionReport
from center.backend.app.services.audit import record_audit

TIERS = {"cyclonedx": "software", "ecs": "security", "sarif": "security"}


def _revision(kind, assignment, record):
    return sha256_hex(canonical_json([
        kind, assignment.asset_id, assignment.target_id, assignment.job_id,
        record.digest if record else None, record.imported_at.isoformat() if record else None,
    ]))


def _describe(kind, assignment, record):
    result = {"format": kind, "tier": TIERS[kind], "revision": None, "report": None}
    if not assignment:
        return result
    if record and (record.job_id != assignment.job_id or record.target_id != assignment.target_id):
        record = None
    result["revision"] = _revision(kind, assignment, record)
    if record:
        observed = record.observed_at
        status = "unknown"
        if observed and observed <= datetime.utcnow():
            status = "recent" if datetime.utcnow() - observed <= timedelta(days=7) else "stale"
        result["report"] = {
            "imported_at": record.imported_at.isoformat() + "Z",
            "observed_at": observed.isoformat() + "Z" if observed else None,
            "summary": record.summary, "status": status,
        }
    return result


def list_reports(db, host):
    assignments = coverage.assignments(db, [host])
    rows = {r.kind: r for r in db.scalars(select(InspectionReport).where(InspectionReport.asset_id == host.asset_id))}
    return {"items": [_describe(kind, assignments.get((host.asset_id, tier)), rows.get(kind))
                      for kind, tier in TIERS.items()]}


def save(db, asset_id, kind, raw, expected, actor):
    try:
        observed, summary = report_formats.READERS[kind](raw)
    except (ValueError, KeyError, IndexError, TypeError, OverflowError, RecursionError):
        raise HTTPException(422, "inspection_report_invalid") from None
    host = db.get(Asset, asset_id, with_for_update=True, populate_existing=True)
    if host is None:
        raise HTTPException(404, "asset_missing")
    assignment = coverage.assignments(db, [host], lock=True).get((asset_id, TIERS[kind]))
    if not assignment:
        raise HTTPException(409, "inspection_report_changed")
    record = db.get(InspectionReport, (asset_id, kind), with_for_update=True, populate_existing=True)
    if expected != '"' + _revision(kind, assignment, record) + '"':
        raise HTTPException(409, "inspection_report_changed")
    if not GuardClient().authorized_claims(db, "collection"):
        raise HTTPException(403, "inspection_unlicensed")

    digest = sha256(raw).hexdigest()
    if record:
        if (record.target_id != assignment.target_id or record.job_id != assignment.job_id
                or record.observed_at and (observed is None or observed < record.observed_at)):
            raise HTTPException(409, "inspection_report_changed")
        if record.digest == digest:
            return _describe(kind, assignment, record)
    else:
        record = InspectionReport(asset_id=asset_id, kind=kind, tier=assignment.tier, job_id=assignment.job_id,
                                  target_id=assignment.target_id)
        db.add(record)
    record.observed_at, record.imported_at, record.imported_by = observed, datetime.utcnow(), actor
    record.summary, record.digest = summary, digest
    count_key = {"cyclonedx": "components", "sarif": "results", "ecs": "events"}[kind]
    record_audit(db, "inspection_report_imported", {
        "source": kind, "asset_id": asset_id, "job_id": assignment.job_id, "item_count": summary[count_key],
    }, object_type="inspection_report", object_id=asset_id, risk_level="R0")
    result = _describe(kind, assignment, record)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "inspection_report_changed") from None
    return result

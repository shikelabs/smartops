"""One explicitly reviewed, append-only history per job, target and check."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.inspection.signals import Signal
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import InspectionBaseline
from center.backend.app.services.audit import record_audit

SUPPORTED = {"accounts", "file_policy", "ssh_policy", "bindings", "network_policy", "services"}


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    action: Literal["publish", "restore"]
    expected_version: int = Field(ge=0)
    review_id: str = Field(pattern="^[0-9a-f]{64}$")


def comparable(check, data):
    if check == "network_policy":
        return {k: v for k, v in data.items() if k != "connections"}
    if check == "services":
        return {k: [v["load"], v["state"]] for k, v in data["items"].items()}
    return {k: v for k, v in data.items() if k != "gaps"}


def changes(check, before, after):
    if check == "file_policy":
        before, after = before["files"], after["files"]
    return sorted({key.removesuffix("_digest") for key in before.keys() | after.keys()
                   if before.get(key) != after.get(key)})


def history(db, assignment, check):
    return list(db.scalars(select(InspectionBaseline).where(
        InspectionBaseline.target_id == assignment.target_id, InspectionBaseline.job_id == assignment.job_id,
        InspectionBaseline.check_id == check,
    ).order_by(InspectionBaseline.version.desc()).limit(2)))


def describe(db, assignment, check, status, row):
    versions = history(db, assignment, check) if assignment else []
    last = versions[0] if versions else None
    version = last.version if last else 0
    result = {"status": "unavailable", "version": version, "can_restore": False, "changes": []}
    if status != "ok":
        return result
    facts = comparable(check, row.details)
    diff = changes(check, last.facts, facts) if last else []
    state = "candidate"
    if last:
        state = "drift" if diff else "approved" if row.run_id == last.run_id else "match"
    token = sha256_hex(canonical_json([assignment.target_id, assignment.job_id, check, row.version, row.run_id,
                                      version, facts]))
    return {**result, "status": state, "review_id": token, "changes": diff, "can_restore": len(versions) > 1,
            "approved_at": last.approved_at.isoformat() + "Z" if last else None}


def review(db, host, name, request, actor_id):
    from center.backend.app.inspection import coverage

    if name not in SUPPORTED:
        raise HTTPException(422, "baseline_not_supported")
    active = coverage.assignments(db, [host], lock=True)
    assignment = next((a for a in active.values() if name in coverage.TIERS[a.tier].checks), None)
    row = coverage.latest(db, [assignment]).get((host.asset_id, assignment.tier, name)) if assignment else None
    if not row:
        raise HTTPException(409, "baseline_unavailable")
    status = coverage.status(assignment, row, datetime.utcnow())
    current = describe(db, assignment, name, status, row)
    restore = request.action == "restore"
    if (request.expected_version != current["version"] or request.review_id != current.get("review_id")
            or (restore and not current["can_restore"])
            or (not restore and current["status"] not in {"candidate", "drift"})):
        raise HTTPException(409, "baseline_changed")
    if GuardClient().authorized_claims(db, "asset_write", "collection") is None:
        raise HTTPException(403, "inspection_unlicensed")
    source = history(db, assignment, name)[1] if restore else None
    version = current["version"] + 1
    db.add(InspectionBaseline(
        target_id=assignment.target_id, job_id=assignment.job_id, check_id=name, version=version,
        run_id=source.run_id if source else row.run_id, approved_by=actor_id,
        facts=source.facts if source else comparable(name, row.details), restored_from=source.version if source else None,
    ))
    record_audit(db, "inspection_baseline_reviewed", {"check": name, "version": version, "action": request.action},
                 object_type="asset", object_id=host.asset_id)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "baseline_changed") from None
    return {"version": version, "check_id": name}


def evaluate(db, assignment, data):
    signals = []
    checked = SUPPORTED & data.keys()
    if not checked:
        return signals
    previous = db.scalars(select(InspectionBaseline).where(
        InspectionBaseline.target_id == assignment.target_id, InspectionBaseline.job_id == assignment.job_id,
        InspectionBaseline.check_id.in_(checked),
    ).order_by(InspectionBaseline.version.desc()))
    # Rules only compare fields with complete evidence on both sides.
    for baseline in previous:
        check = baseline.check_id
        if check not in checked:
            continue
        checked.remove(check)
        if data[check].get("gaps"):
            continue
        facts = comparable(check, data[check])
        diff = changes(check, baseline.facts, facts)
        if not diff:
            continue
        detail = {"changes": diff, "baseline": baseline.version}
        if check == "accounts":
            for field, rule in (("users", "account_change"), ("admins", "privilege_change"),
                                ("uid_zero", "privilege_change"), ("keys", "authorized_keys_change")):
                if field in diff:
                    counts = {} if field == "keys" else {"before": baseline.facts[field], "after": facts[field]}
                    signals.append(Signal(rule, check, "high" if field != "users" else "medium",
                                          {**detail, **counts}, field))
        else:
            rule = {"file_policy": "file_change", "bindings": "listener_change", "ssh_policy": "ssh_config_change",
                    "services": "service_change", "network_policy": "firewall_change"}[check]
            if check == "bindings":
                detail.update(before=baseline.facts, after=facts)
            signals.append(Signal(rule, check, "high" if check != "services" else "medium", detail))
    return signals

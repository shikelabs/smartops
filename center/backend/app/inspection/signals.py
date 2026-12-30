"""Project small, typed local signals. A new measurement alone is not a new alert."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from sqlalchemy import select

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.inspection import updates
from center.backend.app.inspection.catalog import RULES, VERSION
from center.backend.app.models import DetectionFinding, InspectionAssignment, InspectionFindingEvent

LEVELS = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Signal:
    rule: str
    check: str
    severity: str
    facts: dict
    subject: str = "host"


def project(db, assignment, run_id: str, now: datetime, signals: list[Signal]):
    if not signals:
        return
    snapshot = updates.latest(db)
    current = updates.freshness(snapshot, now) == "current"
    overrides = snapshot.manifest["rules"] if current else {}
    target = assignment.target_id
    # One row per identity. Keep oversight across recurring runs and different schedules.
    existing = {r.finding_id: r for r in db.scalars(
        select(DetectionFinding).where(DetectionFinding.target_id == target)
        .order_by(DetectionFinding.finding_id).with_for_update()
    )}
    jobs = None
    for signal in signals:
        if signal.rule not in RULES[signal.check]:
            raise ValueError("unregistered inspection signal")
        severity = overrides.get(signal.rule, signal.severity)
        identity = sha256_hex(canonical_json([target, signal.rule, signal.subject]))
        row = existing.get(identity)
        if not row:
            row = DetectionFinding(finding_id=identity, target_id=target, asset_id=assignment.asset_id,
                                   rule_id=signal.rule, subject=signal.subject, state="open", severity=severity,
                                   revision=0, created_at=now, evidence={})
            db.add(row)
            existing[identity] = row
        if row.run_id == run_id or (row.updated_at and row.updated_at > now):
            continue
        changed = row.evidence.get("job_id") != assignment.job_id
        if changed and row.revision:
            if jobs is None:
                jobs = set(db.scalars(select(InspectionAssignment.job_id).where(
                    InspectionAssignment.target_id == target)))
            changed = row.evidence.get("job_id") not in jobs
        if (not row.revision or row.state == "resolved" or LEVELS.index(severity) > LEVELS.index(row.severity)
                or changed
                or (row.until is not None and row.until <= now)):
            category = "detected" if not row.revision else "upgrade" if (
                LEVELS.index(severity) > LEVELS.index(row.severity) and row.state != "resolved") else "reopened"
            row.revision += 1
            db.add(InspectionFindingEvent(
                event_id=uuid4().hex, finding_id=identity, revision=row.revision, run_id=run_id,
                job_id=assignment.job_id, kind=category, severity=severity, occurred_at=now,
            ))
            row.state, row.until, row.reviewed_by = "open", None, None
            row.evidence = {"revision_run": run_id}
        elif row.state == "verifying":
            row.state = "open"
            db.add(InspectionFindingEvent(
                event_id=uuid4().hex, finding_id=identity, revision=row.revision, run_id=run_id,
                job_id=assignment.job_id, kind="verification_failed", severity=severity, occurred_at=now,
            ))
        row.severity, row.run_id, row.updated_at = severity, run_id, now
        row.evidence = {**row.evidence, "job_id": assignment.job_id, "check": signal.check, "version": VERSION,
                        "policy": snapshot.version if current else None, "facts": signal.facts}

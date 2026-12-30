"""Run only enrolled read commands and project normalized evidence in the worker transaction."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select

from center.backend.app.inspection import advisories, baselines, coverage, health, logs, security, signals, software
from center.backend.app.inspection.catalog import FLEET, TIERS, VERSION
from center.backend.app.models import (
    Asset, InspectionAssignment, InspectionCheckResult, InspectionProfile, SoftwareInventory, SoftwareInventoryChange,
)
from center.backend.app.services.baseline_scope import authorized_target, target_id

CHECKS = {**software.CHECKS, **health.CHECKS, **logs.CHECKS, **security.CHECKS}


def templates() -> list[dict]:
    """Only job-bound paths may enumerate these templates. Never expose command text to the client."""
    return [
        {"id": key, "requires_explicit_job": True, "target_asset_types": ["host_linux"],
         "commands": [{"id": name, "command": "# wardfinch " + name +
                       "\nexport LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin\n" + CHECKS[name][0].strip(),
                       "source_type": name, "timeout": CHECKS[name][2]} for name in TIERS[tier].checks]}
        for key, tier in FLEET.items() if all(name in CHECKS for name in TIERS[tier].checks)
    ]


def prepare(db, job, asset, template):
    commands = []
    for check in template["commands"]:
        if check["id"] in logs.CHECKS:
            command = logs.command(db, target_id(asset), job.job_id, check["id"], check["command"])
            check = {**check, "command": command}
        commands.append(check)
    return {**template, "commands": commands}


def observe(template, reader, asset_id, run_id):
    from center.backend.app.collector.runner import CollectionResult

    evidence = {}
    for check in template["commands"]:
        name = check["id"]
        reply = reader(asset_id, check["command"], check["timeout"])
        status, data = "ok", {}
        if reply.outcome_unknown:
            status = "interrupted"
        elif reply.exit_code or reply.stderr.strip():
            status = {43: "denied", 44: "unsupported", 127: "unsupported"}.get(reply.exit_code, "failed")
        elif not reply.stdout.strip() or len(reply.stdout) > (12_000_000 if name == "packages" else 1_000_000):
            status = "incomplete"
        else:
            try:
                data = CHECKS[name][1](reply.stdout)
            except (ValueError, TypeError, OverflowError, IndexError, KeyError, OSError):
                status = "invalid"
        evidence[name] = (status, data)
    if "packages" in evidence and evidence["packages"][0] == "ok":
        family = evidence["platform"][1].get("distro")
        expected = {"debian": "deb", "ubuntu": "deb", "rhel": "rpm", "rocky": "rpm", "almalinux": "rpm"}
        if not family or (family in expected and expected[family] != evidence["packages"][1]["items"][0]["manager"]):
            evidence["packages"] = ("incomplete", {})
    failed = sum(s != "ok" for s, _ in evidence.values())
    state = "success" if not failed else "failed" if failed == len(evidence) else "partial_failure"
    return CollectionResult(run_id, asset_id, state, [], len(evidence), failed,
                            "inspection_incomplete" if failed else None, inspections=evidence)


def persist(db, job, run, result):
    """A run and all its check results commit or roll back together."""
    tier = FLEET[job.template_id]
    if run.job_id != job.job_id or tuple(result.inspections) != TIERS[tier].checks:
        raise ValueError("invalid inspection receipt")
    asset = db.get(Asset, result.asset_id, populate_existing=True)
    assignment = db.get(InspectionAssignment, (result.asset_id, tier), populate_existing=True, with_for_update=True)
    if (not asset or not authorized_target(job, asset) or not assignment
            or assignment.job_id != job.job_id or assignment.target_id != target_id(asset)):
        raise ValueError("inspection assignment changed")
    target = assignment.target_id
    observed = datetime.utcnow()
    data = {name: d for name, (s, d) in result.inspections.items() if s == "ok"}
    detected = baselines.evaluate(db, assignment, data)
    if tier == "security":
        detected.extend(security.evaluate(db, assignment, data))
    if tier == "fast":
        profile = db.get(InspectionProfile, assignment.profile_id)
        detected.extend(health.evaluate(db, assignment, run.run_id, observed, data, profile.config))
    for name in logs.CHECKS.keys() & data.keys():
        detected.extend(logs.advance(db, assignment, run.run_id, observed, name, data))
    if tier in {"software", "daily"}:
        inventory = software.reconcile(db, asset, target, job, run, observed, data)
        if inventory is not None:
            detected.extend(advisories.signals_for(db, inventory, observed))
        if "packages" in data:
            data["packages"] = {"count": len(data["packages"]["items"])}
            if inventory is None:
                result.inspections["packages"] = ("incomplete", {})
    signals.project(db, assignment, run.run_id, observed, detected)
    assignment.last_run_id = run.run_id
    for check, (status, _) in result.inspections.items():
        details = data.get(check, {})
        db.add(InspectionCheckResult(
            run_id=run.run_id, asset_id=asset.asset_id, check_id=check, version=VERSION, target_id=target,
            observed_at=observed, status=status, job_id=job.job_id, details=details,
        ))
    # The coordinator keeps all receipts until finish. Release large transient inputs now.
    result.inspections.clear()


def current_jobs(db, asset: Asset) -> dict[str, str]:
    return {a.tier: a.job_id for a in coverage.assignments(db, [asset]).values()}


def inventory_response(db, asset, q: str, offset: int, limit: int) -> dict[str, Any]:
    target = target_id(asset)
    jobs = {tier: job for tier, job in current_jobs(db, asset).items() if tier in {"software", "daily"}}
    empty = {"items": [], "total": 0, "platform": {}, "components": [], "changes": [],
             "status": "pending" if jobs else "unassigned", "observed_at": None}
    if not jobs:
        return empty
    latest = db.scalar(select(InspectionCheckResult).where(
        InspectionCheckResult.target_id == target, InspectionCheckResult.check_id == "packages",
        InspectionCheckResult.job_id.in_(list(jobs.values()))
    ).order_by(InspectionCheckResult.observed_at.desc()).limit(1))
    if not latest:
        return empty
    inv = db.get(SoftwareInventory, target)
    if not inv or inv.job_id not in jobs.values():
        return empty | {"status": "incomplete"}
    checks = list(db.scalars(select(InspectionCheckResult.status).where(
        InspectionCheckResult.run_id == latest.run_id, InspectionCheckResult.asset_id == asset.asset_id)))
    interval = TIERS[next(k for k, v in jobs.items() if v == inv.job_id)].interval_minutes
    status = "current"
    if inv.run_id != latest.run_id or any(s != "ok" for s in checks):
        status = "incomplete"
    elif datetime.utcnow() - inv.observed_at > timedelta(minutes=2 * interval):
        status = "stale"
    query = q.strip().lower()
    rows = [r for r in inv.packages if query in r["name"].lower()]
    delta = db.scalar(select(SoftwareInventoryChange).where(
        SoftwareInventoryChange.target_id == target
    ).order_by(SoftwareInventoryChange.observed_at.desc()).limit(1))
    return dict(status=status, total=len(rows), items=rows[offset:offset + limit], platform=inv.platform,
                components=inv.components, run_id=inv.run_id, observed_at=inv.observed_at.isoformat() + "Z",
                changes=delta.changes[:100] if delta else [], change_count=len(delta.changes) if delta else 0,
                changed_at=delta.observed_at.isoformat() + "Z" if delta else None)

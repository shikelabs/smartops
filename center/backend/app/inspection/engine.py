"""Run only enrolled read commands and project normalized evidence in the worker transaction."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import select

from center.backend.app.inspection import (
    advisories, baselines, coverage, health, logs, security, signals, software, updates, web,
)
from center.backend.app.inspection.catalog import FLEET, TIERS, VERSION, output_limit
from center.backend.app.models import (
    Asset, InspectionAssignment, InspectionCheckResult, InspectionProfile, SoftwareInventory, SoftwareInventoryChange,
)
from center.backend.app.services.baseline_scope import authorized_target, target_id

CHECKS = {**software.CHECKS, **health.CHECKS, **logs.CHECKS, **security.CHECKS, **web.CHECKS}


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
        elif not reply.stdout.strip() or len(reply.stdout.encode("utf-8")) > output_limit(name):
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
    for check in web.CHECKS.keys() & data.keys():
        detected.extend(web.detect(check, data[check]))
    if tier == "security":
        detected.extend(security.evaluate(db, assignment, data))
    if tier == "fast":
        profile = db.get(InspectionProfile, assignment.profile_id)
        detected.extend(health.evaluate(db, assignment, run.run_id, observed, data, profile.config))
    for name in logs.CHECKS.keys() & data.keys():
        detected.extend(logs.advance(db, assignment, run.run_id, observed, name, data))
    # A concurrent publication must not mix lifecycle, vendor and severity revisions on one host.
    snapshot = updates.latest(db) if detected or tier in {"software", "daily"} else None
    if tier in {"software", "daily"}:
        inventory = software.reconcile(db, asset, target, job, run, observed, data)
        if inventory is not None:
            detected.extend(advisories.signals_for(db, inventory, observed, snapshot))
            if "components" in data:
                data["components"]["unverified_active"] = sum(
                    c["id"] != "kernel" and c["active"] and not c["running"] for c in inventory.components
                )
        if "packages" in data:
            data["packages"] = {"count": len(data["packages"]["items"])}
            if inventory is None:
                result.inspections["packages"] = ("incomplete", {})
    signals.project(db, assignment, run.run_id, observed, detected, snapshot)
    assignment.last_run_id = run.run_id
    for check, (status, _) in result.inspections.items():
        details = data.get(check, {})
        db.add(InspectionCheckResult(
            run_id=run.run_id, asset_id=asset.asset_id, check_id=check, version=VERSION, target_id=target,
            observed_at=observed, status=status, job_id=job.job_id, details=details,
        ))
    # The coordinator keeps all receipts until finish. Release large transient inputs now.
    result.inspections.clear()


def interrupted(db, job, run):
    """Invalidate prior successes after a batch rollback. Never invent an observation."""
    tier = FLEET[job.template_id]
    active = db.execute(select(InspectionAssignment, Asset).join(
        Asset, Asset.asset_id == InspectionAssignment.asset_id
    ).where(InspectionAssignment.job_id == job.job_id, InspectionAssignment.tier == tier)
        .order_by(InspectionAssignment.asset_id).with_for_update(of=InspectionAssignment))
    now = datetime.utcnow()
    for assignment, host in active:
        if (not authorized_target(job, host) or assignment.target_id != target_id(host)
                or assignment.last_run_id == run.run_id):
            continue
        assignment.last_run_id = run.run_id
        db.add_all(InspectionCheckResult(
            run_id=run.run_id, asset_id=host.asset_id, check_id=check, version=VERSION,
            target_id=assignment.target_id, observed_at=now, status="interrupted", job_id=job.job_id, details={},
        ) for check in TIERS[tier].checks)


def current_jobs(db, asset: Asset) -> dict[str, str]:
    return {a.tier: a.job_id for a in coverage.assignments(db, [asset]).values()}


def _reboot_marker(asset_id, assignments, rows, platform, now):
    """Show the daily marker with its own observation time, only for the same boot."""
    daily = assignments.get("daily")
    check = rows.get((asset_id, "daily", "reboot"))
    system = rows.get((asset_id, "daily", "platform"))
    if (coverage.status(daily, check, now) == "ok" and coverage.status(daily, system, now) == "ok"
            and all(system.details.get(k) == platform[k] for k in ("boot_epoch", "kernel", "arch", "distro", "release"))):
        return check.details["reboot"], check.observed_at.isoformat() + "Z"
    return "unknown", None


def inventory_response(db, asset, q: str, offset: int, limit: int) -> dict[str, Any]:
    target = target_id(asset)
    assignments = {a.tier: a for a in coverage.assignments(db, [asset]).values()
                   if a.tier in {"software", "daily"}}
    state = "pending" if assignments else "unassigned"
    empty = {"items": [], "total": 0, "platform": {}, "components": [], "changes": [],
             "status": state, "package_status": state, "observed_at": None, "reboot_observed_at": None}
    receipts = coverage.latest(db, assignments.values())
    latest = max((r for r in receipts.values() if r.check_id == "packages"),
                 key=lambda r: r.observed_at, default=None)
    if not latest:
        return empty
    inv = db.get(SoftwareInventory, target)
    if not inv or inv.job_id not in {a.job_id for a in assignments.values()}:
        return empty | {"status": "incomplete", "package_status": "incomplete"}

    now = datetime.utcnow()
    tier = next(name for name, a in assignments.items() if a.job_id == latest.job_id)
    states = {check: coverage.status(assignments[tier], receipts.get((asset.asset_id, tier, check)), now)
              for check in TIERS[tier].checks}
    package_state = "incomplete"
    if latest.run_id == inv.run_id:
        if states["packages"] == states["platform"] == "ok":
            package_state = "current"
        elif states["packages"] == "stale":
            package_state = "stale"
    state = package_state
    if state == "current" and any(s != "ok" for s in states.values()):
        state = "incomplete"
    reboot, reboot_time = _reboot_marker(asset.asset_id, assignments, receipts, inv.platform, now)
    query = q.strip().lower()
    rows = [r for r in inv.packages if query in r["name"].lower()]
    delta = db.scalar(select(SoftwareInventoryChange).where(
        SoftwareInventoryChange.target_id == target
    ).order_by(SoftwareInventoryChange.observed_at.desc()).limit(1))
    return dict(status=state, package_status=package_state, total=len(rows), items=rows[offset:offset + limit],
                platform=inv.platform | {"reboot": reboot}, reboot_observed_at=reboot_time,
                components=inv.components, run_id=inv.run_id, observed_at=inv.observed_at.isoformat() + "Z",
                changes=delta.changes[:100] if delta else [], change_count=len(delta.changes) if delta else 0,
                changed_at=delta.observed_at.isoformat() + "Z" if delta else None)

"""Current assignments only. Coverage describes evidence, independently from risk severity."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy import and_, select

from center.backend.app.inspection import baselines
from center.backend.app.inspection.catalog import DEFAULT_TIERS, FLEET, TIERS, VERSION
from center.backend.app.models import Asset, CollectionJob, InspectionAssignment, InspectionCheckResult
from center.backend.app.services.baseline_scope import authorized_target, target_id


def assignments(db, assets, *, lock=False):
    by_id = {host.asset_id: host for host in assets if host.asset_type == "host_linux"}
    if not by_id:
        return {}
    query = select(InspectionAssignment, CollectionJob).join(
        CollectionJob, CollectionJob.job_id == InspectionAssignment.job_id
    ).where(InspectionAssignment.asset_id.in_(by_id.keys()), CollectionJob.enabled.is_(True))
    if lock:
        query = query.order_by(InspectionAssignment.job_id).with_for_update()
    return {(a.asset_id, a.tier): a for a, job in db.execute(query)
            if a.target_id == target_id(by_id[a.asset_id]) and FLEET.get(job.template_id) == a.tier
            and authorized_target(job, by_id[a.asset_id])}


def latest(db, active):
    by_id = {(a.asset_id, a.job_id): a for a in active if a.last_run_id}
    if not by_id:
        return {}
    rows = db.scalars(select(InspectionCheckResult).join(InspectionAssignment, and_(
        InspectionAssignment.last_run_id == InspectionCheckResult.run_id,
        InspectionAssignment.asset_id == InspectionCheckResult.asset_id,
        InspectionAssignment.job_id == InspectionCheckResult.job_id,
        InspectionAssignment.target_id == InspectionCheckResult.target_id,
    )).where(InspectionCheckResult.run_id.in_({a.last_run_id for a in by_id.values()})))
    results = {}
    for row in rows:
        a = by_id.get((row.asset_id, row.job_id))
        if a and a.target_id == row.target_id and a.last_run_id == row.run_id:
            results[row.asset_id, a.tier, row.check_id] = row
    return results


def status(assignment, row, now, *, individual_component=False):
    if not assignment:
        return "unassigned"
    if not row:
        return "pending"
    cadence = TIERS[assignment.tier].interval_minutes
    if not timedelta() <= now - row.observed_at <= timedelta(minutes=2 * cadence):
        return "stale"
    if row.status != "ok":
        return row.status
    details = row.details
    if (row.version != VERSION or details.get("gaps") or details.get("counter_status") == "insufficient"
            or details.get("continuity") not in {None, "continuous"} or details.get("out_of_order")
            or details.get("unknown_time") or (details.get("unverified_active") and not individual_component)
            or details.get("reboot") == "unknown"):
        return "incomplete"
    return "ok"


def _public(details):
    if "observations" in details:
        return {"count": len(details["observations"]), "unverified_active": details.get("unverified_active", 0)}
    # Host and account fingerprints remain local to comparison. Only the changed fields are shown.
    return {key: _public(value) if isinstance(value, dict) else value for key, value in details.items()
            if not key.endswith("digest") and key != "counters"}


def _overall(values):
    if all(s == "ok" for s in values):
        return "ok"
    for state in ("unassigned", "pending", "not_applicable", "stale"):
        if all(s == state for s in values):
            return state
    return "incomplete"


def describe(db, host):
    active = assignments(db, [host])
    rows = latest(db, active.values())
    now = datetime.utcnow()
    tiers = []
    for tier, spec in TIERS.items():
        assignment = active.get((host.asset_id, tier))
        checks = []
        for check in spec.checks:
            row = rows.get((host.asset_id, tier, check))
            state = status(assignment, row, now) if host.asset_type == "host_linux" else "not_applicable"
            item = {"check_id": check, "status": state, "version": row.version if row else VERSION,
                    "details": _public(row.details) if row else {},
                    "observed_at": row.observed_at.isoformat() + "Z" if row else None,
                    "run_id": row.run_id if row else None}
            if check in baselines.SUPPORTED:
                item["baseline"] = baselines.describe(db, assignment, check, state, row)
            checks.append(item)
        tiers.append({"tier": tier, "interval_minutes": spec.interval_minutes,
                      "job_id": assignment.job_id if assignment else None,
                      "status": _overall([item["status"] for item in checks]), "checks": checks})
    return {"asset_id": host.asset_id, "tiers": tiers, "as_of": now.isoformat() + "Z"}


def summary(db):
    hosts = list(db.scalars(select(Asset).where(Asset.asset_type == "host_linux").order_by(Asset.asset_id)))
    active = assignments(db, hosts)
    rows = latest(db, active.values())
    counters = {name: Counter() for name in TIERS}
    now = datetime.utcnow()
    assets = []
    for host in hosts:
        tiers = {}
        for tier, spec in TIERS.items():
            assignment = active.get((host.asset_id, tier))
            state = _overall([status(assignment, rows.get((host.asset_id, tier, check)), now) for check in spec.checks])
            counters[tier][state] += 1
            tiers[tier] = state
        required = [state for tier, state in tiers.items() if tier in DEFAULT_TIERS or state != "unassigned"]
        assets.append({"asset_id": host.asset_id, "tiers": tiers, "status": _overall(required)})
    return {
        "applicable": len(hosts), "assigned": len({a.asset_id for a in active.values()}),
        "complete": sum(a["status"] == "ok" for a in assets), "assets": assets,
        "tiers": {k: {s: c[s] for s in ("ok", "incomplete", "stale", "pending", "unassigned")}
                  for k, c in counters.items()},
    }


def rule_inventory(db):
    from center.backend.app.inspection.catalog import RULES

    hosts = list(db.scalars(select(Asset).where(Asset.asset_type == "host_linux")))
    counts = Counter(a.tier for a in assignments(db, hosts).values())
    return [{"tier": k, "version": VERSION, "interval_minutes": spec.interval_minutes,
             "requires": list(spec.requires), "applicable": len(hosts), "assigned": counts[k],
             "rules": {check: RULES[check] for check in spec.checks}}
            for k, spec in TIERS.items()]

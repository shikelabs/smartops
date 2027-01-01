"""Bounded investigation and human decisions on local inspection findings only."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from typing import Literal
from uuid import uuid4

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import and_, case, func, select, tuple_
from sqlalchemy.exc import IntegrityError

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.inspection import baselines, coverage, updates
from center.backend.app.inspection.advisories import catalog_for
from center.backend.app.inspection.catalog import RULES, TIERS, VERSION
from center.backend.app.inspection.health import previous_checks
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import (
    Asset, CollectionRun, DetectionFinding, InspectionAssignment, InspectionCheckResult, InspectionFindingEvent,
    InspectionProfile, SoftwareAdvisoryMatch, SoftwareInventory,
)
from center.backend.app.services.audit import record_audit

State = Literal["open", "confirmed", "planned", "remediating", "verifying", "resolved", "accepted",
                "false_positive", "exception", "maintenance"]
Severity = Literal["low", "medium", "high", "critical"]
Action = Literal["confirm", "plan", "start", "verify", "resolve", "reopen", "accept", "false_positive",
                 "exception", "maintenance"]
STEPS = {"confirm": "confirmed", "plan": "planned", "start": "remediating", "verify": "verifying",
         "resolve": "resolved", "reopen": "open"}
TEMPORARY = {"accept": "accepted", "false_positive": "false_positive", "exception": "exception",
             "maintenance": "maintenance"}
NEXT = {"open": ["confirm", "verify"], "confirmed": ["plan", "verify"], "planned": ["start", "verify"],
        "remediating": ["verify"], "verifying": ["reopen"], "resolved": ["reopen"]}
DRIFT = {"account_change", "privilege_change", "authorized_keys_change", "file_change", "ssh_config_change",
         "listener_change", "firewall_change", "service_change"}


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    review_id: str = Field(pattern="^[0-9a-f]{64}$")
    action: Action
    reason: Literal["known_change", "compensating_control", "planned_work", "business_need", "incorrect_match"] | None = None
    hours: int | None = Field(None, ge=1, le=720)

    @model_validator(mode="after")
    def validate_duration(self):
        if self.action in TEMPORARY:
            if not self.reason or not self.hours or (self.action == "maintenance" and self.hours > 168):
                raise ValueError("inspection_deadline_required")
        elif self.reason is not None or self.hours is not None:
            raise ValueError("inspection_deadline_unexpected")
        return self


def stamp(value):
    return value.isoformat() + "Z" if value else None


def effective(row, now):
    return "open" if row.until is not None and row.until <= now else row.state


def public(row, now):
    state = effective(row, now)
    return {"finding_id": row.finding_id, "asset_id": row.asset_id, "rule_id": row.rule_id,
            "check_id": row.evidence["check"], "subject": row.subject, "severity": row.severity,
            "state": state, "revision": row.revision, "observed_at": stamp(row.updated_at),
            "created_at": stamp(row.created_at), "run_id": row.run_id, "until": stamp(row.until),
            "expired": row.until is not None and row.until <= now}


def scope(db, asset_id=None):
    query = select(Asset).where(Asset.asset_type == "host_linux")
    if asset_id:
        query = query.where(Asset.asset_id == asset_id)
    return coverage.assignments(db, list(db.scalars(query)))


def visible(active):
    # Also join the pinned endpoint. A stale member of a still-active group
    # must not inherit evidence just because the other hosts are still valid.
    return select(DetectionFinding).join(InspectionAssignment, and_(
        DetectionFinding.target_id == InspectionAssignment.target_id,
        DetectionFinding.asset_id == InspectionAssignment.asset_id,
        DetectionFinding.evidence["job_id"].as_string() == InspectionAssignment.job_id,
    )).where(tuple_(InspectionAssignment.target_id, InspectionAssignment.job_id).in_(
        {(a.target_id, a.job_id) for a in active.values()}
    ))


def list_findings(db, asset_id, severity, state, limit, offset, rule_id=None):
    now = datetime.utcnow()
    query = visible(scope(db, asset_id))
    if asset_id:
        query = query.where(DetectionFinding.asset_id == asset_id)
    if severity:
        query = query.where(DetectionFinding.severity == severity)
    if rule_id:
        query = query.where(DetectionFinding.rule_id == rule_id)
    if state:
        query = query.where(case((DetectionFinding.until <= now, "open"), else_=DetectionFinding.state) == state)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rank = case({"critical": 0, "high": 1, "medium": 2}, value=DetectionFinding.severity, else_=3)
    query = query.order_by(DetectionFinding.state == "resolved", rank, DetectionFinding.updated_at.desc(),
                           DetectionFinding.finding_id)
    return {"total": total, "items": [public(r, now) for r in db.scalars(query.offset(offset).limit(limit))]}


def _positive(db, assignment, finding, row, since):
    """Absence of a repeated alert is insufficient. Require independent evidence of recovery."""
    rule, check = finding.rule_id, finding.evidence["check"]
    facts, data, subject = finding.evidence["facts"], row.details, finding.subject
    if rule.startswith("web_"):
        from center.backend.app.inspection.web import matches

        end = datetime.fromisoformat(data["window_end"].removesuffix("Z"))
        return bool(data["requests"] and data["server"] == subject and not matches(data).get(rule, True)
                    and since <= end - timedelta(minutes=5) and end <= row.observed_at)
    if rule in DRIFT:
        history = baselines.history(db, assignment, check)
        return bool(history and history[0].approved_at < row.observed_at and history[0].run_id != row.run_id
                    and history[0].facts == baselines.comparable(check, data))
    if check == "resources":
        if rule == "host_restart":
            return data["boot_epoch"] == facts["after"]
        metric = rule.removesuffix("_high")
        needed = 1 if metric in {"disk", "inode"} else 3
        recent = previous_checks(db, assignment, "resources", needed)
        return (len(recent) == needed and all(
            sample.observed_at > since and sample.status == "ok"
            and sample.details.get(metric) is not None and sample.details[metric] < facts["threshold"]
            and sample.details["boot_epoch"] == data["boot_epoch"] for sample in recent
        ) and all(a.observed_at - b.observed_at <= timedelta(minutes=10) for a, b in zip(recent, recent[1:])))
    if check == "services":
        item = data["items"].get(subject, {})
        if item.get("load") != "loaded" or item.get("state") != "active":
            return False
        if rule == "service_down":
            return True
        recent = previous_checks(db, assignment, check, 2)
        return (len(recent) == 2 and item.get("restarts") is not None and
                recent[1].details.get("items", {}).get(subject, {}).get("restarts") == item["restarts"])
    if check == "processes":
        config = db.get(InspectionProfile, assignment.profile_id).config
        group = data["items"].get(subject)
        return bool(group and group["cpu_max"] < config["cpu_percent"] and
                    group["memory_max"] < config["memory_percent"])
    if check in {"system_events", "authentication"}:
        newest = data.get("newest")
        return bool(newest and rule not in data["categories"] and data["continuity"] == "continuous"
                    and since < datetime.fromisoformat(newest.removesuffix("Z")) <= row.observed_at)
    if rule == "file_writable":
        info = data["keys"] if subject == "keys" else data["files"][subject]
        return "mode" in info and not int(info["mode"], 8) & 0o022
    if rule == "extra_uid_zero":
        return data["uid_zero"] == 1
    if rule in {"ssh_root", "ssh_empty"}:
        return data[rule.removeprefix("ssh_")] != "yes"
    if rule == "connection_surge":
        return data["connections"] < max(50, facts["previous"] * 3)
    if rule == "reboot_required":
        platform = db.get(InspectionCheckResult, (row.run_id, assignment.asset_id, "platform"))
        return bool(platform and platform.status == "ok" and data["reboot"] == "marker_absent"
                    and platform.details["boot_epoch"] > facts.get("boot_epoch", 2**63))
    if rule == "package_eol":
        from center.backend.app.inspection.advisories import lifecycle

        inventory = db.get(SoftwareInventory, assignment.target_id)
        if not inventory or inventory.run_id != row.run_id:
            return False
        catalog = catalog_for(updates.latest(db), inventory.platform)
        if not catalog:
            return False
        installed = {p["version"] for p in inventory.packages
                     if p["name"] == facts["package"] and p["arch"] == facts["arch"]}
        supported = {p["version"] for p in lifecycle(catalog, inventory, datetime.utcnow())
                     if p["package"] == facts["package"] and p["arch"] == facts["arch"]
                     and p["source"] == facts["source"] and p["support"] == "in_support"}
        return bool(installed and installed == supported)
    if rule == "vendor_advisory":
        cache = db.get(SoftwareAdvisoryMatch, assignment.target_id)
        snap = updates.latest(db)
        if (not cache or cache.run_id != row.run_id or updates.freshness(snap) != "current"
                or cache.version != snap.version):
            return False
        inventory = db.get(SoftwareInventory, assignment.target_id)
        if not inventory or inventory.run_id != row.run_id:
            return False
        # Co-installed versions share one finding. A single fixed copy cannot
        # clear an unresolved, uncomparable or uncovered copy.
        installed = {p["version"] for p in inventory.packages
                     if p["name"] == facts["package"] and p["arch"] == facts["arch"]}
        assessed = {m["version"] for m in cache.matches
                    if all(m.get(k) == facts.get(k) for k in ("package", "arch", "advisory_id", "source"))
                    and m["state"] in {"fixed", "not_affected"}}
        return bool(installed and installed == assessed)
    if rule == "component_mismatch":
        inv = db.get(SoftwareInventory, assignment.target_id)
        return bool(inv and inv.run_id == row.run_id and
                    any(c["id"] == subject and c["state"] == "current" for c in inv.components))
    if rule == "platform_eol":
        catalog = catalog_for(updates.latest(db), data)
        return bool(catalog and catalog["support_end"] and catalog["support_end"] >= datetime.utcnow().date().isoformat())
    return False


def _recovery_since(db, finding, assignment, row, since, now):
    # An unrelated process may have no version. _positive still requires a fresh,
    # exact match for the component named in the finding.
    individual = finding.rule_id == "component_mismatch"
    if (not row or row.run_id == finding.run_id or row.version != VERSION
            or row.observed_at <= since
            or coverage.status(assignment, row, now, individual_component=individual) != "ok"):
        return False
    run = db.get(CollectionRun, row.run_id)
    return bool(run and run.job_id == assignment.job_id and run.status in {"success", "partial_failure"}
                and run.started_at and since < run.started_at <= row.observed_at
                and _positive(db, assignment, finding, row, since))


def _with_receipts(query):
    """An observation must belong to the exact job, asset, endpoint and completed run."""
    check = InspectionCheckResult
    return query.join(check, and_(
        check.run_id == DetectionFinding.run_id,
        check.asset_id == DetectionFinding.asset_id,
        check.target_id == DetectionFinding.target_id,
        check.check_id == DetectionFinding.evidence["check"].as_string(),
        check.job_id == InspectionAssignment.job_id,
        check.version == DetectionFinding.evidence["version"].as_integer(),
        check.observed_at == DetectionFinding.updated_at,
    )).join(CollectionRun, and_(CollectionRun.run_id == check.run_id, CollectionRun.job_id == check.job_id)).where(
        check.version == VERSION, check.status == "ok",
        CollectionRun.started_at <= check.observed_at,
        CollectionRun.status.in_(("success", "partial_failure")),
    )


def _citation(row):
    return {"run_id": row.run_id, "check_id": row.check_id, "observed_at": stamp(row.observed_at)}


def _alternative(check):
    if check.endswith("_access"):
        return "traffic_change"
    if check in {"platform", "packages", "components", "reboot"}:
        return "vendor_exception"
    if check in {"resources", "network_policy", "processes"}:
        return "temporary_load"
    if check == "authentication":
        return "expected_signin"
    return "maintenance_change"


def _context(db, key, *, lock=False):
    asset_id = db.scalar(select(DetectionFinding.asset_id).where(DetectionFinding.finding_id == key))
    host = db.get(Asset, asset_id, with_for_update=lock, populate_existing=True) if asset_id else None
    if not host:
        raise HTTPException(404, "inspection_finding_missing")
    active = coverage.assignments(db, [host], lock=lock)
    finding = db.get(DetectionFinding, key, with_for_update=lock, populate_existing=True)
    assignment = next((a for a in active.values() if a.target_id == finding.target_id
                       and a.job_id == finding.evidence.get("job_id")), None)
    if not assignment:
        raise HTTPException(404, "inspection_finding_missing")
    now = datetime.utcnow()
    rows = coverage.latest(db, active.values())
    check = finding.evidence["check"]
    row = rows.get((asset_id, assignment.tier, check))
    support = None
    if check in TIERS[assignment.tier].checks and finding.rule_id in RULES[check]:
        support = db.scalar(_with_receipts(visible(active)).where(
            DetectionFinding.finding_id == key
        ).with_only_columns(InspectionCheckResult))
    # Decisions from a withdrawn or superseded scope are retained only for audit.
    history = list(db.scalars(select(InspectionFindingEvent).where(
        InspectionFindingEvent.finding_id == key,
        InspectionFindingEvent.job_id.in_({a.job_id for a in active.values()}),
        InspectionFindingEvent.actor_id.is_not(None),
    ).order_by(InspectionFindingEvent.occurred_at.desc()).limit(50)))
    latest = history[0] if history else None
    state = effective(finding, now)
    verifying = state == "verifying" and latest is not None and latest.kind == "verify"
    since = max(latest.occurred_at, finding.updated_at) if verifying else finding.updated_at
    recovery = support is not None and _recovery_since(db, finding, assignment, row, since, now)
    can_resolve = verifying and recovery
    actions = list(NEXT.get(state, ["reopen"]))
    if state in NEXT and state != "resolved":
        actions.extend(TEMPORARY)
    if can_resolve:
        actions.append("resolve")
    if not support:
        actions = []
    review_id = sha256_hex(canonical_json([key, finding.revision, finding.run_id, assignment.job_id, state,
                                          latest.event_id if latest else None, assignment.last_run_id, can_resolve]))
    missing = {}
    for a in active.values():
        for name in TIERS[a.tier].checks:
            status = coverage.status(a, rows.get((asset_id, a.tier, name)), now)
            if status != "ok":
                missing[name] = status
    result = {
        **public(finding, now), "facts": finding.evidence["facts"] if support else {}, "policy": finding.evidence["policy"],
        "investigation": {
            "support": _citation(support) if support else None, "counter": _citation(row) if recovery else None,
            "alternative": _alternative(check) if support else None,
        },
        "version": finding.evidence["version"], "actions": actions, "review_id": review_id,
        "can_resolve": can_resolve, "verification_run": row.run_id if can_resolve else None,
        "gaps": missing, "history": [
            {"action": event.kind, "reason": event.reason, "actor_id": event.actor_id, "until": stamp(event.until),
             "revision": event.revision, "run_id": event.run_id, "at": stamp(event.occurred_at)} for event in history],
    }
    return result, finding, assignment


def detail(db, key):
    result, finding, assignment = _context(db, key)
    group = {k: a for k, a in scope(db).items() if a.profile_id == assignment.profile_id}
    span = timedelta(minutes=30)
    related = db.scalars(_with_receipts(visible(group)).where(
        DetectionFinding.state != "resolved",
        DetectionFinding.finding_id != key,
        DetectionFinding.updated_at.between(finding.updated_at - span, finding.updated_at + span),
    ).order_by(DetectionFinding.updated_at.desc(), DetectionFinding.finding_id).limit(20))
    # This is a proximity view over Center observations. Never infer a common
    # actor, identical source or a causal ordering from collection timestamps.
    result["related"] = [{"finding_id": r.finding_id, "asset_id": r.asset_id, "rule_id": r.rule_id,
                          "run_id": r.run_id, "observed_at": stamp(r.updated_at),
                          "source_time": r.evidence["facts"].get("last")} for r in related
                         if r.rule_id in RULES.get(r.evidence["check"], ())]
    result["window_minutes"] = 30
    return result


def decide(db, key, request, actor_id):
    current, finding, assignment = _context(db, key, lock=True)
    if current["review_id"] != request.review_id or request.action not in current["actions"]:
        raise HTTPException(409, "inspection_review_changed")
    if GuardClient().authorized_claims(db, "asset_write", "collection") is None:
        raise HTTPException(403, "inspection_unlicensed")
    now = datetime.utcnow()
    finding.state = (STEPS | TEMPORARY)[request.action]
    finding.until = now + timedelta(hours=request.hours) if request.hours else None
    finding.reviewed_by = actor_id
    source = current["verification_run"] if request.action == "resolve" else finding.run_id
    db.add(InspectionFindingEvent(
        event_id=request.review_id, finding_id=key, revision=finding.revision, job_id=assignment.job_id,
        run_id=source, severity=finding.severity, kind=request.action, actor_id=actor_id,
        reason=request.reason, until=finding.until, occurred_at=now,
    ))
    record_audit(db, "inspection_finding_reviewed",
                 {"revision": finding.revision, "action": request.action, "reason": request.reason,
                  "until": stamp(finding.until), "run_id": source}, object_type="detection_finding", object_id=key)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "inspection_review_changed") from None
    return {"finding_id": key, "state": finding.state, "revision": finding.revision}


def report(db, days):
    if days not in (1, 7):
        raise HTTPException(422, "inspection_period")
    now = datetime.utcnow()
    start = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
    active = scope(db)
    current = visible(active).where(DetectionFinding.state != "resolved")
    severity = Counter()
    states = Counter()
    affected = set()
    for asset_id, level, state, until in db.execute(current.with_only_columns(
        DetectionFinding.asset_id, DetectionFinding.severity, DetectionFinding.state, DetectionFinding.until)):
        severity[level] += 1
        states["open" if until and until <= now else state] += 1
        affected.add(asset_id)
    event = InspectionFindingEvent
    eligible = visible(active).with_only_columns(
        DetectionFinding.finding_id, DetectionFinding.rule_id, DetectionFinding.target_id,
    ).subquery()
    events = db.execute(select(
        eligible.c.rule_id, event.kind, event.occurred_at, event.actor_id,
    ).join_from(event, eligible, event.finding_id == eligible.c.finding_id).where(
        event.occurred_at.between(start, now),
        tuple_(eligible.c.target_id, event.job_id).in_({(a.target_id, a.job_id) for a in active.values()}),
    ).execution_options(yield_per=500))
    trend = {(start + timedelta(days=i)).date().isoformat(): {"new": 0, "resolved": 0, "upgraded": 0}
             for i in range(days)}
    review = {}
    for rule, kind, at, actor in events:
        counts = review.setdefault(rule, {"rule_id": rule, "new": 0, "upgraded": 0, "resolved": 0,
                                          "false_positive": 0, "verification_failed": 0, "reviewed": 0})
        if actor is not None:
            counts["reviewed"] += 1
        if kind in {"false_positive", "verification_failed"}:
            counts[kind] += 1
        metric = {"detected": "new", "reopened": "new", "upgrade": "upgraded", "resolve": "resolved"}.get(kind)
        if metric:
            trend[at.date().isoformat()][metric] += 1
            counts[metric] += 1
    counts = coverage.summary(db)
    counts.pop("assets")
    return {"days": days, "start": stamp(start), "as_of": stamp(now), "coverage": counts,
            "new": sum(t["new"] for t in trend.values()), "resolved": sum(t["resolved"] for t in trend.values()),
            "assets_affected": len(affected), "active_high": severity["high"] + severity["critical"],
            "by_severity": dict(severity), "by_state": dict(states),
            "rule_review": sorted(review.values(), key=lambda r: (-r["false_positive"], -r["new"], r["rule_id"])),
            "trend": [{"date": dt, **numbers} for dt, numbers in trend.items()]}


def brief(db):
    """Keep per-host findings, names and private identifiers off the landing page."""
    counts = coverage.summary(db)
    high = affected = 0
    if counts["assigned"]:
        query = visible(scope(db)).where(DetectionFinding.state != "resolved")
        high, affected = db.execute(query.with_only_columns(
            func.sum(case((DetectionFinding.severity.in_(("high", "critical")), 1), else_=0)),
            func.count(func.distinct(DetectionFinding.target_id)),
        )).one()
    return {"applicable": counts["applicable"], "assigned": counts["assigned"], "complete": counts["complete"],
            "active_high": high or 0, "affected": affected, "updates": updates.freshness(updates.latest(db))}

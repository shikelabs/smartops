"""Project a per-asset finding consistently for collection and Detection."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops_common.rules import Incident as Finding
from aiops_common.rules import LogEvent
from center.backend.app.models import AuthLogCheckpoint, Incident
from center.backend.app.services.login_investigation import investigate_login
from center.backend.app.services.risk_reviews import VERIFIABLE_RULES

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Projection:
    incident: Incident
    outcome: Literal["created", "updated", "duplicate", "ignored"]
    notification: Literal["new", "severity_upgrade"] | None = None


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def project_finding(
    session: Session,
    finding: Finding,
    run_id: str,
    events: list[LogEvent],
    *,
    investigate: bool,
) -> Projection:
    review = None
    if investigate and finding.rule_id == "ssh_failed_password":
        finding, review = investigate_login(finding, events)
    rows = finding.related_events
    evidence = {
        "collection_run_id": run_id,
        "rule_id": finding.rule_id,
        "rule_version": finding.rule_version,
        "event_ids": [row.event_id for row in rows if row.event_id],
        "source_types": sorted({row.source_type for row in rows}),
        "fingerprints": sorted({row.fingerprint for row in rows if row.fingerprint}),
        "collected_at": max(_utc(row.timestamp) for row in rows).isoformat(),
    }
    if review is not None:
        evidence["login_investigation"] = review
    record = session.scalar(
        select(Incident).where(Incident.incident_id == finding.incident_id)
        .with_for_update().execution_options(populate_existing=True)
    )
    if record is None:
        record = Incident(
            incident_id=finding.incident_id,
            title=finding.title,
            severity=finding.severity,
            status=finding.status,
            asset_ids=finding.asset_ids,
            evidence=evidence,
            evidence_revision=1,
        )
        session.add(record)
        session.flush()
        return Projection(record, "created", "new")

    previous = record.evidence if isinstance(record.evidence, dict) else {}
    # Collection timestamps are normalized to UTC. A delayed queue delivery
    # must never roll back a newer revision or revive its approval.
    prior_version = previous.get("rule_version", 1)
    if (previous.get("collected_at", "") > evidence["collected_at"]
            or not isinstance(prior_version, int) or prior_version > finding.rule_version):
        return Projection(record, "ignored")
    upgraded = _SEVERITY_RANK.get(finding.severity, -1) > _SEVERITY_RANK.get(record.severity, -1)
    # A truncated or rotated log may return just a subset of the cited rows.
    # Losing rows is not fresh evidence and must not reopen a resolved incident.
    changed = bool(set(evidence["fingerprints"]).difference(previous.get("fingerprints") or []))
    # The same log line on a replaced endpoint is a new observation. Earlier
    # decisions and severity belong to the old endpoint, even if the ID was reused.
    replacement = False
    if finding.rule_id == "ssh_failed_password" and len(finding.asset_ids) == 1:
        previous_run = previous.get("collection_run_id")
        if isinstance(previous_run, str) and previous_run != run_id:
            key = finding.asset_ids[0]
            current = session.get(AuthLogCheckpoint, (run_id, key))
            prior = session.get(AuthLogCheckpoint, (previous_run, key))
            replacement = current is not None and prior is not None and current.target_id != prior.target_id
    # A new point-in-time failure after a verified recovery is a recurrence,
    # even when the service returns exactly the same status line.
    recurrence = (
        record.status == "resolved" and record.resolved_at is not None and finding.rule_id in VERIFIABLE_RULES
        and previous.get("collection_run_id") != run_id
        and min(_utc(row.timestamp) for row in rows) > _utc(record.resolved_at)
    )
    changed = changed or recurrence or replacement
    enriched = review is not None and "login_investigation" not in previous
    if not (changed or upgraded or enriched or finding.rule_version > prior_version):
        return Projection(record, "duplicate")

    record.title = finding.title
    if upgraded or replacement:
        record.severity = finding.severity
    record.asset_ids = finding.asset_ids
    record.evidence_revision += 1
    record.evidence = evidence
    if changed or upgraded:
        record.status = finding.status
        record.resolved_at = None
    session.flush()
    return Projection(record, "updated", "new" if recurrence or replacement else "severity_upgrade" if upgraded else None)

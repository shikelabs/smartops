"""Bounded, local interpretation of existing Linux authentication evidence."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import re
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, Field, ValidationError

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from aiops_common.crypto import sha256_hex
from aiops_common.rules import Incident, LogEvent, default_rules, incident_identifier
from center.backend.app.agents.modes import configured_agent_runtime_mode
from center.backend.app.collector.runner import parse_source_time
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import (
    Asset, AuthLogCheckpoint, CollectionJob, CollectionRun, Incident as StoredIncident, LogEvent as StoredEvent,
)
from center.backend.app.services.auth_log_windows import authentication_target_is_current, matching_auth_targets
from center.backend.app.services.baseline_scope import target_id
from center.backend.app.services.host_baselines import baseline_observations
from center.backend.app.services.listener_scope import listener_observations
from center.backend.app.services.log_evidence import as_rule_event

_WINDOW = timedelta(minutes=30)
# Do not match text quoted by another process or a login with an invalid user.
_AUTH = re.compile(
    r"^\S+ \S+ sshd(?:-session)?(?:\[\d+\])?: "
    r"(?P<status>Failed password|Accepted (?:password|publickey)) for "
    r"(?P<user>[\w.@-]{1,128}) from (?P<address>[\da-fA-F.:]{2,45}) port \d+\b"
)
_GROUP = re.compile(
    r"^\S+ \S+ usermod(?:\[\d+\])?: add '(?P<user>[\w.@-]{1,128})' to group '(?:sudo|wheel)'$"
)


@dataclass(frozen=True)
class _Observation:
    event: LogEvent
    at: datetime
    kind: str
    user: str
    source: str | None


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _parse(event: LogEvent) -> _Observation | None:
    if not event.occurred_at or not event.event_id:
        return None
    at = _utc(event.occurred_at)
    if (not timedelta(0) <= _utc(event.timestamp) - at <= _WINDOW
            or parse_source_time(event.message) != (at, event.source_timezone)):
        return None
    match = _AUTH.match(event.message)
    if match:
        try:
            source = str(ip_address(match["address"]))
        except ValueError:
            return None
        kind = "failure" if match["status"] == "Failed password" else "success"
        return _Observation(event, at, kind, match["user"], source)
    group = _GROUP.match(event.message)
    if group:
        return _Observation(event, at, "privilege_change", group["user"], None)
    return None


def _strongest_chain(asset_id: str, events: list[LogEvent]) -> list[_Observation]:
    observations = sorted(
        (item for event in events if event.asset_id == asset_id and event.source_type == "auth_log"
         if (item := _parse(event)) is not None),
        key=lambda item: (item.at, item.event.event_id),
    )
    failures: dict[tuple[str, str | None], _Observation] = {}
    pairs: dict[str, list[_Observation]] = {}
    best: list[_Observation] = []
    for item in observations:
        key = (item.user, item.source)
        if item.kind == "failure":
            failures[key] = item
            chain = [item]
        elif item.kind == "success":
            previous = failures.get(key)
            if not previous or not timedelta(0) < item.at - previous.at <= _WINDOW:
                continue
            chain = [previous, item]
            pairs[item.user] = chain
        else:
            pair = pairs.get(item.user)
            if not pair or pair[1].at >= item.at or item.at - pair[0].at > _WINDOW:
                continue
            chain = [*pair, item]
        if len(chain) >= len(best):
            best = chain

    return best


def with_login_history(
    session: Session, run: CollectionRun, events: list[LogEvent], scope: set[str],
) -> list[LogEvent]:
    """Continue a cited, open investigation only when new evidence advances it."""
    candidates: dict[str, list[LogEvent]] = {}
    for event in events:
        if event.asset_id in scope and event.source_type == "auth_log":
            candidates.setdefault(event.asset_id, []).append(event)
    additions: list[LogEvent] = []
    for asset_id, current in candidates.items():
        if not any((item := _parse(row)) and item.kind != "failure" for row in current):
            continue
        previous = session.get(StoredIncident, incident_identifier("ssh_failed_password", asset_id))
        if not previous or previous.status != "open" or previous.asset_ids != [asset_id]:
            continue
        review = review_for_evidence(previous.evidence)
        if not review or not review["timeline"]:
            continue
        # Read at most the two cited precursors. Never search another job or
        # another asset, or import a claim from a failed collection.
        ids = [step["evidence_id"] for step in review["timeline"][:2]]
        collected = max(_utc(event.timestamp) for event in current)
        host = session.get(Asset, asset_id, populate_existing=True)
        if host is None or host.asset_type != "host_linux":
            continue
        rows = session.scalars(
            select(StoredEvent)
            .join(CollectionRun, StoredEvent.collection_run_id == CollectionRun.run_id)
            .join(AuthLogCheckpoint, and_(
                AuthLogCheckpoint.run_id == StoredEvent.collection_run_id,
                AuthLogCheckpoint.asset_id == StoredEvent.asset_id,
            ))
            .where(
                AuthLogCheckpoint.target_id == target_id(host),
                CollectionRun.job_id == run.job_id,
                CollectionRun.run_id != run.run_id,
                CollectionRun.status == "success",
                StoredEvent.asset_id == asset_id,
                StoredEvent.source_type == "auth_log",
                StoredEvent.event_id.in_(ids),
                StoredEvent.timestamp <= collected,
                StoredEvent.occurred_at.between(collected - _WINDOW, collected),
            )
        )
        fingerprints = {event.fingerprint for event in current}
        history = [as_rule_event(row) for row in rows if row.fingerprint not in fingerprints]
        chain = _strongest_chain(asset_id, [*history, *current])
        if len(chain) > 1 and chain[-1].event in current:
            additions.extend(item.event for item in chain[:-1] if item.event in history)
    return [*events, *additions] if additions else events


def investigate_login(incident: Incident, events: list[LogEvent]) -> tuple[Incident, dict[str, Any]]:
    """Find the strongest supported chain, keeping account and source local."""
    asset_id, = incident.asset_ids
    best = _strongest_chain(asset_id, events)
    finding = {2: "login_after_failure", 3: "privilege_change_after_login"}.get(len(best), "failure_only")
    report = {
        "finding": finding,
        "window_minutes": 30,
        "missing_time": sum(row.occurred_at is None for row in incident.related_events),
        "timeline": [
            {"kind": item.kind, "occurred_at": item.at.isoformat(), "evidence_id": item.event.event_id}
            for item in best
        ],
    }
    # Put cited evidence first so the model's bounded input includes the full chain.
    related = {item.event.event_id: item.event for item in best}
    related.update({row.event_id: row for row in incident.related_events})
    return replace(incident, related_events=list(related.values()),
                   severity="high" if len(best) == 3 else incident.severity), report


class _Step(BaseModel):
    kind: Literal["failure", "success", "privilege_change"]
    evidence_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
    occurred_at: AwareDatetime


class _Review(BaseModel):
    finding: Literal["failure_only", "login_after_failure", "privilege_change_after_login"]
    window_minutes: Literal[30]
    missing_time: int = Field(ge=0, strict=True)
    timeline: list[_Step] = Field(max_length=3)


def review_for_evidence(evidence: Any) -> dict[str, Any] | None:
    """Whitelist facts and citations before displaying or sharing a stored review."""
    if not isinstance(evidence, dict) or evidence.get("rule_id") != "ssh_failed_password":
        return None
    if not isinstance(evidence.get("event_ids"), list):
        return None
    try:
        review = _Review.model_validate(evidence.get("login_investigation"))
    except ValidationError:
        return None
    expected = {
        "failure_only": ["failure"],
        "login_after_failure": ["failure", "success"],
        "privilege_change_after_login": ["failure", "success", "privilege_change"],
    }
    steps = review.timeline
    if not (review.finding == "failure_only" and not steps):
        if [step.kind for step in steps] != expected[review.finding]:
            return None
        times = [step.occurred_at for step in steps]
        if times != sorted(set(times)) or times[-1] - times[0] > _WINDOW:
            return None
    refs = {step.evidence_id for step in steps}
    if len(refs) != len(steps) or not all(ref in evidence["event_ids"] for ref in refs):
        return None
    return review.model_dump(mode="json")


def verified_login_review(session: Session, incident: StoredIncident) -> dict[str, Any] | None:
    """Rebuild the ordered evidence chain before exporting any customer report."""
    review = review_for_evidence(incident.evidence)
    if not review or not authentication_target_is_current(session, incident):
        return None
    steps = review["timeline"]
    references = incident.evidence["event_ids"]
    if not references or not all(isinstance(ref, str) and re.fullmatch(r"evt_[0-9a-f]{60}", ref) for ref in references):
        return None
    if len(references) != len(set(references)):
        return None
    rule = next(rule for rule in default_rules() if rule.id == "ssh_failed_password")
    if incident.evidence.get("rule_version") != rule.version:
        return None
    asset_id = incident.asset_ids[0]
    timeline = {step["evidence_id"] for step in steps}
    events: list[LogEvent] = []
    gaps = 0
    for offset in range(0, len(references), 500):
        rows = session.scalars(
            select(StoredEvent).where(
                StoredEvent.asset_id == asset_id,
                StoredEvent.source_type == "auth_log",
                StoredEvent.event_id.in_(references[offset:offset + 500]),
            ).execution_options(populate_existing=True)
        )
        for row in rows:
            if row.fingerprint != sha256_hex(f"{asset_id}:{row.source_type}:{row.message}"):
                return None
            event = as_rule_event(row)
            if rule.predicate(event):
                gaps += int(event.occurred_at is None)
            elif event.event_id not in timeline:
                return None
            events.append(event)
    if len(events) != len(references) or gaps != review["missing_time"]:
        return None
    chain = _strongest_chain(asset_id, events)
    if len(chain) != len(steps):
        return None
    for item, step in zip(chain, steps):
        if (
            item.event.event_id != step["evidence_id"]
            or item.kind != step["kind"]
            or item.at != datetime.fromisoformat(step["occurred_at"])
        ):
            return None
    return review


_MAX_HOSTS = 32
_EXAMPLES_PER_RELATION = 2


def _summarize_checks(
    scope: list[str], observations: dict[str, tuple], anchor: datetime,
) -> dict[str, Any]:
    totals: Counter[str] = Counter()
    gaps: Counter[str] = Counter()
    citations = []
    for asset_id in scope:
        status, observed, ids = observations.get(asset_id, ("unassigned", None, ()))
        if status in {"unassigned", "stale", "candidate", "initial", "changed"}:
            gaps[status] += 1
        elif status not in {"matched", "drift", "unchanged", "wildcard_increase"} or not observed:
            gaps["incomplete"] += 1
        elif abs(datetime.fromisoformat(observed) - anchor) > _WINDOW:
            gaps["outside_window"] += 1
        elif len(ids) != 2 or ids[0] == ids[1] or not all(
            isinstance(key, str) and re.fullmatch(r"evt_[0-9a-f]{60}", key) for key in ids
        ):
            gaps["incomplete"] += 1
        else:
            relation = "supporting" if status in {"drift", "wildcard_increase"} else "counter"
            totals[relation] += 1
            if totals[relation] <= _EXAMPLES_PER_RELATION:
                citations.append({"relation": relation, "observed_at": observed, "evidence_ids": list(ids)})
    return {
        "supporting": totals["supporting"], "counter": totals["counter"], "unknown": sum(gaps.values()),
        "gaps": dict(gaps), "citations": sorted(citations, key=lambda item: item["observed_at"]),
    }


def related_login_checks(
    session: Session, incident: StoredIncident, *, verified: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare current authorized evidence locally, without extending a finding or model request."""
    if configured_agent_runtime_mode() not in {"diagnosis", "active"}:
        return {}
    if not GuardClient().check_persisted_feature(session, "collection"):
        return {}
    review = verified or verified_login_review(session, incident)
    if not review or not review["timeline"]:
        return {}
    run_id = incident.evidence["collection_run_id"]
    run = session.get(CollectionRun, run_id, populate_existing=True)
    if not run or run.status != "success":
        return {}
    job = session.get(CollectionJob, run.job_id, populate_existing=True)
    primary = incident.asset_ids[0]
    if (not job or not job.enabled or job.template_id != "linux_basic_collect"
            or primary not in (job.asset_ids or [])):
        return {}
    anchor = session.get(StoredEvent, review["timeline"][0]["evidence_id"], populate_existing=True)
    if not anchor or anchor.asset_id != primary or not anchor.source_timezone:
        return {}
    origin = session.get(CollectionRun, anchor.collection_run_id, populate_existing=True)
    if not origin or origin.status != "success" or origin.job_id != run.job_id:
        return {}
    first = _parse(anchor)
    if not first or first.kind != "failure":
        return {}
    # A repeated source is an observation, never an identity or an action scope.
    authorized = matching_auth_targets(session, origin.run_id, set(job.asset_ids))
    if primary not in authorized:
        return {}
    now = datetime.now(timezone.utc)
    rows = session.scalars(select(StoredEvent).where(
        StoredEvent.collection_run_id == origin.run_id,
        StoredEvent.source_type == "auth_log",
        StoredEvent.asset_id.in_(authorized),
        StoredEvent.source_timezone.is_not(None),
        StoredEvent.timestamp <= now,
        StoredEvent.occurred_at.between(first.at - _WINDOW, first.at + _WINDOW),
    ).execution_options(yield_per=200, populate_existing=True))
    matches = {
        row.asset_id for row in rows
        if (item := _parse(row)) and item.kind == "failure" and item.source == first.source
        and row.fingerprint == sha256_hex(f"{row.asset_id}:{row.source_type}:{row.message}")
    }
    if primary not in matches:
        return {}
    hosts = [primary, *sorted(matches - {primary})[:_MAX_HOSTS - 1]]
    files = baseline_observations(session, now, set(hosts))
    listeners = listener_observations(session, now, set(hosts))
    return {
        "same_source_assets": len(matches),
        "correlation": {
            "evaluated": len(hosts), "skipped": len(matches) - len(hosts),
            "files": _summarize_checks(hosts, files, first.at),
            "listeners": _summarize_checks(hosts, listeners, first.at),
        },
    }

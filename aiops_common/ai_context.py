from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from aiops_common.rules import LogEvent
from aiops_common.safe_text import redact_secret_material


def evidence_time_fields(occurred_at: datetime | None, collected_at: datetime) -> dict[str, str | None]:
    def utc_iso(value: datetime) -> str:
        # SQLite reads stored UTC timestamps without a tzinfo.
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()

    return {
        "timestamp": utc_iso(occurred_at) if occurred_at is not None else None,
        "collected_at": utc_iso(collected_at),
        "time_confidence": "explicit_offset" if occurred_at is not None else "unknown",
    }


class AIDataPolicy(str, Enum):
    STRICT = "strict"
    CONTROLLED_RAW = "controlled_raw"
    FULL_RAW_AUTHORIZED = "full_raw_authorized"


@dataclass(frozen=True)
class AIOutboundAudit:
    incident_id: str
    data_policy: str
    contains_raw_logs: bool
    event_count: int
    sent_raw_event_count: int
    involved_assets: list[str]
    involved_log_types: list[str]


def build_incident_context(
    incident_id: str,
    title: str,
    asset_ids: list[str],
    events: list[LogEvent],
    policy: AIDataPolicy,
    max_raw_events: int = 50,
) -> tuple[dict[str, object], AIOutboundAudit]:
    raw_events: list[dict[str, str | None]] = []
    if policy in {AIDataPolicy.CONTROLLED_RAW, AIDataPolicy.FULL_RAW_AUTHORIZED}:
        selected = events if policy == AIDataPolicy.FULL_RAW_AUTHORIZED else events[:max_raw_events]
        raw_events = [
            {
                "asset_id": event.asset_id,
                "source_type": event.source_type,
                **evidence_time_fields(event.occurred_at, event.timestamp),
                "severity": event.severity,
                "message": redact_secret_material(event.message),
            }
            for event in selected
        ]

    context = {
        "incident_id": incident_id,
        "title": redact_secret_material(title),
        "asset_ids": asset_ids,
        "data_policy": policy.value,
        "event_summary": {
            "total_events": len(events),
            "source_types": sorted({event.source_type for event in events}),
            "severities": sorted({event.severity for event in events}),
        },
        "raw_log_snippets": raw_events,
    }
    audit = AIOutboundAudit(
        incident_id=incident_id,
        data_policy=policy.value,
        contains_raw_logs=bool(raw_events),
        event_count=len(events),
        sent_raw_event_count=len(raw_events),
        involved_assets=sorted({event.asset_id for event in events}),
        involved_log_types=sorted({event.source_type for event in events}),
    )
    return context, audit


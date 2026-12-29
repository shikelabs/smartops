"""Convert persisted rows to the evidence type shared by the rule engine and diagnosis."""

from aiops_common.rules import LogEvent
from center.backend.app.models import LogEvent as StoredLogEvent


def as_rule_event(row: StoredLogEvent) -> LogEvent:
    return LogEvent(
        event_id=row.event_id,
        asset_id=row.asset_id,
        source_type=row.source_type,
        timestamp=row.timestamp,
        occurred_at=row.occurred_at,
        source_timezone=row.source_timezone,
        fingerprint=row.fingerprint,
        severity=row.severity,
        message=row.message,
    )

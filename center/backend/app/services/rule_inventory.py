"""Expose local rule inputs and scheduling scope without executing a check."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aiops_common.rules import default_rules
from center.backend.app.collector.templates import default_collection_templates
from center.backend.app.inspection.coverage import rule_inventory as inspection_rules
from center.backend.app.models import Asset, CollectionJob, Incident


def rule_inventory(session: Session) -> dict[str, Any]:
    assets: dict[str, set[str]] = defaultdict(set)
    scheduled: dict[str, set[str]] = defaultdict(set)
    for key, kind in session.execute(select(Asset.asset_id, Asset.asset_type)):
        assets[kind].add(key)
    for template_id, ids in session.execute(
        select(CollectionJob.template_id, CollectionJob.asset_ids)
        .where(CollectionJob.enabled.is_(True), CollectionJob.schedule != "manual")
    ):
        scheduled[template_id].update(ids or [])

    rules = default_rules()
    rule_key = Incident.evidence["rule_id"].as_string()
    risks = dict(session.execute(
        select(rule_key, func.count(Incident.incident_id))
        .where(Incident.status == "open", rule_key.in_([rule.id for rule in rules]))
        .group_by(rule_key)
    ).all())
    groups = []
    for template in default_collection_templates():
        sources = {command["source_type"] for command in template["commands"]}
        checks = [
            {
                "rule_id": rule.id, "version": rule.version, "severity": rule.severity,
                "source_types": list(rule.source_types), "open_incidents": risks.get(rule.id, 0),
            }
            for rule in rules if rule.source_types and sources.issuperset(rule.source_types)
        ]
        # Explicit file and TCP comparisons use separate evidence views.
        if not checks:
            continue
        applicable = {key for kind in template["target_asset_types"] for key in assets[kind]}
        groups.append({
            "template_id": template["id"], "applicable": len(applicable),
            "scheduled": len(applicable & scheduled[template["id"]]), "rules": checks,
        })
    return {"templates": groups, "inspection": inspection_rules(session)}

from __future__ import annotations

from dataclasses import asdict
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops_common.ai_context import AIDataPolicy, build_incident_context, evidence_time_fields
from aiops_common.diagnosis_instructions import DIAGNOSIS_PROMPT_VERSION, DIAGNOSIS_VERSIONS
from aiops_common.rules import LogEvent as RuleLogEvent
from aiops_common.safe_text import assert_no_secret_material, redact_secret_material
from center.backend.app.action.playbook_executor import list_playbook_metadata
from center.backend.app.agents.memory import AssetMemoryRepository
from center.backend.app.collector.templates import default_collection_templates
from center.backend.app.models import AgentEvent, AgentSession, AgentTask, Asset, CollectionRun, Incident, LogEvent
from center.backend.app.services.licenses import LicenseStatusRepository
from center.backend.app.services.login_investigation import review_for_evidence


Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")]
MAX_DIAGNOSIS_EVIDENCE = 20
MAX_LOG_EXCERPT_CHARS = 1000
MAX_MEMORY_SUMMARY_CHARS = 500


class DiagnosisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: Identifier
    evidence_revision: int = Field(ge=1)
    diagnosis_round: int = Field(ge=0, le=2)
    prior_observation_event_id: Identifier | None = None
    data_policy: Literal["strict", "controlled_raw", "full_raw_authorized"] = "strict"


class DiagnosisContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt_version: str
    capabilities: dict[str, Any]
    dynamic_evidence: dict[str, Any]
    outbound_audit: dict[str, Any]


class DiagnosisContextBuilder:
    def __init__(self, session: Session) -> None:
        self.session = session

    def build(
        self,
        request: DiagnosisRequest,
        *,
        data_policy: AIDataPolicy | None = None,
        session_id: str | None = None,
    ) -> DiagnosisContext:
        incident = self.session.get(Incident, request.incident_id)
        if incident is None:
            raise ValueError(f"incident does not exist: {request.incident_id}")
        if incident.evidence_revision != request.evidence_revision:
            raise ValueError("incident evidence revision is stale")

        data_policy = data_policy or AIDataPolicy(request.data_policy)
        strict = data_policy == AIDataPolicy.STRICT
        asset_ids = list(dict.fromkeys(incident.asset_ids or []))
        assets = self._load_assets(asset_ids)
        events = self._load_events(incident, data_policy=data_policy)
        rule_events = [
            RuleLogEvent(
                asset_id=item.asset_id,
                source_type=item.source_type,
                timestamp=item.timestamp,
                occurred_at=item.occurred_at,
                severity=item.severity,
                message=item.message,
            )
            for item in events
        ]
        _, audit = build_incident_context(
            incident_id=incident.incident_id,
            title=incident.title,
            asset_ids=asset_ids,
            events=rule_events,
            policy=data_policy,
            max_raw_events=MAX_DIAGNOSIS_EVIDENCE,
        )
        event_items = []
        for event in events:
            message = event.message if data_policy != AIDataPolicy.STRICT else ""
            event_items.append(
                {
                    "evidence_id": event.event_id,
                    "asset_id": event.asset_id,
                    "source_type": event.source_type,
                    **evidence_time_fields(event.occurred_at, event.timestamp),
                    "severity": event.severity,
                    "message_excerpt": redact_secret_material(message)[:MAX_LOG_EXCERPT_CHARS],
                    "fingerprint": event.fingerprint,
                    "trust": "untrusted_evidence",
                }
            )

        facts = [] if strict else AssetMemoryRepository(self.session).build_context(asset_ids).facts
        context = DiagnosisContext(
            prompt_version=DIAGNOSIS_VERSIONS.get(
                LicenseStatusRepository(self.session).diagnosis_locale() or "", DIAGNOSIS_PROMPT_VERSION,
            ),
            capabilities=self._capabilities(assets),
            dynamic_evidence={
                "trust": "untrusted_evidence",
                "incident": {
                    "incident_id": incident.incident_id,
                    "title": redact_secret_material(incident.title[:500]),
                    "severity": incident.severity,
                    "status": incident.status,
                    "evidence_revision": incident.evidence_revision,
                    "diagnosis_round": request.diagnosis_round,
                    "prior_observation_event_id": request.prior_observation_event_id,
                },
                "assets": [
                    {
                        "asset_id": item.asset_id,
                        "name": "" if strict else redact_secret_material(item.hostname)[:255],
                        "address": "" if strict else item.ip,
                        "asset_type": item.asset_type,
                        "os_type": item.os_type,
                        "health_status": item.health_status,
                        "tags": [] if strict else [redact_secret_material(str(tag)[:100]) for tag in (item.tags or [])[:20]],
                    }
                    for item in assets
                ],
                "events": event_items,
                "asset_memory": [
                    {
                        "memory_id": item.memory_id,
                        "asset_id": item.asset_id,
                        "category": item.category,
                        "summary": redact_secret_material(item.summary[:MAX_MEMORY_SUMMARY_CHARS]),
                        "confidence": item.confidence,
                        "verified": item.verified,
                        "created_at": item.created_at.isoformat(),
                        "trust": "untrusted_evidence",
                    }
                    for item in facts
                ],
            },
            outbound_audit=asdict(audit),
        )
        if request.prior_observation_event_id:
            context.dynamic_evidence["prior_observation"] = self._prior_observation(
                incident, session_id, request.prior_observation_event_id,
            )
        review = review_for_evidence(incident.evidence)
        if review:
            available = {item["evidence_id"] for item in event_items}
            if all(step["evidence_id"] in available for step in review["timeline"]):
                context.dynamic_evidence["login_investigation"] = review
        assert_no_secret_material(context.model_dump(), path="diagnosis_context")
        return context

    def _prior_observation(self, incident: Incident, session_id: str | None, event_id: str) -> dict[str, Any]:
        from center.backend.app.agents.observation import ObservationBundle

        event = self.session.get(AgentEvent, event_id)
        runtime = self.session.get(AgentSession, session_id) if session_id else None
        if (event is None or runtime is None or event.session_id != session_id or event.producer != "observation"
                or event.event_type not in {"observation.completed", "observation.failed"}
                or runtime.incident_id != incident.incident_id or runtime.evidence_revision != incident.evidence_revision):
            raise ValueError("prior observation is outside the current investigation")
        bundle = ObservationBundle.model_validate(event.payload)
        run = self.session.get(CollectionRun, bundle.run_id)
        task = self.session.get(AgentTask, event.causation_id) if event.causation_id else None
        if (run is None or task is None or task.session_id != session_id or run.agent_task_id != task.task_id
                or run.agent_event_id != event_id or task.input_refs.get("purpose") != "diagnosis_followup"
                or not set(task.input_refs["asset_ids"]).issubset(incident.asset_ids)
                or any(item.asset_id not in task.input_refs["asset_ids"] for item in bundle.asset_results)):
            raise ValueError("prior observation references an unrelated collection")
        return {
            "run_id": run.run_id,
            "trust": "untrusted_evidence",
            "completeness": bundle.completeness,
            "checks": list(run.requested_checks),
            "assets": [item.model_dump() for item in bundle.asset_results],
            "missing_assets": sorted(set(task.input_refs["asset_ids"]) - {
                item.asset_id for item in bundle.asset_results if item.status == "success"
            }),
        }

    def _load_assets(self, asset_ids: list[str]) -> list[Asset]:
        if not asset_ids:
            return []
        found = list(self.session.scalars(select(Asset).where(Asset.asset_id.in_(asset_ids))))
        by_id = {item.asset_id: item for item in found}
        missing = [asset_id for asset_id in asset_ids if asset_id not in by_id]
        if missing:
            raise ValueError(f"incident references unknown assets: {', '.join(missing)}")
        return [by_id[asset_id] for asset_id in asset_ids]

    def _load_events(
        self,
        incident: Incident,
        *,
        data_policy: AIDataPolicy,
    ) -> list[LogEvent]:
        evidence = incident.evidence if isinstance(incident.evidence, dict) else {}
        raw_ids = evidence.get("event_ids") if isinstance(evidence.get("event_ids"), list) else []
        event_ids = list(dict.fromkeys(str(item) for item in raw_ids if item))
        # Only explicit full-raw authorization expands the evidence window.
        if data_policy != AIDataPolicy.FULL_RAW_AUTHORIZED:
            event_ids = event_ids[:MAX_DIAGNOSIS_EVIDENCE]
        if not event_ids:
            return []
        found = list(self.session.scalars(select(LogEvent).where(LogEvent.event_id.in_(event_ids))))
        by_id = {item.event_id: item for item in found}
        scoped_assets = set(incident.asset_ids or [])
        return [
            by_id[event_id]
            for event_id in event_ids
            if event_id in by_id and by_id[event_id].asset_id in scoped_assets
        ]

    @staticmethod
    def _capabilities(assets: list[Asset]) -> dict[str, Any]:
        asset_types = {item.asset_type for item in assets}
        templates = []
        for template in default_collection_templates():
            if template.get("requires_explicit_job"):
                continue
            target_types = [str(item) for item in template.get("target_asset_types", [])]
            if not asset_types.intersection(target_types):
                continue
            templates.append(
                {
                    "template_id": str(template["id"]),
                    "target_asset_types": target_types,
                    "checks": [
                        {
                            "check_id": str(command["id"]),
                            "source_type": str(command["source_type"]),
                        }
                        for command in template.get("commands", [])
                    ],
                }
            )
        playbooks = [
            {
                "playbook_id": str(item["playbook_id"]),
                "name": str(item["name"]),
                "asset_types": list(item["asset_types"]),
                "risk_level": str(item["risk_level"]),
                "requires_approval": bool(item["requires_approval"]),
                "params": dict(item.get("param_schema") or {}),
            }
            for item in list_playbook_metadata()
            if asset_types.intersection(set(item["asset_types"]))
        ]
        return {
            "source": "code_owned_registry",
            "observation_templates": templates,
            "playbooks": playbooks,
            "limits": {
                "max_evidence_records": MAX_DIAGNOSIS_EVIDENCE,
                "max_supplementary_observation_rounds": 2,
                "approval_is_operator_initiated": True,
            },
        }

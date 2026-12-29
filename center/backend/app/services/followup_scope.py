"""A diagnosis may read only the checks bound to its one collection run."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.action.authority import target_fingerprint
from center.backend.app.agents.modes import effective_session_runtime_mode
from center.backend.app.agents.repository import TERMINAL_SESSION_STATUSES
from center.backend.app.collector.templates import default_collection_templates
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import AgentSession, AgentStep, AgentTask, CollectionJob, CollectionRun, Incident


FOLLOWUP_TTL = timedelta(minutes=15)


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def followup_scope(session: Session, run: CollectionRun, job: CollectionJob, task: AgentTask) -> str:
    refs = task.input_refs
    assets = refs.get("asset_ids") or []
    checks = refs.get("requested_checks") or []
    runtime = session.get(AgentSession, task.session_id, populate_existing=True)
    now = datetime.now(timezone.utc)
    if (
        runtime is None or runtime.status in TERMINAL_SESSION_STATUSES
        or effective_session_runtime_mode(runtime.runtime_mode) not in {"diagnosis", "active"}
        or (runtime.deadline_at and _utc(runtime.deadline_at) <= now)
        or not timedelta(0) <= now - _utc(run.created_at) < FOLLOWUP_TTL
        or task.agent_type != "observation" or task.task_id != run.agent_task_id
        or refs.get("purpose") != "diagnosis_followup" or refs.get("job_id")
        or run.trigger_source != "agent" or run.job_id != job.job_id or not run.agent_event_id
        or job.job_id != f"job_{task.task_id}" or job.enabled or job.schedule != "manual"
        or job.template_id != refs.get("template_id") or job.asset_ids != assets
        or not assets or len(assets) > 20 or not set(assets).issubset(runtime.asset_ids or [])
        or not checks or checks != run.requested_checks
    ):
        raise ValueError("补采授权失效")
    if runtime.incident_id:
        incident = session.get(Incident, runtime.incident_id, populate_existing=True)
        if (incident is None or incident.status != "open" or incident.evidence_revision != runtime.evidence_revision
                or not set(assets).issubset(incident.asset_ids or [])):
            raise ValueError("事件范围已变化")
    template = next((item for item in default_collection_templates() if item["id"] == job.template_id), None)
    if not template or template.get("requires_explicit_job"):
        raise ValueError("补采模板无效")
    commands = {step["id"]: step for step in template["commands"]}
    scope = GuardClient().authorization_scope(session, "collection")
    targets = [target_fingerprint(session, [asset]) for asset in assets]
    if not scope or not all(targets) or set(checks) - commands.keys():
        raise ValueError("补采目标或权限无效")
    return sha256_hex(canonical_json({
        "run": run.run_id, "event": run.agent_event_id, "session": runtime.session_id, "task": task.task_id,
        "incident": runtime.incident_id, "revision": runtime.evidence_revision, "license_scope": scope,
        "template": job.template_id, "targets": targets, "checks": [commands[name] for name in checks],
    }))


def verify_followup(session: Session, run_id: str, lease: str, job: CollectionJob) -> None:
    run = session.get(CollectionRun, run_id, populate_existing=True)
    if (run is None or run.status != "running" or not run.agent_task_id or not lease or run.lease_token != lease):
        raise ValueError("补采任务租约失效")
    task = session.get(AgentTask, run.agent_task_id, populate_existing=True)
    if task is None or task.status != "waiting_external":
        raise ValueError("补采任务已结束")
    step = session.scalar(select(AgentStep).where(
        AgentStep.task_id == task.task_id, AgentStep.session_id == task.session_id,
        AgentStep.status == "waiting_external", AgentStep.agent_type == "observation",
    ).execution_options(populate_existing=True))
    if (step is None or step.input_summary != task.input_refs or step.output_summary.get("run_id") != run_id
            or step.output_summary.get("followup_scope") != followup_scope(session, run, job, task)):
        raise ValueError("补采范围已变化")

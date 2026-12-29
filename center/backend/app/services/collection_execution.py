from __future__ import annotations

from collections.abc import Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from center.backend.app.collector.runner import CollectionResult, FileRawLogStore, SSHCommandExecutor, StaticTemplateCollector
from center.backend.app.collector.templates import default_collection_templates
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.services.baseline_scope import EXPLICIT_TEMPLATES, authorized_target, target_id
from center.backend.app.models import AgentTask, Asset, CollectionJob, CollectionRun
from center.backend.app.services.collection_results import persist_collection_result
from center.backend.app.services.followup_scope import verify_followup


class CollectionExecutionError(ValueError):
    pass


def execute_collection_job(
    session: Session,
    job_id: str,
    raw_log_store: FileRawLogStore,
    executor: SSHCommandExecutor,
) -> list[CollectionResult]:
    job = session.get(CollectionJob, job_id)
    if job is None:
        raise CollectionExecutionError(f"collection job not found: {job_id}")

    template = _template_by_id(job.template_id)
    results: list[CollectionResult] = []
    for asset_id in job.asset_ids or []:
        asset = session.get(Asset, asset_id)
        if asset is None:
            raise CollectionExecutionError(f"asset not found: {asset_id}")
        _require_inspection_scope(session, job, asset)
        collector = StaticTemplateCollector(raw_log_store, _bound_reader(session, job, asset, executor))
        result = collector.run_template(
            collection_run_id=_next_run_id(session),
            asset_id=asset.asset_id,
            asset_type=asset.asset_type,
            template=template,
        )
        persist_collection_result(session, job_id=job.job_id, result=result)
        results.append(result)
    return results


def execute_claimed_collection_run(
    session: Session,
    run: CollectionRun,
    raw_log_store: FileRawLogStore,
    executor: SSHCommandExecutor,
    heartbeat: Callable[[], bool] | None = None,
) -> list[CollectionResult]:
    job = session.get(CollectionJob, run.job_id)
    if job is None:
        raise CollectionExecutionError(f"collection job not found: {run.job_id}")

    template = _template_by_id(job.template_id, run.requested_checks)
    results: list[CollectionResult] = []
    for asset_id in job.asset_ids or []:
        if heartbeat is not None and not heartbeat():
            raise CollectionExecutionError(f"collection run lease lost: {run.run_id}")
        asset = session.get(Asset, asset_id)
        if asset is None:
            results.append(
                CollectionResult(
                    collection_run_id=run.run_id,
                    asset_id=asset_id,
                    status="failed",
                    events=[],
                    command_count=0,
                    failed_command_count=0,
                    error_summary=f"{asset_id}: asset not found",
                )
            )
            continue
        _require_inspection_scope(session, job, asset)
        collector = StaticTemplateCollector(raw_log_store, _bound_reader(session, job, asset, executor, run))
        result = collector.run_template(
            collection_run_id=run.run_id,
            asset_id=asset.asset_id,
            asset_type=asset.asset_type,
            template=template,
        )
        persist_collection_result(session, job_id=job.job_id, result=result)
        results.append(result)
    return results


def _bound_reader(
    session: Session, job: CollectionJob, asset: Asset, executor: SSHCommandExecutor,
    run: CollectionRun | None = None,
) -> SSHCommandExecutor:
    """Check the original endpoint before dispatch and before accepting a response."""
    template_id, job_id, asset_id = job.template_id, job.job_id, asset.asset_id
    task = session.get(AgentTask, run.agent_task_id, populate_existing=True) if run and run.agent_task_id else None
    followup = run is not None and (
        run.trigger_source == "agent" or (task is not None and task.input_refs.get("purpose") == "diagnosis_followup")
    )
    if followup:
        run_id, lease = run.run_id, run.lease_token
    elif template_id != "linux_basic_collect" and template_id not in EXPLICIT_TEMPLATES:
        return executor
    original = target_id(asset)

    def check() -> None:
        current = session.get(Asset, asset_id, populate_existing=True)
        assigned = session.get(CollectionJob, job_id, populate_existing=True)
        if (current is None or target_id(current) != original or assigned is None
                or (not followup and not assigned.enabled) or assigned.template_id != template_id
                or asset_id not in (assigned.asset_ids or [])):
            raise CollectionExecutionError("巡检对象已变更，请核对目标后重新巡检")
        if followup:
            try:
                verify_followup(session, run_id, lease, assigned)
            except ValueError as exc:
                raise CollectionExecutionError("诊断补采已过期或范围已变化") from exc
        _require_inspection_scope(session, assigned, current)

    def read(key: str, command: str, timeout: int):
        if key != asset_id:
            raise CollectionExecutionError("巡检对象不匹配")
        check()
        output = executor(key, command, timeout)
        check()
        return output

    return read


def _require_inspection_scope(session: Session, job: CollectionJob, asset: Asset) -> None:
    if job.template_id not in EXPLICIT_TEMPLATES:
        return
    session.refresh(job)
    session.refresh(asset)
    if not authorized_target(job, asset) or not GuardClient().check_persisted_feature(session, "collection"):
        raise CollectionExecutionError("专项巡检范围已变化或许可不可用，请重新核对任务")


def _template_by_id(
    template_id: str,
    requested_checks: list[str] | None = None,
) -> dict[str, object]:
    for template in default_collection_templates():
        if template["id"] == template_id:
            if not requested_checks:
                return template
            commands = list(template.get("commands") or [])
            commands_by_id = {str(command["id"]): command for command in commands}
            unknown = sorted(set(requested_checks) - set(commands_by_id))
            if unknown:
                raise CollectionExecutionError(
                    f"collection requested check is not declared by template: {unknown[0]}"
                )
            return {
                **template,
                "commands": [commands_by_id[check_id] for check_id in requested_checks],
            }
    raise CollectionExecutionError(f"collection template not found: {template_id}")


def _next_run_id(session: Session) -> str:
    count = int(session.scalar(select(func.count()).select_from(CollectionRun)) or 0)
    return f"run_{count + 1:06d}"

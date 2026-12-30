from __future__ import annotations

import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import replace
from threading import BoundedSemaphore, Event

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from center.backend.app.collector.runner import (
    CollectionResult, CommandOutput, FileRawLogStore, SSHCommandExecutor, StaticTemplateCollector,
)
from center.backend.app.ssh.executor import (
    AsyncSSHRemoteRunner, DatabaseSSHCommandExecutor, SSHConnectionConfig, SSHReadSession,
    resolve_ssh_connection_config, ssh_read_session,
)
from center.backend.app.collector.templates import default_collection_templates
from center.backend.app.inspection import engine as inspection
from center.backend.app.inspection.catalog import FLEET, output_limit
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.services.baseline_scope import EXPLICIT_TEMPLATES, authorized_target, target_id
from center.backend.app.models import AgentTask, Asset, CollectionJob, CollectionRun, InspectionAssignment
from center.backend.app.services.collection_results import persist_collection_result
from center.backend.app.services.followup_scope import verify_followup


# A listener may throttle concurrent unauthenticated sessions. Limit handshakes
# across runs within this worker process, independently of active read channels.
_HANDSHAKES = BoundedSemaphore(8)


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
        result = _collect_asset(
            session, job, asset, template, _next_run_id(session), raw_log_store, executor,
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
    run_id, lease, job_id, template_id = run.run_id, run.lease_token, job.job_id, job.template_id
    assets = tuple(job.asset_ids or ())
    bind = session.get_bind()
    width = collection_concurrency()
    # In-memory SQLite and tests bound to a Connection share one transaction.
    if (not isinstance(bind, Engine) or isinstance(bind.pool, StaticPool)
            or not lease or run.trigger_source == "agent" or run.requested_checks):
        width = 1
    results: list[CollectionResult] = []
    cancelled = Event()

    def collect(db: Session, assigned: CollectionJob, claimed: CollectionRun, key: str, reader: SSHCommandExecutor):
        asset = db.get(Asset, key)
        if asset is None:
            return CollectionResult(run_id, key, "failed", [], 0, 0, f"{key}: asset not found")
        return _collect_asset(
            db, assigned, asset, template, run_id, raw_log_store, reader, claimed, cancelled,
            independent=db is not session,
        )

    def independent_read(key: str) -> CollectionResult:
        # The coordinator owns all writes. Only IDs and immutable inputs cross threads.
        try:
            with Session(bind=bind, autoflush=False, expire_on_commit=False) as db:
                current = db.get(CollectionRun, run_id)
                assigned = db.get(CollectionJob, job_id)
                if (current is None or current.lease_token != lease or current.status != "running"
                        or current.job_id != job_id or assigned is None or assigned.template_id != template_id):
                    raise CollectionExecutionError("巡检任务或授权已变化")
                reader = (DatabaseSSHCommandExecutor(db, executor.runner)
                          if isinstance(executor, DatabaseSSHCommandExecutor) else executor)
                return collect(db, assigned, current, key, reader)
        except Exception:
            cancelled.set()
            raise

    with (ThreadPoolExecutor(max_workers=width, thread_name_prefix="wf-collect")
          if width > 1 else nullcontext()) as pool:
        for start in range(0, len(assets), width):
            if heartbeat is not None and not heartbeat():
                raise CollectionExecutionError(f"collection run lease lost: {run_id}")
            batch = assets[start:start + width]
            if pool is None:
                observations = [collect(session, job, run, batch[0], executor)]
            else:
                observations = list(pool.map(independent_read, batch))
            for result in observations:
                if result.command_count:
                    persist_collection_result(session, job_id=job_id, result=result)
                results.append(result)
    return results


def collection_concurrency() -> int:
    # An invalid deployment setting must not silently increase fan-out.
    value = os.getenv("SMARTOPS_COLLECTION_CONCURRENCY", "1").strip()
    return int(value) if value in {"1", "4", "8", "16"} else 1


def _collect_asset(
    session: Session, job: CollectionJob, asset: Asset, template: dict, run_id: str,
    store: FileRawLogStore, executor: SSHCommandExecutor, run: CollectionRun | None = None,
    cancelled: Event | None = None, *, independent: bool = False,
) -> CollectionResult:
    _require_inspection_scope(session, job, asset)
    if job.template_id in FLEET:
        template = inspection.prepare(session, job, asset, template)
    reuse = isinstance(executor, DatabaseSSHCommandExecutor) and isinstance(executor.runner, AsyncSSHRemoteRunner)
    with (ssh_read_session() if reuse else nullcontext()) as transport:
        reader = _bound_reader(session, job, asset, executor, run, transport, cancelled, independent)
        if independent:
            session.close()  # Never hold a pool slot while waiting for a handshake slot.
        if job.template_id in FLEET:
            result = inspection.observe(template, reader, asset.asset_id, run_id)
        else:
            result = StaticTemplateCollector(store, reader).run_template(
                collection_run_id=run_id, asset_id=asset.asset_id, asset_type=asset.asset_type, template=template,
            )
        return replace(result, ssh_connections=transport.attempts) if transport else result


def _bound_reader(
    session: Session, job: CollectionJob, asset: Asset, executor: SSHCommandExecutor,
    run: CollectionRun | None = None, transport: SSHReadSession | None = None,
    cancelled: Event | None = None, independent: bool = False,
) -> SSHCommandExecutor:
    """Check the original endpoint before dispatch and before accepting a response."""
    template_id, job_id, asset_id = job.template_id, job.job_id, asset.asset_id
    task = session.get(AgentTask, run.agent_task_id, populate_existing=True) if run and run.agent_task_id else None
    followup = run is not None and (
        run.trigger_source == "agent" or (task is not None and task.input_refs.get("purpose") == "diagnosis_followup")
    )
    run_id, lease = (run.run_id, run.lease_token) if run else (None, None)
    task_id = run.agent_task_id if run else None
    # The Agent creates unscheduled, disabled jobs for one-off manual observations.
    one_off = task_id is not None and job_id == f"job_{task_id}" and not followup
    checks = tuple(run.requested_checks or ()) if run else ()
    original = target_id(asset)
    original_config: SSHConnectionConfig | None = None
    installation: str | None = None

    def check() -> SSHConnectionConfig | CommandOutput | None:
        nonlocal original_config, installation
        if cancelled is not None and cancelled.is_set():
            raise CollectionExecutionError("巡检已取消")
        if lease and not session.scalar(select(CollectionRun.run_id).where(
            CollectionRun.run_id == run_id, CollectionRun.job_id == job_id,
            CollectionRun.status == "running", CollectionRun.lease_token == lease,
        )):
            raise CollectionExecutionError("巡检任务租约已失效")
        current = session.get(Asset, asset_id, populate_existing=True)
        assigned = session.get(CollectionJob, job_id, populate_existing=True)
        if (current is None or target_id(current) != original or assigned is None
                or (not followup and not one_off and not assigned.enabled) or assigned.template_id != template_id
                or asset_id not in (assigned.asset_ids or [])):
            raise CollectionExecutionError("巡检对象已变更，请核对目标后重新巡检")
        if one_off:
            pending = session.get(AgentTask, task_id, populate_existing=True)
            if (pending is None or pending.status != "waiting_external" or pending.agent_type != "observation"
                    or pending.input_refs.get("purpose") != "manual" or pending.input_refs.get("job_id")
                    or pending.input_refs.get("template_id") != template_id
                    or pending.input_refs.get("asset_ids") != assigned.asset_ids
                    or tuple(pending.input_refs.get("requested_checks") or ()) != checks
                    or assigned.enabled or assigned.schedule != "manual"):
                raise CollectionExecutionError("临时巡检任务已变化")
        if followup:
            try:
                verify_followup(session, run_id, lease, assigned)
            except ValueError as exc:
                raise CollectionExecutionError("诊断补采已过期或范围已变化") from exc
        _require_inspection_scope(session, assigned, current)
        if transport is None:
            return None
        scope = GuardClient().authorization_scope(session, "collection")
        if not scope or (installation is not None and scope != installation):
            raise CollectionExecutionError("巡检许可已变化")
        installation = scope
        config = resolve_ssh_connection_config(session, asset_id, refresh=True)
        if original_config is not None and config != original_config:
            raise CollectionExecutionError("巡检凭据已变化")
        if isinstance(config, SSHConnectionConfig):
            if (config.host, config.port) != (current.ip, current.ssh_port) or target_id(current) != original:
                raise CollectionExecutionError("巡检对象已变化")
            original_config = config
        if independent:
            # Release the read connection while waiting on network I/O.
            session.close()
        return config

    def read(key: str, command: str, timeout: int):
        if key != asset_id:
            raise CollectionExecutionError("巡检对象不匹配")
        if transport is None:
            check()
            output = executor(key, command, timeout)
        else:
            opening = transport.connection is None
            with (_HANDSHAKES if opening else nullcontext()):
                config = check()
                if isinstance(config, CommandOutput):
                    return config
                assert isinstance(config, SSHConnectionConfig)
                if not transport.connect(config, timeout):
                    return CommandOutput("", "SSH connection failed", 1)
            if opening:
                check()  # The handshake may outlive the assignment or lease.
            if template_id in FLEET:
                check_id = command.partition("\n")[0].removeprefix("# wardfinch ")
                output = transport.read(command, timeout, stdout_limit=output_limit(check_id))
            else:
                output = transport.read(command, timeout)
        check()
        return output

    return read


def _require_inspection_scope(session: Session, job: CollectionJob, asset: Asset) -> None:
    if job.template_id not in EXPLICIT_TEMPLATES:
        return
    session.refresh(job)
    session.refresh(asset)
    if job.template_id in FLEET:
        assignment = session.get(InspectionAssignment, (asset.asset_id, FLEET[job.template_id]), populate_existing=True)
        if not assignment or assignment.job_id != job.job_id or assignment.target_id != target_id(asset):
            raise CollectionExecutionError("inspection assignment changed")
    if not authorized_target(job, asset) or not GuardClient().check_persisted_feature(session, "collection"):
        raise CollectionExecutionError("专项巡检范围已变化或许可不可用，请重新核对任务")


def _template_by_id(
    template_id: str,
    requested_checks: list[str] | None = None,
) -> dict[str, object]:
    if template_id in FLEET and requested_checks:
        raise CollectionExecutionError("profile checks cannot be changed by an Agent")
    for template in default_collection_templates() + inspection.templates():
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

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from apscheduler.schedulers.blocking import BlockingScheduler
from sqlalchemy.orm import Session

from center.backend.app.db.session import SessionLocal
from center.backend.app.scheduler.agents import dispatch_agent_tasks
from center.backend.app.scheduler.asset_discovery import dispatch_asset_discovery_jobs
from center.backend.app.scheduler.collection import dispatch_due_collection_jobs
from center.backend.app.services.cloud_heartbeat import (
    CloudHeartbeatClient,
    CloudHeartbeatError,
    CloudHeartbeatResult,
    HTTPCloudHeartbeatClient,
    refresh_heartbeat,
)
from center.backend.app.services.notification_outbox import dispatch_notification_outbox
from center.backend.app.services.audit import record_audit
from center.backend.app.services.reports import WeeklyReportEmailEnqueuer, generate_scheduled_weekly_report
from center.backend.app.services.smtp_notifications import process_due_email_deliveries
from center.backend.app.worker.collection import enqueue_asset_discovery, enqueue_collection_run
from center.backend.app.agents.worker import enqueue_agent_task
from center.backend.app.agents.modes import configured_agent_runtime_mode
from center.backend.app.worker.notifications import enqueue_incident_notification


def run_heartbeat_cycle(
    session: Session,
    client: CloudHeartbeatClient,
    center_version: str,
) -> CloudHeartbeatResult:
    return refresh_heartbeat(session, client, center_version)


def _scheduled_heartbeat() -> None:
    client = HTTPCloudHeartbeatClient(os.getenv("SMARTOPS_CLOUD_URL", "http://localhost:8001"))
    with SessionLocal() as session:
        try:
            run_heartbeat_cycle(session, client, os.getenv("SMARTOPS_CENTER_VERSION", "0.1.0"))
        except (CloudHeartbeatError, ValueError) as exc:
            record_audit(session, "license_heartbeat_failed", {"error_type": type(exc).__name__}, source="scheduler", result="failed")
            session.commit()


def _scheduled_collection() -> None:
    try:
        with SessionLocal() as session:
            try:
                dispatch_due_collection_jobs(
                    session,
                    datetime.now(timezone.utc),
                    enqueue_collection_run,
                    agent_enqueue=enqueue_agent_task,
                    runtime_mode=configured_agent_runtime_mode(),
                    recovery_after_seconds=collection_reenqueue_after_seconds(),
                    running_lease_seconds=collection_running_lease_seconds(),
                )
            except Exception as exc:
                session.rollback()
                try:
                    record_audit(
                        session,
                        "collection_schedule_cycle_failed",
                        {"source": "scheduler", "error_type": type(exc).__name__},
                        source="scheduler",
                        result="failed",
                    )
                    session.commit()
                except Exception:
                    session.rollback()
    except Exception:
        return


def _scheduled_asset_discovery() -> None:
    try:
        with SessionLocal() as session:
            try:
                dispatch_asset_discovery_jobs(
                    session,
                    datetime.now(timezone.utc),
                    enqueue_asset_discovery,
                )
            except Exception as exc:
                session.rollback()
                record_audit(
                    session,
                    "asset_discovery_schedule_cycle_failed",
                    {"source": "scheduler", "error_type": type(exc).__name__},
                    source="scheduler",
                    result="failed",
                    summary="资产登录探测调度周期失败",
                )
                session.commit()
    except Exception:
        return


def _scheduled_agent_runtime() -> None:
    try:
        with SessionLocal() as session:
            try:
                from center.backend.app.agents.supervisor_reconciler import (
                    reconcile_supervisor_events,
                )

                from center.backend.app.scheduler.agents import recover_action_runs
                from center.backend.app.worker.actions import enqueue_action_task

                recover_action_runs(session, datetime.now(timezone.utc), enqueue_action_task)
                reconcile_supervisor_events(session)
                dispatch_agent_tasks(session, datetime.now(timezone.utc), enqueue_agent_task)
            except Exception as exc:
                session.rollback()
                try:
                    record_audit(
                        session,
                        "agent_runtime_schedule_cycle_failed",
                        {"source": "scheduler", "error_type": type(exc).__name__},
                        source="scheduler",
                        result="failed",
                    )
                    session.commit()
                except Exception:
                    session.rollback()
    except Exception:
        return


def _scheduled_notification_outbox() -> None:
    try:
        with SessionLocal() as session:
            try:
                dispatch_notification_outbox(
                    session,
                    datetime.now(timezone.utc),
                    enqueue_incident_notification,
                )
            except Exception as exc:
                session.rollback()
                try:
                    record_audit(
                        session,
                        "notification_outbox_schedule_cycle_failed",
                        {"source": "scheduler", "error_type": type(exc).__name__},
                        source="scheduler",
                        result="failed",
                    )
                    session.commit()
                except Exception:
                    session.rollback()
    except Exception:
        return


def _scheduled_email_outbox() -> None:
    try:
        process_due_email_deliveries(SessionLocal)
    except Exception:
        return


def run_weekly_report_cycle(
    session: Session,
    *,
    now: datetime | None = None,
    email_enqueuer: WeeklyReportEmailEnqueuer | None = None,
):
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    target_date = (current.astimezone(ZoneInfo("Asia/Shanghai")) - timedelta(days=7)).date()
    return generate_scheduled_weekly_report(
        session,
        target_date=target_date,
        email_enqueuer=email_enqueuer,
    )


def _scheduled_weekly_report() -> None:
    try:
        with SessionLocal() as session:
            try:
                run_weekly_report_cycle(session)
            except Exception as exc:
                session.rollback()
                record_audit(
                    session,
                    "weekly_report_schedule_failed",
                    {"error_type": type(exc).__name__},
                    source="scheduler",
                    action="weekly_report.generate",
                    result="failed",
                    summary="定时生成周报失败",
                )
                session.commit()
    except Exception:
        return


def _scheduled_security_updates() -> None:
    from center.backend.app.inspection import updates
    from center.backend.app.license.guard_client import GuardClient

    if not os.getenv("SMARTOPS_SECURITY_UPDATE_URL"):
        return
    with SessionLocal() as session:
        if not GuardClient().check_persisted_feature(session, "collection"):
            return
        try:
            updates.sync(session, "scheduled")
        except Exception as exc:
            session.rollback()
            record_audit(session, "inspection_update_failed", {"error_type": type(exc).__name__},
                         result="failed", source="scheduler")
            session.commit()


def main() -> None:
    interval_seconds = max(60, int(os.getenv("SMARTOPS_HEARTBEAT_INTERVAL_SECONDS", "900")))
    scheduler = BlockingScheduler(timezone="UTC")
    scheduler.add_job(
        _scheduled_heartbeat,
        "interval",
        seconds=interval_seconds,
        id="smartops-cloud-heartbeat",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc),
    )
    scheduler.add_job(
        _scheduled_collection,
        "interval",
        seconds=30,
        id="smartops-collection-dispatch",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc),
    )
    scheduler.add_job(
        _scheduled_asset_discovery,
        "interval",
        seconds=30,
        id="smartops-asset-discovery-dispatch",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc),
    )
    scheduler.add_job(
        _scheduled_agent_runtime,
        "interval",
        seconds=30,
        id="smartops-agent-runtime-dispatch",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc),
    )
    scheduler.add_job(
        _scheduled_notification_outbox,
        "interval",
        seconds=30,
        id="smartops-notification-outbox",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc),
    )
    scheduler.add_job(
        _scheduled_email_outbox,
        "interval",
        seconds=60,
        id="smartops-email-outbox",
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc),
    )
    scheduler.add_job(
        _scheduled_weekly_report,
        "cron",
        day_of_week="mon",
        hour=9,
        minute=0,
        timezone="Asia/Shanghai",
        id="smartops-weekly-report",
        max_instances=1,
        coalesce=True,
    )
    if os.getenv("SMARTOPS_SECURITY_UPDATE_URL"):
        scheduler.add_job(
            _scheduled_security_updates, "interval", hours=24, id="wardfinch-security-updates",
            max_instances=1, coalesce=True, next_run_time=datetime.now(timezone.utc),
        )
    scheduler.start()


def collection_reenqueue_after_seconds() -> int:
    try:
        configured = int(os.getenv("SMARTOPS_COLLECTION_REENQUEUE_AFTER_SECONDS", "120"))
    except ValueError:
        return 120
    return max(60, configured)


def collection_running_lease_seconds() -> int:
    try:
        configured = int(os.getenv("SMARTOPS_COLLECTION_RUNNING_LEASE_SECONDS", "300"))
    except ValueError:
        return 300
    return max(60, configured)


if __name__ == "__main__":
    main()

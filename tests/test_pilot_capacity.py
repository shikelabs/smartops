"""Only local persisted inspection data is used to evaluate the 100-host pilot."""
from datetime import datetime, timedelta, timezone
import json
import sys

import pytest
from sqlalchemy import delete, insert, select

from center.backend.app.models import ActionRun, Asset, CollectionJob, CollectionRun, LogEvent, SystemAuditLog
from center.backend.app.services.audit import record_audit


END = datetime(2026, 12, 29, 18, tzinfo=timezone.utc)
START = END - timedelta(hours=2)
JOB = "private-job"
HOSTS = [f"private-host-{i}" for i in range(100)]


@pytest.fixture
def pilot(wardfinch_sessions, request):
    template = getattr(request, "param", "linux_basic_collect")
    if template == "nginx_basic_collect":
        kind = "nginx"
        sources = ("nginx_error_log", "nginx_access_5xx", "nginx_service_status", "nginx_config_status")
    else:
        kind = "host_linux"
        sources = ("auth_log", "system_log", "host_status")
    with wardfinch_sessions() as session:
        session.add_all(Asset(asset_id=name, hostname=name, ip=f"192.0.2.{i}", asset_type=kind)
                        for i, name in enumerate(HOSTS, 1))
        session.add(CollectionJob(
            job_id=JOB, name=JOB, template_id=template, enabled=True,
            asset_ids=HOSTS, schedule="*/5 * * * *", next_run_at=END,
        ))
        evidence = []
        for i in range(24):
            boundary = START + timedelta(minutes=i * 5)
            run = CollectionRun(
                run_id=f"private-run-{i}", job_id=JOB, trigger_source="schedule",
                created_at=boundary + timedelta(seconds=5), started_at=boundary + timedelta(seconds=6),
                ended_at=boundary + timedelta(seconds=9 + i), status="success",
                total_assets=100, success_assets=100,
                asset_results=[{"asset_id": name, "status": "success", "failed_command_count": 0,
                                "command_count": len(sources), "event_count": len(sources)}
                               for name in HOSTS],
            )
            session.add(run)
            evidence.extend(
                {"event_id": f"{i}-{host}-{source}", "collection_run_id": run.run_id, "asset_id": host,
                 "source_type": source, "timestamp": run.started_at, "message": "private-entry",
                 "severity": "info", "fingerprint": "private-fingerprint"}
                for host in HOSTS for source in sources
            )
            record_audit(session, "collection_capacity", {
                "run_id": run.run_id, "asset_count": 100, "queued_count": 0,
                "queue_wait_ms": 1000, "duration_ms": (3 + i) * 1000, "ssh_connection_count": 100,
            }, source="worker", result="success", object_type="collection_run", object_id=run.run_id)
        session.flush()
        session.execute(insert(LogEvent), evidence)
        session.commit()
        yield session


def test_completed_windows_are_utc_aligned_exclude_manual_and_partial_runs_and_expose_only_counts(pilot):
    from center.backend.app.services.collection_capacity import pilot_report

    for run_id, source, created in [("manual", "manual", START), ("current", "schedule", END)]:
        pilot.add(CollectionRun(run_id=run_id, job_id=JOB, status="failed", trigger_source=source,
                                created_at=created, error_summary="private-diagnostics"))
    pilot.commit()
    report = pilot_report(pilot, JOB, END + timedelta(minutes=4, seconds=59))
    assert report["passed"] and report["completed"] == 24
    assert report["from_utc"] == START.isoformat() and report["until_utc"] == END.isoformat()
    assert report["p95_ms"] == 31_000 and report["max_ms"] == 32_000
    assert report["p95_queue_ms"] == 1000 and report["peak_queued"] == 0
    assert report["ssh_connections"] == 2400 and report["actions"] == 0
    assert "private-" not in json.dumps(report)
    assert not (pilot.new or pilot.dirty or pilot.deleted)


def test_an_excess_of_audits_cannot_hide_later_windows_or_produce_bogus_metrics(pilot):
    from center.backend.app.services.collection_capacity import pilot_report

    for _ in range(2):
        record_audit(pilot, "collection_capacity", {}, object_type="collection_run",
                     object_id="private-run-0", source="worker", result="success")
    pilot.commit()
    assert pilot_report(pilot, JOB, END) == {
        "passed": False, "scope_valid": True, "excess_runs_or_receipts": True,
    }


@pytest.mark.parametrize("pilot", ["nginx_basic_collect"], indirect=True)
def test_nginx_pilot_allows_a_transient_queue_that_drains(pilot):
    from center.backend.app.services.collection_capacity import pilot_report

    first = pilot.scalar(select(SystemAuditLog).where(SystemAuditLog.object_id == "private-run-0"))
    first.payload = {**first.payload, "queued_count": 2}
    pilot.commit()
    result = pilot_report(pilot, JOB, END)
    assert result["passed"] and result["peak_queued"] == 2 and result["last_queued"] == 0


@pytest.mark.parametrize("problem", [
    "missing", "duplicate", "late", "clock", "partial", "reassigned", "failed", "audit", "connections",
    "backlog", "action", "cadence", "deleted", "duplicate_receipt", "wrong_job", "missing_log", "wait", "duration",
])
def test_incomplete_or_ambiguous_window_never_passes(pilot, problem):
    from center.backend.app.services.collection_capacity import pilot_report

    run = pilot.get(CollectionRun, "private-run-23")
    audit = pilot.scalar(select(SystemAuditLog).where(SystemAuditLog.object_id == run.run_id))
    if problem == "missing":
        run.trigger_source = "manual"
    elif problem == "duplicate":
        pilot.add(CollectionRun(run_id="dupe", job_id=JOB, status="success", trigger_source="schedule",
                                created_at=run.created_at))
    elif problem == "late":
        run.ended_at = END
    elif problem == "clock":
        run.started_at = run.created_at - timedelta(seconds=1)
    elif problem == "partial":
        run.asset_results = run.asset_results[:-1]
    elif problem == "reassigned":
        run.asset_results = run.asset_results[1:] + [run.asset_results[1]]
    elif problem == "failed":
        run.status = "failed"
    elif problem == "audit":
        audit.payload = {**audit.payload, "queue_wait_ms": "private-material"}
    elif problem == "wait":
        audit.payload = {**audit.payload, "queue_wait_ms": 0}
    elif problem == "duration":
        audit.payload = {**audit.payload, "duration_ms": 300_000}
    elif problem == "missing_log":
        pilot.get(LogEvent, f"23-{HOSTS[0]}-auth_log").message = "SMARTOPS_NO_LOG_SOURCE:private-source"
    elif problem == "connections":
        audit.payload = {**audit.payload, "ssh_connection_count": 101}
    elif problem == "backlog":
        audit.payload = {**audit.payload, "queued_count": 4}
    elif problem == "action":
        pilot.add(ActionRun(action_run_id="private-action", approval_request_id="private-review",
                            status="uncertain", created_at=START))
    elif problem == "cadence":
        pilot.get(CollectionJob, JOB).schedule = "*/10 * * * *"
    elif problem == "deleted":
        pilot.execute(delete(LogEvent).where(LogEvent.asset_id == HOSTS[-1]))
        pilot.delete(pilot.get(Asset, HOSTS[-1]))
    elif problem == "duplicate_receipt":
        record_audit(pilot, "collection_capacity", audit.payload, object_type="collection_run",
                     object_id=run.run_id, source="worker", result="success")
    pilot.commit()
    report = pilot_report(pilot, "absent" if problem == "wrong_job" else JOB, END)
    assert report["passed"] is False and "private-" not in json.dumps(report)
    if problem in {"missing", "duplicate", "late"}:
        assert report[problem] == 1 and report["completed"] == 23
    if problem == "action":
        assert report["actions"] == 1


@pytest.mark.parametrize("problem", [
    "missing_row", "different_asset", "wrong_source", "count_mismatch", "missing_failure_count", "no_commands",
])
def test_worker_success_cannot_replace_per_asset_evidence(pilot, problem):
    from center.backend.app.services.collection_capacity import pilot_report

    event = pilot.get(LogEvent, f"23-{HOSTS[0]}-auth_log")
    if problem == "missing_row":
        pilot.delete(event)
    elif problem == "different_asset":
        event.asset_id = HOSTS[1]
    elif problem == "wrong_source":
        event.source_type = "unrelated"
    else:
        run = pilot.get(CollectionRun, "private-run-23")
        item = dict(run.asset_results[0])
        if problem == "count_mismatch":
            item["event_count"] += 1
        elif problem == "no_commands":
            item["command_count"] = 0
        else:
            del item["failed_command_count"]
        run.asset_results = [item, *run.asset_results[1:]]
    pilot.commit()
    result = pilot_report(pilot, JOB, END)
    assert not result["passed"] and result["incomplete"] == 1 and result["completed"] == 23
    assert "private-" not in json.dumps(result)


@pytest.mark.parametrize("locale", ["zh-CN", "en-US"])
def test_readiness_cli_does_not_disclose_job_or_target_when_capacity_is_missing(
    pilot, monkeypatch, capsys, locale,
):
    from contextlib import nullcontext
    from scripts import check_release_readiness as script
    from center.backend.app.db import session as database

    monkeypatch.setattr(database, "SessionLocal", lambda: nullcontext(pilot))
    monkeypatch.setattr(script, "checks", lambda *_, **kw: {"authentication": True})
    monkeypatch.setattr(sys, "argv", ["check", "center", "--capacity-job", "private-name", "--lang", locale])
    assert script.main() == 1
    output = capsys.readouterr().out
    assert ("100-host capacity" if locale == "en-US" else "100 台巡检容量") in output
    assert "private-" not in output and '"passed": false' in output

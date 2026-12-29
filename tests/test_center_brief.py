from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from center.backend.app.db.session import get_session
from center.backend.app.main import app
from center.backend.app.models import (
    ActionRun,
    ApprovalRequest,
    Asset,
    CollectionJob,
    CollectionRun,
    Incident,
)


@pytest.fixture
def center(wardfinch_sessions, monkeypatch):
    def override():
        with wardfinch_sessions() as session:
            yield session

    monkeypatch.setitem(app.dependency_overrides, get_session, override)
    with wardfinch_sessions() as session:
        yield TestClient(app), session


def test_brief_requires_login(center, monkeypatch):
    client, _ = center
    monkeypatch.delenv("SMARTOPS_AUTH_DISABLED")
    assert client.get("/api/dashboard/brief").status_code == 401


def test_overview_requires_a_completed_run_before_reporting_a_rate(center):
    client, session = center

    def summary():
        return client.get("/api/dashboard").json()["collection_summary"]

    assert summary()["health_percent"] is None
    for state in ("queued", "running"):
        session.add(CollectionRun(run_id=state, job_id=state, status=state))
    session.commit()
    assert summary() == {"total_runs": 2, "failed_runs": 0, "success_runs": 0, "health_percent": None}
    session.add(CollectionRun(run_id="success", job_id="finished", status="success"))
    session.commit()
    assert summary()["health_percent"] == 100
    session.add(CollectionRun(run_id="partial", job_id="partial", status="partial_failure"))
    session.commit()
    assert summary() == {"total_runs": 4, "failed_runs": 1, "success_runs": 1, "health_percent": 50}


def test_brief_counts_only_latest_automatic_runs_and_distinct_assets(center):
    client, session = center
    url = "/api/dashboard/brief"
    assert client.get(url).json()["coverage"]["scheduled"] == 0
    now = datetime.now(timezone.utc)
    for key in ("a", "b", "c"):
        session.add(Asset(asset_id=key, hostname=key, ip="127.0.0.1", asset_type="host_linux"))
    for key, assets in (("first", ["a"]), ("second", ["a", "b"]), ("manual", ["c"]), ("disabled", ["c"])):
        session.add(
            CollectionJob(
                job_id=key,
                name=key,
                asset_ids=assets,
                template_id="linux_basic_collect",
                enabled=key != "disabled",
                schedule="manual" if key == "manual" else f"{(now.minute + 20) % 60} * * * *",
                next_run_at=now + timedelta(minutes=20),
            )
        )
    session.commit()
    assert client.get(url).json()["coverage"]["waiting"] == 2
    for i, (job, source, status) in enumerate(
        [
            ("first", "schedule", "failed"),
            ("first", "schedule", "success"),
            ("second", "schedule", "partial_failure"),
            ("second", "manual", "success"),
        ]
    ):
        at = now - timedelta(minutes=10 - i)
        session.add(
            CollectionRun(
                run_id=str(i),
                job_id=job,
                trigger_source=source,
                status=status,
                created_at=at,
                ended_at=at,
                total_assets=1 if job == "first" else 2,
                success_assets=1,
                asset_results=[{"asset_id": "a", "status": status}],
                error_summary="private-debug",
            )
        )
    session.commit()
    response = client.get(url)
    assert "private-debug" not in response.text
    coverage = response.json()["coverage"]
    assert (coverage["assets"], coverage["scheduled"], coverage["jobs"]) == (3, 2, 2)
    assert (coverage["completed"], coverage["incomplete"], coverage["waiting"]) == (1, 1, 0)
    assert response.json()["activity"][0]["status"] == "partial_failure"
    session.get(CollectionJob, "first").next_run_at = now - timedelta(hours=2)
    session.commit()
    coverage = client.get(url).json()["coverage"]
    assert coverage["overdue"] == 1 and coverage["completed"] == 0


def test_brief_distinguishes_approval_and_uncertainty_without_exposing_internals(center):
    client, session = center
    for key, severity, status in [
        ("old", "critical", "resolved"),
        ("current", "high", "open"),
        ("other", "low", "open"),
    ]:
        session.add(
            Incident(
                incident_id=key,
                severity=severity,
                title=key,
                status=status,
                asset_ids=["asset"],
                evidence={"details": "private-debug"},
            )
        )
    session.add(
        ApprovalRequest(
            approval_request_id="review",
            incident_id="current",
            playbook_id="nginx_reload",
            status="pending",
            risk_level="R1",
            channel_id="console",
            approval_group="ops",
            params={"internal": "private-debug"},
        )
    )
    session.add(
        ActionRun(
            action_run_id="action", approval_request_id="prior", status="uncertain", stdout="private-debug"
        )
    )
    session.commit()
    result = client.get("/api/dashboard/brief")
    assert "private-debug" not in result.text
    brief = result.json()
    assert brief["open_incidents"] == 2
    assert brief["priority"]["title"] == "current"
    assert brief["priority"]["incident_id"] == "current"
    assert brief["priority"]["evidence_revision"] == 1
    assert brief["pending_approvals"] == brief["uncertain_actions"] == 1
    assert brief["urgent_incidents"] == 1
    approval = session.get(ApprovalRequest, "review")
    approval.action_snapshot = {"evidence_revision": 1}
    session.get(Incident, "current").evidence_revision = 2
    session.commit()
    assert client.get("/api/dashboard/brief").json()["pending_approvals"] == 0
    approval.action_snapshot = {"evidence_revision": 2}
    session.commit()
    assert client.get("/api/dashboard/brief").json()["pending_approvals"] == 1
    for age in (timedelta(minutes=31), timedelta(minutes=-5)):
        approval.created_at = datetime.utcnow() - age
        session.commit()
        assert client.get("/api/dashboard/brief").json()["pending_approvals"] == 0
        assert client.get("/api/dashboard").json()["approval_summary"]["pending"] == 0
    approval.created_at = datetime.utcnow()
    session.get(Incident, "current").status = "resolved"
    session.commit()
    assert client.get("/api/dashboard/brief").json()["pending_approvals"] == 0
    assert client.get("/api/dashboard").json()["incident_summary"]["urgent"] == 0
    session.get(Incident, "other").severity = "critical"
    session.commit()
    assert client.get("/api/dashboard").json()["incident_summary"]["urgent"] == 1


@pytest.mark.parametrize("problem", [
    "never_finished", "clock_skew", "missed_cycle", "late_finish", "bad_schedule", "scope_changed", "no_results",
    "failed_asset",
])
def test_brief_never_counts_stale_or_ambiguous_success_as_completed(center, problem):
    client, session = center
    now = datetime.now(timezone.utc)
    job = CollectionJob(job_id="job", name="Linux", asset_ids=["one"], template_id="linux_basic_collect",
                        schedule="*/5 * * * *", next_run_at=now + timedelta(minutes=4))
    run = CollectionRun(run_id="r", job_id="job", trigger_source="schedule", status="success",
                        created_at=now, total_assets=1, success_assets=1, ended_at=now,
                        asset_results=[{"asset_id": "one", "status": "success"}])
    if problem == "never_finished":
        run.ended_at = None
    elif problem == "clock_skew":
        run.ended_at = now + timedelta(minutes=2)
    elif problem in {"missed_cycle", "late_finish"}:
        # A skipped firing can advance next_run_at without new evidence.
        run.created_at = now - timedelta(minutes=12)
        if problem == "missed_cycle":
            run.ended_at = now - timedelta(minutes=10)
    elif problem == "bad_schedule":
        job.schedule = "invalid"
    elif problem == "scope_changed":
        run.asset_results = [{"asset_id": "different", "status": "success"}]
    elif problem == "no_results":
        run.asset_results = []
    elif problem == "failed_asset":
        run.asset_results = [{"asset_id": "one", "status": "failed"}]
    session.add_all([job, run, Asset(asset_id="one", hostname="host", ip="192.0.2.1", asset_type="host_linux")])
    session.commit()
    coverage = client.get("/api/dashboard/brief").json()["coverage"]
    assert coverage["completed"] == 0 and coverage["incomplete"] == 1


def test_brief_limits_evidence_to_counts_and_current_final_summary(center):
    from center.backend.app.models import AIAnalysisRecord

    client, session = center
    session.add(
        Incident(
            incident_id="auth",
            title="SSH 密码登录失败",
            status="open",
            severity="medium",
            evidence_revision=2,
            evidence={"event_ids": ["a", "b"], "details": "private-debug"},
        )
    )
    session.flush()
    for key, revision, final, text in [
        ("first", 1, True, "private-debug"),
        ("pending", 2, False, "private-debug"),
    ]:
        session.add(
            AIAnalysisRecord(
                analysis_id=key,
                incident_id="auth",
                evidence_revision=revision,
                data_policy="strict",
                is_final=final,
                response_payload={"summary": text},
            )
        )
    session.commit()
    response = client.get("/api/dashboard/brief")
    assert response.headers["cache-control"] == "no-store"
    assert "private-debug" not in response.text
    assert response.json()["priority"]["analysis"] is None
    assert response.json()["priority"]["evidence_count"] == 2
    session.add(
        AIAnalysisRecord(
            analysis_id="final",
            incident_id="auth",
            evidence_revision=2,
            data_policy="strict",
            is_final=True,
            response_payload={"summary": "核对登录来源", "details": "private-debug"},
        )
    )
    session.commit()
    result = client.get("/api/dashboard/brief")
    assert result.json()["priority"]["analysis"] == "核对登录来源"
    assert "private-debug" not in result.text


def test_brief_tracks_real_scheduler_dispatch_without_starting_another_run(center, tmp_path):
    from center.backend.app.scheduler.collection import dispatch_due_collection_jobs

    client, session = center
    now = datetime.now(timezone.utc)
    session.add(Asset(asset_id="a", hostname="a", ip="127.0.0.1", asset_type="host_linux"))
    session.add(
        CollectionJob(
            job_id="hourly",
            name="hourly",
            asset_ids=["a"],
            template_id="linux_basic_collect",
            schedule="0 * * * *",
            next_run_at=now,
        )
    )
    session.commit()
    queued = []
    dispatch_due_collection_jobs(session, now, queued.append)
    assert len(queued) == 1
    for _ in range(2):
        brief = client.get("/api/dashboard/brief").json()
        assert brief["coverage"]["running"] == 1
        assert brief["activity"][0]["status"] == "queued"
    assert session.query(CollectionRun).count() == 1

    from center.backend.app.collector.runner import CommandOutput, FileRawLogStore
    from center.backend.app.worker.collection import run_collection_job_worker

    def collect(asset_id, command, timeout):
        if "auth.log" in command:
            return CommandOutput("SMARTOPS_NO_LOG_SOURCE: no readable authentication log", "", 0)
        return CommandOutput("", "", 0)

    run_collection_job_worker(session, queued[0], FileRawLogStore(root=tmp_path), collect)
    brief = client.get("/api/dashboard/brief").json()
    assert brief["coverage"]["incomplete"] == 1
    assert brief["coverage"]["completed"] == 0
    assert brief["activity"][0]["status"] == "missing_logs"


def test_manual_inspection_feedback_is_independent_of_scheduled_coverage_and_log_gaps(center, tmp_path):
    from center.backend.app.collector.runner import CommandOutput, FileRawLogStore
    from center.backend.app.services.collection_jobs import CollectionRunRepository
    from center.backend.app.worker.collection import run_collection_job_worker

    client, session = center
    job = CollectionJob(job_id="first", name="private-job", asset_ids=["asset"], template_id="linux_basic_collect",
                        schedule="0 * * * *", next_run_at=datetime.now(timezone.utc) + timedelta(hours=1))
    session.add_all([job, Asset(asset_id="asset", hostname="local", ip="192.0.2.7", asset_type="host_linux")])
    session.commit()

    def latest():
        response = client.get("/api/dashboard/brief")
        assert response.status_code == 200
        for private in ("private-job", "192.0.2", "private-log", "SMARTOPS_NO_LOG_SOURCE"):
            assert private not in response.text
        data = response.json()
        assert data["coverage"]["waiting"] == 1 and data["coverage"]["completed"] == 0
        assert data["activity"] == []
        return data["last_manual"]

    assert latest() is None
    runs = CollectionRunRepository(session)
    for missing in (False, True):
        run = runs.create_queued(job_id=job.job_id, trigger_source="manual")
        assert latest()["status"] == "queued"

        def collect(asset_id, command, timeout):
            if missing and "auth.log" in command:
                return CommandOutput("SMARTOPS_NO_LOG_SOURCE: private-log", "", 0)
            return CommandOutput("private-log", "", 0)

        run_collection_job_worker(session, run.run_id, FileRawLogStore(root=tmp_path), collect)
        report = latest()
        assert report.keys() == {"status", "at", "successful", "total"}
        assert report["status"] == ("missing_logs" if missing else "success")
        assert report["successful"] == report["total"] == 1
        assert datetime.fromisoformat(report["at"]).tzinfo is not None

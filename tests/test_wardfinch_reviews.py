"""Risk review uses the same incident projections and login paths as Center."""

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from center.backend.app.collector.runner import CollectionResult, FileRawLogStore
from center.backend.app.db.session import get_session
from center.backend.app.main import app
from center.backend.app.models import (
    ActionRun, ApprovalRequest, Asset, CollectionJob, Incident, LicenseStatus, SystemAuditLog,
)
from center.backend.app.services.collection_results import persist_collection_result


def _check(factory, path, run, text="inactive\nSMARTOPS_EXIT_CODE=3", *, result="success", asset="edge"):
    events = FileRawLogStore(path).write_command_output(run, asset, "nginx", "nginx_service_status", text, "")
    with factory() as session:
        found = persist_collection_result(session, "web", CollectionResult(run, asset, result, events, 1, 0))
        return found[0].incident_id if found else None


@pytest.fixture
def reviews(wardfinch_sessions, install_execution_license, tmp_path, monkeypatch):
    with wardfinch_sessions() as session:
        install_execution_license(session)
        session.add_all([
            Asset(asset_id="edge", hostname="edge", ip="192.0.2.2", asset_type="nginx"),
            Asset(asset_id="other", hostname="other", ip="192.0.2.3", asset_type="nginx"),
            CollectionJob(job_id="web", name="web", template_id="nginx_basic_collect", asset_ids=["edge", "other"]),
        ])
        session.commit()
    incident_id = _check(wardfinch_sessions, tmp_path, "run1")

    def scoped():
        with wardfinch_sessions() as session:
            yield session

    monkeypatch.setitem(app.dependency_overrides, get_session, scoped)
    monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "0")
    monkeypatch.setenv("SMARTOPS_CENTER_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("SMARTOPS_CENTER_OPERATOR_USERNAME", "operator")

    monkeypatch.setenv("SMARTOPS_CENTER_ADMIN_PASSWORD", "test-fixture-admin")
    monkeypatch.setenv("SMARTOPS_CENTER_OPERATOR_PASSWORD", "test-fixture-operator")
    admin, operator = TestClient(app), TestClient(app)
    for client, name in ((admin, "admin"), (operator, "operator")):
        assert client.post("/api/auth/login", json={"username": name, "password": f"test-fixture-{name}"}).is_success
    return admin, operator, f"/api/incidents/{incident_id}/risk-reviews", wardfinch_sessions


def _read(client, url):
    result = client.get(url)
    assert result.status_code == 200, result.text
    assert result.headers["cache-control"] == "no-store"
    assert "192.0.2." not in result.text and "SMARTOPS_EXIT_CODE" not in result.text
    return result.json()


def _decide(client, url, prior, state, reason, **extra):
    return client.post(url, json={
        "evidence_revision": prior["evidence_revision"], "expected_version": prior["version"],
        "state": state, "reason": reason, **extra,
    })


def _progress(admin, url):
    prior = _read(admin, url)
    for version, (state, reason) in enumerate([
        ("confirmed", "evidence_checked"), ("pending_remediation", "work_planned"),
        ("remediating", "work_started"), ("verifying", "work_completed"),
    ], 1):
        assert state in prior["next_states"]
        response = _decide(admin, url, prior, state, reason)
        assert response.status_code == 201, response.text
        prior = _read(admin, url)
        assert prior["state"] == state and prior["version"] == version
    return prior


def test_review_is_local_only_and_requires_a_new_positive_check(reviews, tmp_path):
    admin, operator, url, factory = reviews
    assert TestClient(app).get(url).status_code == 401
    row = _read(operator, url)
    assert row["state"] == "investigating" and row["version"] == 0
    assert _decide(operator, url, row, "confirmed", "evidence_checked").status_code == 403
    assert _decide(admin, url, row, "resolved", "verified", verification_run_id="run1").status_code == 409
    assert _decide(admin, url, row, "confirmed", "evidence_checked", actor_id=42).status_code == 422
    bad = _decide(admin, url, row, "confirmed", "unsafe-sensitive-marker")
    assert bad.status_code == 422 and "unsafe-sensitive-marker" not in bad.text
    prior = _progress(admin, url)
    assert prior["verification_run_id"] is None
    assert _decide(admin, url, row, "confirmed", "evidence_checked").status_code == 409
    assert _decide(admin, url, prior, "resolved", "verified", verification_run_id="run1").status_code == 409
    _check(factory, tmp_path, "run2", "active\nSMARTOPS_EXIT_CODE=0")
    latest = _read(admin, url)
    assert latest["verification_run_id"] == "run2" and "resolved" in latest["next_states"]
    _check(factory, tmp_path, "run3", "active\nSMARTOPS_EXIT_CODE=0")
    assert _decide(admin, url, latest, "resolved", "verified", verification_run_id="run2").status_code == 409
    reply = _decide(admin, url, latest, "resolved", "verified", verification_run_id="run3")
    assert reply.status_code == 201
    history = _read(operator, url)
    assert history["state"] == "resolved" and history["next_states"] == []
    assert history["history"][0]["verification_run_id"] == "run3"
    assert history["history"][0]["actor_id"] and history["history"][0]["asset_id"] == "edge"
    assert history["history"][0]["rule_id"] == "nginx_service_inactive"
    assert [item["version"] for item in history["history"]] == [5, 4, 3, 2, 1]
    [item] = admin.get("/api/incidents").json()["items"]
    assert item["status"] == "resolved" and item["risk_review"]["state"] == "resolved"
    with factory() as session:
        assert session.scalar(select(ApprovalRequest)) is None
        assert session.scalar(select(ActionRun)) is None
        assert session.scalar(select(func.count()).select_from(SystemAuditLog).where(
            SystemAuditLog.event_type == "incident_risk_reviewed"
        )) == 5
        assert session.scalar(select(Incident)).resolved_at is not None
    # A repeat of the same service failure after a verified recovery is a new occurrence.
    _check(factory, tmp_path, "run4")
    reopened = _read(admin, url)
    assert reopened["state"] == "investigating" and reopened["cause"] == "new_evidence"
    assert reopened["evidence_revision"] == 2 and reopened["version"] == 5
    assert admin.get("/api/incidents").json()["items"][0]["status"] == "open"


@pytest.mark.parametrize(("source", "status", "target"), [
    ("", "success", "edge"), ("active", "success", "edge"), ("SMARTOPS_EXIT_CODE=0", "success", "edge"),
    ("active\nSMARTOPS_EXIT_CODE=0", "partial_failure", "edge"),
    ("active\nSMARTOPS_EXIT_CODE=0", "success", "other"),
    ("active\nSMARTOPS_EXIT_CODE=0\nunknown", "success", "edge"),
])
def test_missing_failed_or_unrelated_data_never_closes_a_risk(reviews, tmp_path, source, status, target):
    admin, _, url, factory = reviews
    _progress(admin, url)
    _check(factory, tmp_path, "run2", "active\nSMARTOPS_EXIT_CODE=0")
    _check(factory, tmp_path, "run3", source, result=status, asset=target)
    current = _read(admin, url)
    assert current["verification_run_id"] is None
    assert "resolved" not in current["next_states"]
    assert _decide(admin, url, current, "resolved", "verified", verification_run_id="run2").status_code == 409


@pytest.mark.parametrize(("state", "reason"), [
    ("accepted", "impact_accepted"), ("false_positive", "expected_activity"), ("waived", "temporary_control")
])
def test_timed_decisions_keep_alerts_visible_and_expire_without_mutating_history(reviews, monkeypatch, state, reason):
    admin, _, url, factory = reviews
    first = _read(admin, url)
    from center.backend.app.services import risk_reviews

    assert _decide(admin, url, first, state, reason).status_code == 422
    assert _decide(admin, url, first, state, reason, duration_days=300).status_code == 422
    assert _decide(admin, url, first, state, reason, duration_days=7).status_code == 201
    active = _read(admin, url)
    assert active["state"] == state and active["expires_at"]
    assert admin.get("/api/incidents").json()["items"][0]["status"] == "open"
    after = datetime.now(timezone.utc) + timedelta(days=8)
    monkeypatch.setattr(risk_reviews, "review_time", lambda: after)
    expired = _read(admin, url)
    assert expired["cause"] == "expired" and expired["state"] == "investigating"
    assert expired["history"][0]["state"] == state and expired["version"] == 1
    assert admin.get("/api/incidents").json()["items"][0]["risk_review"]["cause"] == "expired"
    assert _decide(admin, url, expired, "confirmed", "evidence_checked").status_code == 201


def test_review_is_bound_to_current_revision_scope_and_license(reviews, tmp_path):
    admin, _, url, factory = reviews
    first = _read(admin, url)
    assert _decide(admin, url, first, "confirmed", "evidence_checked").status_code == 201
    prior = _read(admin, url)
    _check(factory, tmp_path, "run2", "failed\nSMARTOPS_EXIT_CODE=1")
    assert _decide(admin, url, prior, "pending_remediation", "work_planned").status_code == 409
    current = _read(admin, url)
    assert current["cause"] == "new_evidence" and current["state"] == "investigating"
    with factory() as session:
        session.get(CollectionJob, "web").enabled = False
        session.commit()
    assert not _read(admin, url)["next_states"]
    assert _decide(admin, url, current, "confirmed", "evidence_checked").status_code == 409
    with factory() as session:
        session.get(CollectionJob, "web").enabled = True
        session.scalar(select(LicenseStatus)).status = "disabled"
        session.commit()
    assert not _read(admin, url)["next_states"]
    assert _decide(admin, url, current, "confirmed", "evidence_checked").status_code == 403


def test_one_reviewer_wins_optimistic_concurrency_without_partial_audit(tmp_path, install_execution_license):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from center.backend.app.db.session import create_engine_for_url, create_session_factory, initialize_database
    from center.backend.app.schemas import RiskReviewDecision
    from center.backend.app.services.risk_reviews import ReviewConflict, record_decision

    engine = create_engine_for_url(f"sqlite+pysqlite:///{tmp_path / 'decisions.db'}")
    try:
        initialize_database(engine)
        factory = create_session_factory(engine)
        with factory() as session:
            install_execution_license(session)
            session.add_all([
                Asset(asset_id="edge", ip="192.0.2.2", hostname="edge", asset_type="nginx"),
                CollectionJob(job_id="web", name="edge", asset_ids=["edge"], template_id="nginx_basic_collect"),
            ])
            session.commit()
        incident = _check(factory, tmp_path, "run1")
        barrier = Barrier(2, timeout=10)
        payload = RiskReviewDecision(
            state="confirmed", reason="evidence_checked", evidence_revision=1, expected_version=0,
        )

        def decide(actor_id):
            with factory() as session:
                barrier.wait()
                try:
                    return record_decision(session, incident, actor_id, payload)["version"]
                except ReviewConflict:
                    return 0
        with ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(decide, [1, 2])) == [0, 1]
        with factory() as session:
            assert session.scalar(select(func.count()).select_from(SystemAuditLog).where(
                SystemAuditLog.event_type == "incident_risk_reviewed"
            )) == 1
    finally:
        engine.dispose()


def test_review_rejects_endpoint_replacement_after_confirmation(reviews):
    admin, _, url, factory = reviews
    assert _decide(admin, url, _read(admin, url), "confirmed", "evidence_checked").status_code == 201
    prior = _read(admin, url)
    with factory() as session:
        session.get(Asset, "edge").ip = "192.0.2.12"
        session.commit()
    assert not _read(admin, url)["next_states"]
    assert _decide(admin, url, prior, "pending_remediation", "work_planned").status_code == 409


def test_login_records_do_not_prove_recovery_even_after_a_successful_inspection(reviews, tmp_path):
    admin, _, _, factory = reviews
    with factory() as session:
        session.add_all([
            Asset(asset_id="host", hostname="server", ip="192.0.2.24", asset_type="host_linux"),
            CollectionJob(job_id="auth", name="auth", template_id="linux_basic_collect", asset_ids=["host"]),
        ])
        session.commit()

    def inspect(run, message):
        events = FileRawLogStore(tmp_path).write_command_output(run, "host", "host_linux", "auth_log", message, "")
        with factory() as session:
            return persist_collection_result(session, "auth", CollectionResult(run, "host", "success", events, 1, 0))

    [incident] = inspect("auth_failed", "sshd: Failed password for test-user from 192.0.2.4")
    url = f"/api/incidents/{incident.incident_id}/risk-reviews"
    prior = _progress(admin, url)
    inspect("auth_ok", "sshd: Accepted publickey for test-user from 192.0.2.4")
    assert "resolved" not in _read(admin, url)["next_states"]
    assert _decide(admin, url, prior, "resolved", "verified", verification_run_id="auth_ok").status_code == 409


def test_review_prevents_new_prebuilt_approvals_after_verified_resolution(reviews, tmp_path):
    from center.backend.app.agents.approval import ApprovalAgentRequest, build_approval_snapshot
    from center.backend.app.schemas import ApprovalRequestCreate
    from center.backend.app.services.incidents import ApprovalEligibilityError, ApprovalRepository

    admin, _, url, factory = reviews
    prior = _progress(admin, url)
    _check(factory, tmp_path, "recovered", "active\nSMARTOPS_EXIT_CODE=0")
    assert _decide(admin, url, prior, "resolved", "verified", verification_run_id="recovered").status_code == 201
    with factory() as session:
        incident = session.scalar(select(Incident))
        args = dict(playbook_id="nginx_config_test", risk_level="R1", channel_id="internal",
                    approval_group="ops", params={"asset_id": "edge"})
        snapshot = build_approval_snapshot(ApprovalAgentRequest(
            incident_id=incident.incident_id, evidence_revision=incident.evidence_revision, **args
        ))
        with pytest.raises(ApprovalEligibilityError):
            ApprovalRepository(session).create(
                "apr_stale", incident.incident_id, ApprovalRequestCreate(**args, action_snapshot=snapshot.model_dump())
            )


@pytest.mark.parametrize("delay", ["none", "recurrence", "source_disabled", "uncertain", "invalid_evidence"])
def test_verified_recovery_uses_one_durable_reminder_only_while_current(reviews, tmp_path, monkeypatch, delay):
    from center.backend.app.models import NotificationOutboxDelivery, NotificationOutboxEvent, LogEvent
    from center.backend.app.worker.notifications import send_incident_notification

    admin, _, url, factory = reviews
    queued, sent = [], []
    monkeypatch.setattr("center.backend.app.services.notification_outbox._enqueue_notification_delivery", queued.append)
    channel = admin.post("/api/im/channels", json={
        "channel_type": "wecom", "locale": "en-US", "webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=demo",
    }).json()
    prior = _progress(admin, url)
    assert not queued
    assert _decide(admin, url, prior, "resolved", "verified", verification_run_id="run1").status_code == 409
    _check(factory, tmp_path, "confirmed", "active\nSMARTOPS_EXIT_CODE=0")
    assert not queued
    if delay == "invalid_evidence":
        with factory() as session:
            session.scalar(select(LogEvent).where(LogEvent.collection_run_id == "confirmed")).fingerprint = "f" * 64
            session.commit()
        assert _decide(admin, url, prior, "resolved", "verified", verification_run_id="confirmed").status_code == 409
        assert not queued
        return
    if delay == "uncertain":
        with factory() as session:
            incident = session.scalar(select(Incident))
            session.add(ApprovalRequest(approval_request_id="review", incident_id=incident.incident_id,
                                        channel_id="console", approval_group="ops", risk_level="R1", status="approved"))
            session.add(ActionRun(action_run_id="uncertain", approval_request_id="review", status="uncertain"))
            session.commit()
        assert _decide(admin, url, prior, "resolved", "verified", verification_run_id="confirmed").status_code == 409
        assert not queued
        return
    assert _decide(admin, url, prior, "resolved", "verified", verification_run_id="confirmed").status_code == 201
    assert _decide(admin, url, prior, "resolved", "verified", verification_run_id="confirmed").status_code == 409
    [delivery] = queued
    with factory() as session:
        row = session.get(NotificationOutboxDelivery, delivery)
        assert row.channel_id == channel["channel_id"]
        event = session.get(NotificationOutboxEvent, row.event_id)
        assert event.event_kind == "recovery" and event.source_run_id == "confirmed"
        assert event.evidence_revision == 1
    if delay == "recurrence":
        _check(factory, tmp_path, "another")
    if delay == "source_disabled":
        with factory() as session:
            session.get(CollectionJob, "web").enabled = False
            session.commit()
    result = send_incident_notification(delivery, session_factory=factory, adapter=lambda *args: sent.append(args[2]))
    if delay == "none":
        assert result["status"] == "delivered"
        assert sent[0]["title"] == "WardFinch recovery verified" and "edge" not in str(sent)
    else:
        assert result["status"] == "superseded" and not sent
    assert send_incident_notification(delivery, session_factory=factory, adapter=lambda *a: pytest.fail())["status"] == "ignored"

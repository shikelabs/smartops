"""Cross the real HTTP, database, Agent and action worker boundaries without a live target."""
from __future__ import annotations

from sqlalchemy import select
import pytest

from center.backend.app import main
from center.backend.app.action.playbook_executor import CommandResult
from center.backend.app.agents import worker
from center.backend.app.models import ActionRun, AgentTask, ApprovalRequest, Asset, Incident, User
from center.backend.app.worker import actions
from test_center_api_database_backing import _seed_actionable_analysis
from test_center_auth import _client


@pytest.fixture
def console(monkeypatch, install_execution_license, active_agent_stage):
    client, factory = _client(monkeypatch)
    with factory() as session:
        install_execution_license(session)
        session.add(Asset(asset_id="target", hostname="test", ip="192.0.2.14", asset_type="nginx"))
        session.add(Incident(incident_id="incident", title="nginx", severity="high", status="open",
                             asset_ids=["target"]))
        session.flush()
        _seed_actionable_analysis(session, "incident", "nginx_reload", revision=1)
    monkeypatch.setattr(main, "send_webhook", lambda *_a, **_kw: pytest.fail("unexpected inline send"))
    try:
        yield client, factory
    finally:
        main.app.dependency_overrides.clear()


def _login(client, name):
    pwd = f"Center-{name.title()}-2026!"
    result = client.post("/api/auth/login", json={"username": name, "password": pwd})
    assert result.status_code == 200


def _tighten_policy(session):
    from center.backend.app.services.risk_policies import RiskPolicyRepository
    from center.backend.app.schemas import RiskPolicyDraftUpdate

    policies = RiskPolicyRepository(session)
    draft = policies.response()["published"]["document"]
    draft["levels"][1]["grant_ttl_minutes"] = 10
    administrator = session.scalar(select(User.id).where(User.username == "admin"))
    policies.save_draft(RiskPolicyDraftUpdate(levels=draft["levels"]), administrator)
    policies.publish(administrator)


def _request(client):
    return client.post("/api/incidents/incident/approval-requests", json={
        "playbook_id": "nginx_reload", "risk_level": "R1",
        "channel_id": "console",
        "params": {"asset_id": "target", "service_name": "nginx"},
    })


def test_old_public_decisions_and_auth_bypass_cannot_authorize_actions(console, monkeypatch):
    client, factory = console
    url = "/api/public/approvals/obsolete"
    assert client.get(url).status_code in (401, 404, 410)
    assert client.post(url, json={"action": "approve"}).status_code in (401, 404, 410)
    monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "1")
    assert _request(client).status_code in (401, 403)
    with factory() as session:
        assert session.scalar(select(ApprovalRequest)) is None
        assert session.scalar(select(ActionRun)) is None


def test_requester_cannot_approve_and_receives_no_decision_credential(console):
    client, factory = console
    _login(client, "admin")
    created = _request(client)
    assert created.status_code == 201, created.text
    row = created.json()
    assert "public_approval_token" not in row
    assert row["approval_group"] == "admins"
    path = f"/api/approvals/{row['approval_request_id']}/approve"
    assert client.post(path, headers={"If-Match": row["review_hash"]}).status_code == 403
    with factory() as session:
        assert session.scalar(select(ApprovalRequest)).status == "pending"
        assert session.scalar(select(ActionRun)) is None


@pytest.mark.parametrize("invalidate", ["target", "removed", "new_policy", "write_gate", "scope", None])
def test_shortcut_requires_independent_review_and_uses_guarded_queue(console, monkeypatch, invalidate):
    client, factory = console
    _login(client, "operator")
    created = _request(client)
    assert created.status_code == 201, created.text
    row = created.json()
    request_id = row["approval_request_id"]
    path = f"/api/approvals/{request_id}"
    jobs = []
    monkeypatch.setattr(worker, "enqueue_agent_task", jobs.append)
    client.post("/api/auth/logout")
    _login(client, "admin")
    reviewed = client.get("/api/approvals").json()["items"][0]
    assert reviewed["params"]["asset_id"] == "target"
    assert reviewed["review_target"] == {"asset_id": "target", "hostname": "test", "ip": "192.0.2.14", "port": 22}
    assert reviewed["evidence_revision"] == 1
    assert reviewed["review_expires_at"].endswith("+00:00")
    assert "target_fingerprint" not in reviewed and "license_scope" not in reviewed
    with factory() as session:
        assert reviewed["requested_by_user_id"] == session.scalar(select(User.id).where(User.username == "operator"))
        if invalidate == "target":
            session.get(Asset, "target").ip = "192.0.2.15"
        elif invalidate == "removed":
            session.get(Incident, "incident").asset_ids = []
        elif invalidate == "new_policy":
            _tighten_policy(session)
        session.commit()
    if invalidate == "write_gate":
        monkeypatch.delenv("SMARTOPS_REMOTE_WRITES_ENABLED")
    headers = {"If-Match": "wrong" if invalidate == "scope" else reviewed["review_hash"]}
    decision = client.post(path + "/approve", headers=headers)
    if invalidate:
        assert decision.status_code in (409, 412)
        assert not jobs
        return
    assert decision.status_code == 200 and decision.json()["status"] == "queued"
    assert client.post(path + "/reject", headers=headers).status_code == 409
    assert client.post(path + "/approve", headers=headers).status_code == 409
    assert len(jobs) == 1
    queued_actions = []
    with factory() as session:
        approval = session.get(ApprovalRequest, request_id)
        assert approval.decided_by_user_id == session.scalar(select(User.id).where(User.username == "admin"))
        assert session.scalar(select(ActionRun)) is None
        assert session.get(AgentTask, jobs[0]).max_attempts == 1
        monkeypatch.setattr(actions.run_action_task_message, "send", queued_actions.append)
        dispatcher = worker.get_agent_dispatcher(session)
        worker.run_agent_task_worker(session, jobs[0], dispatcher)
    assert len(queued_actions) == 1
    sent = []

    def command(value, _timeout):
        sent.append(value)
        return CommandResult(value, "active", "", 0)

    monkeypatch.setattr(actions, "_build_playbook_executor", lambda *_: command)
    for _ in range(2):
        assert actions.run_action_task_worker(queued_actions[0], session_factory=factory)["status"] == "success"
    assert len(sent) == 4


@pytest.mark.parametrize("change", [
    None, "scope", "switch", "identity", "address", "budget", "lifetime", "policy", "digest", "timeout",
])
def test_registered_plan_rechecks_bound_scope_on_action_worker(console, monkeypatch, change):
    from aiops_common.agent_contracts import ExecutionTaskPlan, RiskProposal
    from center.backend.app.models import ExecutionGrant, ExecutionTask
    from center.backend.app.schemas import ExecutionTaskCreate
    from center.backend.app.services.execution_tasks import ExecutionTaskService
    from test_execution_planning_agent import _Planner
    from test_execution_risk_approval import _RiskModel

    client, factory = console
    _login(client, "operator")
    planner = _Planner(ExecutionTaskPlan(
        outcome="planned", asset_id="target", objective="重载 Nginx",
        details=["验证配置", "受控重载", "复核状态"], tool_name="nginx.reload.v1",
    ))
    risk = _RiskModel(RiskProposal(
        suggested_risk="R1", affected_assets=["target"], risk_reasons=["可能中断"],
        change_scope="重载服务", possible_failures=["配置异常"], required_approval_role="operations_user",
    ))
    jobs, writes, commands = [], [], []
    monkeypatch.setattr(worker, "enqueue_agent_task", jobs.append)
    monkeypatch.setattr(actions.run_action_task_message, "send", writes.append)

    def work():
        with factory() as session:
            dispatcher = worker.get_agent_dispatcher(
                session, execution_planner_factory=lambda _: planner, execution_risk_model_factory=lambda _: risk,
                agent_task_enqueuer=jobs.append,
            )
            worker.run_agent_task_worker(session, jobs.pop(0), dispatcher)

    with factory() as session:
        requester = session.scalar(select(User.id).where(User.username == "operator"))
        execution, _ = ExecutionTaskService(
            session, planner, runtime_mode="active", requested_by_user_id=requester, task_enqueuer=jobs.append,
        ).create(ExecutionTaskCreate(description="重载 nginx", asset_ref="target", idempotency_key="nginx-pilot"))
        task_id = execution.execution_task_id
    work()
    work()
    client.post("/api/auth/logout")
    _login(client, "admin")
    row = client.get("/api/approvals").json()["items"][0]
    assert row["capability_id"] == "nginx.reload.v1"
    decision = client.post(f"/api/approvals/{row['approval_request_id']}/approve",
                           headers={"If-Match": row["review_hash"]})
    assert decision.status_code == 200, decision.text
    work()
    assert len(writes) == 1 and not jobs
    with factory() as session:
        grant = session.scalar(select(ExecutionGrant))
        assert grant.status == "consumed" and grant.allowed_tools == ["nginx.reload.v1"]
        assert grant.allowed_commands == [
            "command -v nginx", "nginx -t", "systemctl reload nginx", "systemctl is-active nginx",
        ]
        if change == "scope":
            grant.allowed_commands = []
        elif change == "budget":
            grant.max_tool_calls += 1
        elif change == "lifetime":
            from datetime import timedelta
            grant.expires_at += timedelta(hours=1)
        elif change == "policy":
            _tighten_policy(session)
        elif change == "digest":
            grant.grant_hash = "0" * 64
        elif change == "timeout":
            grant.timeout_seconds += 1
        elif change == "switch":
            monkeypatch.delenv("SMARTOPS_REMOTE_WRITES_ENABLED")
        elif change == "identity":
            session.get(User, requester).is_active = False
        elif change == "address":
            session.get(Asset, "target").ip = "192.0.2.77"
        session.commit()

    def command(value, _timeout):
        commands.append(value)
        return CommandResult(value, "active", "", 0)

    monkeypatch.setattr(actions, "_build_playbook_executor", lambda *_: command)
    if change:
        with pytest.raises(ValueError):
            actions.run_action_task_worker(writes[0], session_factory=factory)
        assert not commands
    else:
        for _ in range(2):
            assert actions.run_action_task_worker(writes[0], session_factory=factory)["status"] == "success"
        assert commands.count("systemctl reload nginx") == 1
        with factory() as session:
            assert session.get(ExecutionTask, task_id).status == "completed"

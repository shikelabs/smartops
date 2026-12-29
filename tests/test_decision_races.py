"""Exercise separate connections on file-backed SQLite and on the disposable restored Center."""

from concurrent.futures import ThreadPoolExecutor
import os
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import select, text

from center.backend.app.action.authority import review_hash
from center.backend.app.action.playbook_executor import CommandResult
from center.backend.app.agents import worker
from center.backend.app.db.session import create_engine_for_url, create_session_factory, initialize_database
from center.backend.app.models import (
    ActionRun, AgentTask, ApprovalRequest, Asset, AssetActionLease, Incident, SystemAuditLog, User,
)
from center.backend.app.schemas import ApprovalRequestCreate
from center.backend.app.services.approval_decisions import decide_in_console
from center.backend.app.services.incidents import ApprovalRepository
from center.backend.app.worker import actions


@pytest.fixture
def sessions(tmp_path, active_agent_stage):
    restored = os.environ.get("SMARTOPS_RESTORE_TEST_URL")
    engine = create_engine_for_url(restored or f"sqlite+pysqlite:///{tmp_path / 'race.db'}")
    try:
        if restored:
            assert engine.url.database == "wf_center_restored"
        else:
            initialize_database(engine)
        yield create_session_factory(engine)
    finally:
        engine.dispose()


@pytest.mark.parametrize("decisions", [(True, False), (True, True), (False, False)])
def test_competing_reviewers_and_duplicate_delivery(sessions, install_execution_license, monkeypatch, decisions):
    uid = uuid4().hex[:12]
    with sessions() as session:
        install_execution_license(session)
        actors = [User(username=f"race-{uid}-{i}", role=role, password_hash="unused", is_active=True)
                  for i, role in enumerate(("operations_user", "system_admin", "system_admin"))]
        session.add_all(actors)
        session.add(Asset(asset_id=uid, hostname="fixture", ip="192.0.2.77", asset_type="nginx"))
        session.add(Incident(incident_id=uid, title="Nginx", severity="high", status="open", asset_ids=[uid]))
        session.flush()
        approval = ApprovalRepository(session).create(
            "apr_" + uid, uid,
            ApprovalRequestCreate(playbook_id="nginx_reload", risk_level="R1", channel_id="console",
                                  approval_group="ops", params={"asset_id": uid}),
            requested_by_user_id=actors[0].id,
        )
        approval_id = approval.approval_request_id
        reviewed = review_hash(approval)
        ids = [actor.id for actor in actors[1:]]

    barrier = Barrier(2, timeout=10)

    def decide(index):
        with sessions() as connection:
            connection.execute(text("SELECT 1"))
            barrier.wait()
            try:
                job = decide_in_console(connection, approval_id, approve=decisions[index],
                                        actor_id=ids[index], reviewed=reviewed)
            except ValueError as exc:
                assert "审批已处理" in str(exc)
                connection.rollback()
                return None
            return index, job

    with ThreadPoolExecutor(max_workers=2) as pool:
        winners = [row for row in pool.map(decide, [0, 1]) if row is not None]
    assert len(winners) == 1
    index, job = winners[0]
    with sessions() as session:
        row = session.get(ApprovalRequest, approval_id)
        assert row.decided_by_user_id == ids[index]
        assert row.status == ("approved" if decisions[index] else "rejected")
        logs = session.scalars(select(SystemAuditLog).where(
            SystemAuditLog.event_type == "approval_status_changed", SystemAuditLog.object_id == approval_id,
        )).all()
        assert len(logs) == 1
        tasks = [task for task in session.scalars(select(AgentTask)) if task.input_refs.get("approval_request_id") == approval_id]
        if not decisions[index]:
            assert job is None and tasks == []
            return
        assert [task.task_id for task in tasks] == [job]
        queued = []
        monkeypatch.setattr(actions.run_action_task_message, "send", queued.append)
        worker.run_agent_task_worker(session, job, worker.get_agent_dispatcher(session))
        assert len(queued) == 1

    calls = []

    def command(value, _timeout):
        calls.append(value)
        return CommandResult(value, "active", "", 0)

    def deliver(_):
        barrier.wait()
        return actions.run_action_task_worker(queued[0], session_factory=sessions)["status"]

    monkeypatch.setattr(actions, "_build_playbook_executor", lambda *_: command)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(deliver, [0, 1]))
    assert "success" in results and set(results) <= {"running", "success"}
    assert calls.count("systemctl reload nginx") == 1
    with sessions() as session:
        assert session.get(ActionRun, queued[0]).status == "success"
        lease = session.scalar(select(AssetActionLease).where(AssetActionLease.asset_id == uid))
        assert lease.state == "released" and lease.action_run_id == queued[0]

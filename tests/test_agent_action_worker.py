from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from aiops_common.license import LicenseClaims
from center.backend.app.schemas import ApprovalRequestCreate
from center.backend.app.services.incidents import ApprovalRepository
from center.backend.app.action.playbook_executor import CommandResult
from center.backend.app.db.session import (
    create_sqlite_memory_session_factory,
    initialize_database,
)
from center.backend.app.models import (
    ActionRun,
    ApprovalRequest,
    AssetActionLease,
    Asset,
    User,
    Incident,
    LicenseStatus,
)
from center.backend.app.worker.actions import (
    _acquire_asset_leases,
    run_action_task_worker,
)
from license_support import install_signed_license

pytestmark = pytest.mark.usefixtures("active_agent_stage")


def _license_payload(*, expires_at: datetime) -> dict:
    return LicenseClaims(
        license_id="lic_worker",
        customer_id="customer_worker",
        partner_id="partner_worker",
        installation_id="install_worker",
        max_assets=10,
        enabled_features=["playbook_execution"],
        allowed_modes=["playbook"],
        issued_at=datetime.now(timezone.utc) - timedelta(days=1),
        expires_at=expires_at,
        grace_period_days=7,
    ).to_payload()


def _seed_action(
    session,
    *,
    license_status: str = "active",
    expires_at: datetime | None = None,
) -> None:
    now = datetime.now(timezone.utc)
    claims = LicenseClaims.from_payload(_license_payload(expires_at=now + timedelta(days=1)))
    install_signed_license(session, claims, "active", now)
    session.add(Asset(asset_id="asset_worker", hostname="web", ip="192.0.2.5", asset_type="nginx"))
    for uid in (1, 2):
        session.add(User(id=uid, username=f"worker-test-{uid}", role="system_admin",
                         password_hash="unused", is_active=True))
    session.add(Incident(incident_id="inc_worker", title="Nginx", severity="high",
                         status="open", asset_ids=["asset_worker"]))
    session.flush()
    approval = ApprovalRepository(session).create(
        "apr_worker",
        "inc_worker",
        ApprovalRequestCreate(
            playbook_id="nginx_reload",
            risk_level="R1",
            channel_id="conn_1",
            approval_group="ops",
            params={"asset_id": "asset_worker", "service_name": "nginx"},
        ),
        requested_by_user_id=1,
    )
    from unittest.mock import patch
    from center.backend.app.action.authority import review_hash
    from center.backend.app.agents import worker
    from center.backend.app.worker import actions
    from center.backend.app.services.approval_decisions import decide_in_console

    task_id = decide_in_console(
        session, approval.approval_request_id, approve=True, actor_id=2, reviewed=review_hash(approval),
    )
    with patch.object(actions.run_action_task_message, "send") as broker:
        worker.run_agent_task_worker(session, task_id, worker.get_agent_dispatcher(session))
        broker.assert_called_once_with("act_apr_worker")
    if license_status != "active" or expires_at:
        license_row = session.get(LicenseStatus, "install_worker")
        license_row.status = license_status
        if expires_at:
            license_row.token_payload = _license_payload(expires_at=expires_at)
        session.commit()


def test_successful_action_releases_the_acquired_lease(monkeypatch) -> None:
    import center.backend.app.worker.actions as actions

    engine, session_factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with session_factory() as session:
        _seed_action(session)

    monkeypatch.setattr(
        actions,
        "_build_playbook_executor",
        lambda session, asset_ids, ssh_runner: (
            lambda command, timeout: CommandResult(command, "active", "", 0)
        ),
    )

    result = run_action_task_worker("act_apr_worker", session_factory=session_factory)

    assert result["status"] == "success"
    with session_factory() as session:
        assert session.get(AssetActionLease, "asset_worker").state == "released"


@pytest.mark.parametrize(
    ("license_status", "expires_at"),
    [
        ("disabled", None),
        ("active", datetime.now(timezone.utc) - timedelta(minutes=1)),
    ],
)
def test_action_worker_rejects_disabled_or_expired_license(
    monkeypatch,
    license_status: str,
    expires_at: datetime | None,
) -> None:
    import center.backend.app.worker.actions as actions

    engine, session_factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with session_factory() as session:
        _seed_action(session, license_status=license_status, expires_at=expires_at)

    monkeypatch.setattr(
        actions,
        "_build_playbook_executor",
        lambda session, asset_ids, ssh_runner: (
            lambda command, timeout: CommandResult(command, "active", "", 0)
        ),
    )

    with pytest.raises(ValueError, match="license does not permit"):
        run_action_task_worker("act_apr_worker", session_factory=session_factory)

    with session_factory() as session:
        assert session.get(ActionRun, "act_apr_worker").status == "failed"
        assert session.get(AssetActionLease, "asset_worker") is None


def test_execute_phase_transport_failure_is_isolated_as_uncertain(monkeypatch) -> None:
    import center.backend.app.worker.actions as actions

    engine, session_factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with session_factory() as session:
        _seed_action(session)

    calls = 0

    def executor(command: str, timeout: int) -> CommandResult:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise ConnectionError("SSH connection lost after command send")
        return CommandResult(command, "active", "", 0)

    monkeypatch.setattr(
        actions,
        "_build_playbook_executor",
        lambda session, asset_ids, ssh_runner: executor,
    )

    result = run_action_task_worker("act_apr_worker", session_factory=session_factory)

    assert result["status"] == "uncertain"
    with session_factory() as session:
        assert session.get(ActionRun, "act_apr_worker").status == "uncertain"
        assert session.get(AssetActionLease, "asset_worker").state == "uncertain"


def test_delayed_action_message_does_not_execute_an_already_uncertain_action(monkeypatch) -> None:
    import center.backend.app.worker.actions as actions

    engine, session_factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with session_factory() as session:
        _seed_action(session)
        session.get(ActionRun, "act_apr_worker").status = "uncertain"
        session.commit()

    monkeypatch.setattr(
        actions,
        "_build_playbook_executor",
        lambda *_args, **_kwargs: pytest.fail("uncertain action must not execute"),
    )

    assert run_action_task_worker("act_apr_worker", session_factory=session_factory) == {
        "action_run_id": "act_apr_worker",
        "status": "uncertain",
    }


def test_persisted_naive_sqlite_lease_timestamp_is_compared_as_utc() -> None:
    engine, session_factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with session_factory() as session:
        session.add(
            ActionRun(
                action_run_id="act_owner",
                approval_request_id="apr_owner",
                status="running",
            )
        )
        session.commit()
        _acquire_asset_leases(session, "act_owner", ["asset_worker"])

    with session_factory() as session:
        session.add(
            ActionRun(
                action_run_id="act_contender",
                approval_request_id="apr_contender",
                status="running",
            )
        )
        session.commit()
        with pytest.raises(ValueError, match="is locked"):
            _acquire_asset_leases(session, "act_contender", ["asset_worker"])


def test_uncertain_lease_never_expires_until_manual_reconciliation() -> None:
    engine, session_factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with session_factory() as session:
        session.add_all(
            [
                ActionRun(
                    action_run_id="act_uncertain_owner",
                    approval_request_id="apr_owner",
                    status="uncertain",
                ),
                AssetActionLease(
                    asset_id="asset_worker",
                    action_run_id="act_uncertain_owner",
                    lease_token="uncertain-token",
                    fence_token=1,
                    state="uncertain",
                    expires_at=datetime.now(timezone.utc) - timedelta(days=1),
                    heartbeat_at=datetime.now(timezone.utc) - timedelta(days=1),
                ),
                ActionRun(
                    action_run_id="act_contender",
                    approval_request_id="apr_contender",
                    status="running",
                ),
            ]
        )
        session.commit()

        with pytest.raises(ValueError, match="is locked"):
            _acquire_asset_leases(session, "act_contender", ["asset_worker"])


def test_old_queued_action_without_snapshot_fails_before_dispatch(monkeypatch) -> None:
    import center.backend.app.worker.actions as actions

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        _seed_action(session)
        session.get(ApprovalRequest, "apr_worker").action_snapshot = None
        session.commit()

    monkeypatch.setattr(actions, "_build_playbook_executor", lambda *args: pytest.fail("unexpected dispatch"))
    with pytest.raises(ValueError, match="snapshot missing"):
        run_action_task_worker("act_apr_worker", session_factory=factory)
    with factory() as session:
        assert session.get(ActionRun, "act_apr_worker").status == "failed"
        assert session.get(AssetActionLease, "asset_worker") is None


@pytest.mark.parametrize("requested,approved", [("off", "active"), ("active", "shadow"), ("active", "diagnosis")])
def test_queued_agent_action_cannot_dispatch_after_runtime_downgrade(monkeypatch, requested, approved):
    import center.backend.app.worker.actions as actions

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        _seed_action(session)
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", requested)
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", approved)
    monkeypatch.setattr(actions, "_build_playbook_executor", lambda *args: pytest.fail("unexpected dispatch"))
    with pytest.raises(ValueError, match="runtime mode"):
        run_action_task_worker("act_apr_worker", session_factory=factory)
    with factory() as session:
        assert session.get(ActionRun, "act_apr_worker").status == "failed"
        assert session.get(AssetActionLease, "asset_worker") is None


def test_stale_worker_session_cannot_reclaim_finished_action(monkeypatch):
    import center.backend.app.worker.actions as actions

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "active")
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "active")
    with factory() as session:
        _seed_action(session)
    with factory() as stale:
        original = stale.get(ActionRun, "act_apr_worker")
        assert original.status == "queued"
        with factory() as winner:
            winner.get(ActionRun, "act_apr_worker").status = "success"
            winner.commit()
        monkeypatch.setattr(actions, "_build_playbook_executor", lambda *args: pytest.fail("duplicate dispatch"))
        assert actions._execute_action_run(stale, "act_apr_worker", actions.GuardClient(), None)["status"] == "success"
        assert stale.get(AssetActionLease, "asset_worker") is None


@pytest.mark.parametrize("owner_state", ["running", "uncertain"])
def test_expired_active_lease_cannot_displace_unresolved_owner(owner_state, wardfinch_sessions):
    with wardfinch_sessions() as session:
        _seed_action(session)
        owner = session.get(ActionRun, "act_apr_worker")
        owner.status = owner_state
        session.commit()
        _acquire_asset_leases(session, owner.action_run_id, ["asset_worker"], ttl_seconds=-1)
        with pytest.raises(ValueError, match="is locked"):
            _acquire_asset_leases(session, "other", ["asset_before", "asset_worker"])
        assert session.get(AssetActionLease, "asset_worker", populate_existing=True).action_run_id == "act_apr_worker"
        assert session.get(AssetActionLease, "asset_before", populate_existing=True) is None


def test_stale_release_cannot_clear_manual_quarantine():
    import center.backend.app.worker.actions as actions

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as stale:
        acquired = _acquire_asset_leases(stale, "act_apr_worker", ["asset_worker"])
        with factory() as other:
            other.get(AssetActionLease, "asset_worker").state = "uncertain"
            other.commit()
        actions._release_leases(stale, acquired.leases, acquired.lease_token)
        assert stale.get(AssetActionLease, "asset_worker", populate_existing=True).state == "uncertain"


def test_failure_before_claim_cannot_mark_another_delivery_failed(monkeypatch):
    import center.backend.app.worker.actions as actions

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        _seed_action(session)
        session.get(ActionRun, "act_apr_worker").status = "running"
        session.commit()

    def unavailable(*args, **kwargs):
        raise RuntimeError("claim unavailable")

    monkeypatch.setattr(actions, "_execute_action_run", unavailable)
    with pytest.raises(RuntimeError, match="claim unavailable"):
        run_action_task_worker("act_apr_worker", session_factory=factory)
    with factory() as session:
        assert session.get(ActionRun, "act_apr_worker").status == "running"


@pytest.mark.parametrize("transport_error", [False, True])
def test_agent_action_verification_excludes_untrusted_remote_output(wardfinch_sessions, monkeypatch, transport_error):
    import center.backend.app.worker.actions as actions

    with wardfinch_sessions() as session:
        _seed_action(session)

    marker = "private-fixture-do-not-persist"
    calls = []

    def executor(command, timeout):
        calls.append(command)
        if transport_error and len(calls) == 3:
            raise ConnectionError(marker)
        return CommandResult(command, "active" if "is-active" in command else marker, marker, 0)

    monkeypatch.setattr(actions, "_build_playbook_executor", lambda *_: executor)
    result = run_action_task_worker("act_apr_worker", session_factory=wardfinch_sessions)
    assert result["status"] == ("uncertain" if transport_error else "success")
    with wardfinch_sessions() as session:
        action = session.get(ActionRun, "act_apr_worker")
        assert action.stdout is None and action.stderr is None and action.output_redacted
        assert marker not in str(action.verification_result)
        assert marker not in str(action.result_summary)


def test_worker_stops_on_lost_lease_and_preserves_quarantine(monkeypatch):
    import center.backend.app.worker.actions as actions

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        _seed_action(session)

    calls = []

    def executor(command, timeout):
        calls.append(command)
        if len(calls) == 1:
            with factory() as other:
                other.get(AssetActionLease, "asset_worker").state = "uncertain"
                other.get(ActionRun, "act_apr_worker").status = "uncertain"
                other.commit()
        return CommandResult(command, "active", "", 0)

    monkeypatch.setattr(actions, "_build_playbook_executor", lambda *_: executor)
    result = run_action_task_worker("act_apr_worker", session_factory=factory)
    assert result["status"] == "uncertain"
    assert len(calls) == 1
    with factory() as session:
        assert session.get(ActionRun, "act_apr_worker").status == "uncertain"
        assert session.get(AssetActionLease, "asset_worker").state == "uncertain"


def test_duplicate_delivery_has_only_one_executor(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    import center.backend.app.worker.actions as actions
    from center.backend.app.db.session import create_engine_for_url, create_session_factory

    engine = create_engine_for_url(f"sqlite+pysqlite:///{tmp_path / 'action.sqlite'}")
    initialize_database(engine)
    factory = create_session_factory(engine)
    try:
        with factory() as session:
            _seed_action(session)
        barrier = Barrier(2, timeout=8)
        calls = []

        def build(*_):
            calls.append("built")
            return lambda cmd, timeout: CommandResult(cmd, "active", "", 0)

        def deliver():
            barrier.wait()
            return run_action_task_worker("act_apr_worker", session_factory=factory)["status"]

        monkeypatch.setattr(actions, "_build_playbook_executor", build)
        with ThreadPoolExecutor(2) as pool:
            results = [pool.submit(deliver) for _ in range(2)]
            statuses = [future.result(timeout=12) for future in results]
        assert "success" in statuses and set(statuses) <= {"running", "success"}
        assert calls == ["built"]
    finally:
        engine.dispose()


def test_resolved_incident_invalidates_prior_approval_even_without_a_revision_change(monkeypatch):
    import center.backend.app.worker.actions as actions

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        _seed_action(session)
        session.get(Incident, "inc_worker").status = "resolved"
        session.commit()
    monkeypatch.setattr(actions, "_build_playbook_executor", lambda *_: pytest.fail("resolved incident dispatched"))
    with pytest.raises(ValueError, match="no longer open"):
        run_action_task_worker("act_apr_worker", session_factory=factory)
    with factory() as session:
        assert session.get(ActionRun, "act_apr_worker").status == "failed"


def test_stale_reader_cannot_replace_a_new_owner_of_a_released_lease(tmp_path, monkeypatch):
    import center.backend.app.worker.actions as actions
    from center.backend.app.db.session import create_engine_for_url, create_session_factory

    engine = create_engine_for_url(f"sqlite+pysqlite:///{tmp_path / 'lease.sqlite'}")
    initialize_database(engine)
    factory = create_session_factory(engine)
    try:
        with factory() as setup:
            previous = _acquire_asset_leases(setup, "act_first", ["asset_worker"])
            actions._release_leases(setup, previous.leases, previous.lease_token)
        with factory() as stale, factory() as other:
            original_get = stale.get

            def interleave(model, key, **options):
                record = original_get(model, key, **options)
                if model is AssetActionLease and record.state == "released":
                    _acquire_asset_leases(other, "act_winner", ["asset_worker"])
                return record

            monkeypatch.setattr(stale, "get", interleave)
            with pytest.raises(ValueError, match="locked"):
                _acquire_asset_leases(stale, "act_late", ["asset_worker"])
        with factory() as check:
            lease = check.get(AssetActionLease, "asset_worker")
            assert lease.action_run_id == "act_winner"
            assert lease.fence_token == 2 and lease.state == "active"
    finally:
        engine.dispose()


def test_released_lease_advances_one_fence_per_owner(wardfinch_sessions):
    import center.backend.app.worker.actions as actions

    with wardfinch_sessions() as session:
        first = _acquire_asset_leases(session, "act_first", ["asset_worker"])
        actions._release_leases(session, first.leases, first.lease_token)
        second = _acquire_asset_leases(session, "act_second", ["asset_worker"])
        assert second.lease_token != first.lease_token
        assert second.leases[0].fence_token == 2
        actions._release_leases(session, first.leases, first.lease_token)
        session.expire_all()
        current = session.get(AssetActionLease, "asset_worker")
        assert current.action_run_id == "act_second" and current.state == "active"
        actions._release_leases(session, second.leases, second.lease_token)
        assert session.get(AssetActionLease, "asset_worker").state == "released"


@pytest.mark.parametrize("phase", ["pending", "approved"])
def test_new_license_cannot_take_over_another_customers_approval(phase, monkeypatch):
    from center.backend.app.services.incidents import ApprovalEligibilityError
    import center.backend.app.worker.actions as actions

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    try:
        with factory() as session:
            _seed_action(session)
            license_row = session.get(LicenseStatus, "install_worker")
            replacement = LicenseClaims.from_payload({**license_row.token_payload, "customer_id": "another_company"})
            install_signed_license(session, replacement, "active", datetime.now(timezone.utc))
            approval = session.get(ApprovalRequest, "apr_worker")
            if phase == "pending":
                approval.status = "pending"
            session.commit()
            if phase == "pending":
                with pytest.raises(ApprovalEligibilityError):
                    ApprovalRepository(session).verify_pending(approval)
                return
        monkeypatch.setattr(actions, "_build_playbook_executor", lambda *_: pytest.fail("unexpected execution"))
        with pytest.raises(ValueError, match="license scope changed"):
            run_action_task_worker("act_apr_worker", session_factory=factory)
        with factory() as check:
            assert check.get(ActionRun, "act_apr_worker").status == "failed"
            assert check.get(AssetActionLease, "asset_worker") is None
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("step", "outcome", "status", "phase"),
    [
        (1, TimeoutError(), "failed", None),
        (3, 0, "success", None),
        (3, 1, "failed", None),
        (3, 124, "failed", None),
        (3, TimeoutError(), "uncertain", "execute"),
        (3, ConnectionError("transport-canary"), "uncertain", "execute"),
        (3, None, "uncertain", "execute"),
        (3, -1, "uncertain", "execute"),
        (4, TimeoutError(), "uncertain", "postcheck"),
    ],
)
def test_ssh_worker_requires_confirmed_exit_and_never_replays(
    monkeypatch, step, outcome, status, phase,
) -> None:
    import sys
    from types import SimpleNamespace
    from center.backend.app.ssh import executor as ssh

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        _seed_action(session)
    calls = []

    class Connection:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            pass

        async def run(self, command, **kwargs):
            calls.append(command)
            result = outcome if len(calls) == step else 0
            if isinstance(result, Exception):
                raise result
            return SimpleNamespace(exit_status=result, stdout="active", stderr="")

    monkeypatch.setitem(sys.modules, "asyncssh", SimpleNamespace(connect=lambda **_: Connection()))
    config = ssh.SSHConnectionConfig("asset_worker", "example.invalid", 22, "nobody", "password", "")
    monkeypatch.setattr(ssh, "resolve_ssh_connection_config", lambda *_: config)
    result = run_action_task_worker("act_apr_worker", session_factory=factory)
    assert result["status"] == status
    count = len(calls)
    assert count == (4 if status == "success" else step)
    assert run_action_task_worker("act_apr_worker", session_factory=factory) == result
    assert len(calls) == count
    with factory() as session:
        action = session.get(ActionRun, "act_apr_worker")
        lease = session.get(AssetActionLease, "asset_worker")
        assert lease.state == ("uncertain" if phase else "released")
        assert "transport-canary" not in str(action.verification_result)
        if phase:
            assert action.exit_code is None
            assert action.verification_result["unconfirmed_phase"] == phase
            assert action.verification_result["status"] == "not_verified"
            assert action.verification_result["execution_confirmed"] is (phase == "postcheck")


@pytest.mark.parametrize("hosts", [None, "/trusted/ssh_known_hosts"])
def test_ssh_authenticates_server_and_redacts_connect_errors(monkeypatch, hosts) -> None:
    import sys
    from types import SimpleNamespace
    from center.backend.app.ssh import executor as ssh

    if hosts:
        monkeypatch.setenv("SMARTOPS_SSH_KNOWN_HOSTS", hosts)
    else:
        monkeypatch.delenv("SMARTOPS_SSH_KNOWN_HOSTS", raising=False)
    observed = {}

    def connect(**kwargs):
        observed.update(kwargs)
        raise ConnectionError("connect-canary")

    monkeypatch.setitem(sys.modules, "asyncssh", SimpleNamespace(connect=connect))
    config = ssh.SSHConnectionConfig("asset_worker", "example.invalid", 22, "nobody", "password", "")
    output = ssh.AsyncSSHRemoteRunner().run(config, "true", 2)
    assert output.exit_code != 0
    assert "connect-canary" not in output.stderr
    assert not output.outcome_unknown
    assert observed["host"] == config.host
    if hosts:
        assert observed["known_hosts"] == hosts
    else:
        assert "known_hosts" not in observed


@pytest.mark.parametrize("value", [None, "0", "true", "invalid"])
def test_actions_are_denied_by_default_even_in_active_mode(monkeypatch, value):
    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        _seed_action(session)
    if value is None:
        monkeypatch.delenv("SMARTOPS_REMOTE_WRITES_ENABLED", raising=False)
    else:
        monkeypatch.setenv("SMARTOPS_REMOTE_WRITES_ENABLED", value)
    with pytest.raises(ValueError, match="远程变更"):
        run_action_task_worker("act_apr_worker", session_factory=factory)
    with factory() as session:
        assert session.get(AssetActionLease, "asset_worker") is None
        assert session.get(ActionRun, "act_apr_worker").status == "failed"


@pytest.mark.parametrize("actor_id", [None, 2])
def test_administrator_can_reconcile_a_quarantined_shortcut_once(monkeypatch, actor_id):
    from types import SimpleNamespace
    from fastapi import HTTPException
    from sqlalchemy import select
    from center.backend.app import main
    from center.backend.app.models import SystemAuditLog
    from center.backend.app.schemas import ActionRunReconcile

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)

    def lost_reply(command, timeout):
        if "reload" in command:
            raise TimeoutError()
        return CommandResult(command, "active", "", 0)

    with factory() as session:
        _seed_action(session)
    monkeypatch.setattr("center.backend.app.worker.actions._build_playbook_executor", lambda *_: lost_reply)
    run_action_task_worker("act_apr_worker", session_factory=factory)
    with factory() as session:
        action = session.get(ActionRun, "act_apr_worker")
        assert action.status == "uncertain" and action.plan_id is None
        actor = session.get(User, actor_id) if actor_id else None
        request = SimpleNamespace(state=SimpleNamespace(current_user=actor))
        payload = ActionRunReconcile(outcome="confirmed_success", note="已在现场验证服务状态")
        if actor_id is None:
            with pytest.raises(HTTPException) as error:
                main.reconcile_action_run(action.action_run_id, payload, request, session)
            assert error.value.status_code in (401, 403)
            assert session.get(AssetActionLease, "asset_worker").state == "uncertain"
            return
        result = main.reconcile_action_run(action.action_run_id, payload, request, session)
        assert result["status"] == "success" and result["result_summary"]["reconciled"]
        assert result["verification_result"]["unconfirmed_phase"] == "execute"
        assert session.get(AssetActionLease, "asset_worker", populate_existing=True).state == "released"
        with pytest.raises(HTTPException) as replay:
            main.reconcile_action_run(action.action_run_id, payload, request, session)
        assert replay.value.status_code == 409
        audit = session.scalars(select(SystemAuditLog).where(
            SystemAuditLog.event_type == "execution_uncertain_reconciled",
        )).one()
        assert audit.payload["reviewer_id"] == actor_id


def test_restart_republishes_only_never_started_actions_and_quarantines_expired_writes(monkeypatch):
    from center.backend.app.scheduler.agents import recover_action_runs

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        _seed_action(session)
        now = datetime.now(timezone.utc)
        published = []
        recover_action_runs(session, now, published.append)
        assert not published
        recover_action_runs(session, now + timedelta(minutes=3), published.append)
        recover_action_runs(session, now + timedelta(minutes=3), published.append)
        assert published == ["act_apr_worker"]
        action = session.get(ActionRun, "act_apr_worker")
        action.status = "running"
        action.started_at = now
        session.commit()
        acquired = _acquire_asset_leases(session, action.action_run_id, ["asset_worker"])
        recover_action_runs(session, now + timedelta(minutes=4), published.append)
        session.expire_all()
        assert action.status == "running" and acquired.leases[0].state == "active"
        recover_action_runs(session, now + timedelta(minutes=9), published.append)
        session.expire_all()
        assert action.status == "uncertain" and acquired.leases[0].state == "uncertain"
        assert published == ["act_apr_worker"]
        assert run_action_task_worker(action.action_run_id, session_factory=factory)["status"] == "uncertain"


@pytest.mark.parametrize("hosts", [None, "/trusted/ssh_known_hosts"])
def test_asset_onboarding_uses_same_host_trust_as_actions(monkeypatch, hosts):
    import sys
    from types import SimpleNamespace
    from center.backend.app.services.asset_discovery import ProbeContext, SSHDiscoveryAdapter

    if hosts:
        monkeypatch.setenv("SMARTOPS_SSH_KNOWN_HOSTS", hosts)
    else:
        monkeypatch.delenv("SMARTOPS_SSH_KNOWN_HOSTS", raising=False)
    observed = {}

    async def connect(host, **kwargs):
        observed.update(kwargs)
        raise ConnectionError("connect-canary")

    monkeypatch.setitem(sys.modules, "asyncssh", SimpleNamespace(connect=connect, PermissionDenied=PermissionError))
    result = SSHDiscoveryAdapter().probe(ProbeContext("asset_worker", "example.invalid", 22, "nobody", "password", ""))
    assert not result.login_succeeded
    assert "connect-canary" not in repr(result)
    assert observed["port"] == 22
    if hosts:
        assert observed["known_hosts"] == hosts
    else:
        assert "known_hosts" not in observed

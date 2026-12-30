"""Exercise the real claim, credential, scope, persistence and notification paths."""
import sys
from contextlib import asynccontextmanager
from threading import Barrier, Lock
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select, update

from center.backend.app.collector.runner import FileRawLogStore
from center.backend.app.db.session import create_engine_for_url, create_session_factory, initialize_database
from center.backend.app.models import Asset, CollectionJob, CollectionRun, Credential, LogEvent, SystemAuditLog
from center.backend.app.services.collection_execution import CollectionExecutionError
from center.backend.app.services.credentials import encrypt_credential_secret
from center.backend.app.worker.collection import get_collection_executor, run_collection_job_worker


@pytest.fixture
def sessions(tmp_path, install_execution_license):
    engine = create_engine_for_url(f"sqlite+pysqlite:///{tmp_path / 'reads.db'}")
    initialize_database(engine)
    factory = create_session_factory(engine)
    with factory() as db:
        install_execution_license(db)
        db.add(Credential(credential_id="cred", name="read", username="reader", auth_type="password",
                          encrypted_secret=encrypt_credential_secret("password", {"password": "secret-canary"})))
        db.flush()
        ids = ["web-1", "web-2"]
        for i, name in enumerate(ids):
            db.add(Asset(asset_id=name, hostname=name, ip=f"192.0.2.{i+1}", asset_type="nginx", credential_id="cred"))
        db.add(CollectionJob(job_id="job", name="job", template_id="nginx_basic_collect", asset_ids=ids))
        db.add(CollectionRun(run_id="run", job_id="job", status="queued"))
        db.commit()
    try:
        yield factory
    finally:
        engine.dispose()


def connections(monkeypatch, hook=None):
    opened, closed, commands = [], [], []
    lock = Lock()

    @asynccontextmanager
    async def connect(**kwargs):
        host = kwargs["host"]
        with lock:
            opened.append(host)

        async def run(cmd, **options):
            with lock:
                commands.append((host, cmd))
            if hook:
                hook(host, cmd)
            return SimpleNamespace(stdout="ok", stderr="", exit_status=0)

        try:
            yield SimpleNamespace(run=run)
        finally:
            with lock:
                closed.append(host)

    monkeypatch.setitem(sys.modules, "asyncssh", SimpleNamespace(connect=connect))
    return opened, closed, commands


def work(sessions, tmp_path):
    with sessions() as db:
        return run_collection_job_worker(db, "run", FileRawLogStore(tmp_path / "raw"), get_collection_executor(db))


@pytest.mark.parametrize("width", ["1", "4"])
def test_worker_uses_one_connection_per_asset_and_returns_results_in_assignment_order(
    sessions, monkeypatch, tmp_path, width,
):
    monkeypatch.setenv("SMARTOPS_COLLECTION_CONCURRENCY", width)
    barrier = Barrier(2, timeout=3)
    seen = set()

    def rendezvous(host, cmd):
        if width != "1" and host not in seen:
            seen.add(host)
            barrier.wait()

    opened, closed, commands = connections(monkeypatch, rendezvous)
    result = work(sessions, tmp_path)
    assert result["status"] == "success"
    assert [row["asset_id"] for row in result["runs"]] == ["web-1", "web-2"]
    assert len(commands) == 8
    with sessions() as db:
        metrics = db.scalars(select(SystemAuditLog).where(SystemAuditLog.event_type == "collection_capacity")).one()
        assert metrics.payload["ssh_connection_count"] == 2
        assert metrics.payload["queued_count"] == 0
        assert metrics.payload["queue_wait_ms"] >= 0
        assert metrics.payload["duration_ms"] >= 0
        assert "secret-canary" not in str(metrics.payload)
    assert sorted(opened) == sorted(closed) == ["192.0.2.1", "192.0.2.2"]
    assert work(sessions, tmp_path)["status"] == "ignored"
    assert "secret-canary" not in str(result)
    assert len(commands) == 8


def test_capacity_audit_uses_the_same_interval_as_the_persisted_run(sessions, monkeypatch, tmp_path):
    from itertools import count
    from center.backend.app.worker import collection

    # Simulate a change in the relationship between elapsed time and UTC, without
    # changing the event loop clock or sleeping during this production worker test.
    monkeypatch.setattr(collection, "time", SimpleNamespace(monotonic=count(0, 60).__next__))
    connections(monkeypatch)
    assert work(sessions, tmp_path)["status"] == "success"
    with sessions() as db:
        run = db.get(CollectionRun, "run")
        audit = db.scalars(select(SystemAuditLog).where(SystemAuditLog.event_type == "collection_capacity")).one()
        assert audit.payload["duration_ms"] == int((run.ended_at - run.started_at).total_seconds() * 1000)
        assert audit.payload["queue_wait_ms"] == int((run.started_at - run.created_at).total_seconds() * 1000)


@pytest.mark.parametrize("change", ["endpoint", "assignment", "credential", "lease", "license"])
def test_worker_discards_output_and_stops_when_binding_changes_during_first_read(
    sessions, tmp_path, monkeypatch, change,
):
    from center.backend.app.models import LicenseStatus

    def revoke(host, cmd):
        if len(commands) != 1:
            return
        with sessions() as db:
            if change == "endpoint":
                db.get(Asset, "web-1").ip = "192.0.2.12"
            elif change == "assignment":
                db.get(CollectionJob, "job").enabled = False
            elif change == "credential":
                db.get(Credential, "cred").is_active = False
            elif change == "lease":
                db.execute(update(CollectionRun).values(lease_token="reclaimed"))
            else:
                db.delete(db.scalars(select(LicenseStatus)).one())
            db.commit()

    monkeypatch.setenv("SMARTOPS_COLLECTION_CONCURRENCY", "1")
    opened, closed, commands = connections(monkeypatch, revoke)
    with pytest.raises(CollectionExecutionError):
        work(sessions, tmp_path)
    assert len(commands) == 1
    assert opened == closed
    assert not list((tmp_path / "raw").rglob("*.gz"))
    with sessions() as db:
        assert not db.scalar(select(func.count()).select_from(LogEvent))
        if change == "lease":
            assert db.get(CollectionRun, "run").lease_token == "reclaimed"


def test_disconnect_abandons_only_the_current_asset_without_replay(sessions, tmp_path, monkeypatch):
    def disconnect(host, cmd):
        if host == "192.0.2.1":
            raise ConnectionResetError("secret-canary")

    opened, closed, commands = connections(monkeypatch, disconnect)
    result = work(sessions, tmp_path)
    assert result["status"] == "partial_failure"
    assert opened == closed == ["192.0.2.1", "192.0.2.2"]
    assert len(commands) == 5
    assert "secret-canary" not in str(result)
    with sessions() as db:
        assert all("secret-canary" not in line for line in db.scalars(select(LogEvent.message)))


def test_production_ssh_does_not_inherit_user_agent_or_profile(sessions, tmp_path, monkeypatch):
    options = []
    @asynccontextmanager
    async def connect(**kwargs):
        options.append(kwargs)
        raise ConnectionError("do not echo this")
        yield

    monkeypatch.setitem(sys.modules, "asyncssh", SimpleNamespace(connect=connect))
    assert work(sessions, tmp_path)["status"] == "failed"
    assert len(options) == 2
    assert all(item["config"] is None and item["agent_path"] is None
               and item["client_keys"] is None for item in options)


def test_large_batch_bounds_inflight_handshakes_without_dropping_assets(sessions, tmp_path, monkeypatch):
    import asyncio

    monkeypatch.setenv("SMARTOPS_COLLECTION_CONCURRENCY", "16")
    with sessions() as db:
        assets = [f"web-{i}" for i in range(1, 17)]
        for i in range(3, 17):
            db.add(Asset(asset_id=f"web-{i}", hostname="fixture", ip=f"192.0.2.{i}",
                         asset_type="nginx", credential_id="cred"))
        db.get(CollectionJob, "job").asset_ids = assets
        db.commit()
    lock = Lock()
    handshakes = peak = 0

    @asynccontextmanager
    async def connect(**_):
        nonlocal handshakes, peak
        with lock:
            handshakes += 1
            peak = max(peak, handshakes)
        await asyncio.sleep(.25)
        with lock:
            handshakes -= 1

        async def run(*args, **kwargs):
            return SimpleNamespace(stdout="ok", stderr="", exit_status=0)
        yield SimpleNamespace(run=run)

    monkeypatch.setitem(sys.modules, "asyncssh", SimpleNamespace(connect=connect))
    assert work(sessions, tmp_path)["success_assets"] == 16
    assert 1 < peak <= 8

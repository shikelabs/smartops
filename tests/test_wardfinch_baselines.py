"""Exercise explicit file checks with local synthetic observations, never SSH."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import gzip
from threading import Barrier

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from center.backend.app.collector.runner import CommandOutput, FileRawLogStore
from center.backend.app.db.session import get_session
from center.backend.app.main import app
from center.backend.app.models import Asset, CollectionJob, HostBaselineVersion, LicenseStatus, LogEvent, SystemAuditLog
from center.backend.app.services.collection_execution import CollectionExecutionError, execute_collection_job

TEMPLATE = "linux_file_integrity"
ROOT = "/api/security/baselines"
JOB = {"name": "File checks", "template_id": TEMPLATE, "asset_ids": ["host"]}
FIRST = "a" * 64 + "  /etc/hosts\n" + "b" * 64 + "  /etc/ssh/sshd_config\n"
SECOND = FIRST.replace("b" * 64, "c" * 64)


@pytest.fixture
def baseline_store(wardfinch_sessions, install_execution_license, monkeypatch):
    with wardfinch_sessions() as session:
        install_execution_license(session)
        session.add_all([
            Asset(asset_id="host", hostname="local", ip="192.0.2.15", asset_type="host_linux"),
            Asset(asset_id="edge", hostname="proxy", ip="192.0.2.16", asset_type="nginx"),
        ])
        session.commit()

    def scoped():
        with wardfinch_sessions() as session:
            yield session

    monkeypatch.setitem(app.dependency_overrides, get_session, scoped)
    monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "0")
    monkeypatch.setenv("SMARTOPS_CENTER_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("SMARTOPS_CENTER_ADMIN_PASSWORD", "test-fixture-admin")
    monkeypatch.setenv("SMARTOPS_CENTER_OPERATOR_USERNAME", "operator")
    monkeypatch.setenv("SMARTOPS_CENTER_OPERATOR_PASSWORD", "test-fixture-operator")

    def logged_in(name):
        client = TestClient(app)
        assert client.post("/api/auth/login", json={"username": name, "password": f"test-fixture-{name}"}).is_success
        return client
    return logged_in("admin"), logged_in("operator"), wardfinch_sessions


def _inspect(factory, tmp_path, job, stdout=FIRST, return_code=0):
    def read(asset_id, command, timeout):
        assert asset_id == "host" and timeout <= 15
        assert command == "sha256sum -- /etc/hosts /etc/ssh/sshd_config"
        return CommandOutput(stdout=stdout, stderr="" if not return_code else "test-private-diagnostic", exit_code=return_code)

    with factory() as session:
        return execute_collection_job(session, job, FileRawLogStore(tmp_path), read)[0]


def _overview(client):
    result = client.get(ROOT)
    assert result.status_code == 200
    assert result.headers["cache-control"] == "no-store"
    assert "192.0.2" not in result.text and "a" * 64 not in result.text
    assert result.json()["window_hours"] == 24
    [row] = result.json()["assets"]
    assert row["asset_id"] == "host"
    return row


def _job(client):
    created = client.post("/api/collection/jobs", json=JOB)
    assert created.status_code == 201
    return created.json()["job_id"]


def _publish(client, row, **changes):
    return client.post(ROOT + "/host", json={
        "expected_version": row["version"], "review_id": row["review_id"],
        "action": "publish", **changes,
    })


def test_manual_baseline_versioning_reports_drift_and_allows_audited_restore(baseline_store, tmp_path):
    admin, operator, factory = baseline_store
    assert TestClient(app).get(ROOT).status_code == 401
    assert _overview(admin)["status"] == "unassigned"
    assert admin.post("/api/collection/jobs", json={**JOB, "asset_ids": ["edge"]}).status_code == 422
    assert admin.post("/api/collection/jobs", json={**JOB, "asset_ids": []}).status_code == 422
    job = _job(admin)
    assert _overview(operator)["status"] == "incomplete"
    result = _inspect(factory, tmp_path, job)
    candidate = _overview(operator)
    assert candidate["status"] == "candidate" and candidate["version"] == 0
    assert candidate["run_id"] == result.collection_run_id
    assert _publish(operator, candidate).status_code == 403
    assert _publish(admin, candidate, digests={"forged": "a" * 64}).status_code == 422
    assert _publish(admin, candidate, review_id="0" * 64).status_code == 409
    assert _publish(admin, candidate).status_code == 201
    assert _publish(admin, candidate).status_code == 409
    matched = _overview(admin)
    assert matched["status"] == "matched" and matched["version"] == 1
    assert matched["changed_files"] == []
    assert _publish(admin, matched).status_code == 409

    _inspect(factory, tmp_path, job, SECOND)
    drift = _overview(admin)
    assert drift["status"] == "drift" and drift["changed_files"] == ["/etc/ssh/sshd_config"]
    assert _publish(admin, drift).status_code == 201
    updated = _overview(admin)
    assert updated["version"] == 2 and updated["previous_version"] == 1
    restored = _publish(admin, updated, action="restore")
    assert restored.status_code == 201
    after = _overview(admin)
    assert after["version"] == 3 and after["status"] == "drift"
    assert after["changed_files"] == ["/etc/ssh/sshd_config"]
    with factory() as session:
        entries = list(session.scalars(select(SystemAuditLog).where(
            SystemAuditLog.event_type == "host_baseline_reviewed"
        ).order_by(SystemAuditLog.audit_id)))
        assert [item.payload["action"] for item in entries] == ["publish", "publish", "restore"]
        assert all(item.actor_name == "admin" and item.object_id == "host" for item in entries)
        assert all("a" * 64 not in str(item.payload) for item in entries)


@pytest.mark.parametrize("broken", [
    None, [], {}, {"/etc/hosts": "a" * 64},
    {"/etc/hosts": "a" * 64, "/etc/ssh/sshd_config": "b" * 64, "/unexpected": "c" * 64},
    {"/etc/hosts": "a" * 64, "/etc/ssh/sshd_config": "z" * 64},
    {"/etc/hosts": "a" * 64, "/etc/ssh/sshd_config": 42},
])
def test_invalid_baseline_is_a_gap_and_blocks_publication(baseline_store, tmp_path, broken):
    admin, _, factory = baseline_store
    job = _job(admin)
    _inspect(factory, tmp_path, job)
    assert _publish(admin, _overview(admin)).status_code == 201
    _inspect(factory, tmp_path, job, SECOND)
    reviewed = _overview(admin)
    assert reviewed["status"] == "drift"
    with factory() as session:
        session.scalar(select(HostBaselineVersion)).file_hashes = broken
        session.commit()
    current = _overview(admin)
    assert current["status"] == "incomplete" and current["changed_files"] == []
    assert current["review_id"] is None and current["previous_version"] is None
    assert _publish(admin, reviewed).status_code == 409


def test_invalid_baseline_history_cannot_be_restored(baseline_store, tmp_path):
    admin, _, factory = baseline_store
    job = _job(admin)
    for sample in (FIRST, SECOND):
        _inspect(factory, tmp_path, job, sample)
        assert _publish(admin, _overview(admin)).status_code == 201
    reviewed = _overview(admin)
    assert reviewed["previous_version"] == 1
    with factory() as session:
        session.scalar(select(HostBaselineVersion).where(HostBaselineVersion.version == 1)).file_hashes = {}
        session.commit()
    current = _overview(admin)
    assert current["status"] == "matched" and current["previous_version"] is None
    assert _publish(admin, reviewed, action="restore").status_code == 409
    assert _overview(admin)["version"] == 2


@pytest.mark.parametrize("output,code", [
    ("", 1), (FIRST, 1), (FIRST + "test-private-diagnostic\n", 0),
    (FIRST.replace("/etc/hosts", "/tmp/other"), 0),
    (FIRST.splitlines()[0] + "\n" + FIRST.splitlines()[0], 0),
])
def test_failed_or_unexpected_output_cannot_reuse_a_good_baseline_or_leak_diagnostics(
    baseline_store, tmp_path, output, code,
):
    admin, _, factory = baseline_store
    job = _job(admin)
    _inspect(factory, tmp_path, job)
    old = _overview(admin)
    failed = _inspect(factory, tmp_path, job, output, code)
    assert failed.status == "failed"
    assert _overview(admin)["status"] == "incomplete"
    assert _publish(admin, old).status_code == 409
    assert all(b"test-private-diagnostic" not in gzip.decompress(f.read_bytes()) for f in tmp_path.rglob("*.gz"))
    with factory() as session:
        assert not any("test-private-diagnostic" in event.message for event in session.scalars(select(LogEvent)))


@pytest.mark.parametrize("change", ["disabled", "retargeted", "stale", "superseded", "revoked"])
def test_administrator_must_review_current_authorized_evidence(baseline_store, tmp_path, change):
    admin, _, factory = baseline_store
    job = _job(admin)
    _inspect(factory, tmp_path, job)
    old = _overview(admin)
    with factory() as session:
        if change == "disabled":
            session.get(CollectionJob, job).enabled = False
        if change == "retargeted":
            session.get(Asset, "host").ip = "192.0.2.123"
        if change == "stale":
            observed = datetime.now(timezone.utc) - timedelta(days=2)
            for row in session.scalars(select(LogEvent)):
                row.timestamp = observed
        if change == "revoked":
            session.scalar(select(LicenseStatus)).status = "disabled"
        session.commit()
    if change == "superseded":
        _inspect(factory, tmp_path, job, SECOND)
    if change in {"disabled", "retargeted", "revoked"}:
        with factory() as session, pytest.raises(CollectionExecutionError):
            execute_collection_job(session, job, FileRawLogStore(tmp_path), lambda *_: pytest.fail("must not run"))
    if change == "stale":
        assert _overview(admin)["status"] == "stale"
    assert _publish(admin, old).status_code == (403 if change == "revoked" else 409)
    assert _overview(admin)["version"] == 0


def test_file_baseline_cannot_be_added_by_supplementary_observation():
    from center.backend.app.agents.observation import ObservationRequest, _validated_template

    request = ObservationRequest(asset_ids=["host"], template_id=TEMPLATE, purpose="manual")
    with pytest.raises(ValueError, match="explicit"):
        _validated_template(request)


def test_brief_counts_actionable_file_checks_without_disclosing_host_or_file_evidence(baseline_store, tmp_path):
    admin, operator, factory = baseline_store

    def brief(*, changed=0, awaiting_review=0, incomplete=0, matched=0):
        result = operator.get("/api/dashboard/brief")
        assert result.status_code == 200
        assert result.headers["cache-control"] == "no-store"
        assert "a" * 64 not in result.text and "/etc/" not in result.text and "192.0.2." not in result.text
        assert result.json()["file_integrity"] == {
            "assigned": changed + awaiting_review + incomplete + matched, "changed": changed,
            "awaiting_review": awaiting_review, "incomplete": incomplete,
        }

    brief()
    job = _job(admin)
    brief(incomplete=1)
    _inspect(factory, tmp_path, job)
    brief(awaiting_review=1)
    assert _publish(admin, _overview(admin)).status_code == 201
    brief(matched=1)
    _inspect(factory, tmp_path, job, SECOND)
    brief(changed=1)
    _inspect(factory, tmp_path, job, "", 1)
    brief(incomplete=1)
    with factory() as session:
        session.get(CollectionJob, job).enabled = False
        session.commit()
    brief()


@pytest.mark.parametrize("change", ["disabled", "retargeted", "unbound", "revoked"])
def test_claimed_worker_rechecks_target_and_permission_before_any_file_read(baseline_store, tmp_path, change):
    from center.backend.app.models import CollectionRun
    from center.backend.app.services.collection_execution import execute_claimed_collection_run

    admin, _, factory = baseline_store
    job_id = _job(admin)
    with factory() as session:
        job = session.get(CollectionJob, job_id)
        if change == "disabled":
            job.enabled = False
        elif change == "retargeted":
            session.get(Asset, "host").ssh_port = 2222
        elif change == "unbound":
            job.baseline_targets = {}
        else:
            session.scalar(select(LicenseStatus)).status = "disabled"
        session.commit()

    with factory() as session, pytest.raises(CollectionExecutionError):
        execute_claimed_collection_run(
            session, CollectionRun(job_id=job_id, run_id="claimed", status="running"),
            FileRawLogStore(tmp_path), lambda *_: pytest.fail("file inspection was not authorized"),
        )


def test_two_reviewers_of_the_same_evidence_only_append_one_version(install_execution_license, tmp_path):
    from center.backend.app.db.session import create_engine_for_url, create_session_factory, initialize_database
    from center.backend.app.models import HostBaselineVersion
    from center.backend.app.schemas import CollectionJobCreate, HostBaselineReview
    from center.backend.app.services.collection_jobs import CollectionJobRepository
    from center.backend.app.services.host_baselines import BaselineConflict, list_baselines, review_baseline

    engine = create_engine_for_url(f"sqlite+pysqlite:///{tmp_path / 'race.db'}")
    try:
        initialize_database(engine)
        factory = create_session_factory(engine)
        with factory() as session:
            install_execution_license(session)
            session.add(Asset(asset_id="host", hostname="local", ip="192.0.2.15", asset_type="host_linux"))
            session.commit()
            job_id = CollectionJobRepository(session).create(CollectionJobCreate(**JOB)).job_id
        _inspect(factory, tmp_path / "logs", job_id)
        with factory() as session:
            [row] = list_baselines(session)["assets"]
        request = HostBaselineReview(action="publish", expected_version=0, review_id=row["review_id"])
        ready = Barrier(2)

        def review(actor_id):
            with factory() as session:
                ready.wait(timeout=10)
                try:
                    return review_baseline(session, "host", request, actor_id)["version"]
                except BaselineConflict:
                    return "conflict"

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert set(pool.map(review, (1, 2))) == {1, "conflict"}
        with factory() as session:
            [version] = session.scalars(select(HostBaselineVersion))
            assert version.actor_id in {1, 2} and version.version == 1
            [audit] = session.scalars(select(SystemAuditLog).where(SystemAuditLog.event_type == "host_baseline_reviewed"))
            assert audit.payload["version"] == 1
    finally:
        engine.dispose()


def test_baseline_write_revalidates_permissions_inside_service(baseline_store, tmp_path):
    from center.backend.app.models import HostBaselineVersion
    from center.backend.app.schemas import HostBaselineReview
    from center.backend.app.services.host_baselines import BaselineForbidden, review_baseline

    admin, _, factory = baseline_store
    _inspect(factory, tmp_path, _job(admin))
    row = _overview(admin)
    request = HostBaselineReview(action="publish", expected_version=0, review_id=row["review_id"])
    with factory() as session:
        session.scalar(select(LicenseStatus)).status = "disabled"
        session.commit()
        with pytest.raises(BaselineForbidden):
            review_baseline(session, "host", request, 1)
        assert session.scalar(select(HostBaselineVersion)) is None


LISTENER_TEMPLATE = "linux_tcp_listeners"
LISTENER_URL = "/api/security/listeners"
LISTENER_JOB = {**JOB, "name": "TCP listener scope", "template_id": LISTENER_TEMPLATE}
LISTENER_SAMPLE = "wf_tcp_v1 2 1 0\n"


def _listener_check(factory, tmp_path, job_id, message=LISTENER_SAMPLE, *, code=0, error=""):
    def read(key, command, timeout):
        assert key == "host" and timeout == 10
        assert "ss -H -lnt" in command
        return CommandOutput(message, error, code)

    with factory() as session:
        return execute_collection_job(session, job_id, FileRawLogStore(tmp_path), read)[0]


def _listener_row(client):
    result = client.get(LISTENER_URL)
    assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
    assert "192.0.2." not in result.text and "wf_tcp" not in result.text and "target_id" not in result.text
    [row] = result.json()["assets"]
    assert row["asset_id"] == "host"
    return row


def test_listener_scope_uses_adjacent_successful_samples_on_one_explicit_job(baseline_store, tmp_path):
    admin, operator, factory = baseline_store
    assert TestClient(app).get(LISTENER_URL).status_code == 401
    assert _listener_row(admin)["status"] == "unassigned"
    assert operator.post(LISTENER_URL, json={}).status_code == 405
    for targets in (["edge"], [], ["host", "host"]):
        assert admin.post("/api/collection/jobs", json={**LISTENER_JOB, "asset_ids": targets}).status_code == 422
    job = admin.post("/api/collection/jobs", json=LISTENER_JOB).json()["job_id"]
    assert _listener_row(operator)["status"] == "incomplete"
    _listener_check(factory, tmp_path, job)
    first = _listener_row(operator)
    assert first["status"] == "initial" and first["previous"] is None
    assert first["current"] == {"loopback": 2, "specific": 1, "wildcard": 0}
    _listener_check(factory, tmp_path, job, "wf_tcp_v1 1 1 1\n")
    row = _listener_row(operator)
    assert row["status"] == "wildcard_increase" and row["previous"] == first["current"]
    assert row["current"] == {"loopback": 1, "specific": 1, "wildcard": 1}
    assert row["previous_at"] == first["observed_at"]
    assert operator.get("/api/dashboard/brief").json()["tcp_listeners"] == {
        "assigned": 1, "changed": 1, "wildcard_increase": 1, "incomplete": 0,
    }
    _listener_check(factory, tmp_path, job, "wf_tcp_v1 1 1 1\n")
    assert _listener_row(operator)["status"] == "unchanged"
    _listener_check(factory, tmp_path, job, "wf_tcp_v1 1 3 1\n")
    assert _listener_row(operator)["status"] == "changed"
    second = admin.post("/api/collection/jobs", json=LISTENER_JOB).json()["job_id"]
    _listener_check(factory, tmp_path, second)
    assert _listener_row(operator)["status"] == "initial"
    _listener_check(factory, tmp_path, second, code=1)
    assert _listener_row(operator)["status"] == "incomplete"
    _listener_check(factory, tmp_path, second)
    assert _listener_row(operator)["status"] == "interrupted"
    assert _listener_row(operator)["previous"] is None
    assert operator.get("/api/dashboard/brief").json()["tcp_listeners"]["incomplete"] == 1
    with factory() as session:
        for event in session.scalars(select(LogEvent)):
            event.timestamp = datetime.now(timezone.utc) - timedelta(hours=26)
        session.commit()
    assert _listener_row(operator)["status"] == "stale"
    assert _listener_row(operator)["current"] is None


@pytest.mark.parametrize("message,code,stderr", [
    ("wf_tcp_v1 1 1 1\n192.0.2.24:443\n", 0, ""),
    ("wf_tcp_v1 -1 2 3", 0, ""),
    ("wf_tcp_v1 10000000000 0 0", 0, ""),
    ("", 0, ""),
    (LISTENER_SAMPLE, 1, ""),
    (LISTENER_SAMPLE, 0, "private diagnostics"),
])
def test_listener_template_rejects_unexpected_output_before_storage(
    baseline_store, tmp_path, message, code, stderr,
):
    admin, _, factory = baseline_store
    job = admin.post("/api/collection/jobs", json=LISTENER_JOB).json()["job_id"]
    result = _listener_check(factory, tmp_path, job, message, code=code, error=stderr)
    assert result.status == "failed" and result.events == []
    assert _listener_row(admin)["status"] == "incomplete"
    assert not list(tmp_path.rglob("*.gz"))
    with factory() as session:
        assert session.scalar(select(LogEvent)) is None


@pytest.mark.parametrize("change", ["unbound", "withdrawn", "address", "revoked", "switched"])
def test_listener_scope_never_extends_an_existing_job_or_a_model_request(baseline_store, tmp_path, change):
    from center.backend.app.agents.observation import ObservationRequest, _validated_template

    admin, _, factory = baseline_store
    job_id = admin.post("/api/collection/jobs", json=LISTENER_JOB).json()["job_id"]
    for purpose in ("manual", "diagnosis_followup"):
        request = ObservationRequest(
            asset_ids=["host"], template_id=LISTENER_TEMPLATE, purpose=purpose,
            job_id=job_id if purpose == "diagnosis_followup" else None,
        )
        with pytest.raises(ValueError, match="explicit"):
            _validated_template(request)
    with factory() as session:
        job = session.get(CollectionJob, job_id)
        if change == "unbound":
            job.baseline_targets = None
        elif change == "switched":
            job.template_id = TEMPLATE
        elif change == "withdrawn":
            job.enabled = False
        elif change == "address":
            session.get(Asset, "host").ip = "192.0.2.234"
        else:
            session.scalar(select(LicenseStatus)).status = "disabled"
        session.commit()
        with pytest.raises(CollectionExecutionError):
            execute_collection_job(session, job_id, FileRawLogStore(tmp_path), lambda *_: pytest.fail("outside scope"))


@pytest.mark.parametrize("text,code,expected", [
    ("", 0, "wf_tcp_v1 0 0 0"),
    ("LISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 5 [::1]:443 [::]:*\n"
     "LISTEN 0 1024 192.0.2.14:8080 0.0.0.0:*\nLISTEN 0 128 [2001:db8::1]:443 [::]:*\n"
     "LISTEN 0 4 *:80 *:*\nLISTEN 0 512 [::]:443 [::]:*\nLISTEN 0 2 0.0.0.0:25 0.0.0.0:*",
     0, "wf_tcp_v1 2 2 3"),
    ("warning: invalid input\nLISTEN 0 5 [::1]:443 [::]:*", 0, None),
    ("LISTEN 0 5 0.0.0.0:443 0.0.0.0:*", 1, None),
    ("LISTEN 0 5 placeholder:443 0.0.0.0:*", 0, None),
])
def test_listener_template_emits_only_class_counts_from_simulated_socket_statistics(text, code, expected):
    import subprocess
    from center.backend.app.collector.templates import default_collection_templates

    template = next(item for item in default_collection_templates() if item["id"] == LISTENER_TEMPLATE)
    assert template["requires_explicit_job"] and template["target_asset_types"] == ["host_linux"]
    [spec] = template["commands"]
    # The command stub reads only the test fixture. No socket table or real host is used.
    stub = "ss() { cat; return " + str(code) + "; }\n"
    output = subprocess.run(["sh", "-c", stub + spec["command"]], input=text, capture_output=True, text=True, timeout=3)
    assert output.stderr == ""
    if expected is None:
        assert output.returncode != 0 and output.stdout == ""
    else:
        assert output.returncode == 0 and output.stdout.strip() == expected

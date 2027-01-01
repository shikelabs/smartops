"""Run the Center profile workflow against the real HTTP, jobs and migration paths."""
import json
import re
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from center.backend.app.db.session import get_session
from center.backend.app.main import app
from center.backend.app.models import Asset, CollectionJob, SystemAuditLog
from tests.test_alembic_migrations import _upgrade, _upgrade_center_revision

URL = "/api/inspection/profiles"
HOST = {"asset_ids": ["host"]}
TABLES = {
    "inspection_profiles", "inspection_check_results", "software_inventory", "software_inventory_changes",
    "security_advisories", "software_advisory_matches", "host_metric_samples", "log_source_checkpoints",
    "detection_findings", "security_update_snapshots", "inspection_baselines",
}


@pytest.fixture
def fleet(wardfinch_sessions, install_execution_license, monkeypatch):
    with wardfinch_sessions() as db:
        install_execution_license(db)
        db.add_all([
            Asset(asset_id=key, hostname=key, ip=f"192.0.2.{i}", asset_type=kind)
            for i, (key, kind) in enumerate([("host", "host_linux"), ("node", "host_linux"), ("web", "nginx")], 1)
        ])
        db.commit()

    def session():
        with wardfinch_sessions() as db:
            yield db

    monkeypatch.setitem(app.dependency_overrides, get_session, session)
    monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "0")
    clients = []
    for user in ("admin", "operator"):
        monkeypatch.setenv(f"SMARTOPS_CENTER_{user.upper()}_USERNAME", user)
        monkeypatch.setenv(f"SMARTOPS_CENTER_{user.upper()}_PASSWORD", "test-only-" + user)
    for user in ("admin", "operator"):
        client = TestClient(app)
        assert client.post("/api/auth/login", json={"username": user, "password": "test-only-" + user}).is_success
        clients.append(client)
    return *clients, wardfinch_sessions


def enroll(admin, **args):
    data = HOST | args
    response = admin.post(URL + "/preview", json=data)
    assert response.status_code == 200, response.text
    result = admin.post(URL, json=data | {"preview_id": response.json()["preview_id"]})
    assert result.status_code == 201, result.text
    return result.json()


def test_inspection_plans_track_the_same_det_tasks():
    tasks = []
    for lang in ("zh-CN", "en-US"):
        root = Path("docs") / lang
        data = (root / "implementation-plan.md").read_text()
        rows = re.findall(r"^\| (DET-\d+) \| (P[012]) \| (planned|partial|verified) \|", data, re.M)
        assert [task for task, _, _ in rows] == [f"DET-{index:02d}" for index in range(1, 37)]
        tasks.append(rows)
        for page in ("host-inspections.md", "security-updates.md"):
            assert f"]({page})" in data and (root / page).is_file()
        assert "python -m tests.verify_inspection_linux" in data
        for gate in ("console", "capacity", "https"):
            assert f"tests/verify_inspection_{gate}.py" in data
    assert tasks[0] == tasks[1]


def test_security_guides_agree_with_publisher_and_backlog(monkeypatch):
    from center.backend.app.inspection import updates

    plans = []
    for locale in ("zh-CN", "en-US"):
        root = Path("docs") / locale
        plan = (root / "implementation-plan.md").read_text()
        rows = re.findall(r"^\| (SEC-\d+) \| (P[012]) \| (planned|partial|verified) \|", plan, re.M)
        assert [task for task, _, _ in rows] == [f"SEC-{index:02d}" for index in range(1, 14)]
        plans.append(rows)
        for page in ("host-inspections", "implementation-plan", "security-updates"):
            assert "](security-integrations.md)" in (root / f"{page}.md").read_text()
        guide = (root / "security-updates.md").read_text()
        example = json.loads(guide.split("```json\n", 1)[1].split("```", 1)[0])
        monkeypatch.setattr(updates.time, "time", lambda: example["issued_at"])
        manifest = updates.Manifest.model_validate(example)
        assert manifest.catalogs[0].lifecycle and manifest.catalogs[0].notices
    assert plans[0] == plans[1]


def test_migration_adds_empty_tables_preserving_legacy_jobs(tmp_path):
    url = "sqlite+pysqlite:///" + str(tmp_path / "profile.sqlite")
    _upgrade_center_revision(url, "b219ac673f40")
    engine = sa.create_engine(url)
    with engine.begin() as conn:
        conn.execute(sa.text("INSERT INTO collection_jobs (job_id,name,asset_ids,template_id,schedule,timezone,"
                             "enabled,created_at) VALUES ('kept','old','[]','linux_basic_collect','manual','UTC',true,CURRENT_TIMESTAMP)"))
    _upgrade("center", url)
    _upgrade("center", url)
    assert TABLES <= set(sa.inspect(engine).get_table_names())
    with engine.connect() as conn:
        assert conn.scalar(sa.text("SELECT count(*) FROM inspection_profiles")) == 0
        assert conn.scalar(sa.text("SELECT template_id FROM collection_jobs")) == "linux_basic_collect"


def test_admin_must_preview_exact_assignment_and_thresholds_before_creating(fleet):
    admin, operator, sessions = fleet
    assert TestClient(app).get(URL).status_code == 401
    assert operator.post(URL + "/preview", json=HOST).status_code == 403
    assert admin.post(URL, json=HOST).status_code == 422
    for ids in (["host", "host"], ["web"], ["absent"], []):
        assert admin.post(URL + "/preview", json={"asset_ids": ids}).status_code == 422
    resp = admin.post(URL + "/preview", json=HOST)
    assert resp.status_code == 200
    assert "192.0.2." not in resp.text and "command" not in resp.text
    preview = resp.json()
    assert {t["tier"] for t in preview["tiers"]} == {"fast", "security", "software", "daily"}
    assert {t["interval_minutes"] for t in preview["tiers"]} == {5, 30, 360, 1440}
    assert all(t["checks"] and t["requires"] for t in preview["tiers"])
    create = HOST | {"preview_id": preview["preview_id"]}
    for change in ({"asset_ids": ["node"]}, {"cpu_percent": 50}, {"tiers": ["daily"]}):
        assert admin.post(URL, json=create | change).status_code == 409
    with sessions() as db:
        assert not db.scalars(sa.select(CollectionJob)).first()
        db.get(Asset, "host").ssh_port = 2222
        db.commit()
    assert admin.post(URL, json=create).status_code == 409
    assert operator.get(URL).status_code == 200
    assert not admin.get(URL).json()["items"]


def test_preview_commit_binds_jobs_and_disallows_generic_collection_bypass(fleet):
    admin, operator, sessions = fleet
    profile = enroll(admin, asset_ids=["host", "node"], cpu_percent=85)
    assert len(profile["jobs"]) == 4
    assert profile["cpu_percent"] == 85
    assert admin.get(URL).json()["items"] == [profile]
    assert admin.post(URL + "/preview", json=HOST).status_code == 409
    with sessions() as db:
        assert db.scalar(sa.select(SystemAuditLog).filter_by(event_type="inspection_profile_created"))
        jobs = list(db.scalars(sa.select(CollectionJob)))
        assert len(jobs) == 4
        for job in jobs:
            assert job.enabled and job.next_run_at and set(job.baseline_targets) == {"host", "node"}
            assert job.template_id == "linux_fleet_" + next(k for k, v in profile["jobs"].items() if v == job.job_id)
    assert admin.post("/api/collection/jobs", json=HOST | {"name":"test", "template_id":"linux_fleet_fast"}).status_code == 422
    change = URL + "/" + profile["profile_id"] + "/disable"
    assert operator.post(change).status_code == 403
    assert admin.post(change).is_success
    with sessions() as db:
        assert not any(job.enabled for job in db.scalars(sa.select(CollectionJob)))
    assert admin.post("/api/collection/jobs/" + profile["jobs"]["fast"] + "/enable").status_code == 409
    assert enroll(admin, tiers=["fast"])["jobs"].keys() == {"fast"}

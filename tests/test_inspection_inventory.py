"""Use real worker claims and fixed, synthetic host replies. Never contact a customer host."""
import json

import pytest
from sqlalchemy import select

from center.backend.app.collector.runner import CommandOutput, FileRawLogStore
from center.backend.app.models import Asset, CollectionRun, InspectionCheckResult, SoftwareInventoryChange
from center.backend.app.services.collection_jobs import CollectionRunRepository
from center.backend.app.worker.collection import run_collection_job_worker
from tests.test_inspection_profiles import enroll, fleet


PACKAGES = (
    "deb\tlibssl3\t3.0.2-0ubuntu1.10\tamd64\topenssl\t3.0.2-0ubuntu1.10\n"
    "deb\tnginx\t1.22.1-1\tamd64\tnginx\t1.22.1-1\n"
    "deb\topenssh-server\t1:9.2p1-2\tamd64\topenssh\t1:9.2p1-2\n"
)
INVENTORY = {
    "platform": "os\tubuntu\t22.04\t5.15.0-100-generic\tx86_64\t1670000000\n",
    "packages": PACKAGES,
    "components": "active\tnginx\tnginx\t1.20.0\npresent\tjava\t-\t17.0.12\nactive\tredis\t-\t-\n",
    "reboot": "required\n",
}
SOFTWARE = "/api/assets/host/software"


def collect(sessions, tmp_path, job, replies, *, notify=None, source="manual"):
    calls = []

    def reply(asset_id, command, timeout):
        assert command.startswith("# wardfinch ") and 0 < timeout <= 45
        check = command.splitlines()[0].split()[-1]
        calls.append((asset_id, check))
        answer = replies[check]
        if callable(answer):
            answer = answer(asset_id, command)
        return CommandOutput(answer, "", 0) if isinstance(answer, str) else answer

    with sessions() as db:
        run = CollectionRunRepository(db).create_queued(job, source)
        result = run_collection_job_worker(db, run.run_id, FileRawLogStore(tmp_path), reply,
                                           notification_publisher=notify or (lambda _: None))
        assert calls
        assert run_collection_job_worker(db, run.run_id, FileRawLogStore(tmp_path), reply)["status"] == "ignored"
        return result


def test_software_snapshot_and_safe_delta_through_worker_and_http(fleet, tmp_path):
    admin, operator, sessions = fleet
    profile = enroll(admin, tiers=["software", "daily"])
    job = profile["jobs"]["software"]
    assert operator.get(SOFTWARE).json()["status"] == "pending"
    result = collect(sessions, tmp_path, job, INVENTORY)
    assert result["status"] == "success"
    response = operator.get(SOFTWARE, params={"limit": 2})
    assert response.headers["cache-control"] == "no-store"
    data = response.json()
    assert data["total"] == 3 and len(data["items"]) == 2 and data["changes"] == []
    assert data["platform"]["release"] == "22.04"
    assert "192.0.2." not in response.text
    components = {item["id"]: item for item in data["components"]}
    assert components["nginx"]["state"] == "mismatch"
    assert components["nginx"]["running"] == "1.20.0"
    assert components["openssl"]["installed"] == "3.0.2-0ubuntu1.10"
    assert components["java"]["installed"] == "17.0.12"
    assert components["redis"]["state"] == "unverified"
    assert len(components) >= 15
    assert operator.get(SOFTWARE, params={"q": "OPENSSH"}).json()["total"] == 1
    assert not list(tmp_path.rglob("*.gz"))
    assert "3.0.2" not in json.dumps(result)
    collect(sessions, tmp_path, job, INVENTORY)
    changed = PACKAGES.replace("1.10", "1.12").splitlines()[0:2]
    changed.append("deb\tpostgresql\t15.0-1\tamd64\tpostgresql\t15.0-1")
    collect(sessions, tmp_path, profile["jobs"]["daily"], INVENTORY | {"packages": "\n".join(changed)})
    data = admin.get(SOFTWARE).json()
    assert {item["kind"] for item in data["changes"]} == {"added", "changed", "removed"}
    assert data["platform"]["reboot"] == "required"
    with sessions() as db:
        assert len(list(db.scalars(select(SoftwareInventoryChange)))) == 1
        assert not any("ubuntu" in json.dumps(r.asset_results) for r in db.scalars(select(CollectionRun)))
        assert len(list(db.scalars(select(InspectionCheckResult)))) == 10
        db.get(Asset, "host").ip = "192.0.2.222"
        db.commit()
    assert operator.get(SOFTWARE).json()["status"] == "unassigned"
    assert "ubuntu" not in operator.get(SOFTWARE).text


@pytest.mark.parametrize("bad", [
    "", PACKAGES * 2, PACKAGES + "password=hunter2", CommandOutput(PACKAGES, "private-error", 1),
    CommandOutput(PACKAGES, "secret diagnostic", 0),
])
def test_partial_snapshot_does_not_remove_packages_or_persist_untrusted_output(fleet, tmp_path, bad):
    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    collect(sessions, tmp_path, job, INVENTORY)
    result = collect(sessions, tmp_path, job, INVENTORY | {"packages": bad})
    assert result["status"] == "partial_failure"
    data = operator.get(SOFTWARE).json()
    assert data["total"] == 3 and data["status"] == "incomplete" and not data["changes"]
    with sessions() as db:
        content = json.dumps([i.details for i in db.scalars(select(InspectionCheckResult))]) + json.dumps(result)
        assert not any(secret in content for secret in ("hunter2", "private-error", "secret diagnostic"))
    assert not list(tmp_path.rglob("*.gz"))


def test_rpm_epoch_and_distribution_are_retained(fleet, tmp_path):
    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    collect(sessions, tmp_path, job, INVENTORY | {
        "platform": "os\trhel\t9.4\t5.14.0-1.el9\tx86_64\t1670000000",
        "packages": "rpm\tredis\t1:7.2.2-1.el9\tx86_64\tredis\t1:7.2.2-1.el9\n",
    })
    data = operator.get(SOFTWARE).json()
    assert data["items"][0]["version"] == "1:7.2.2-1.el9"
    assert data["platform"]["distro"] == "rhel"


def test_bad_package_ecosystem_cannot_produce_success(fleet, tmp_path):
    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    resp = collect(sessions, tmp_path, job, INVENTORY | {
        "platform": "os\trhel\t9.4\t5.14.0-1.el9\tx86_64\t1670000000",
    })
    assert resp["status"] == "partial_failure"
    assert operator.get(SOFTWARE).json()["status"] == "incomplete"


def test_separately_assigned_checks_reject_direct_or_followup_templates(fleet):
    from center.backend.app.agents.observation import _validated_template, ObservationRequest
    from center.backend.app.schemas import CollectionJobCreate
    from center.backend.app.services.collection_jobs import CollectionJobRepository
    from center.backend.app.services.baseline_scope import InvalidBaselineTargets

    _, _, sessions = fleet
    params = {"template_id": "linux_fleet_software", "asset_ids": ["host"]}
    with pytest.raises(ValueError):
        _validated_template(ObservationRequest(**params, purpose="diagnosis_followup", requested_checks=["packages"]))
    with sessions() as db, pytest.raises(InvalidBaselineTargets):
        CollectionJobRepository(db).create(CollectionJobCreate(**params, name="illegal"))


def test_new_tier_uses_real_observation_dispatch_in_diagnosis_mode(fleet, monkeypatch):
    from center.backend.app.main import app, get_agent_runtime_mode, get_agent_task_enqueuer
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    queued = []
    monkeypatch.setitem(app.dependency_overrides, get_agent_runtime_mode, lambda: "diagnosis")
    monkeypatch.setitem(app.dependency_overrides, get_agent_task_enqueuer, lambda: queued.append)
    response = admin.post("/api/collection/jobs/" + job + "/run")
    assert response.status_code == 202
    with sessions() as db:
        run = db.scalar(select(CollectionRun).where(CollectionRun.job_id == job))
        assert run.agent_task_id and queued == [run.agent_task_id] and not run.requested_checks


def test_cleared_assignment_rejects_before_any_host_message(fleet, tmp_path):
    from center.backend.app.models import InspectionAssignment
    from center.backend.app.services.collection_execution import CollectionExecutionError
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    with sessions() as db:
        db.delete(db.get(InspectionAssignment, ("host", "software")))
        db.commit()
    with pytest.raises(CollectionExecutionError):
        collect(sessions, tmp_path, job, {})


def test_observed_process_and_declared_version_are_distinct_from_installed_metadata(fleet, tmp_path):
    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    collect(sessions, tmp_path, job, INVENTORY | {
        "components": (
            "active\tnginx\t-\t-\nactive\tnginx\tnginx\t1.20.0\n"
            "active\tjava\t-\t-\npresent\tjava\t-\t17.0.12\ncomplete\n"
        ),
    })
    by_id = {c["id"]: c for c in operator.get(SOFTWARE).json()["components"]}
    assert by_id["nginx"]["state"] == "mismatch"
    assert "declaration" in by_id["nginx"]["sources"]
    assert by_id["java"]["state"] == "unverified" and by_id["java"]["running"] is None
    assert by_id["java"]["installed"] == "17.0.12"
    findings = operator.get("/api/security/findings").json()["items"]
    assert [f["rule_id"] for f in findings] == ["component_mismatch"]


def test_software_refresh_preserves_a_fresh_daily_reboot_observation_only_within_scope(fleet, tmp_path):
    admin, operator, sessions = fleet
    profile = enroll(admin, tiers=["daily", "software"])
    collect(sessions, tmp_path, profile["jobs"]["daily"], INVENTORY)
    collect(sessions, tmp_path, profile["jobs"]["software"], INVENTORY)
    data = operator.get(SOFTWARE).json()
    assert data["platform"]["reboot"] == "required" and data["reboot_observed_at"]
    collect(sessions, tmp_path, profile["jobs"]["software"], INVENTORY | {
        "platform": INVENTORY["platform"].replace("1670000000", "1670009999")})
    data = operator.get(SOFTWARE).json()
    assert data["platform"]["reboot"] == "unknown" and data["reboot_observed_at"] is None
    collect(sessions, tmp_path, profile["jobs"]["daily"], INVENTORY | {"reboot": CommandOutput("", "", 43)})
    data = operator.get(SOFTWARE).json()
    assert data["platform"]["reboot"] == "unknown" and data["status"] == "incomplete"


def test_process_name_alone_is_a_coverage_gap_while_package_inventory_is_fresh(fleet, tmp_path):
    from tests.test_inspection_security import get_check

    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    collect(sessions, tmp_path, job, INVENTORY)
    status = get_check(operator, "components")
    assert status["status"] == "incomplete"
    assert status["details"]["unverified_active"] == 1
    assert operator.get(SOFTWARE).json()["package_status"] == "current"
    assert "nginx" not in json.dumps(status["details"])


@pytest.mark.parametrize(("flood", "limit"), [("platform", 1_000_000), ("packages", 12_000_000),
                                              ("diagnostic", 16_384), (None, 0)])
def test_ssh_transport_bounds_streams_before_buffering_and_never_replays(
        fleet, tmp_path, monkeypatch, flood, limit):
    from contextlib import asynccontextmanager
    from types import SimpleNamespace
    import sys

    from center.backend.app.models import Credential
    from center.backend.app.services.credentials import encrypt_credential_secret
    from center.backend.app.worker.collection import get_collection_executor

    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    calls, closed, sizes = [], [], []

    class Stream:
        def __init__(self, value, unlimited=False):
            self.value, self.unlimited = value, unlimited

        async def read(self, n):
            if not 0 < n <= 65_536:
                raise ValueError("invalid read size")
            if self.unlimited:
                sizes.append(n)
                if sum(sizes) > limit + 1:
                    raise RuntimeError("unbounded read")
                return b"x" * n
            result, self.value = self.value[:n], self.value[n:]
            return result

    class Transport:
        async def run(self, command, **kwargs):
            calls.append("unbounded")
            raise RuntimeError("unexpected buffering")

        async def create_process(self, command, *, encoding):
            assert encoding is None
            name = command.splitlines()[0].split()[-1]
            calls.append(name)

            async def wait_closed():
                return None

            return SimpleNamespace(
                stdout=Stream(INVENTORY[name].encode(), flood == name),
                stderr=Stream(b"", flood == "diagnostic"),
                exit_status=0, wait_closed=wait_closed, close=lambda: closed.append(name),
            )

    @asynccontextmanager
    async def connect(**kwargs):
        yield Transport()

    monkeypatch.setitem(sys.modules, "asyncssh", SimpleNamespace(connect=connect))
    with sessions() as db:
        db.add(Credential(credential_id="read", name="read", username="reader", auth_type="password",
                          encrypted_secret=encrypt_credential_secret("password", {"password": "temporary-only"})))
        db.flush()
        db.get(Asset, "host").credential_id = "read"
        db.commit()
        run = CollectionRunRepository(db).create_queued(job, "manual")
        result = run_collection_job_worker(db, run.run_id, FileRawLogStore(tmp_path), get_collection_executor(db))
    assert calls == closed
    if flood is None:
        assert calls == ["platform", "packages", "components"] and result["status"] == "success"
        assert operator.get(SOFTWARE).json()["total"] == 3
    else:
        assert calls == (["platform", "packages"] if flood == "packages" else ["platform"])
        assert sum(sizes) == limit + 1
        assert result["status"] in {"partial_failure", "failed"}
        assert not operator.get(SOFTWARE).json()["items"]

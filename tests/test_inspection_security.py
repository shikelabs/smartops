"""Identity and configuration evidence is tied to an explicit, licensed target generation."""
from datetime import datetime, timedelta
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from center.backend.app.collector.runner import CommandOutput
from center.backend.app.models import Asset, InspectionCheckResult, SystemAuditLog
from tests.test_inspection_health import FAST, events, findings
from tests.test_inspection_inventory import collect, INVENTORY
from tests.test_inspection_profiles import enroll, fleet


def digest(char):
    return char * 64


SECURITY = {
    "accounts": f"users\t30\t{digest('a')}\nadmins\t2\t{digest('b')}\nuid_zero\t1\nkeys\tok\t600\t{digest('c')}\n",
    "file_policy": "".join(f"{key}\tok\t644\t{digest('d')}\n" for key in ("hosts", "passwd", "group", "sshd")),
    "ssh_policy": "root\tprohibit-password\npassword\tno\npublickey\tyes\nempty\tno\ncomplex\t0\n",
    "bindings": "wf_tcp_v1 3 4 2\n",
    "network_policy": f"connections\t17\nfirewall\tnft\t{digest('e')}\n",
    "authentication": events("normal", source="auth"),
}
PATH = "/api/assets/host/inspection"


def get_check(client, check, path=PATH):
    response = client.get(path)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return next(c for tier in response.json()["tiers"] for c in tier["checks"] if c["check_id"] == check)


def review(client, check, item, action="publish", path=PATH):
    b = item["baseline"]
    return client.post(path + "/baselines/" + check, json={
        "action": action, "expected_version": b["version"], "review_id": b["review_id"],
    })


def test_review_requires_permission_current_evidence_and_explicit_confirmation(fleet, tmp_path):
    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["security"])["jobs"]["security"]
    assert get_check(admin, "accounts")["status"] == "pending"
    assert collect(sessions, tmp_path, job, SECURITY)["status"] == "success"
    candidate = get_check(operator, "accounts")
    assert candidate["baseline"]["status"] == "candidate"
    assert candidate["details"]["users"] == 30
    assert digest("a") not in json.dumps(candidate)
    assert review(operator, "accounts", candidate).status_code == 403
    collect(sessions, tmp_path, job, SECURITY)
    assert review(admin, "accounts", candidate).status_code == 409
    current = get_check(admin, "accounts")
    assert review(admin, "accounts", current).status_code == 201
    assert review(admin, "accounts", current).status_code == 409
    assert get_check(admin, "accounts")["baseline"]["status"] == "approved"
    collect(sessions, tmp_path, job, SECURITY)
    assert get_check(admin, "accounts")["baseline"]["status"] == "match"
    assert "account_change" not in findings(sessions)
    change = SECURITY["accounts"].replace("30", "31").replace(digest("a"), digest("f"))
    collect(sessions, tmp_path, job, SECURITY | {"accounts": change})
    drift = get_check(admin, "accounts")
    assert drift["baseline"]["status"] == "drift" and "users" in drift["baseline"]["changes"]
    assert "account_change" in findings(sessions)
    assert review(admin, "accounts", drift).status_code == 201
    latest = get_check(admin, "accounts")
    assert latest["baseline"]["version"] == 2 and latest["baseline"]["can_restore"]
    assert review(admin, "accounts", latest, "restore").status_code == 201
    restored = get_check(admin, "accounts")["baseline"]
    assert restored["version"] == 3 and restored["status"] == "drift"


def test_cross_check_drift_static_config_and_log_findings_do_not_preserve_secrets(fleet, tmp_path):
    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["security"])["jobs"]["security"]
    collect(sessions, tmp_path, job, SECURITY)
    for check in ("accounts", "file_policy", "ssh_policy", "bindings", "network_policy"):
        assert review(admin, check, get_check(admin, check)).status_code == 201
    changed = {
        "accounts": SECURITY["accounts"].replace("admins\t2", "admins\t3").replace(digest("c"), digest("f"))
        .replace("uid_zero\t1", "uid_zero\t2"),
        "file_policy": SECURITY["file_policy"].replace("644", "666", 1).replace(digest("d"), digest("b")),
        "ssh_policy": SECURITY["ssh_policy"].replace("prohibit-password", "yes"),
        "bindings": "wf_tcp_v1 3 4 5\n",
        "network_policy": f"connections\t200\nfirewall\tnft\t{digest('d')}\n",
        "authentication": events("normal", *(["Failed password for test-secret-42"] * 6),
                                 "Accepted publickey for root from 192.0.2.25", source="auth", size=2200),
    }
    assert collect(sessions, tmp_path, job, changed)["status"] == "success"
    assert {"privilege_change", "authorized_keys_change", "extra_uid_zero", "file_change", "file_writable",
            "ssh_config_change", "ssh_root", "listener_change", "firewall_change", "connection_surge",
            "auth_failure", "auth_root"} <= set(findings(sessions))
    response = operator.get(PATH)
    assert not any(s in response.text for s in ["192.0.2.", "test-secret", digest("d"), digest("f")])
    with sessions() as db:
        assert "test-secret" not in json.dumps([r.details for r in db.scalars(select(InspectionCheckResult))])
        assert digest("a") not in str(list(db.scalars(select(SystemAuditLog))))


@pytest.mark.parametrize(("check", "bad", "status"), [
    ("accounts", "users\t1\tpassword=forbidden", "invalid"),
    ("file_policy", SECURITY["file_policy"].splitlines()[0], "invalid"),
    ("ssh_policy", SECURITY["ssh_policy"] + "command\tuntrusted\n", "invalid"),
    ("bindings", "wf_tcp_v1 1 2 3\nufw deny", "invalid"),
    ("network_policy", "connections\t200\nfirewall\tdenied\t-\n", "incomplete"),
    ("authentication", CommandOutput("", "test-secret", 43), "denied"),
])
def test_invalid_and_partial_checks_cannot_be_approved(fleet, tmp_path, check, bad, status):
    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["security"])["jobs"]["security"]
    collect(sessions, tmp_path, job, SECURITY | {check: bad})
    item = get_check(operator, check)
    assert item["status"] == status
    assert not item.get("baseline", {}).get("review_id")
    assert get_check(admin, "bindings" if check != "bindings" else "accounts")["status"] == "ok"
    coverage = operator.get("/api/security/coverage").json()["inspections"]
    assert coverage["applicable"] == 2 and coverage["assigned"] == 1
    assert coverage["tiers"]["security"]["incomplete"] == 1
    assert coverage["tiers"]["security"]["unassigned"] == 1


def test_coverage_current_targets_only_and_evidence_ages_out(fleet, tmp_path):
    admin, operator, sessions = fleet
    jobs = enroll(admin)["jobs"]
    for tier, data in (("fast", FAST), ("software", INVENTORY), ("security", SECURITY), ("daily", INVENTORY)):
        collect(sessions, tmp_path, jobs[tier], data)
    assert get_check(operator, "resources")["status"] == "incomplete"
    assert get_check(operator, "packages")["details"] == {"count": 3}
    assert get_check(operator, "accounts", "/api/assets/web/inspection")["status"] == "not_applicable"
    with sessions() as db:
        for row in db.scalars(select(InspectionCheckResult)):
            row.observed_at -= timedelta(days=4)
        db.commit()
    assert get_check(admin, "file_policy")["status"] == "stale"
    assert not get_check(admin, "file_policy")["baseline"].get("review_id")
    with sessions() as db:
        db.get(Asset, "host").ssh_port = 9998
        db.commit()
    row = get_check(admin, "accounts")
    assert row["status"] == "unassigned" and not row["details"]
    assert operator.get("/api/security/coverage").json()["inspections"]["assigned"] == 0


def test_rule_catalog_includes_fleet_inputs_but_no_commands(fleet):
    from center.backend.app.inspection.software import NAMES

    admin, operator, _ = fleet
    enroll(admin, tiers=["security", "fast"])
    response = operator.get("/api/security/rules")
    assert response.status_code == 200
    assert "command" not in response.text and "192.0.2." not in response.text
    tiers = {s["tier"]: s for s in response.json()["inspection"]}
    assert tiers["fast"]["assigned"] == 1 and tiers["daily"]["assigned"] == 0
    assert "auth_failure" in tiers["security"]["rules"]["authentication"]
    assert "service_down" in tiers["fast"]["rules"]["services"]
    assert "vendor_advisory" in tiers["software"]["rules"]["packages"]
    for locale in ("en-US", "zh-CN"):
        path = Path(__file__).resolve().parents[1] / "center/frontend/src/locales" / locale / "inspection.json"
        labels = json.loads(path.read_text(encoding="utf-8"))
        assert all(labels["component_" + name] for name in NAMES)
        for tier, spec in tiers.items():
            assert labels[f"tier_{tier}"] and labels[f"cadence_{tier}"]
            for check, rules in spec["rules"].items():
                assert labels[f"check_{check}"] and all(labels[f"rule_{rule}"] for rule in rules)


def test_component_command_distinguishes_missing_process_tool_and_read_failure():
    import subprocess
    from center.backend.app.inspection.software import COMPONENTS

    result = subprocess.run(["/bin/sh", "-c", COMPONENTS], env={"PATH": "/nonexistent"}, capture_output=True)
    assert result.returncode == 44


def test_aborted_batch_cannot_leave_prior_evidence_reviewable(fleet, tmp_path):
    from center.backend.app.models import CollectionRun
    from center.backend.app.services.collection_jobs import CollectionRunRepository

    admin, operator, sessions = fleet
    job = enroll(admin, asset_ids=["host", "node"], tiers=["security"])["jobs"]["security"]
    collect(sessions, tmp_path, job, SECURITY)
    previous = get_check(admin, "accounts")
    assert previous["status"] == "ok"

    def fail_second(asset_id, command):
        if asset_id == "node":
            raise RuntimeError("synthetic-private-error")
        return SECURITY["accounts"]

    with pytest.raises(RuntimeError, match="synthetic-private-error"):
        collect(sessions, tmp_path, job, SECURITY | {"accounts": fail_second})
    with sessions() as db:
        failed = db.scalar(select(CollectionRun).where(CollectionRun.job_id == job, CollectionRun.status == "failed"))
        interrupted = db.scalars(select(InspectionCheckResult).where(InspectionCheckResult.run_id == failed.run_id)).all()
        assert len(interrupted) == 2 * len(SECURITY)
        assert all(row.status == "interrupted" and not row.details for row in interrupted)
        assert "synthetic-private-error" not in str(failed.error_summary)
        assert not CollectionRunRepository(db).finish(
            failed.run_id, status="failed", total_assets=2, success_assets=0, failed_assets=2, lease_token="old",
        )
    for name in ("host", "node"):
        row = get_check(operator, "accounts", f"/api/assets/{name}/inspection")
        assert row["status"] == "interrupted" and not row["details"]
        assert not row["baseline"].get("review_id")
    assert review(admin, "accounts", previous).status_code == 409
    collect(sessions, tmp_path, job, SECURITY)
    assert get_check(admin, "accounts")["status"] == "ok"


def test_authentication_burst_spanning_continuous_reads_is_observed_once(fleet, tmp_path):
    from center.backend.app.models import LogSourceCheckpoint

    admin, _, sessions = fleet
    job = enroll(admin, tiers=["security"])["jobs"]["security"]
    lines = ["Failed password for synthetic-private-user"] * 5

    def read(n):
        collect(sessions, tmp_path, job, SECURITY | {
            "authentication": events(*lines[:n], source="auth", size=200 * n)})

    read(3)
    assert "auth_failure" not in findings(sessions)
    read(5)
    first = findings(sessions)["auth_failure"]
    assert first.evidence["facts"]["count"] == 5
    assert first.evidence["facts"]["window_minutes"] == 30
    assert get_check(admin, "authentication")["details"]["categories"]["auth_failure"]["count"] == 2
    read(5)
    assert findings(sessions)["auth_failure"].run_id == first.run_id
    with sessions() as db:
        state = db.scalar(select(LogSourceCheckpoint)).state
        assert "synthetic-private-user" not in json.dumps(state)
        assert len(state["recent_failures"]) <= 4


def test_old_or_rotated_log_failures_do_not_count_toward_a_new_burst(fleet, tmp_path):
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["security"])["jobs"]["security"]
    messages = ["Failed password for synthetic"] * 5
    old = events(*messages, start=-3 * 3600, source="auth")
    collect(sessions, tmp_path, job, SECURITY | {"authentication": old})
    assert get_check(admin, "authentication")["details"]["categories"]["auth_failure"]["count"] == 5
    assert "auth_failure" not in findings(sessions)
    for inode in (81, 82):
        fresh = events(*messages[:3], source="auth", inode=inode)
        collect(sessions, tmp_path, job, SECURITY | {"authentication": fresh})
    assert "auth_failure" not in findings(sessions)


def test_undated_authentication_records_are_never_a_confirmed_timed_burst(fleet, tmp_path):
    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["security"])["jobs"]["security"]
    text = "secure\t41\t800\n" + "Dec 31 01:10:32 host sshd: Failed password for example\n" * 5 + "WF_END\n"
    collect(sessions, tmp_path, job, SECURITY | {"authentication": text})
    finding = findings(sessions)["auth_failure"]
    assert finding.severity == "medium" and finding.evidence["facts"]["unknown_time"] == 5
    assert "window_minutes" not in finding.evidence["facts"]
    assert get_check(operator, "authentication")["status"] == "incomplete"


def test_failed_read_breaks_the_authentication_window_even_if_the_next_file_overlaps(fleet, tmp_path):
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["security"])["jobs"]["security"]
    messages = ["Failed password for synthetic"] * 5
    for read in (events(*messages[:3], source="auth"), CommandOutput("", "", 43),
                 events(*messages, source="auth", size=2100)):
        collect(sessions, tmp_path, job, SECURITY | {"authentication": read})
    item = get_check(admin, "authentication")
    assert item["status"] == "incomplete" and item["details"]["continuity"] == "interrupted"
    assert item["details"]["count"] == 2
    assert "auth_failure" not in findings(sessions)
    collect(sessions, tmp_path, job, SECURITY | {"authentication": events(*messages, "later", source="auth", size=2200)})
    item = get_check(admin, "authentication")
    assert item["status"] == "ok" and item["details"]["count"] == 1


def test_repeated_journal_boundary_is_ambiguous_until_a_new_unique_anchor(fleet, tmp_path):
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["security"])["jobs"]["security"]
    same = events("Failed password for synthetic", source="journal").splitlines()[1]
    distinct = events("distinct event", source="journal", start=1).splitlines()[1]

    def read(lines):
        raw = "journal\t40\t0\n" + "\n".join(lines) + "\nWF_END\n"
        collect(sessions, tmp_path, job, SECURITY | {"authentication": raw})
        return get_check(admin, "authentication")

    read([same])
    result = read([same, same, distinct])
    assert result["status"] == "incomplete"
    assert result["details"]["continuity"] == "ambiguous"
    assert result["details"]["count"] == 1 and "auth_failure" not in findings(sessions)
    assert read([same, same, distinct])["status"] == "ok"

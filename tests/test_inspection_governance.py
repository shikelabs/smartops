"""Review and recovery are Center-local and bound to fresh, authorized evidence."""
from datetime import datetime, timedelta
import json

import pytest
from sqlalchemy import select

from center.backend.app.collector.runner import CommandOutput
from center.backend.app.models import (
    AgentTask, ApprovalRequest, Asset, CollectionRun, DetectionFinding, InspectionCheckResult, SystemAuditLog,
)
from tests.test_inspection_profiles import enroll, fleet
from tests.test_inspection_inventory import collect, INVENTORY
from tests.test_inspection_health import FAST, events, stats
from tests.test_inspection_security import SECURITY, get_check, review
from tests.test_inspection_updates import URL as UPDATES, issuer, manifest, signed

URL = "/api/security/findings"
REPORT = "/api/security/inspection-report"


def rows(client, **params):
    response = client.get(URL, params=params)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return response.json()["items"]


def detail(client, row):
    response = client.get(URL + "/" + row["finding_id"])
    assert response.status_code == 200, response.text
    return response.json()


def decide(client, item, action, **fields):
    return client.post(URL + "/" + item["finding_id"] + "/review",
                       json={"action": action, "review_id": item["review_id"], **fields})


def disk(admin, sessions, tmp_path, *, assets=None):
    job = enroll(admin, asset_ids=assets or ["host"], tiers=["fast"])["jobs"]["fast"]
    collect(sessions, tmp_path, job, FAST | {"resources": stats(0, disk=96)})
    return job, detail(admin, rows(admin, asset_id="host", severity="high")[0])


def test_support_and_counter_evidence_are_proven_and_do_not_resolve_a_finding(fleet, tmp_path):
    admin, operator, sessions = fleet
    job, item = disk(admin, sessions, tmp_path)
    investigation = item["investigation"]
    assert investigation["support"] == {
        "run_id": item["run_id"], "check_id": "resources", "observed_at": item["observed_at"],
    }
    assert investigation["alternative"] == "temporary_load"
    assert investigation["counter"] is None
    collect(sessions, tmp_path, job, FAST | {"resources": stats(1, disk=91)})
    assert detail(operator, item)["investigation"]["counter"] is None
    collect(sessions, tmp_path, job, FAST | {"resources": stats(2, disk=52)})
    fresh = detail(operator, item)
    counter = fresh["investigation"]["counter"]
    assert counter["check_id"] == "resources" and counter["run_id"] != fresh["run_id"]
    assert fresh["state"] == "open" and not fresh["can_resolve"] and "resolve" not in fresh["actions"]
    with sessions() as db:
        db.get(InspectionCheckResult, (counter["run_id"], "host", "resources")).status = "invalid"
        db.commit()
    assert detail(operator, item)["investigation"]["counter"] is None


@pytest.mark.parametrize("broken", ["run", "target", "job", "version", "time", "missing"])
def test_orphaned_evidence_is_never_presented_as_proof_or_used_for_a_decision(fleet, tmp_path, broken):
    admin, operator, sessions = fleet
    _, item = disk(admin, sessions, tmp_path, assets=["host", "node"])
    other = rows(admin, asset_id="node")[0]
    with sessions() as db:
        ref = db.get(InspectionCheckResult, (item["run_id"], "host", "resources"))
        if broken == "run":
            db.get(CollectionRun, item["run_id"]).status = "failed"
        elif broken == "target":
            ref.target_id = "wrong"
        elif broken == "job":
            ref.job_id = "other"
        elif broken == "version":
            ref.version += 1
        elif broken == "time":
            ref.observed_at += timedelta(minutes=2)
        else:
            db.delete(ref)
        db.commit()
    current = detail(operator, item)
    assert current["investigation"]["support"] is None
    assert current["facts"] == {} and current["actions"] == [] and not current["can_resolve"]
    assert decide(admin, item, "confirm").status_code == 409
    assert not detail(operator, other)["related"]


def test_rule_review_counts_decisions_once_in_the_active_scope(fleet, tmp_path):
    admin, operator, sessions = fleet
    job, item = disk(admin, sessions, tmp_path, assets=["host", "node"])
    assert decide(admin, item, "false_positive", hours=4, reason="incorrect_match").status_code == 201
    collect(sessions, tmp_path, job, FAST | {"resources": stats(1, disk=93)})
    def report():
        return operator.get(REPORT, params={"days": 7}).json()["rule_review"]
    assert report() == [{"rule_id": "disk_high", "new": 2, "upgraded": 0, "resolved": 0,
                         "false_positive": 1, "verification_failed": 0, "reviewed": 1}]
    with sessions() as db:
        db.get(Asset, "host").ip = "192.0.2.100"
        db.commit()
    remaining = report()[0]
    assert remaining["new"] == 1 and remaining["reviewed"] == remaining["false_positive"] == 0


def test_no_silent_closure_stale_review_or_execution_takeover(fleet, tmp_path, monkeypatch):
    admin, operator, sessions = fleet
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "diagnosis")
    job, finding = disk(admin, sessions, tmp_path)
    assert finding["rule_id"] == "disk_high" and finding["revision"] == 1
    assert decide(operator, finding, "confirm").status_code == 403
    assert decide(admin, finding, "resolve").status_code == 409
    for action in ("confirm", "plan", "start", "verify"):
        previous = finding
        assert decide(admin, finding, action).status_code == 201
        finding = detail(operator, finding)
        assert previous["review_id"] != finding["review_id"]
        assert decide(admin, previous, action).status_code == 409
    assert finding["state"] == "verifying" and not finding["can_resolve"]
    for bad in (CommandOutput("", "test-secret", 43), stats(1, memory=4000)):
        collect(sessions, tmp_path, job, FAST | {"resources": bad})
        assert not detail(admin, finding)["can_resolve"]
    collect(sessions, tmp_path, job, FAST | {"resources": stats(2)})
    collect(sessions, tmp_path, job, FAST | {"resources": stats(3)})
    latest = detail(admin, finding)
    assert latest["can_resolve"] and latest["state"] == "verifying"
    assert latest["verification_run"] != latest["run_id"]
    assert decide(admin, finding, "resolve").status_code == 409
    assert decide(admin, latest, "resolve").status_code == 201
    assert not rows(admin, state="open")
    assert len(rows(admin, state="resolved")) == 1
    assert len(detail(admin, latest)["history"]) == 5
    collect(sessions, tmp_path, job, FAST | {"resources": stats(4, disk=92)})
    row = rows(admin, state="open")[0]
    assert row["revision"] == 2 and row["finding_id"] == latest["finding_id"]
    with sessions() as db:
        assert not db.scalar(select(ApprovalRequest)) and not db.scalar(select(AgentTask))
        assert len(list(db.scalars(select(SystemAuditLog).where(
            SystemAuditLog.event_type == "inspection_finding_reviewed")))) == 5


@pytest.mark.parametrize("action", ["exception", "maintenance", "accept", "false_positive"])
def test_time_limited_exception_keeps_evidence_and_expires(fleet, tmp_path, action):
    admin, operator, sessions = fleet
    job, row = disk(admin, sessions, tmp_path)
    for fields in ({}, {"hours": 99999, "reason": "known_change"},
                   {"hours": 1, "reason": "private-secret"}):
        assert decide(admin, row, action, **fields).status_code == 422
    assert decide(admin, row, action, hours=2, reason="known_change").status_code == 201
    collect(sessions, tmp_path, job, FAST | {"resources": stats(1, disk=95)})
    saved = detail(operator, row)
    assert saved["until"] and saved["state"] != "open" and saved["revision"] == 1
    with sessions() as db:
        db.get(DetectionFinding, row["finding_id"]).until = datetime.utcnow() - timedelta(seconds=2)
        db.commit()
    assert detail(operator, row)["state"] == "open"
    assert rows(operator, state="open")[0]["expired"]
    collect(sessions, tmp_path, job, FAST | {"resources": stats(2, disk=94)})
    assert detail(admin, row)["revision"] == 2


def test_evidence_history_is_filtered_to_active_profile_and_generation(fleet, tmp_path):
    admin, operator, sessions = fleet
    job, row = disk(admin, sessions, tmp_path, assets=["host", "node"])
    collect(sessions, tmp_path, job, FAST | {
        "resources": stats(1, disk=91), "system_events": events("all fine", "Out of memory: test-secret"),
    })
    current = detail(admin, row)
    assert {"node", "host"} == {x["asset_id"] for x in current["related"]}
    assert all(r["run_id"] and r["rule_id"] for r in current["related"])
    assert "test-secret" not in json.dumps(current) and "192.0.2." not in json.dumps(current)
    assert len(rows(admin, severity="high", limit=2, offset=2)) == 2
    assert admin.get(URL, params={"limit": 10000}).status_code == 422
    with sessions() as db:
        db.get(Asset, "node").ip = "192.0.2.244"
        db.commit()
    assert "node" not in {r["asset_id"] for r in detail(operator, row)["related"]}
    assert len(rows(admin)) == 2
    profile = admin.get("/api/inspection/profiles").json()["items"][0]["profile_id"]
    assert admin.post(f"/api/inspection/profiles/{profile}/disable").is_success
    assert operator.get(URL + "/" + row["finding_id"]).status_code == 404
    assert decide(admin, current, "confirm").status_code == 404
    assert not rows(admin)


def test_drift_needs_new_evidence_after_approval(fleet, tmp_path):
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["security"])["jobs"]["security"]
    collect(sessions, tmp_path, job, SECURITY)
    assert review(admin, "bindings", get_check(admin, "bindings")).is_success
    changed = SECURITY | {"bindings": "wf_tcp_v1 3 4 6\n"}
    collect(sessions, tmp_path, job, changed)
    item = detail(admin, rows(admin)[0])
    assert decide(admin, item, "verify").is_success
    assert review(admin, "bindings", get_check(admin, "bindings")).is_success
    assert not detail(admin, item)["can_resolve"]
    collect(sessions, tmp_path, job, changed)
    assert detail(admin, item)["can_resolve"]
    with sessions() as db:
        for row in db.scalars(select(InspectionCheckResult)):
            row.observed_at -= timedelta(days=1)
        db.commit()
    assert not detail(admin, item)["can_resolve"]


def test_advisory_missing_or_replaced_without_positive_vendor_evidence_never_clears(fleet, issuer, tmp_path):
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    assert admin.post(UPDATES + "/import", json=signed(issuer, manifest())).is_success
    collect(sessions, tmp_path, job, INVENTORY)
    item = detail(admin, next(x for x in rows(admin) if x["rule_id"] == "vendor_advisory"))
    assert decide(admin, item, "verify").is_success
    newer = manifest(8)
    newer["catalogs"][0]["notices"].pop(0)
    assert admin.post(UPDATES + "/import", json=signed(issuer, newer)).is_success
    collect(sessions, tmp_path, job, INVENTORY)
    assert not detail(admin, item)["can_resolve"]
    assert admin.post(UPDATES + "/import", json=signed(issuer, manifest(9))).is_success
    fixed = INVENTORY | {"packages": INVENTORY["packages"].replace("1.10", "1.13")}
    collect(sessions, tmp_path, job, fixed)
    assert detail(admin, item)["can_resolve"]


def test_reports_scope_severity_trends_and_no_raw_asset_data(fleet, tmp_path):
    admin, operator, sessions = fleet
    job, item = disk(admin, sessions, tmp_path)
    collect(sessions, tmp_path, job, FAST | {"resources": stats(1, disk=92)})
    for days in (1, 7):
        response = operator.get(REPORT, params={"days": days})
        assert response.status_code == 200, response.text
        data = response.json()
        assert len(data["trend"]) == days
        assert data["new"] == 1 and data["active_high"] == 1 and data["assets_affected"] == 1
        assert data["coverage"]["assigned"] == 1 and data["coverage"]["applicable"] == 2
        assert not any(value in response.text for value in ("192.0.2.", item["finding_id"], item["run_id"], "host\""))
    assert operator.get(REPORT, params={"days": 90}).status_code == 422


def test_reboot_needs_new_boot_and_cleared_indicator(fleet, tmp_path):
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["daily"])["jobs"]["daily"]
    collect(sessions, tmp_path, job, INVENTORY)
    item = detail(admin, next(r for r in rows(admin) if r["rule_id"] == "reboot_required"))
    assert decide(admin, item, "verify").is_success
    cleared = INVENTORY | {"reboot": "marker_absent"}
    collect(sessions, tmp_path, job, cleared)
    assert not detail(admin, item)["can_resolve"]
    rebooted = cleared | {"platform": cleared["platform"].replace("1670000000", "1710000000")}
    collect(sessions, tmp_path, job, rebooted)
    assert detail(admin, item)["can_resolve"]


def test_replayed_or_old_clean_log_does_not_confirm_recovery(fleet, tmp_path):
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["fast"])["jobs"]["fast"]
    collect(sessions, tmp_path, job, FAST | {"system_events": events("oom-killer")})
    item = detail(admin, rows(admin)[0])
    assert decide(admin, item, "verify").is_success
    old = events("oom-killer", "routine activity", size=2000)
    collect(sessions, tmp_path, job, FAST | {"system_events": old})
    assert not detail(admin, item)["can_resolve"]
    collect(sessions, tmp_path, job, FAST | {"system_events": old})
    assert not detail(admin, item)["can_resolve"]
    new_event = datetime.utcnow().isoformat() + "Z regular system activity"
    recent = old.replace("WF_END", new_event + "\nWF_END")
    collect(sessions, tmp_path, job, FAST | {"system_events": recent})
    assert detail(admin, item)["can_resolve"]


def test_brief_counts_evidence_separately_from_open_risks(fleet, tmp_path):
    admin, operator, sessions = fleet
    _, row = disk(admin, sessions, tmp_path)
    item = operator.get("/api/dashboard/brief").json()["inspections"]
    assert item == {"applicable": 2, "assigned": 1, "complete": 0, "active_high": 1,
                    "updates": "missing", "affected": 1}
    assert row["finding_id"] not in json.dumps(item)


def test_other_unverified_processes_do_not_mask_evidence_for_reviewed_component(fleet, tmp_path):
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    collect(sessions, tmp_path, job, INVENTORY)
    item = detail(admin, next(x for x in rows(admin) if x["rule_id"] == "component_mismatch"))
    assert decide(admin, item, "verify").is_success
    collect(sessions, tmp_path, job, INVENTORY | {"components": "active\tnginx\t-\t-\nactive\tredis\t-\t-\n"})
    assert not detail(admin, item)["can_resolve"]
    collect(sessions, tmp_path, job, INVENTORY | {"components": INVENTORY["components"].replace("1.20.0", "1.22.1-1")})
    assert detail(admin, item)["can_resolve"]


def test_verification_requires_a_vendor_verdict_for_every_installed_version(fleet, issuer, tmp_path):
    """One upgraded kernel must not clear a second copy with a version the vendor cannot compare."""
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    bundle = manifest()
    bundle["catalogs"] = [{
        "distro": "rhel", "release": "9.4",
        "notices": [{"package": "kernel-core", "advisory_id": "EXAMPLE-1", "cves": [], "severity": "high",
                     "status": "affected", "fix": "0:5.14.0-2.el9"}],
    }]
    assert admin.post(UPDATES + "/import", json=signed(issuer, bundle)).is_success

    def inspect(*versions):
        packages = "".join(f"rpm\tkernel-core\t{v}\tx86_64\tkernel-core\t{v}\n" for v in versions)
        collect(sessions, tmp_path, job, {
            "platform": "os\trhel\t9.4\t5.14.0-2.el9.x86_64\tx86_64\t1670000000\n",
            "packages": packages, "components": "complete\n",
        })

    inspect("0:5.14.0-1.el9")
    item = detail(admin, rows(admin)[0])
    assert decide(admin, item, "verify").is_success
    inspect("0:5.14.0-2.el9", "0:5.14.0-vendor-1")
    results = admin.get("/api/assets/host/advisories").json()["items"]
    assert {r["state"] for r in results} == {"fixed", "review"}
    ambiguous = detail(admin, item)
    assert not ambiguous["can_resolve"]
    assert decide(admin, ambiguous, "resolve").status_code == 409
    inspect("0:5.14.0-2.el9", "0:5.14.0-3.el9")
    assert detail(admin, item)["can_resolve"]

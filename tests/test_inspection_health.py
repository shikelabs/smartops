"""Exercise the enrolled fast tier through claims and the public asset API."""
import json
from datetime import datetime, timedelta

from sqlalchemy import select

from center.backend.app.collector.runner import CommandOutput
from center.backend.app.models import (
    Asset, DetectionFinding, HostMetricSample, InspectionCheckResult, LogSourceCheckpoint,
)
from tests.test_inspection_updates import issuer
from tests.test_inspection_inventory import collect
from tests.test_inspection_profiles import enroll, fleet

METRICS = "/api/assets/host/metrics"
NOW = datetime.utcnow().replace(microsecond=0)


def stats(n=0, *, boot=1650000000, disk=62, memory=100):
    return (
        f"cpu\t{1000+n*100}\t{500+n}\t{100+n}\t{boot}\n"
        f"mem\t1000\t{memory}\t500\t100\n"
        f"load\t1.2\t1.1\t0.8\nfs\t{disk}\t73\n"
    )


def events(*messages, start=0, source="syslog", inode=40, size=1080):
    rows = [f"{source}\t{inode}\t{size}"]
    for i, message in enumerate(messages):
        stamp = (NOW - timedelta(seconds=600 - i - start)).isoformat() + "Z"
        rows.append(f"{stamp} synthetic kernel: {message}")
    return "\n".join([*rows, "WF_END", ""])


FAST = {
    "resources": stats(memory=500),
    "services": "nginx\tloaded\tactive\t0\nsshd\tnot-found\tinactive\t0\n",
    "processes": "nginx\t5.5\t0.3\nunknown\t8.0\t3.5\n",
    "system_events": events("all fine"),
}


def fast(admin, **kwargs):
    return enroll(admin, tiers=["fast"], **kwargs)["jobs"]["fast"]


def findings(sessions):
    with sessions() as db:
        return {row.rule_id: row for row in db.scalars(select(DetectionFinding))}


def evidence(sessions, check):
    with sessions() as db:
        row = db.scalar(select(InspectionCheckResult).where(
            InspectionCheckResult.check_id == check).order_by(InspectionCheckResult.observed_at.desc()))
        return row.status, row.details


def test_health_samples_require_three_consecutive_deltas_and_current_scope(fleet, tmp_path):
    admin, operator, sessions = fleet
    job = fast(admin, memory_percent=89)
    assert operator.get(METRICS).json()["status"] == "pending"
    for i in range(4):
        receipt = collect(sessions, tmp_path, job, FAST | {"resources": stats(i, disk=92)})
        assert receipt["status"] == "success"
        data = operator.get(METRICS).json()
        sample = data["items"][0]
        assert sample["cpu"] == (98 if i else None)
        assert sample["memory"] == 90 and sample["swap"] == 80 and sample["inode"] == 73
        assert sample["iowait"] == (1 if i else None)
        assert ("cpu_high" in findings(sessions)) == (i >= 3)
        assert ("memory_high" in findings(sessions)) == (i >= 2)
    assert operator.get(METRICS + "?limit=2&offset=1").json()["items"][0]["cpu"] == 98
    assert operator.get(METRICS + "?limit=502").status_code == 422
    assert findings(sessions)["disk_high"].revision == 1
    collect(sessions, tmp_path, job, FAST | {"resources": stats(4, boot=1710000000)})
    assert operator.get(METRICS).json()["items"][0]["cpu"] is None
    assert "host_restart" in findings(sessions)
    with sessions() as db:
        db.get(Asset, "host").ip = "192.0.2.222"
        db.commit()
    assert operator.get(METRICS).json()["items"] == []


def test_bad_or_stale_measurements_do_not_count_towards_sustained_pressure(fleet, tmp_path):
    admin, operator, sessions = fleet
    job = fast(admin)
    for i in range(2):
        collect(sessions, tmp_path, job, FAST | {"resources": stats(i)})
    with sessions() as db:
        for model in (HostMetricSample, InspectionCheckResult):
            for row in db.scalars(select(model)):
                row.observed_at -= timedelta(hours=2)
        db.commit()
    assert operator.get(METRICS).json()["status"] == "stale"
    collect(sessions, tmp_path, job, FAST | {"resources": stats(2)})
    bad = collect(sessions, tmp_path, job, FAST | {"resources": stats(3, memory=3000)})
    assert bad["status"] == "partial_failure"
    assert operator.get(METRICS).json()["status"] == "incomplete"
    for i in (4, 5):
        collect(sessions, tmp_path, job, FAST | {"resources": stats(i)})
    assert "memory_high" not in findings(sessions)


def test_service_failure_restart_and_high_process_do_not_leak_arguments(fleet, tmp_path):
    admin, _, sessions = fleet
    job = fast(admin)
    collect(sessions, tmp_path, job, FAST)
    collect(sessions, tmp_path, job, FAST | {
        "services": "nginx\tloaded\tfailed\t4\n",
        "processes": "nginx\t189.0\t0.4\nother\t10\t3\n",
    })
    assert {"service_down", "service_restarts", "process_high"} <= set(findings(sessions))
    assert findings(sessions)["service_down"].subject == "nginx"
    assert "sshd" not in json.dumps(findings(sessions)["service_down"].evidence)
    collect(sessions, tmp_path, job, FAST | {"processes": "nginx --password=test-secret\t8\t3\n"})
    assert evidence(sessions, "processes") == ("invalid", {})


def test_system_log_families_incremental_duplicate_rotation_and_denial(fleet, tmp_path):
    admin, _, sessions = fleet
    job = fast(admin)
    msgs = [
        "Out of memory: Killed process 33 (test-secret-42)", "blk_update_request: I/O error, dev vda",
        "Remounting filesystem read-only", "Kernel panic - not syncing", "agent segfault at 12",
        "service: Failed with result 'exit-code'.", "Time has been changed",
    ]
    raw = events(*msgs)
    collect(sessions, tmp_path, job, FAST | {"system_events": raw})
    assert {"log_oom", "log_io", "log_readonly", "log_kernel", "log_crash",
            "log_service", "log_clock"} <= set(findings(sessions))
    summary = evidence(sessions, "system_events")[1]
    assert summary["continuity"] == "initial" and summary["count"] == 7
    collect(sessions, tmp_path, job, FAST | {"system_events": raw})
    assert evidence(sessions, "system_events")[1]["count"] == 0
    assert findings(sessions)["log_oom"].revision == 1
    collect(sessions, tmp_path, job, FAST | {"system_events": events(*msgs, msgs[1], size=1500)})
    assert evidence(sessions, "system_events")[1]["count"] == 1
    for inode, size, status in [(41, 500, "rotated"), (41, 20, "truncated"), (41, 300, "gap")]:
        collect(sessions, tmp_path, job, FAST | {
            "system_events": events("later", inode=inode, size=size, start=size % 19)})
        assert evidence(sessions, "system_events")[1]["continuity"] == status
    denied = CommandOutput("", "test-secret-42", 43)
    collect(sessions, tmp_path, job, FAST | {"system_events": denied})
    assert evidence(sessions, "system_events") == ("denied", {})
    with sessions() as db:
        state = db.scalar(select(LogSourceCheckpoint)).state
        assert state["size"] == 300
        assert "test-secret" not in json.dumps([state, [r.details for r in db.scalars(select(InspectionCheckResult))],
                                                [r.evidence for r in db.scalars(select(DetectionFinding))]])
    assert not list(tmp_path.rglob("*.gz"))


def test_unknown_log_time_reordering_and_missing_trailer_are_explicit(fleet, tmp_path):
    admin, _, sessions = fleet
    job = fast(admin)
    raw = events("OOM-killer", "segfault at 2").splitlines()
    raw[1:3] = [raw[2], raw[1], "Dec 31 01:00:00 host kernel: segfault at a"]
    collect(sessions, tmp_path, job, FAST | {"system_events": "\n".join(raw)})
    summary = evidence(sessions, "system_events")[1]
    assert summary["out_of_order"] and summary["unknown_time"] == 1
    assert summary["categories"]["log_crash"]["count"] == 2
    collect(sessions, tmp_path, job, FAST | {"system_events": events("partial").split("WF_END")[0]})
    assert evidence(sessions, "system_events") == ("invalid", {})


def test_journal_uses_bounded_overlap_and_no_untrusted_command_parts(fleet, tmp_path):
    admin, _, sessions = fleet
    job = fast(admin)
    reply = events("synthetic", source="journal", size=0)
    collect(sessions, tmp_path, job, FAST | {"system_events": reply})
    commands = []

    def respond(_, cmd):
        commands.append(cmd)
        return reply

    collect(sessions, tmp_path, job, FAST | {"system_events": respond})
    assert "--since=@" in commands[0] and "WF_SINCE" not in commands[0]
    with sessions() as db:
        cp = db.scalar(select(LogSourceCheckpoint))
        cp.state = {**cp.state, "epoch": "untrusted; arbitrary_args"}
        db.commit()
    collect(sessions, tmp_path, job, FAST | {"system_events": respond})
    assert "arbitrary_args" not in commands[1]


def test_signed_severity_and_software_findings_are_local_and_repeat_safe(fleet, issuer, tmp_path):
    from tests.test_inspection_updates import URL, signed, manifest, INVENTORY

    admin, _, sessions = fleet
    jobs = enroll(admin, tiers=["fast", "software", "daily"])["jobs"]
    settings = manifest()
    settings["rules"][0]["severity"] = "critical"
    settings["catalogs"][0]["support_end"] = "2020-01-01"
    assert admin.post(URL + "/import", json=signed(issuer, settings)).is_success
    collect(sessions, tmp_path, jobs["fast"], FAST | {"system_events": events("oom-killer")})
    assert findings(sessions)["log_oom"].severity == "critical"
    for tier in ("daily", "software"):
        collect(sessions, tmp_path, jobs[tier], INVENTORY)
    items = findings(sessions)
    assert {"vendor_advisory", "component_mismatch", "reboot_required", "platform_eol"} <= set(items)
    assert items["vendor_advisory"].evidence["facts"]["package"] == "libssl3"
    assert items["vendor_advisory"].revision == 1
    assert items["vendor_advisory"].evidence["policy"] == 7
    with sessions() as db:
        assert len(list(db.scalars(select(DetectionFinding).where(
            DetectionFinding.rule_id == "vendor_advisory")))) == 1


def test_repeated_identical_lines_in_an_appended_file_count_once_each(fleet, tmp_path):
    admin, _, sessions = fleet
    job = fast(admin)
    line = events("I/O error, synthetic").splitlines()[1]

    def chunk(n):
        return f"syslog\t32\t{n * (len(line) + 1)}\n" + (line + "\n") * n + "WF_END\n"

    for total, seen in [(3, 3), (6, 3), (6, 0), (10, 4)]:
        collect(sessions, tmp_path, job, FAST | {"system_events": chunk(total)})
        details = evidence(sessions, "system_events")[1]
        assert details["count"] == seen
        assert details["categories"].get("log_io", {}).get("count", 0) == seen
    assert findings(sessions)["log_io"].revision == 1

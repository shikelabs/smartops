"""Exercise the enrolled Web reader, not a detector with a fabricated verdict."""
from datetime import datetime, timezone
import json
import shlex
import subprocess
import time

import pytest
from sqlalchemy import select

from center.backend.app.collector.runner import CommandOutput
from center.backend.app.models import InspectionCheckResult
from tests.test_inspection_inventory import collect
from tests.test_inspection_profiles import enroll, fleet, HOST, URL


def access(server, stamp, status, index):
    path = f"/private-{index}?token=sample-must-not-leave"
    if server == "caddy":
        return json.dumps({"ts": stamp, "status": status, "request": {"uri": path, "remote_ip": "192.0.2.42"}})
    utc = datetime.fromtimestamp(stamp, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'192.0.2.42 - - [{utc}] "GET {path} HTTP/1.1" {status} 99 "-" "untrusted-agent"'


def reader(tmp_path, server, lines):
    logfile = tmp_path / "access.log"
    logfile.write_text("\n".join(lines) + "\n")
    path = {"nginx": "/var/log/nginx/access.log", "apache": "/var/log/apache2/access.log",
            "caddy": "/var/log/caddy/access.log"}[server]

    def local(_asset, command):
        assert command.count(path) == 1
        script = command.replace(path, shlex.quote(str(logfile)))
        reply = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=8)
        assert reply.returncode == 0 and not reply.stderr
        for private in ("private-", "sample-must-not-leave", "192.0.2.42", "untrusted-agent"):
            assert private not in reply.stdout
        return CommandOutput(reply.stdout, reply.stderr, reply.returncode)
    return local


def test_caddy_ambiguous_status_and_unparseable_uri_are_gaps(tmp_path):
    from center.backend.app.inspection.web import CHECKS

    end = int(time.time()) // 300 * 300
    previous = access("caddy", end - 301, 200, 0)
    code, parse, _ = CHECKS["caddy_access"]
    for malformed in (
        access("caddy", end - 10, 200, 1).replace('"status":', '"status": 502, "status":'),
        access("caddy", end - 10, 200, 1).replace('"/private-1?token=sample-must-not-leave"', '""'),
    ):
        output = reader(tmp_path, "caddy", [previous, malformed])("host", code)
        row = parse(output.stdout)
        assert row["gaps"] and row["requests"] == 0


def test_replay_reports_unknowns_and_detects_detector_regressions(monkeypatch):
    from center.backend.app.inspection import web
    from tests.verify_web_detection import evaluate

    result = evaluate()
    assert result["formats"] == 3 and result["windows"] == 39
    assert result["gaps"] == 12 and result["gap_errors"] == 0
    assert result["positives"] == 24 and result["false_positives"] == result["false_negatives"] == 0
    assert result["precision"] == result["recall"] == 1
    monkeypatch.setattr(web, "detect", lambda *_: [])
    changed = evaluate()
    assert changed["false_negatives"] == 24 and changed["recall"] == 0
    assert changed["precision"] is None


@pytest.mark.parametrize("server", ["nginx", "caddy", "apache"])
def test_explicit_web_job_reduces_on_host_and_only_keeps_status_counters(fleet, tmp_path, server):
    admin, operator, sessions = fleet
    assert server not in enroll(admin)["jobs"]
    assert operator.post(URL + "/preview", json=HOST | {"tiers": [server]}).status_code == 403
    profile = enroll(admin, tiers=[server])
    job = profile["jobs"][server]
    check = server + "_access"
    end = int(time.time()) // 300 * 300
    lines = [access(server, end - 400, 404, 0)]
    codes = [200, 302] + [401] * 6 + [403] * 6 + [404] * 24 + [429] * 5 + [500] * 5
    lines += [access(server, end - 200 + i, code, i) for i, code in enumerate(codes)]
    lines.append(access(server, end, 500, 99))  # next window
    replies = {check: reader(tmp_path, server, lines)}
    assert collect(sessions, tmp_path, job, replies)["status"] == "success"
    view = operator.get("/api/assets/host/inspection").json()
    [entry] = [t for t in view["tiers"] if t["tier"] == server]
    assert entry["status"] == "ok"
    data = entry["checks"][0]["details"]
    assert data["requests"] == len(codes) and data["denied"] == 12
    assert data["missing_paths"] == 24 and data["server_errors"] == 5
    collect(sessions, tmp_path, job, replies)
    response = operator.get("/api/security/findings")
    rows = response.json()["items"]
    assert {r["rule_id"] for r in rows} == {
        "web_denials", "web_missing_paths", "web_rate_limited", "web_server_errors",
    }
    assert len(rows) == 4 and all(r["revision"] == 1 for r in rows)
    with sessions() as db:
        for row in db.scalars(select(InspectionCheckResult)):
            assert "private-" not in str(row.details) and "sample-must-not-leave" not in str(row.details)
    assert not list(tmp_path.rglob("*.gz"))
    assert admin.post(URL + "/" + profile["profile_id"] + "/disable").is_success
    assert not operator.get("/api/security/findings").json()["items"]


@pytest.mark.parametrize("input_kind", [
    "gap", "malformed", "truncated", "invalid_counts", "denied", "stale", "empty_window",
])
def test_gap_or_bad_receipt_never_counts_as_a_clean_interval(fleet, tmp_path, input_kind):
    admin, _, sessions = fleet
    job = enroll(admin, tiers=["nginx"])["jobs"]["nginx"]
    end = int(time.time()) // 300 * 300
    lines = [access("nginx", end - 10, 200, 0)]
    if input_kind == "malformed":
        lines = [access("nginx", end - 500, 200, 1), "sample-must-not-leave", *lines]
    if input_kind == "truncated":
        lines = [access("nginx", end - 500, 200, 1), *lines * 6500]
    reply = reader(tmp_path, "nginx", lines)
    if input_kind == "invalid_counts":
        reply = "wf_web 1 2 3 4 5 6 7 8 9 10 11\n"
    if input_kind == "denied":
        reply = CommandOutput("", "sample-must-not-leave", 43)
    if input_kind == "stale":
        reply = f"wf_web {end - 86400} 1 1 0 0 0 0 0 0 0 0\n"
    if input_kind == "empty_window":
        reply = f"wf_web {end} 0 0 0 0 0 0 0 0 0 0\n"
    collect(sessions, tmp_path, job, {"nginx_access": reply})
    resp = admin.get("/api/assets/host/inspection")
    row = next(t for t in resp.json()["tiers"] if t["tier"] == "nginx")["checks"][0]
    assert row["status"] in {"incomplete", "invalid", "denied"}
    assert "sample-must-not-leave" not in resp.text
    assert not admin.get("/api/security/findings").json()["items"]

"""Import-only external evidence stays on the explicitly assigned local host."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys

from sqlalchemy import create_engine, inspect
from sqlalchemy import select

from center.backend.app.models import AgentTask, ApprovalRequest, Asset, DetectionFinding, SystemAuditLog
from tests.test_inspection_profiles import enroll, fleet, URL

REPORTS = "/api/assets/host/inspection/reports"
PRIVATE = "private-fixture-marker"


def stamp(days=0):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def sbom():
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"timestamp": stamp(), "authors": [{"name": PRIVATE}]},
            "components": [
                {"type": "library", "bom-ref": "dep", "name": PRIVATE, "version": "1.9",
                 "purl": "pkg:pypi/internal@1.9?repository_url=" + PRIVATE, "components": [
                     {"type": "library", "name": "example", "version": "2", "purl": "pkg:npm/%40org/example@2"},
                 ]},
                {"type": "library", "name": "unknown"},
                {"type": "application", "name": "java", "version": "3", "purl": "pkg:maven/org.example/java@3"},
            ],
            "vulnerabilities": [
                {"id": "CVE-2026-12345", "affects": [{"ref": "dep"}], "detail": PRIVATE},
                {"id": "CVE-2026-23456", "affects": [{"ref": "elsewhere"}]},
                {"id": "CVE-2026-34567", "analysis": {"state": "not_affected"}, "affects": [{"ref": "dep"}]},
            ]}


def event():
    return {"@timestamp": stamp(), "event": {"kind": "alert", "category": ["web", "intrusion_detection"],
                                             "severity": 73, "original": PRIVATE},
            "url": {"query": PRIVATE}, "host": {"name": PRIVATE}, "message": PRIVATE}


def sarif():
    return {"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": PRIVATE}}, "results": [
            {"level": "error", "ruleId": PRIVATE, "message": {"text": PRIVATE}},
            {"level": "warning", "message": {"text": PRIVATE}},
            {"level": "warning", "suppressions": [{"kind": "inSource"}], "message": {"text": PRIVATE}},
        ]},
    ]}


def status(client, kind):
    response = client.get(REPORTS)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return next(report for report in response.json()["items"] if report["format"] == kind)


def upload(client, kind, data, revision=None, **kwargs):
    if revision is None:
        revision = status(client, kind)["revision"]
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    return client.post(REPORTS + "/" + kind, content=raw, headers={
        "If-Match": '"' + (revision or "") + '"', "Content-Type": "application/json", **kwargs,
    })


def test_upload_proxy_is_limited_to_known_formats_and_streams_without_file_buffering():
    proxy = Path("center/frontend/nginx.conf").read_text()
    assert "/inspection/reports/(cyclonedx|ecs|sarif)$" in proxy
    assert proxy.count("client_max_body_size 4m;") == 1
    assert "proxy_request_buffering off;" in proxy


def test_external_receipts_have_a_single_slot_per_kind_and_assignment(tmp_path):
    from tests.test_alembic_migrations import _upgrade, _downgrade_center_revision

    url = "sqlite+pysqlite:///" + str(tmp_path / "receipts.db")
    _upgrade("center", url)
    schema = inspect(create_engine(url))
    assert schema.get_pk_constraint("inspection_reports")["constrained_columns"] == ["asset_id", "kind"]
    [key] = schema.get_foreign_keys("inspection_reports")
    assert key["referred_table"] == "inspection_assignments" and key["options"]["ondelete"] == "CASCADE"
    _downgrade_center_revision(url, "38a4d80f72b1")
    assert "inspection_reports" not in inspect(create_engine(url)).get_table_names()


def test_reports_are_aggregate_only_and_never_diagnose_or_trigger_actions(fleet):
    admin, operator, sessions = fleet
    enroll(admin)
    events = [event(), event()]
    events[1]["event"].update(category=["malware", PRIVATE], risk_score_norm=88)
    samples = [
        ("cyclonedx", sbom(), {"components": 4, "versioned": 3, "unclassified": 1,
                              "ecosystems": {"maven": 1, "npm": 1, "pypi": 1}, "unknown_version": 1,
                              "unlinked": 1, "excluded": 1, "cves": ["CVE-2026-12345"], "cve_count": 1}),
        ("ecs", b"\n".join(json.dumps(e).encode() for e in events),
         {"events": 2, "alerts": 2, "unclassified": 0, "max_risk": 88,
          "categories": {"intrusion_detection": 1, "malware": 1, "web": 1}}),
        ("sarif", sarif(), {"results": 3, "suppressed": 1, "levels": {"error": 1, "warning": 1}, "checks": {}}),
    ]
    for kind, report, expected in samples:
        assert upload(operator, kind, report).status_code == 403
        original = status(admin, kind)
        assert original["report"] is None and original["revision"]
        response = upload(admin, kind, report)
        assert response.status_code == 200, response.text
        assert PRIVATE not in response.text
        entry = status(operator, kind)
        assert entry["revision"] != original["revision"]
        assert entry["report"]["summary"] == expected
        assert entry["report"]["status"] == ("unknown" if kind == "sarif" else "recent")
        assert upload(admin, kind, report).status_code == 200
        assert entry == status(admin, kind)
        assert upload(admin, kind, report, original["revision"]).status_code == 409
    from center.backend.app.models import InspectionReport
    with sessions() as db:
        records = list(db.scalars(select(InspectionReport)))
        assert len(records) == 3 and PRIVATE not in str([vars(r) for r in records])
        audits = list(db.scalars(select(SystemAuditLog).where(SystemAuditLog.event_type == "inspection_report_imported")))
        assert len(audits) == 3 and PRIVATE not in str([vars(a) for a in audits])
        assert all(db.scalar(select(model)) is None for model in (DetectionFinding, AgentTask, ApprovalRequest))


def test_report_revision_is_bound_to_active_job_and_pinned_endpoint(fleet):
    admin, _, sessions = fleet
    assert status(admin, "cyclonedx")["revision"] is None
    assert upload(admin, "cyclonedx", sbom(), "inactive").status_code == 409
    profile = enroll(admin, tiers=["software"])
    assert status(admin, "ecs")["revision"] is None
    assert upload(admin, "cyclonedx", sbom()).is_success
    saved = status(admin, "cyclonedx")
    with sessions() as db:
        db.get(Asset, "host").ip = "192.0.2.201"
        db.commit()
    assert status(admin, "cyclonedx")["report"] is None
    assert upload(admin, "cyclonedx", sbom(), saved["revision"]).status_code == 409
    assert admin.post(URL + "/" + profile["profile_id"] + "/disable").is_success
    enroll(admin, tiers=["software"])
    assert status(admin, "cyclonedx")["report"] is None
    assert upload(admin, "cyclonedx", sbom(), saved["revision"]).status_code == 409
    from center.backend.app.models import InspectionReport
    with sessions() as db:
        assert db.scalar(select(InspectionReport)) is None


def test_bad_reports_leave_current_summary_untouched(fleet):
    admin, _, _ = fleet
    enroll(admin)
    assert upload(admin, "ecs", event()).is_success
    current = status(admin, "ecs")
    for bad in [b"{}", b'{"@timestamp":0,"@timestamp":1}', b"[]", b"\xff", b"{" * 500,
                {**event(), "@timestamp": "2026-01-01"}, {**event(), "@timestamp": stamp(-1)},
                {**event(), "event": {"kind": "alert", "risk_score_norm": 101}},
                {**event(), "event": {"kind": "alert", "risk_score_norm": float("nan")}},
                b"\n".join([json.dumps(event()).encode(), PRIVATE.encode()])]:
        response = upload(admin, "ecs", bad)
        assert response.status_code == 422 and PRIVATE not in response.text
    assert upload(admin, "ecs", {**event(), "@timestamp": stamp(1)}).status_code == 409
    assert upload(admin, "ecs", b"x" * (4 * 1024 * 1024 + 1)).status_code == 413
    assert upload(admin, "ecs", event(), **{"Content-Encoding": "gzip"}).status_code == 415
    assert status(admin, "ecs") == current
    for malformed in [sbom() | {"specVersion": "0"}, sbom() | {"components": []},
                      sbom() | {"components": sbom()["components"] * 2}, sbom() | {"components": [None]}]:
        assert upload(admin, "cyclonedx", malformed).status_code == 422
    assert upload(admin, "sarif", {"runs": []}).status_code == 422
    assert upload(admin, "sarif", {"mcpServers": {"private": {"env": {"KEY": PRIVATE}}}}).status_code == 422
    assert upload(admin, "unknown", {}, "test").status_code == 404
    assert upload(admin, "cyclonedx", sbom() | {"metadata": {"timestamp": stamp(8)}}).is_success
    assert status(admin, "cyclonedx")["report"]["status"] == "stale"


def test_cyclonedx_version_specific_decisions_do_not_implicate_other_builds(fleet):
    admin, _, _ = fleet
    enroll(admin)
    report = sbom()
    report["vulnerabilities"] = [
        {"id": f"CVE-2026-{number}", "affects": [{"ref": "dep", "versions": versions}]}
        for number, versions in enumerate([
            [{"version": "1.9", "status": "unaffected"}, {"version": "2.0"}],
            [{"version": "1.9", "status": "unknown"}],
            [{"version": "1.9"}],
            [{"version": "1.8"}],
            [{"range": "vers:npm/>1.0"}],
            [{"version": "1.9"}, {"version": "1.9", "status": "unaffected"}],
        ], start=5000)
    ]
    response = upload(admin, "cyclonedx", report)
    assert response.is_success, response.text
    counts = response.json()["report"]["summary"]
    assert counts["cves"] == ["CVE-2026-5002"]
    assert counts["excluded"] == 1 and counts["unlinked"] == 4
    report["vulnerabilities"][0]["affects"][0]["versions"] = [{"version": "1.9", "status": "bad"}]
    assert upload(admin, "cyclonedx", report).status_code == 422


def test_sarif_rejected_or_pending_suppressions_do_not_hide_results(fleet):
    admin, _, _ = fleet
    enroll(admin)
    report = sarif()
    results = report["runs"][0]["results"]
    for result, decision in zip(results, ["rejected", "underReview", "accepted"], strict=True):
        result["suppressions"] = [{"kind": "external", "status": decision}]
    response = upload(admin, "sarif", report)
    assert response.is_success, response.text
    counts = response.json()["report"]["summary"]
    assert counts["suppressed"] == 1 and counts["levels"] == {"error": 1, "warning": 1}
    for bad in ({}, {"kind": "other"}, {"kind": "inSource", "status": "maybe"}):
        results[0]["suppressions"] = [bad]
        assert upload(admin, "sarif", report).status_code == 422


def test_static_agent_audit_produces_safe_sarif_without_running_any_tools(fleet, tmp_path):
    admin, _, _ = fleet
    enroll(admin)
    marker = tmp_path / "never-run"
    source = tmp_path / "settings.json"
    command = [sys.executable, "-m", "scripts.audit_agent_config", str(source)]
    source.write_text(json.dumps({"mcpServers": {
        PRIVATE: {"url": "http://example.invalid/" + PRIVATE, "headers": {"Authorization": "Bearer " + PRIVATE}},
        "local": {"command": "touch", "args": [str(marker)], "env": {"API_TOKEN": "$" + "{TOKEN}"}},
        "pinned": {"url": "https://example.invalid/", "headers": {"Authorization": "Bearer $" + "{MCP_AUTH}"}},
        "disabled": {"disabled": True, "command": "unused"},
    }}))
    completed = subprocess.run(command, capture_output=True, text=True, timeout=5, check=True)
    assert not marker.exists() and not completed.stderr
    for value in (PRIVATE, str(marker), "example.invalid", "API_TOKEN", "MCP_AUTH"):
        assert value not in completed.stdout
    assert upload(admin, "sarif", completed.stdout.encode()).is_success
    result = status(admin, "sarif")["report"]
    assert result["status"] == "recent"
    assert result["summary"]["checks"] == {"cleartext": 1, "literal_secret": 1, "local_command": 1}
    for raw in ["[]", '{"servers":{"a":{},"a":{}}}', PRIVATE]:
        source.write_text(raw)
        error = subprocess.run(command, capture_output=True, text=True, timeout=5)
        assert error.returncode == 2 and not error.stdout and PRIVATE not in error.stderr

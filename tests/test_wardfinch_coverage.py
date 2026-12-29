from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from center.backend.app.db.session import get_session
from center.backend.app.main import app
from center.backend.app.models import Asset, CollectionJob, CollectionRun, Incident, LogEvent


@pytest.fixture
def coverage_store(monkeypatch, wardfinch_sessions):
    factory = wardfinch_sessions

    def scoped():
        with factory() as session:
            yield session

    monkeypatch.setitem(app.dependency_overrides, get_session, scoped)
    return TestClient(app), factory


def _asset(asset_id, asset_type="host_linux"):
    return Asset(asset_id=asset_id, hostname=f"host-{asset_id}", ip="192.0.2.5", asset_type=asset_type)


def _run(session, key, asset_ids, now, *, job="j", status="success", age=0, offset="+00:00"):
    session.add(CollectionRun(run_id=key, job_id=job, status=status, created_at=now, ended_at=now))
    for asset_id in asset_ids:
        session.add(LogEvent(
            event_id=f"{key}_{asset_id}", collection_run_id=key, asset_id=asset_id, source_type="auth_log",
            severity="info", message="private-auth-log", timestamp=now,
            occurred_at=now - timedelta(minutes=age) if offset else None,
            source_timezone=offset, fingerprint=f"fixture-{key}-{asset_id}",
        ))
    session.commit()


def test_security_coverage_is_read_only_and_matches_the_brief(coverage_store):
    client, factory = coverage_store
    url = "/api/security/coverage"
    empty = client.get(url)
    assert empty.status_code == 200
    assert empty.headers["cache-control"] == "no-store"
    assert empty.json()["identity"]["applicable"] == 0
    assert empty.json()["identity"]["coverage_percent"] is None
    now = datetime.now(timezone.utc) - timedelta(seconds=5)
    with factory() as session:
        session.add_all([_asset("one"), _asset("two"), _asset("three"), _asset("four"), _asset("five", "nginx")])
        for job, ids in (("j", ["one", "two"]), ("k", ["three"]), ("duplicate", ["one"])):
            session.add(CollectionJob(job_id=job, name="Linux", asset_ids=ids, template_id="linux_basic_collect"))
        session.add(Incident(incident_id="inc_ssh_failed_password_one", title="private-title", asset_ids=["one"],
                             status="open", severity="medium", evidence={"rule_id": "ssh_failed_password"}))
        _run(session, "r1", ["one", "four"], now)
        _run(session, "r2", ["three"], now, job="k", age=35)
        _run(session, "r3", ["one"], now, job="duplicate", status="failed")
    response = client.get(url)
    assert "private-" not in response.text and "192.0.2.5" not in response.text
    facts = response.json()["identity"]
    assert facts["applicable"] == 4 and facts["coverage_percent"] == 25.0
    assert facts["counts"] == {"recent": 1, "incomplete": 1, "stale": 1, "unassigned": 1, "not_applicable": 1}
    assets = {row["asset_id"]: row for row in facts["assets"]}
    assert assets["one"]["incident_id"] == "inc_ssh_failed_password_one"
    assert assets["two"]["reason"] == "missing_time"
    assert assets["three"]["status"] == "stale"
    assert assets["four"]["status"] == "unassigned" and assets["four"]["last_observed_at"] is None
    assert assets["five"]["status"] == "not_applicable"
    summary = client.get("/api/dashboard/brief").json()["identity_security"]
    assert summary["recent_assets"] == 1 and summary["applicable"] == 4
    assert summary["incomplete"] == summary["stale"] == summary["unassigned"] == summary["not_applicable"] == 1
    assert "assets" not in summary and "192.0.2.5" not in str(summary)
    assert client.post(url).status_code == 405
    with factory() as session:
        session.get(CollectionJob, "j").enabled = False
        session.commit()
    assert client.get(url).json()["identity"]["counts"]["recent"] == 0
    assert client.get("/api/dashboard/brief").json()["identity_security"]["recent_assets"] == 0


@pytest.mark.parametrize("status,age,offset,reason", [
    ("failed", 0, "+00:00", "collection_failed"),
    ("partial", 0, "+00:00", "collection_failed"),
    ("success", 0, None, "missing_time"),
    ("success", -5, "+00:00", "missing_time"),
])
def test_latest_incomplete_run_cannot_report_previous_success(coverage_store, status, age, offset, reason):
    client, factory = coverage_store
    now = datetime.now(timezone.utc) - timedelta(seconds=5)
    with factory() as session:
        session.add(_asset("host"))
        session.add(CollectionJob(job_id="j", name="Linux", asset_ids=["host"], template_id="linux_basic_collect"))
        _run(session, "old", ["host"], now - timedelta(minutes=1))
        _run(session, "new", ["host"], now, status=status, age=age, offset=offset)
    facts = client.get("/api/security/coverage").json()["identity"]
    assert facts["assets"][0]["reason"] == reason
    assert facts["assets"][0]["status"] == "incomplete"
    assert facts["coverage_percent"] == 0
    assert client.get("/api/dashboard/brief").json()["identity_security"]["recent_assets"] == 0


def test_rule_inventory_reports_actual_template_assignments_without_posing_as_collected_evidence(coverage_store):
    from aiops_common.rules import default_rules
    from center.backend.app.collector.templates import default_collection_templates

    client, sessions = coverage_store
    endpoint = "/api/security/rules"
    with sessions() as session:
        session.add_all([_asset("one"), _asset("two"), _asset("proxy", "nginx")])
        for name, template, scope, schedule, enabled in (
            ("auto", "linux_basic_collect", ["one", "one", "proxy", "deleted"], "0 * * * *", True),
            ("duplicate", "linux_basic_collect", ["one"], "0 * * * *", True),
            ("disabled", "linux_basic_collect", ["two"], "0 * * * *", False),
            ("manual", "nginx_basic_collect", ["proxy"], "manual", True),
            ("file", "linux_file_integrity", ["two"], "0 * * * *", True),
        ):
            session.add(CollectionJob(job_id=name, name="private-job", asset_ids=scope, template_id=template,
                                      schedule=schedule, enabled=enabled))
        for status in ["open", "resolved"]:
            session.add(Incident(incident_id="test-" + status, title="private-title", asset_ids=["one"],
                                 status=status, severity="high", evidence={"rule_id": "ssh_failed_password"}))
        session.commit()
    response = client.get(endpoint)
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    assert "private-" not in response.text and "192.0.2" not in response.text and "command" not in response.text
    groups = {row["template_id"]: row for row in response.json()["templates"]}
    assert set(groups) == {"linux_basic_collect", "nginx_basic_collect", "caddy_basic_collect"}
    assert [(groups[t]["applicable"], groups[t]["scheduled"]) for t in
            ("linux_basic_collect", "nginx_basic_collect", "caddy_basic_collect")] == [(2, 1), (1, 0), (0, 0)]
    source_map = {t["id"]: {entry["source_type"] for entry in t["commands"]} for t in default_collection_templates()}
    registered = {rule.id: rule for rule in default_rules()}
    seen = []
    for key, group in groups.items():
        assert group.keys() == {"template_id", "applicable", "scheduled", "rules"}
        for rule in group["rules"]:
            assert rule.keys() == {"rule_id", "version", "severity", "source_types", "open_incidents"}
            declaration = registered[rule["rule_id"]]
            seen.append(declaration.id)
            assert rule["version"] == declaration.version and rule["severity"] == declaration.severity
            assert set(rule["source_types"]) == set(declaration.source_types)
            assert rule["source_types"] and set(rule["source_types"]) <= source_map[key]
            assert rule["open_incidents"] == int(declaration.id == "ssh_failed_password")
    assert sorted(seen) == sorted(registered)
    assert client.post(endpoint).status_code == 405
    with sessions() as session:
        assert not session.scalar(select(CollectionRun))


def test_rule_inventory_requires_sign_in(coverage_store, monkeypatch):
    client, _ = coverage_store
    monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "0")
    assert client.get("/api/security/rules").status_code == 401


def test_rule_input_scope_is_enforced_before_evaluating_predicate():
    from aiops_common.rules import LogEvent as RuleEvent, Rule, RuleEngine

    rule = Rule(id="test", title="test", severity="medium", predicate=lambda _: True, source_types=("auth_log",))
    events = [RuleEvent("a", source, datetime.now(timezone.utc), "info", "synthetic")
              for source in ("auth_log", "host_status")]
    [finding] = RuleEngine([rule]).evaluate(events)
    assert finding.related_events == events[:1]

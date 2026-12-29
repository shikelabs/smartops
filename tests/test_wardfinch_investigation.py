from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from center.backend.app.agents.diagnosis_context import DiagnosisContextBuilder, DiagnosisRequest
from center.backend.app.collector.runner import CollectionResult, FileRawLogStore
from center.backend.app.models import ActionRun, ApprovalRequest, Asset, CollectionJob, Incident
from center.backend.app.services.collection_results import persist_collection_result
from center.backend.app.services.incidents import incident_to_dict


def _collect(tmp_path, run, asset, lines):
    events = FileRawLogStore(tmp_path).write_command_output(
        run, asset, "host_linux", "auth_log", "\n".join(lines), ""
    )
    return CollectionResult(run, asset, "success", events, 1, 0)


@pytest.fixture
def database(monkeypatch, wardfinch_sessions):
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "diagnosis")
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "diagnosis")
    factory = wardfinch_sessions
    with factory() as session:
        session.add(Asset(asset_id="a", hostname="host", ip="192.0.2.1", asset_type="host_linux", os_type="linux"))
        session.add(CollectionJob(job_id="job", name="hosts", template_id="linux_basic_collect", asset_ids=["a"]))
        session.commit()
        yield session


def _lines():
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return [
        f"{now - timedelta(minutes=4):%Y-%m-%dT%H:%M:%SZ} host sshd[1]: Failed password for alice from 192.0.2.5 port 22 ssh2",
        f"{now - timedelta(minutes=2):%Y-%m-%dT%H:%M:%SZ} host sshd[2]: Accepted publickey for alice from 192.0.2.5 port 22 ssh2",
        f"{now - timedelta(minutes=1):%Y-%m-%dT%H:%M:%SZ} host usermod[3]: add 'alice' to group 'sudo'",
    ]


def test_login_investigation_is_ordered_scoped_and_non_mutating(database, tmp_path):
    lines = _lines()
    first = _collect(tmp_path, "run1", "a", [lines[0]])
    [initial] = persist_collection_result(database, "job", first)
    assert initial.severity == "medium"
    current = _collect(tmp_path, "run2", "a", list(reversed(lines)))
    [incident] = persist_collection_result(database, "job", current)
    assert incident.severity == "high"
    assert incident.evidence_revision == 2
    result = incident_to_dict(incident)["login_investigation"]
    assert result["finding"] == "privilege_change_after_login"
    assert [step["kind"] for step in result["timeline"]] == ["failure", "success", "privilege_change"]
    assert all(step["evidence_id"] in incident.evidence["event_ids"] for step in result["timeline"])
    assert "alice" not in str(result) and "192.0.2.5" not in str(result)
    ctx = DiagnosisContextBuilder(database).build(DiagnosisRequest(
        incident_id=incident.incident_id, evidence_revision=2, diagnosis_round=0,
    ))
    assert ctx.dynamic_evidence["login_investigation"]["finding"] == result["finding"]
    # Opt-in host checks are never advertised as autonomous follow-up tools.
    assert {template["template_id"] for template in ctx.capabilities["observation_templates"]} == {"linux_basic_collect"}
    assert "alice" not in str(ctx.dynamic_evidence) and "192.0.2.5" not in str(ctx.dynamic_evidence)
    replay = _collect(tmp_path, "run3", "a", lines)
    [again] = persist_collection_result(database, "job", replay)
    assert again.evidence_revision == 2
    assert database.scalar(select(ApprovalRequest)) is None
    assert database.scalar(select(ActionRun)) is None


@pytest.mark.parametrize("case", ["wrong_user", "wrong_source", "unknown_time", "time_reversed", "untrusted", "stale"])
def test_login_does_not_infer_unsupported_sequence(database, tmp_path, case):
    lines = _lines()
    if case == "wrong_user":
        lines[1] = lines[1].replace("alice", "bob")
    if case == "wrong_source":
        lines[1] = lines[1].replace("192.0.2.5", "192.0.2.7")
    if case == "unknown_time":
        lines[0] = lines[0].split(" ", 1)[1]
    if case == "time_reversed":
        lines[1] = lines[0].split()[0] + " " + lines[1].split(" ", 1)[1]
    if case == "untrusted":
        lines[1] = lines[1].replace("sshd[2]:", "unrelated[2]: sshd[2]:")
    if case == "stale":
        lines = ["2020" + line[4:] for line in lines]
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "run", "a", lines))
    assert incident.severity == "medium"
    assert incident_to_dict(incident)["login_investigation"]["finding"] == "failure_only"


@pytest.mark.parametrize("mode", ["off", "shadow"])
def test_login_investigation_obeys_approved_stage(database, tmp_path, monkeypatch, mode):
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", mode)
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "run", "a", _lines()))
    assert "login_investigation" not in incident_to_dict(incident)
    assert len(database.scalars(select(Incident)).all()) == 1


def test_related_assets_limited_to_current_authorized_job_and_batch(database, tmp_path, install_execution_license):
    from center.backend.app.main import get_incident

    install_execution_license(database)

    job = database.get(CollectionJob, "job")
    job.asset_ids = ["a", "b", "c"]
    for index, key in enumerate(("b", "c", "excluded"), 2):
        database.add(Asset(asset_id=key, hostname=key, ip=f"192.0.2.{index}", asset_type="host_linux", os_type="linux"))
    database.commit()
    lines = _lines()
    for key in ("a", "b", "c", "excluded"):
        persist_collection_result(database, "job", _collect(tmp_path, "run", key, lines[:1]))
    detail = get_incident("inc_ssh_failed_password_a", session=database)
    assert detail["login_investigation"]["same_source_assets"] == 3
    assert detail["asset_ids"] == ["a"]
    assert "192.0.2.5" not in str(detail)
    job.asset_ids = ["a", "b"]
    database.commit()
    assert get_incident("inc_ssh_failed_password_a", session=database)["login_investigation"]["same_source_assets"] == 2
    database.get(Asset, "b").ip = "192.0.2.176"
    database.commit()
    assert get_incident("inc_ssh_failed_password_a", session=database)["login_investigation"]["same_source_assets"] == 1
    job.asset_ids = ["b"]
    database.commit()
    assert "same_source_assets" not in get_incident("inc_ssh_failed_password_a", session=database)["login_investigation"]


def test_collect_then_detect_routes_one_current_revision(database, tmp_path):
    from center.backend.app.agents.detection import DetectionAgent
    from center.backend.app.agents.repository import AgentRuntimeRepository
    from center.backend.app.models import AgentEvent

    persisted = _collect(tmp_path, "run", "a", _lines())
    [incident] = persist_collection_result(database, "job", persisted)
    repository = AgentRuntimeRepository(database)
    runtime = repository.create_session(kind="manual_observation", goal="test", trigger_source="scheduled",
                                        asset_ids=["a"], runtime_mode="diagnosis")
    repository.update_session_status(runtime.session_id, "running", expected_version=runtime.version)
    for key in ("first", "replay"):
        task = repository.enqueue_task(runtime.session_id, "detection", "test",
                                       {"collection_run_id": "run", "purpose": "scheduled"}, key)
        DetectionAgent(database, supervisor_enabled=lambda: True).run(repository.claim_task(task.task_id))
    events = database.scalars(select(AgentEvent).where(AgentEvent.event_type == "detection.completed")).all()
    assert len(events) == 1
    assert events[0].payload["incident_id"] == incident.incident_id
    assert incident.evidence_revision == 1
    assert incident.evidence["login_investigation"]["finding"] == "privilege_change_after_login"


def _dispatch(database, run_id, session_assets, key="detect"):
    from center.backend.app.agents.detection import DetectionAgent
    from center.backend.app.agents.repository import AgentRuntimeRepository

    repository = AgentRuntimeRepository(database)
    runtime = repository.create_session(
        kind="manual_observation", goal="test", trigger_source="scheduled",
        asset_ids=session_assets, runtime_mode="diagnosis",
    )
    repository.update_session_status(runtime.session_id, "running", expected_version=runtime.version)
    task = repository.enqueue_task(runtime.session_id, "detection", "test",
                                   {"collection_run_id": run_id, "purpose": "scheduled"}, key)
    return DetectionAgent(database, supervisor_enabled=lambda: True).run(repository.claim_task(task.task_id))


def test_duplicate_does_not_reopen_resolved_or_relaunch_investigation(database, tmp_path):
    from center.backend.app.models import AgentEvent

    lines = _lines()
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "run", "a", lines))
    incident.status = "resolved"
    incident.resolved_at = datetime.now(timezone.utc)
    database.commit()
    persist_collection_result(database, "job", _collect(tmp_path, "replay", "a", lines))
    assert incident.status == "resolved"
    _dispatch(database, "run", ["a"])
    assert not database.scalar(select(AgentEvent).where(AgentEvent.event_type == "detection.completed"))
    new_lines = [lines[0].replace("alice", "bob")]
    persist_collection_result(database, "job", _collect(tmp_path, "new", "a", new_lines))
    assert incident.status == "open" and incident.resolved_at is None


def test_delayed_detection_cannot_replace_newer_evidence(database, tmp_path):
    lines = _lines()
    persist_collection_result(database, "job", _collect(tmp_path, "old", "a", lines[:1]))
    [current] = persist_collection_result(database, "job", _collect(tmp_path, "current", "a", lines))
    _dispatch(database, "old", ["a"])
    assert current.evidence_revision == 2
    assert current.evidence["collection_run_id"] == "current"


@pytest.mark.parametrize("revoked", ["job", "session", "disabled", "changed_host"])
def test_detection_projection_is_limited_to_live_authorization(database, tmp_path, revoked):
    from center.backend.app.models import AgentEvent

    persist_collection_result(database, "job", _collect(tmp_path, "run", "a", _lines()))
    job = database.get(CollectionJob, "job")
    if revoked == "job":
        job.asset_ids = ["b"]
    if revoked == "disabled":
        job.enabled = False
    if revoked == "changed_host":
        database.get(Asset, "a").ip = "192.0.2.68"
    database.commit()
    _dispatch(database, "run", ["b"] if revoked == "session" else ["a"])
    assert not database.scalar(select(AgentEvent).where(AgentEvent.event_type == "detection.completed"))


def test_enabling_review_for_an_existing_fingerprint_is_material(database, tmp_path, monkeypatch):
    lines = _lines()[:1]
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "off")
    persist_collection_result(database, "job", _collect(tmp_path, "old", "a", lines))
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "diagnosis")
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "live", "a", lines))
    assert incident.evidence_revision == 2
    assert incident.evidence["login_investigation"]["finding"] == "failure_only"
    assert incident_to_dict(incident)["evidence_revision"] == 2


def test_review_projection_does_not_forward_unknown_or_malformed_fields(database, tmp_path):
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "run", "a", _lines()))
    report = dict(incident.evidence["login_investigation"], unexpected="account-from-unsafe-input")
    incident.evidence = {**incident.evidence, "login_investigation": report}
    request = DiagnosisRequest(incident_id=incident.incident_id, evidence_revision=1, diagnosis_round=0)
    assert "account-from-unsafe-input" not in str(incident_to_dict(incident))
    assert "account-from-unsafe-input" not in str(DiagnosisContextBuilder(database).build(request))
    incident.evidence = {**incident.evidence, "login_investigation": {"timeline": [None]}}
    assert "login_investigation" not in incident_to_dict(incident)
    assert "login_investigation" not in DiagnosisContextBuilder(database).build(request).dynamic_evidence


def test_legacy_analysis_records_the_analyzed_evidence_revision(database, tmp_path, install_execution_license):
    install_execution_license(database)
    from center.backend.app.services.incidents import IncidentRepository

    class LocalProvider:
        def analyze(self, context):
            return {"summary": "Review required"}

        def audit_metadata(self):
            return {"provider": "test"}

    lines = _lines()
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "initial", "a", lines[:1]))
    repository = IncidentRepository(database)
    repository.create_analysis(incident.incident_id, "strict", LocalProvider())
    assert repository.latest_final_analysis(incident).evidence_revision == 1
    persist_collection_result(database, "job", _collect(tmp_path, "new", "a", lines))
    assert repository.latest_final_analysis(incident) is None


def test_brief_shows_security_evidence_separately_from_health(database, tmp_path):
    from aiops_common.license import LicenseState
    from center.backend.app.services.dashboard import build_operations_brief

    def brief():
        return build_operations_brief(database, LicenseState("active", "test", frozenset()))

    common = {"window_minutes": 30, "continuity_warnings": 0, "applicable": 1,
              "stale": 0, "unassigned": 0, "not_applicable": 0}
    assert brief()["identity_security"] == {**common, "recent_assets": 0, "open_incidents": 0, "incomplete": 1}
    persist_collection_result(database, "job", _collect(tmp_path, "run", "a", _lines()))
    summary = brief()
    assert summary["priority"]["rule_id"] == "ssh_failed_password"
    assert summary["priority"]["login_finding"] == "privilege_change_after_login"
    assert summary["identity_security"] == {**common, "recent_assets": 1, "open_incidents": 1, "incomplete": 0}
    assert "192.0.2.5" not in str(summary) and "alice" not in str(summary)
    database.get(CollectionJob, "job").asset_ids = []
    database.commit()
    assert brief()["identity_security"]["recent_assets"] == 0
    assert brief()["identity_security"]["open_incidents"] == 1


def test_reordered_retry_preserves_original_evidence_and_duplicate_occurrences(database, tmp_path):
    import gzip
    from center.backend.app.models import LogEvent

    lines = _lines()
    initial = _collect(tmp_path, "retry", "a", [*lines, lines[0]])
    [incident] = persist_collection_result(database, "job", initial)
    ids = [event.event_id for event in initial.events]
    assert len(set(ids)) == len(ids)
    originals = {eid: database.get(LogEvent, eid).timestamp for eid in ids}
    later = _collect(tmp_path, "retry", "a", [lines[1], lines[0], lines[0], lines[2]])
    persist_collection_result(database, "job", later)
    database.expire_all()
    assert incident.evidence_revision == 1
    assert [event.event_id for event in later.events] == [ids[1], ids[0], ids[3], ids[2]]
    for event in initial.events:
        row = database.get(LogEvent, event.event_id)
        assert (row.message, row.timestamp) == (event.message, originals[event.event_id])
    with gzip.open(initial.events[0].raw_block_path, "rt", encoding="utf-8") as block:
        assert block.read().splitlines() == [*lines, lines[0]]


def test_truncated_repeat_keeps_open_investigation_and_does_not_reopen_resolved_incident(database, tmp_path):
    lines = _lines()
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "full", "a", lines))
    original = incident.evidence
    persist_collection_result(database, "job", _collect(tmp_path, "cut", "a", lines[:1]))
    assert incident.evidence == original
    assert incident.evidence_revision == 1
    incident.status = "resolved"
    database.commit()
    persist_collection_result(database, "job", _collect(tmp_path, "retry-cut", "a", lines[:2]))
    assert incident.status == "resolved"
    assert incident.evidence_revision == 1
    new_line = lines[0].replace("192.0.2.5", "192.0.2.8")
    persist_collection_result(database, "job", _collect(tmp_path, "fresh", "a", [new_line]))
    assert incident.status == "open"
    assert incident.evidence_revision == 2


@pytest.mark.parametrize("final,revision,eligible", [(False, 1, False), (True, 1, True), (True, 2, False)])
def test_legacy_approval_analysis_never_carries_over_to_new_evidence(database, tmp_path, monkeypatch, final, revision, eligible):
    from center.backend.app.models import AIAnalysisRecord
    from center.backend.app.services.incidents import IncidentRepository

    lines = _lines()
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "first", "a", lines[:1]))
    database.add(AIAnalysisRecord(analysis_id="legacy", incident_id=incident.incident_id,
                                  data_policy="strict", is_final=final))
    database.commit()
    if revision > 1:
        persist_collection_result(database, "job", _collect(tmp_path, "next", "a", lines))
    repo = IncidentRepository(database)
    assert repo.latest_final_analysis(incident) is None
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "off")
    assert (repo.latest_final_analysis(incident) is not None) == eligible
    assert (incident.incident_id in repo.latest_analyses_by_incident()) == eligible


def test_trusted_login_progress_across_inspections_keeps_original_citations(database, tmp_path, install_execution_license):
    from center.backend.app.main import get_incident
    from center.backend.app.models import AgentEvent

    install_execution_license(database)

    lines = _lines()
    ids = []
    for number, (line, finding) in enumerate(zip(lines, (
        "failure_only", "login_after_failure", "privilege_change_after_login"
    )), 1):
        result = _collect(tmp_path, f"round-{number}", "a", [line])
        ids.append(result.events[0].event_id)
        [incident] = persist_collection_result(database, "job", result)
        view = get_incident(incident.incident_id, session=database)
        assert view["evidence_revision"] == number
        review = view["login_investigation"]
        assert review["finding"] == finding
        assert review["same_source_assets"] == 1
        assert [item["evidence_id"] for item in review["timeline"]] == ids
        assert "alice" not in str(review) and "192.0.2.5" not in str(review)
    assert incident.severity == "high"
    _dispatch(database, "round-3", ["a"], "cross-batch")
    _dispatch(database, "round-3", ["a"], "cross-batch-retry")
    assert incident.evidence_revision == 3
    assert len(database.scalars(select(AgentEvent).where(AgentEvent.event_type == "detection.completed")).all()) == 1


@pytest.mark.parametrize("case", ["job", "withdrawn", "resolved", "different_source", "different_account", "reverse", "stale", "disabled", "new_address"])
def test_login_progress_never_links_outside_its_original_scope(database, tmp_path, monkeypatch, case):
    lines = _lines()
    first = _collect(tmp_path, "before", "a", lines[:1])
    [incident] = persist_collection_result(database, "job", first)
    next_job = "job"
    if case == "new_address":
        database.get(Asset, "a").ip = "192.0.2.111"
        database.commit()
    if case == "job":
        next_job = "other"
        database.add(CollectionJob(job_id=next_job, name="Other", template_id="linux_basic_collect", asset_ids=["a"]))
    elif case == "withdrawn":
        database.get(CollectionJob, "job").asset_ids = []
    elif case == "resolved":
        incident.status = "resolved"
    elif case == "different_source":
        lines[1] = lines[1].replace("192.0.2.5", "192.0.2.8")
    elif case == "different_account":
        lines[1] = lines[1].replace("alice", "bob")
    elif case == "reverse":
        lines[1] = lines[0].split()[0] + " " + lines[1].split(" ", 1)[1]
    elif case == "stale":
        lines[1] = "2020" + lines[1][4:]
    elif case == "disabled":
        monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "shadow")
    database.commit()
    assert persist_collection_result(database, next_job, _collect(tmp_path, "after", "a", lines[1:])) == []
    assert incident.evidence_revision == 1
    assert incident.severity == "medium"


def test_stored_collection_time_and_source_instant_agree_after_a_reload(database, tmp_path):
    from center.backend.app.models import LogEvent

    first = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=3)
    local = first.astimezone(timezone(timedelta(hours=8)))
    line = f"{local.isoformat()} host sshd[2]: Failed password for alice from 192.0.2.5 port 22 ssh2"
    persist_collection_result(database, "job", _collect(tmp_path, "zone", "a", [line]))
    database.expire_all()
    row = database.scalar(select(LogEvent).where(LogEvent.collection_run_id == "zone"))
    collected = row.timestamp if row.timestamp.tzinfo else row.timestamp.replace(tzinfo=timezone.utc)
    occurred = row.occurred_at if row.occurred_at.tzinfo else row.occurred_at.replace(tzinfo=timezone.utc)
    assert occurred == first and row.source_timezone == "+08:00"
    assert timedelta(minutes=3) <= collected - occurred < timedelta(minutes=4)


def test_new_rule_version_lands_once_and_never_reverts_on_an_older_worker(database, tmp_path):
    from dataclasses import replace

    from aiops_common.rules import RuleEngine, default_rules
    from center.backend.app.services.findings import project_finding

    result = _collect(tmp_path, "first", "a", _lines()[:1])
    [record] = persist_collection_result(database, "job", result)
    assert record.evidence["rule_version"] == 1
    registered = next(rule for rule in default_rules() if rule.id == "ssh_failed_password")
    [new] = RuleEngine([replace(registered, version=2)]).evaluate(result.events)
    updated = project_finding(database, new, "first", result.events, investigate=True)
    assert updated.outcome == "updated" and updated.notification is None
    assert record.evidence["rule_version"] == 2 and record.evidence_revision == 2
    [old] = RuleEngine([registered]).evaluate(result.events)
    assert project_finding(database, old, "first", result.events, investigate=True).outcome == "ignored"
    assert project_finding(database, new, "first", result.events, investigate=True).outcome == "duplicate"
    assert record.evidence["rule_version"] == 2 and record.evidence_revision == 2


def test_detection_queued_before_downgrade_cannot_start_a_supervisor(database, tmp_path, monkeypatch):
    from center.backend.app.models import AgentEvent

    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "run", "a", _lines()))
    original = dict(incident.evidence)
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "shadow")
    result = _dispatch(database, "run", ["a"])
    assert result.output_summary["supervisor_task_id"] is None
    assert not database.scalar(select(AgentEvent).where(AgentEvent.event_type == "detection.completed"))
    database.refresh(incident)
    assert incident.evidence == original


def test_downgrade_hides_related_assets_even_for_previous_investigations(database, tmp_path, install_execution_license):
    from center.backend.app.main import get_incident
    from center.backend.app.models import LicenseStatus

    install_execution_license(database)
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "review", "a", _lines()))
    assert get_incident(incident.incident_id, database)["login_investigation"]["same_source_assets"] == 1
    database.scalar(select(LicenseStatus)).status = "revoked"
    database.commit()
    detail = get_incident(incident.incident_id, database)
    assert "same_source_assets" not in detail["login_investigation"]
    assert len(detail["login_investigation"]["timeline"]) == 3


def test_login_report_is_revision_bound_auditable_and_uses_only_verified_facts(
    database, tmp_path, install_execution_license, monkeypatch,
):
    from fastapi.testclient import TestClient
    from center.backend.app.db.session import get_session
    from center.backend.app.main import app
    from center.backend.app.models import LogEvent, SystemAuditLog

    install_execution_license(database)
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "report", "a", _lines()))
    incident.title = "private title<script>not report content</script>"
    incident.evidence = {**incident.evidence, "internal": "private data"}
    database.commit()
    url = f"/api/incidents/{incident.incident_id}/investigation/export"
    revision = incident.evidence_revision
    refs = [row["evidence_id"] for row in incident.evidence["login_investigation"]["timeline"]]
    monkeypatch.setitem(app.dependency_overrides, get_session, lambda: database)
    client = TestClient(app)
    assert client.get(url).status_code == 422
    assert client.get(url, params={"revision": revision + 1}).status_code == 409
    assert client.get(url, params={"revision": revision, "locale": "fr"}).status_code == 422
    for locale in ["zh-CN", "en-US", "both"]:
        response = client.get(url, params={"revision": revision, "locale": locale})
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/html")
        assert response.headers["content-disposition"].startswith("attachment;")
        assert response.headers["cache-control"] == "no-store"
        report = response.text
        assert ("登录调查报告" in report) == (locale != "en-US")
        assert ("Sign-in investigation" in report) == (locale != "zh-CN")
        assert all(report.count(ref) == (2 if locale == "both" else 1) for ref in refs)
        assert not any(value in report for value in [
            "alice", "192.0.2", "private", "usermod", "<script", incident.incident_id, str(tmp_path),
        ])
        if locale == "both":
            assert "玄雀 WardFinch" in report
            assert "现有证据不足以确认入侵" in report
            assert "do not confirm a compromise" in report
            assert "1 authorized asset" in report
    audits = list(database.scalars(select(SystemAuditLog).where(
        SystemAuditLog.event_type == "login_investigation_exported",
    )))
    assert len(audits) == 3
    assert all(item.payload["evidence_revision"] == revision and "alice" not in str(item.payload) for item in audits)
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "off")
    offline = client.get(url, params={"revision": revision, "locale": "en-US"})
    assert offline.status_code == 200 and "Cross-host comparison unavailable" in offline.text
    event = database.get(LogEvent, refs[-1])
    event.message = "out-of-date data"
    database.commit()
    assert client.get(url, params={"revision": revision}).status_code == 409
    assert database.scalar(select(ActionRun)) is None
    assert database.scalar(select(ApprovalRequest)) is None


def test_report_verifies_undated_evidence_and_its_gap_count(database, tmp_path):
    from center.backend.app.models import LogEvent
    from center.backend.app.services.login_investigation import verified_login_review

    unknown = "host sshd[1]: Failed password for alice from 192.0.2.5 port 22 ssh2"
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "legacy", "a", [unknown]))
    review = verified_login_review(database, incident)
    assert review["missing_time"] == 1
    assert not review["timeline"]
    original = incident.evidence
    incident.evidence = {**original, "login_investigation": {**review, "missing_time": 27}}
    assert verified_login_review(database, incident) is None
    incident.evidence = original
    event = database.get(LogEvent, original["event_ids"][0])
    database.delete(event)
    database.commit()
    assert verified_login_review(database, incident) is None


@pytest.mark.parametrize("indexes,state,new,warning", [
    ([1, 2], "overlap", 1, 0),
    ([0, 1], "unchanged", 0, 0),
    ([2], "gap", None, 1),
    ([0], "gap", None, 1),
    ([2, 1], "out_of_order", None, 1),
    ([1, 1, 2], "ambiguous", None, 1),
])
def test_identity_window_cursor_is_local_and_never_proves_safety(
    database, tmp_path, indexes, state, new, warning,
):
    from aiops_common.license import LicenseState
    from center.backend.app.services.dashboard import build_operations_brief
    from center.backend.app.services.security_coverage import security_coverage

    lines = _lines()
    first = _collect(tmp_path, "batch1", "a", lines[:2])
    persist_collection_result(database, "job", first)
    assert security_coverage(database)["identity"]["assets"][0]["continuity"] == "initial"
    current = _collect(tmp_path, "batch2", "a", [lines[i] for i in indexes])
    persist_collection_result(database, "job", current)
    # Re-delivery must not move the cursor to the same batch.
    persist_collection_result(database, "job", current)
    identity = security_coverage(database)["identity"]
    row = identity["assets"][0]
    assert row["status"] == "recent"
    assert row["continuity"] == state
    assert row["new_records"] == new
    assert identity["continuity_warnings"] == warning
    brief = build_operations_brief(database, LicenseState("active", "test", frozenset()))
    assert brief["identity_security"].get("continuity_warnings", 0) == warning
    for private in ("alice", "192.0.2.", first.events[1].fingerprint, "host sshd"):
        assert private not in str(identity) and private not in str(brief)


def test_authentication_evidence_is_bound_to_host_generation(database, tmp_path):
    from center.backend.app.services.security_coverage import security_coverage

    lines = _lines()
    persist_collection_result(database, "job", _collect(tmp_path, "first", "a", lines))
    database.get(Asset, "a").ssh_port = 2202
    database.commit()
    identity = security_coverage(database)["identity"]
    row = identity["assets"][0]
    assert row["status"] == "incomplete" and row["reason"] == "host_changed"
    assert row["last_observed_at"] is None and row["incident_id"] is None
    assert identity["coverage_percent"] == 0
    persist_collection_result(database, "job", _collect(tmp_path, "repeat", "a", lines[1:]))
    row = security_coverage(database)["identity"]["assets"][0]
    assert row["continuity"] == "initial" and row["status"] == "recent"


def test_authentication_window_does_not_bridge_failed_collections_or_untrusted_times(database, tmp_path):
    from center.backend.app.models import CollectionRun
    from center.backend.app.services.security_coverage import security_coverage

    lines = _lines()
    persist_collection_result(database, "job", _collect(tmp_path, "first", "a", lines[:2]))
    database.add(CollectionRun(run_id="interrupted", job_id="job", status="failed"))
    database.commit()
    persist_collection_result(database, "job", _collect(tmp_path, "next", "a", lines[1:]))
    row = security_coverage(database)["identity"]["assets"][0]
    assert row["continuity"] == "interrupted" and row["new_records"] is None
    persist_collection_result(database, "job", _collect(tmp_path, "missing", "a", ["no timestamp"]))
    row = security_coverage(database)["identity"]["assets"][0]
    assert row["status"] == "incomplete" and row["continuity"] == "unknown"


def test_identical_authentication_lines_on_a_replaced_host_get_a_new_revision(database, tmp_path):
    from center.backend.app.services.security_coverage import security_coverage

    lines = _lines()
    [first] = persist_collection_result(database, "job", _collect(tmp_path, "first", "a", lines))
    database.get(Asset, "a").ip = "192.0.2.88"
    database.commit()
    [next_incident] = persist_collection_result(database, "job", _collect(tmp_path, "second", "a", lines))
    assert next_incident.incident_id == first.incident_id
    assert next_incident.evidence_revision == 2
    assert next_incident.evidence["collection_run_id"] == "second"
    assert security_coverage(database)["identity"]["assets"][0]["incident_id"] == next_incident.incident_id


@pytest.mark.parametrize("claimed", [True, False])
def test_collection_cannot_attribute_auth_log_to_an_endpoint_changed_in_flight(database, tmp_path, claimed):
    from center.backend.app.collector.runner import CommandOutput
    from center.backend.app.models import CollectionRun, LogEvent
    from center.backend.app.services.collection_execution import (
        CollectionExecutionError, execute_claimed_collection_run, execute_collection_job,
    )

    calls = []

    def collect(asset_id, command, _timeout):
        calls.append(command)
        if "/var/log/auth.log" in command:
            database.get(Asset, asset_id).ip = "192.0.2.99"
            database.commit()
            return CommandOutput("\\n".join(_lines()), "", 0)
        return CommandOutput("", "", 0)

    store = FileRawLogStore(tmp_path)
    with pytest.raises(CollectionExecutionError):
        if claimed:
            run = CollectionRun(run_id="batch", job_id="job", status="running")
            database.add(run)
            database.commit()
            execute_claimed_collection_run(database, run, store, collect)
        else:
            execute_collection_job(database, "job", store, collect)
    assert len(calls) == 2
    assert database.scalar(select(LogEvent)) is None
    assert database.scalar(select(Incident)) is None


@pytest.mark.parametrize("entry", ["manual", "diagnosis", "export", "review", "approval", "pending"])
def test_changed_auth_target_invalidates_downstream_decisions(database, tmp_path, install_execution_license, entry):
    from center.backend.app.agents.diagnosis import DiagnosisAgent
    from center.backend.app.agents.repository import AgentRuntimeRepository
    from center.backend.app.analyzer.provider import AIProviderError
    from center.backend.app.schemas import ApprovalRequestCreate
    from center.backend.app.services.incidents import ApprovalEligibilityError, ApprovalRepository, IncidentRepository
    from center.backend.app.services.login_investigation import verified_login_review
    from center.backend.app.services.risk_reviews import review_detail

    class NoCall:
        def audit_metadata(self):
            return {"provider": "test"}

        def analyze(self, *args, **kwargs):
            pytest.fail("a replaced target cannot authorize a model call")

        call = analyze

    install_execution_license(database)
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "check", "a", _lines()))
    approvals = ApprovalRepository(database)
    payload = ApprovalRequestCreate(
        playbook_id="nginx_config_test", risk_level="R1", params={"asset_id": "a"},
        channel_id="console", approval_group="admins",
    )
    if entry == "pending":
        pending = approvals.create("apr_before", incident.incident_id, payload)
        approvals.verify_pending(pending)
    if entry == "review":
        assert review_detail(database, incident)["next_states"]
    if entry == "export":
        assert verified_login_review(database, incident) is not None
    database.get(Asset, "a").ip = "192.0.2.213"
    database.commit()
    if entry == "diagnosis":
        repo = AgentRuntimeRepository(database)
        runtime = repo.create_session(
            kind="incident_diagnosis", goal="Review", trigger_source="manual", runtime_mode="diagnosis",
            incident_id=incident.incident_id, asset_ids=["a"], evidence_revision=1,
        )
        task = repo.enqueue_task(runtime.session_id, "diagnosis", "Review", {
            "incident_id": incident.incident_id, "evidence_revision": 1, "diagnosis_round": 0,
        }, "changed-target")
        result = DiagnosisAgent(database, model_client=NoCall()).run(repo.claim_task(task.task_id))
        assert result.output_summary["outcome"] == "stale"
    elif entry == "manual":
        with pytest.raises(AIProviderError):
            IncidentRepository(database).create_analysis(incident.incident_id, "strict", NoCall())
    elif entry == "export":
        assert verified_login_review(database, incident) is None
    elif entry == "review":
        assert review_detail(database, incident)["next_states"] == []
    elif entry == "approval":
        with pytest.raises(ApprovalEligibilityError):
            approvals.create("apr_after", incident.incident_id, payload)
    else:
        with pytest.raises(ApprovalEligibilityError):
            approvals.verify_pending(pending)


def _host_signals(database, tmp_path, *, changed):
    """Run separately authorized checks and publish the initial reference through the real service."""
    from center.backend.app.collector.runner import CommandOutput
    from center.backend.app.main import create_collection_job
    from center.backend.app.schemas import CollectionJobCreate, HostBaselineReview
    from center.backend.app.services.collection_execution import execute_collection_job
    from center.backend.app.services.host_baselines import list_baselines, review_baseline

    def assignment(template):
        return create_collection_job(CollectionJobCreate(
            name="Authorized", template_id=template, asset_ids=["a"],
        ), database)["job_id"]

    def collect(job, sample):
        [result] = execute_collection_job(database, job, FileRawLogStore(tmp_path),
                                          lambda *_: CommandOutput(sample, "", 0))
        assert result.status == "success"
        return result.events

    files, listeners = assignment("linux_file_integrity"), assignment("linux_tcp_listeners")
    baseline = "a" * 64 + "  /etc/hosts\n" + "b" * 64 + "  /etc/ssh/sshd_config\n"
    collect(files, baseline)
    reference = next(row for row in list_baselines(database)["assets"] if row["asset_id"] == "a")
    review_baseline(database, "a", HostBaselineReview(
        action="publish", expected_version=0, review_id=reference["review_id"],
    ), actor_id=1)
    previous = collect(listeners, "wf_tcp_v1 2 1 0\n")
    latest = collect(files, baseline.replace("b" * 64, "c" * 64) if changed else baseline)
    current = collect(listeners, "wf_tcp_v1 2 1 1\n" if changed else "wf_tcp_v1 2 1 0\n")
    return files, listeners, [e.event_id for e in latest], [e.event_id for e in previous + current]


@pytest.mark.parametrize("changed", [True, False])
def test_sign_in_cross_checks_current_host_evidence_without_extending_access(
    database, tmp_path, install_execution_license, changed,
):
    from center.backend.app.main import get_incident, export_investigation
    from center.backend.app.models import CollectionRun

    install_execution_license(database)
    database.add(Asset(asset_id="b", hostname="other-private", ip="192.0.2.77", asset_type="host_linux"))
    database.get(CollectionJob, "job").asset_ids = ["a", "b"]
    database.commit()
    lines = _lines()
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "shared", "a", lines))
    persist_collection_result(database, "job", _collect(tmp_path, "shared", "b", lines[:1]))
    files, listeners, file_refs, socket_refs = _host_signals(database, tmp_path, changed=changed)
    runs = set(database.scalars(select(CollectionRun.run_id)))
    result = get_incident(incident.incident_id, database)["login_investigation"]
    assert result["same_source_assets"] == 2
    summary = result["correlation"]
    assert summary["evaluated"] == 2 and summary["skipped"] == 0
    for signal, refs in (("files", file_refs), ("listeners", socket_refs)):
        row = summary[signal]
        assert row["supporting"] == int(changed) and row["counter"] == int(not changed)
        assert row["unknown"] == 1 and row["gaps"] == {"unassigned": 1}
        [example] = row["citations"]
        assert set(example["evidence_ids"]) == set(refs)
        assert example["relation"] == ("supporting" if changed else "counter")
        assert datetime.fromisoformat(example["observed_at"]).tzinfo is not None
    output = export_investigation(incident.incident_id, incident.evidence_revision, "both", database).body.decode()
    assert "Independent checks" in output and "独立巡检" in output
    assert all(ref in output for ref in file_refs + socket_refs)
    for value in ("192.0.2.", "alice", "other-private", "/etc/ssh", "wf_tcp", "b" * 64, files, listeners):
        assert value not in str(summary) and value not in output
    assert "correlation" not in str(incident.evidence)
    ctx = DiagnosisContextBuilder(database).build(DiagnosisRequest(
        incident_id=incident.incident_id, evidence_revision=1, diagnosis_round=0,
    ))
    assert not any(ref in str(ctx.dynamic_evidence) for ref in file_refs + socket_refs)
    assert set(database.scalars(select(CollectionRun.run_id))) == runs
    assert database.scalar(select(ApprovalRequest)) is None and database.scalar(select(ActionRun)) is None


@pytest.mark.parametrize("problem", ["invalid", "simultaneous", "later"])
def test_sign_in_requires_a_valid_prior_file_reference_but_preserves_listener_checks(
    database, tmp_path, install_execution_license, problem,
):
    from center.backend.app.main import get_incident
    from center.backend.app.models import HostBaselineVersion, LogEvent

    install_execution_license(database)
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "initial", "a", _lines()))
    _, _, file_refs, socket_refs = _host_signals(database, tmp_path, changed=True)
    reference = database.scalar(select(HostBaselineVersion))
    if problem == "invalid":
        reference.file_hashes = {}
    else:
        observed = database.get(LogEvent, file_refs[0]).timestamp
        reference.approved_at = observed + timedelta(seconds=int(problem == "later"))
    database.commit()

    review = get_incident(incident.incident_id, database)["login_investigation"]["correlation"]
    assert review["files"] == {
        "supporting": 0, "counter": 0, "unknown": 1, "gaps": {"incomplete": 1}, "citations": [],
    }
    assert review["listeners"]["supporting"] == 1
    assert set(review["listeners"]["citations"][0]["evidence_ids"]) == set(socket_refs)
    assert all(ref not in str(review) for ref in file_refs)


@pytest.mark.parametrize("problem", ["revoked", "outside_window", "fingerprint", "mode", "assignment", "origin"])
def test_sign_in_cross_checks_refuse_changed_or_uncertain_evidence(
    database, tmp_path, install_execution_license, problem, monkeypatch,
):
    from center.backend.app.main import get_incident
    from center.backend.app.models import CollectionRun, LogEvent

    install_execution_license(database)
    [incident] = persist_collection_result(database, "job", _collect(tmp_path, "initial", "a", _lines()))
    files, listeners, file_refs, socket_refs = _host_signals(database, tmp_path, changed=True)
    if problem == "revoked":
        for key in (files, listeners):
            database.get(CollectionJob, key).enabled = False
    elif problem == "outside_window":
        for key in file_refs + socket_refs:
            event = database.get(LogEvent, key)
            event.timestamp -= timedelta(hours=2)
    elif problem == "fingerprint":
        for key in (file_refs[0], socket_refs[0]):
            database.get(LogEvent, key).fingerprint = "0" * 64
    elif problem == "mode":
        monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "shadow")
    elif problem == "origin":
        database.get(CollectionRun, "initial").status = "failed"
    else:
        database.get(Asset, "a").ip = "192.0.2.129"
    database.commit()
    review = get_incident(incident.incident_id, database)["login_investigation"]
    if problem in {"assignment", "mode", "origin"}:
        assert "same_source_assets" not in review and "correlation" not in review
    else:
        for name in ("files", "listeners"):
            signal = review["correlation"][name]
            assert signal["supporting"] == signal["counter"] == 0
            assert signal["unknown"] == 1 and signal["citations"] == []
            assert sum(signal["gaps"].values()) == 1
    assert all(ref not in str(review) for ref in file_refs + socket_refs)


@pytest.mark.parametrize("damage", ["removed_zone", "inconsistent_time", "altered_message", "no_time"])
def test_untrusted_peer_does_not_expand_the_local_comparison(
    database, tmp_path, install_execution_license, damage,
):
    from center.backend.app.main import get_incident
    from center.backend.app.models import LogEvent

    install_execution_license(database)
    database.add(Asset(asset_id="b", hostname="peer", ip="192.0.2.18", asset_type="host_linux"))
    database.get(CollectionJob, "job").asset_ids = ["a", "b"]
    database.commit()
    for key in ("a", "b"):
        persist_collection_result(database, "job", _collect(tmp_path, "batch", key, _lines()[:1]))
    peer = database.scalar(select(LogEvent).where(LogEvent.asset_id == "b"))
    if damage == "removed_zone":
        peer.source_timezone = None
    elif damage == "inconsistent_time":
        peer.occurred_at -= timedelta(minutes=1)
    elif damage == "altered_message":
        peer.message = peer.message.replace("alice", "another")
    else:
        peer.occurred_at = None
    database.commit()
    review = get_incident("inc_ssh_failed_password_a", database)["login_investigation"]
    assert review["same_source_assets"] == review["correlation"]["evaluated"] == 1


def test_correlation_preserves_anchor_and_reports_budget_exclusions(
    database, tmp_path, install_execution_license, monkeypatch,
):
    from center.backend.app.main import get_incident
    from center.backend.app.services import login_investigation

    install_execution_license(database)
    monkeypatch.setattr(login_investigation, "_MAX_HOSTS", 1)
    database.add(Asset(asset_id="0", hostname="peer", ip="192.0.2.19", asset_type="host_linux"))
    database.get(CollectionJob, "job").asset_ids = ["0", "a"]
    database.commit()
    for key in ("0", "a"):
        persist_collection_result(database, "job", _collect(tmp_path, "batch", key, _lines()[:1]))
    _host_signals(database, tmp_path, changed=True)
    review = get_incident("inc_ssh_failed_password_a", database)["login_investigation"]
    assert review["same_source_assets"] == 2
    assert review["correlation"]["skipped"] == 1 and review["correlation"]["evaluated"] == 1
    assert review["correlation"]["files"]["supporting"] == 1

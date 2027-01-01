from datetime import datetime, timedelta

import pytest
from sqlalchemy import func, select

from aiops_common.license import LicenseClaims
from license_support import install_signed_license
from center.backend.app.analyzer.provider import AIProviderError
from center.backend.app.models import AIAnalysisRecord, AgentTask, Incident, LicenseStatus
from center.backend.app.services.incidents import IncidentRepository


class Model:
    calls = 0
    model = "first"

    def analyze(self, context):
        self.calls += 1
        return {"summary": f"Review {self.calls}", "severity": "high", "confidence": 0.85}

    def audit_metadata(self):
        return {"provider": "test", "model": self.model}


@pytest.fixture
def session(wardfinch_sessions, install_execution_license, monkeypatch):
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "off")
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "active")
    with wardfinch_sessions() as session:
        install_execution_license(session)
        session.add(Incident(incident_id="inc_one", title="Login", status="open", severity="high",
                             asset_ids=[], evidence={"event_ids": []}, evidence_revision=1))
        session.commit()
        yield session


def test_same_analysis_reuses_only_the_latest_matching_result(session):
    model = Model()
    repository = IncidentRepository(session)
    first = repository.create_analysis("inc_one", "strict", model)
    assert repository.create_analysis("inc_one", "strict", model) == first
    assert model.calls == 1
    record = session.scalar(select(AIAnalysisRecord))
    assert len(record.request_audit["context_hash"]) == 64
    assert "raw_log_snippets" not in str(record.request_audit)
    assert record.prompt_version
    for change in ("policy", "provider", "evidence", "context", "provenance"):
        if change == "provider":
            model.model = "second"
        elif change == "evidence":
            session.get(Incident, "inc_one").evidence_revision += 1
        elif change == "context":
            session.get(Incident, "inc_one").title = "Other"
        elif change == "provenance":
            repository.latest_final_analysis(session.get(Incident, "inc_one")).request_audit = {}
        session.commit()
        result = repository.create_analysis("inc_one", "controlled_raw", model)
        assert result["summary"] != first["summary"]
        first = result
    assert model.calls == 6


@pytest.mark.parametrize("reason", ["revoke", "new_evidence", "closed", "secret", "missing_summary", "offline"])
def test_interrupted_or_invalid_manual_analysis_cannot_create_an_actionable_result(session, reason):
    class InterruptedModel(Model):
        def analyze(self, context):
            if reason == "revoke":
                session.scalar(select(LicenseStatus)).status = "revoked"
            elif reason == "new_evidence":
                session.get(Incident, "inc_one").evidence_revision += 1
            elif reason == "closed":
                session.get(Incident, "inc_one").status = "resolved"
            elif reason == "secret":
                return {"summary": "password=do-not-store"}
            elif reason == "missing_summary":
                return {}
            else:
                raise AIProviderError("offline")
            session.commit()
            return super().analyze(context)

    repository = IncidentRepository(session)
    with pytest.raises(AIProviderError) as exc:
        repository.create_analysis("inc_one", "strict", InterruptedModel())
    assert "do-not-store" not in str(exc.value)
    assert session.scalar(select(AIAnalysisRecord)) is None
    if reason in {"secret", "offline", "missing_summary"}:
        assert repository.create_analysis("inc_one", "strict", Model())["summary"] == "Review 1"
    else:
        model = Model()
        if reason == "new_evidence":
            assert repository.create_analysis("inc_one", "strict", model)["summary"] == "Review 1"
        else:
            with pytest.raises(AIProviderError):
                repository.create_analysis("inc_one", "strict", model)
            assert model.calls == 0


def test_in_flight_request_does_not_issue_a_second_model_call(session, wardfinch_sessions):
    other = Model()

    class SlowModel(Model):
        def analyze(self, context):
            from center.backend.app.license.guard_client import GuardClient
            from center.backend.app.services.dashboard import build_center_dashboard

            with wardfinch_sessions() as second:
                access = GuardClient.current(second)
                dashboard = build_center_dashboard(second, access.state, access.claims, None)
                assert dashboard["loop_summary"]["ai_analyses"] == 0
                with pytest.raises(AIProviderError):
                    IncidentRepository(second).create_analysis("inc_one", "strict", other)
            return super().analyze(context)

    repository = IncidentRepository(session)
    result = repository.create_analysis("inc_one", "strict", SlowModel())
    assert other.calls == 0
    assert result == repository.create_analysis("inc_one", "strict", other)
    assert other.calls == 0
    assert session.scalar(select(func.count()).select_from(AIAnalysisRecord)) == 1


def test_expired_request_cannot_replace_its_successor(session, wardfinch_sessions):
    class ExpiredModel(Model):
        def analyze(self, context):
            with wardfinch_sessions() as second:
                previous = second.scalar(select(AIAnalysisRecord))
                previous.created_at = datetime.utcnow() - timedelta(hours=1)
                second.commit()
                IncidentRepository(second).create_analysis("inc_one", "strict", Model())
            return {"summary": "late answer"}

    with pytest.raises(AIProviderError):
        IncidentRepository(session).create_analysis("inc_one", "strict", ExpiredModel())
    session.expire_all()
    assert session.scalar(select(AIAnalysisRecord)).response_payload["summary"] == "Review 1"


def test_repeated_console_requests_share_durable_diagnosis_session(session, monkeypatch):
    from center.backend.app.main import analyze_incident
    from center.backend.app.schemas import AIAnalyzeRequest

    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "diagnosis")
    model = Model()
    first = analyze_incident("inc_one", AIAnalyzeRequest(data_policy="strict"), session, model)
    via_console = analyze_incident("inc_one", AIAnalyzeRequest(data_policy="strict"), session, model)
    assert model.calls == 0
    assert first["diagnosis_task_id"] == via_console["diagnosis_task_id"]
    assert session.scalar(select(func.count()).select_from(AgentTask)) == 1


def test_diagnosis_does_not_reuse_busy_task_for_another_policy_or_revision(session, monkeypatch):
    from fastapi import HTTPException
    from center.backend.app.main import analyze_incident
    from center.backend.app.schemas import AIAnalyzeRequest

    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "diagnosis")
    request = AIAnalyzeRequest(data_policy="strict")
    first = analyze_incident("inc_one", request, session, None)
    with pytest.raises(HTTPException) as exc:
        analyze_incident("inc_one", AIAnalyzeRequest(data_policy="controlled_raw"), session, None)
    assert exc.value.status_code == 409
    assert session.scalar(select(func.count()).select_from(AgentTask)) == 1
    session.get(Incident, "inc_one").evidence_revision = 2
    session.commit()
    second = analyze_incident("inc_one", request, session, None)
    first_task = session.get(AgentTask, first["diagnosis_task_id"])
    second_task = session.get(AgentTask, second["diagnosis_task_id"])
    assert first_task.session_id != second_task.session_id
    second_task.status = "failed"
    session.commit()
    with pytest.raises(HTTPException) as exc:
        analyze_incident("inc_one", request, session, None)
    assert exc.value.status_code == 409


@pytest.mark.parametrize("state", ["queued", "running", "observing", "failed", "budget_exhausted", "unavailable"])
def test_diagnosis_progress_is_local_bounded_and_revision_scoped(session, monkeypatch, state):
    from aiops_common.license import LicenseState
    from fastapi import Response
    from center.backend.app.main import analyze_incident, list_incidents
    from center.backend.app.models import AgentSession, AgentSupervisorState
    from center.backend.app.schemas import AIAnalyzeRequest
    from center.backend.app.services.dashboard import build_operations_brief

    def workload():
        brief = build_operations_brief(session, LicenseState("active", "test", frozenset()))
        assert "internal_failure_details" not in str(brief)
        assert "diagnosis_task_id" not in str(brief)
        return brief["investigations"]

    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "diagnosis")
    result = analyze_incident("inc_one", AIAnalyzeRequest(data_policy="strict"), session, None)
    task = session.get(AgentTask, result["diagnosis_task_id"])
    runtime = session.get(AgentSession, task.session_id)
    if state == "observing":
        session.get(AgentSupervisorState, runtime.session_id).stage = "observing"
        task.status = "succeeded"
    elif state == "budget_exhausted":
        task.status = "failed"
        task.error_category = "budget_exhausted"
        runtime.model_call_count = 4
    elif state == "unavailable":
        session.scalar(select(LicenseStatus)).status = "revoked"
    else:
        task.status = state
        task.error_category = "internal_failure_details"
    session.commit()

    summary = list_incidents(Response(), session)["items"][0]
    assert not summary.get("latest_analysis")
    assert summary["diagnosis"] == {
        "state": state, "model_calls": 4 if state == "budget_exhausted" else 0, "max_model_calls": 4,
        "followup_round": 0, "max_followup_rounds": 2,
    }
    assert "internal_failure_details" not in str(summary)
    active = state in {"queued", "running", "observing"}
    assert workload() == {
        "active": int(active), "observing": int(state == "observing"), "blocked": int(not active),
        "focus": {"incident_id": "inc_one", "evidence_revision": 1},
    }
    empty = {"active": 0, "observing": 0, "blocked": 0, "focus": None}
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "shadow")
    assert workload() == empty
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "active")
    session.get(Incident, "inc_one").evidence_revision += 1
    session.commit()
    assert "diagnosis" not in list_incidents(Response(), session)["items"][0]
    assert workload() == empty


def test_brief_counts_each_live_investigation_once_and_excludes_final_and_closed(session, monkeypatch):
    from aiops_common.license import LicenseState
    from center.backend.app.main import analyze_incident
    from center.backend.app.schemas import AIAnalyzeRequest
    from center.backend.app.services.dashboard import build_operations_brief
    from center.backend.app.agents.repository import AgentRuntimeRepository

    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "diagnosis")
    for name, severity in (("medium", "medium"), ("closed", "critical"), ("done", "critical")):
        session.add(Incident(incident_id=name, title="Review", status="open", severity=severity, asset_ids=[],
                             evidence={"event_ids": []}, evidence_revision=1))
    session.commit()
    for name in ("medium", "closed", "done", "inc_one"):
        result = analyze_incident(name, AIAnalyzeRequest(data_policy="strict"), session, None)
    first = session.get(AgentTask, result["diagnosis_task_id"])
    first.status = "succeeded"
    first.created_at = datetime.utcnow() - timedelta(minutes=3)
    session.get(Incident, "closed").status = "resolved"
    session.add(AIAnalysisRecord(analysis_id="summary", incident_id="done", evidence_revision=1,
                                 data_policy="strict", is_final=True, response_payload={"summary": "Reviewed"}))
    session.commit()
    AgentRuntimeRepository(session).enqueue_task(
        session_id=first.session_id, agent_type="diagnosis", objective="review",
        input_refs={"incident_id": "inc_one", "evidence_revision": 1, "diagnosis_round": 1},
        idempotency_key="brief-second-round",
    )
    brief = build_operations_brief(session, LicenseState("active", "test", frozenset()))
    assert brief["open_incidents"] == 3 and brief["urgent_incidents"] == 2
    assert brief["investigations"] == {
        "active": 2, "observing": 0, "blocked": 0,
        "focus": {"incident_id": "inc_one", "evidence_revision": 1},
    }

@pytest.mark.parametrize("role", ["supervisor", "planning", "observation"])
def test_pending_agent_work_cannot_outlive_stage(session, monkeypatch, role):
    from center.backend.app.agents.observation import ObservationAgent
    from center.backend.app.agents.repository import AgentRuntimeRepository
    from center.backend.app.agents.supervisor import SupervisorAgent

    runtime = AgentRuntimeRepository(session)
    workflow = runtime.create_session(
        kind="incident_diagnosis", goal="Review", trigger_source="manual", runtime_mode="active",
        incident_id="inc_one", asset_ids=[], evidence_revision=1,
    )
    kind = "observation" if role == "observation" else "supervisor"
    refs = {"workflow_kind": "operator_execution"} if role == "planning" else {}
    task = runtime.enqueue_task(workflow.session_id, kind, "test", refs, f"stage:{role}")
    claimed = runtime.claim_task(task.task_id)
    agent = ObservationAgent(session, enqueue_collection=lambda _: None) if kind == "observation" else SupervisorAgent(session, execution_planner=object())
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "active")
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "off")
    with pytest.raises(ValueError, match="disabled"):
        agent.run(claimed)


def test_completed_result_between_lookup_and_reservation_is_not_billed_twice(session, wardfinch_sessions, monkeypatch):
    model = Model()
    original = IncidentRepository.latest_final_analysis
    finished = []

    def interleave(repo, incident):
        result = original(repo, incident)
        if repo.session is session and not finished:
            with wardfinch_sessions() as concurrent:
                finished.append(IncidentRepository(concurrent).create_analysis("inc_one", "strict", model))
        return result

    monkeypatch.setattr(IncidentRepository, "latest_final_analysis", interleave)
    result = IncidentRepository(session).create_analysis("inc_one", "strict", model)
    assert model.calls == 1
    assert result == finished[0]
    assert session.scalar(select(func.count()).select_from(AIAnalysisRecord)) == 1


def test_changed_customer_cannot_approve_a_previous_installation_result(session):
    from center.backend.app.services.incidents import ApprovalEligibilityError

    class ActionableModel(Model):
        def analyze(self, context):
            return {**super().analyze(context), "need_human_approval": True,
                    "suggested_actions": [{"title": "Verify nginx"}],
                    "recommended_playbooks": [{"playbook_id": "nginx_config_test"}]}

    repository = IncidentRepository(session)
    provider = ActionableModel()
    repository.create_analysis("inc_one", "strict", provider)
    repository.ensure_approval_is_actionable("inc_one", "nginx_config_test")
    license_row = session.scalar(select(LicenseStatus))
    replacement = LicenseClaims.from_payload({**license_row.token_payload, "customer_id": "second_org"})
    install_signed_license(session, replacement, "active", license_row.last_heartbeat_at)
    with pytest.raises(ApprovalEligibilityError):
        repository.ensure_approval_is_actionable("inc_one", "nginx_config_test")
    repository.create_analysis("inc_one", "strict", provider)
    assert provider.calls == 2


def test_diagnosis_language_is_negotiated_once_for_the_installation(session, monkeypatch):
    from fastapi import Response
    from center.backend.app.agents.api import runtime_status
    from center.backend.app.agents.diagnosis_context import DiagnosisContextBuilder, DiagnosisRequest
    from center.backend.app.analyzer.provider import SmartOpsManagedAIConfig, SmartOpsManagedAIProvider
    from center.backend.app.scheduler.service import run_heartbeat_cycle
    from center.backend.app.services.cloud_heartbeat import HTTPCloudHeartbeatClient
    from center.backend.app.services.diagnosis_analyses import DiagnosisAnalysisRepository

    monkeypatch.setenv("SMARTOPS_DIAGNOSIS_LOCALE", "en-US")
    heartbeat = {"heartbeat_status": "active", "last_heartbeat_at": datetime.utcnow().isoformat() + "+00:00"}
    client = HTTPCloudHeartbeatClient("https://cloud.example.test", transport=lambda *_: heartbeat)
    diagnosis = DiagnosisRequest(incident_id="inc_one", evidence_revision=1, diagnosis_round=0)

    def build():
        return DiagnosisContextBuilder(session).build(diagnosis)

    assert build().prompt_version == "diagnosis-v3.zh-CN"
    for unsupported in (None, "diagnosis-locale-v1", {"diagnosis-locale-v1": True}, ["diagnosis-locale-v2"]):
        heartbeat["ai_capabilities"] = unsupported
        run_heartbeat_cycle(session, client, "test")
        assert build().prompt_version == "diagnosis-v3.zh-CN"
    heartbeat["ai_capabilities"] = ["diagnosis-locale-v1"]
    run_heartbeat_cycle(session, client, "test")
    english = build()
    assert english.prompt_version == "diagnosis-v3.en-US"
    assert runtime_status(Response(), session).diagnosis_locale == "en-US"
    captured = []

    def transport(_url, _headers, payload, _timeout):
        captured.append(payload["context"])
        return {"summary": "Check access.", "confidence": 0.8}

    provider = SmartOpsManagedAIProvider(SmartOpsManagedAIConfig("https://cloud.example.test", "demo"), transport)
    repository = IncidentRepository(session)
    repository.create_analysis("inc_one", "strict", provider)
    repository.create_analysis("inc_one", "strict", provider)
    assert len(captured) == 1
    assert captured[0]["prompt_version"] == english.prompt_version
    record = session.scalar(select(AIAnalysisRecord))
    assert record.request_audit["prompt_version"] == english.prompt_version
    monkeypatch.setenv("SMARTOPS_DIAGNOSIS_LOCALE", "zh-CN")
    chinese = build()
    assert chinese.prompt_version == "diagnosis-v3.zh-CN"
    assert chinese.dynamic_evidence == english.dynamic_evidence
    assert DiagnosisAnalysisRepository._context_hash(chinese) != DiagnosisAnalysisRepository._context_hash(english)
    monkeypatch.setenv("SMARTOPS_DIAGNOSIS_LOCALE", "untrusted")
    assert build().prompt_version == "diagnosis-v3.zh-CN"
    monkeypatch.setenv("SMARTOPS_DIAGNOSIS_LOCALE", "en-US")
    heartbeat.pop("ai_capabilities")
    run_heartbeat_cycle(session, client, "test")
    assert build().prompt_version == "diagnosis-v3.zh-CN"
    assert runtime_status(Response(), session).diagnosis_locale is None
    assert record.response_payload["summary"] == "Check access."


@pytest.mark.parametrize("entry", ["scheduler", "api"])
@pytest.mark.parametrize("change", ["revoked", "replacement"])
def test_delayed_heartbeat_cannot_overwrite_current_license(session, entry, change):
    from datetime import timezone
    from fastapi import HTTPException
    from center.backend.app.license.guard_client import GuardClient
    from center.backend.app.main import heartbeat
    from center.backend.app.scheduler.service import run_heartbeat_cycle
    from center.backend.app.services.cloud_heartbeat import CloudHeartbeatError, CloudHeartbeatResult
    from center.backend.app.services.licenses import LicenseStatusRepository

    repository = LicenseStatusRepository(session)

    class Delayed:
        def send(self, **kwargs):
            latest = repository.latest()
            if change == "revoked":
                latest.status = "revoked"
                session.commit()
            else:
                payload = dict(latest.token_payload, customer_id="new_customer", installation_id="new_installation")
                install_signed_license(session, LicenseClaims.from_payload(payload), "active", datetime.now(timezone.utc))
            return CloudHeartbeatResult("active", datetime.now(timezone.utc).isoformat(), True)

    if entry == "scheduler":
        with pytest.raises(CloudHeartbeatError):
            run_heartbeat_cycle(session, Delayed(), "test")
    else:
        with pytest.raises(HTTPException) as raised:
            heartbeat(session, Delayed())
        assert raised.value.status_code == 409
    current = GuardClient.current(session)
    if change == "revoked":
        assert current.state.status == "read_only"
    else:
        assert current.claims.customer_id == "new_customer"
    assert not repository.latest().supports_diagnosis_locale


@pytest.mark.parametrize("code", [401, 403, 503])
def test_confirmed_denial_takes_effect_immediately_without_treating_outage_as_revocation(session, code):
    from urllib.error import HTTPError
    from center.backend.app.license.guard_client import GuardClient
    from center.backend.app.scheduler.service import run_heartbeat_cycle
    from center.backend.app.services.cloud_heartbeat import CloudHeartbeatError, HTTPCloudHeartbeatClient

    def transport(url, *_):
        raise HTTPError(url, code, "private diagnostics", {}, None)

    with pytest.raises(CloudHeartbeatError) as error:
        run_heartbeat_cycle(session, HTTPCloudHeartbeatClient("https://cloud.example.test", transport=transport), "test")
    assert "private diagnostics" not in str(error.value)
    assert GuardClient().check_persisted_feature(session, "playbook_execution") == (code == 503)


@pytest.mark.parametrize("change", ["closed", "superseded"])
def test_manual_request_revalidates_after_reservation_before_sending_data(
    session, wardfinch_sessions, monkeypatch, change,
):
    model = Model()
    original = IncidentRepository.latest_final_analysis
    changed = False

    def interleave(repo, incident):
        nonlocal changed
        result = original(repo, incident)
        if repo.session is session and not changed:
            changed = True
            with wardfinch_sessions() as concurrent:
                current = concurrent.get(Incident, "inc_one")
                if change == "closed":
                    current.status = "resolved"
                else:
                    current.evidence_revision += 1
                concurrent.commit()
        return result

    monkeypatch.setattr(IncidentRepository, "latest_final_analysis", interleave)
    with pytest.raises(AIProviderError):
        IncidentRepository(session).create_analysis("inc_one", "controlled_raw", model)
    assert model.calls == 0
    assert session.scalar(select(func.count()).select_from(AIAnalysisRecord)) == 0

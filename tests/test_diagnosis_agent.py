from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from aiops_common.agent_contracts import (
    DiagnosisCause,
    DiagnosisEvidenceRef,
    DiagnosisResult,
    RecommendedPlaybook,
    RequestedObservation,
    SuggestedAction,
)
from center.backend.app.agents.diagnosis import DiagnosisAgent
from center.backend.app.agents.repository import AgentRuntimeRepository, ClaimedAgentTask
from center.backend.app.agents.tool_registry import ToolExecutionError
from center.backend.app.models import (
    AIAnalysisRecord,
    AgentEvent,
    AgentTask,
    ApprovalRequest,
    Asset,
    Base,
    Incident,
    LogEvent,
)


class FakeDiagnosisModel:
    def __init__(self, result: DiagnosisResult) -> None:
        self.result = result
        self.calls: list[dict[str, Any]] = []

    def call(self, **kwargs: Any) -> DiagnosisResult:
        self.calls.append(kwargs)
        assert kwargs["workload"] == "incident_diagnosis"
        assert kwargs["response_type"] is DiagnosisResult
        return self.result


@pytest.fixture
def session(monkeypatch: pytest.MonkeyPatch, install_execution_license) -> Session:
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "diagnosis")
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "diagnosis")
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as database_session:
        install_execution_license(database_session)
        database_session.add(
            Asset(
                asset_id="asset_diag",
                hostname="web-01",
                ip="10.0.0.10",
                ssh_port=22,
                asset_type="nginx",
                os_type="linux",
                tags=[],
            )
        )
        database_session.add(
            Incident(
                incident_id="inc_diag",
                title="Nginx 配置检测失败",
                severity="high",
                status="open",
                asset_ids=["asset_diag"],
                evidence={"event_ids": ["evt_diag"]},
                evidence_revision=2,
            )
        )
        database_session.add(
            LogEvent(
                event_id="evt_diag",
                asset_id="asset_diag",
                source_type="nginx_config_status",
                timestamp=datetime.now(timezone.utc),
                severity="error",
                message="nginx configuration test failed",
                fingerprint="fp_diag",
            )
        )
        database_session.commit()
        yield database_session


def _claimed_task(
    session: Session,
    *,
    evidence_revision: int = 2,
    diagnosis_round: int = 0,
    data_policy: str | None = None,
) -> ClaimedAgentTask:
    repository = AgentRuntimeRepository(session)
    runtime_session = repository.create_session(
        kind="incident_diagnosis",
        goal="诊断事件 inc_diag",
        trigger_source="incident",
        incident_id="inc_diag",
        asset_ids=["asset_diag"],
        evidence_revision=evidence_revision,
        runtime_mode="diagnosis",
    )
    input_refs: dict[str, Any] = {
        "incident_id": "inc_diag",
        "evidence_revision": evidence_revision,
        "diagnosis_round": diagnosis_round,
    }
    if data_policy is not None:
        input_refs["data_policy"] = data_policy
    task = repository.enqueue_task(
        runtime_session.session_id,
        "diagnosis",
        "分析当前证据并给出结构化结论",
        input_refs,
        f"incident:inc_diag:revision:{evidence_revision}:diagnosis:{diagnosis_round}",
    )
    claimed = repository.claim_task(task.task_id)
    assert claimed is not None
    return claimed


def _actionable_result() -> DiagnosisResult:
    return DiagnosisResult(
        summary="现有证据表明 Nginx 配置检测失败，需要人工复核后执行配置检测 Playbook。",
        severity="high",
        confidence=0.9,
        evidence_gaps=[],
        possible_causes=[
            DiagnosisCause(category="configuration", summary="Nginx 配置存在语法错误", confidence=0.85,
                           supporting_evidence_ids=["evt_diag"], counter_evidence_ids=[],
                           alternative_explanation=None)
        ],
        evidence=[
            DiagnosisEvidenceRef(evidence_id="evt_diag", summary="Nginx 配置检测返回失败")
        ],
        suggested_actions=[
            SuggestedAction(
                kind="playbook",
                summary="执行已注册的 Nginx 配置检测",
                reason="确认配置是否仍然无效",
                playbook_id="nginx_config_test",
            )
        ],
        recommended_playbooks=[
            RecommendedPlaybook(
                playbook_id="nginx_config_test",
                reason="该 Playbook 只执行受控配置检测",
                params={"service_name": "nginx"},
            )
        ],
        needs_action=True,
    )


def test_final_actionable_diagnosis_is_persisted_without_approval(session: Session) -> None:
    model = FakeDiagnosisModel(_actionable_result())
    task = _claimed_task(session)

    dispatch = DiagnosisAgent(session, model_client=model).run(task)

    assert dispatch.output_summary["outcome"] == "final_actionable"
    analysis = session.scalar(select(AIAnalysisRecord))
    assert analysis is not None
    assert analysis.agent_task_id == task.task_id
    assert analysis.evidence_revision == 2
    assert analysis.is_final is True
    assert analysis.prompt_version == "diagnosis-v3.zh-CN"
    assert analysis.response_payload["needs_action"] is True
    assert session.scalar(select(func.count()).select_from(ApprovalRequest)) == 0
    event = session.scalar(select(AgentEvent).where(AgentEvent.causation_id == task.task_id))
    assert event is not None
    assert event.event_type == "diagnosis.completed"
    assert "summary" not in event.payload


def test_diagnosis_persists_operator_data_policy(session: Session) -> None:
    model = FakeDiagnosisModel(_actionable_result())
    task = _claimed_task(session, data_policy="full_raw_authorized")

    dispatch = DiagnosisAgent(session, model_client=model).run(task)

    assert dispatch.output_summary["outcome"] == "final_actionable"
    analysis = session.scalar(select(AIAnalysisRecord))
    assert analysis is not None
    assert analysis.data_policy == "full_raw_authorized"
    assert analysis.request_audit["data_policy"] == "full_raw_authorized"
    assert analysis.request_audit["contains_raw_logs"] is True


def test_diagnosis_observation_request_is_intermediate_and_creates_no_child_task(
    session: Session,
) -> None:
    result = DiagnosisResult(
        summary="当前证据不足，需要补充主机基础观测。",
        severity="medium",
        confidence=0.45,
        evidence_gaps=[],
        possible_causes=[],
        evidence=[DiagnosisEvidenceRef(evidence_id="evt_diag", summary="仅有配置失败结果")],
        suggested_actions=[
            SuggestedAction(kind="observe", summary="补充基础观测", reason="需要确认系统资源状态")
        ],
        recommended_playbooks=[],
        needs_action=False,
        requested_observation=RequestedObservation(
            template_id="nginx_basic_collect",
            asset_ids=["asset_diag"],
            reason="需要采集 Nginx 服务和配置状态",
        ),
    )
    task = _claimed_task(session)

    dispatch = DiagnosisAgent(session, model_client=FakeDiagnosisModel(result)).run(task)

    assert dispatch.output_summary["outcome"] == "observation_requested"
    analysis = session.scalar(select(AIAnalysisRecord))
    assert analysis is not None and analysis.is_final is False
    child_count = session.scalar(
        select(func.count()).select_from(AgentTask).where(AgentTask.agent_type != "diagnosis")
    )
    assert child_count == 0


def test_stale_diagnosis_does_not_call_model_or_persist_analysis(session: Session) -> None:
    model = FakeDiagnosisModel(_actionable_result())
    task = _claimed_task(session, evidence_revision=1)

    dispatch = DiagnosisAgent(session, model_client=model).run(task)

    assert dispatch.output_summary["outcome"] == "stale"
    assert model.calls == []
    assert session.scalar(select(func.count()).select_from(AIAnalysisRecord)) == 0
    event = session.scalar(select(AgentEvent).where(AgentEvent.causation_id == task.task_id))
    assert event is not None and event.event_type == "diagnosis.stale"


@pytest.mark.parametrize("change", [
    {"supporting_evidence_ids": ["evt_invented"]},
    {"supporting_evidence_ids": []},
    {"supporting_evidence_ids": ["evt_diag", "evt_diag"]},
    {"counter_evidence_ids": ["evt_invented"]},
    {"counter_evidence_ids": ["evt_diag"]},
    {"counter_evidence_ids": ["evt_diag", "evt_diag"]},
    {"evidence_gaps": ["missing audit records"]},
    {"possible_causes": []},
])
def test_actionable_diagnosis_requires_traceable_and_complete_hypotheses(session, change):
    task = _claimed_task(session)
    valid = _actionable_result()
    if "evidence_gaps" in change or "possible_causes" in change:
        result = valid.model_copy(update=change)
    else:
        cause = valid.possible_causes[0].model_copy(update=change)
        result = valid.model_copy(update={"possible_causes": [cause]})
    with pytest.raises(ToolExecutionError, match="diagnosis_policy_violation"):
        DiagnosisAgent(session, model_client=FakeDiagnosisModel(result)).run(task)
    assert session.scalar(select(func.count()).select_from(AIAnalysisRecord)) == 0
    assert session.scalar(select(func.count()).select_from(ApprovalRequest)) == 0


def test_diagnosis_rejects_invented_evidence_reference(session: Session) -> None:
    result = _actionable_result().model_copy(
        update={
            "evidence": [
                DiagnosisEvidenceRef(evidence_id="evt_invented", summary="不存在的证据")
            ]
        }
    )
    task = _claimed_task(session)

    with pytest.raises(ToolExecutionError, match="diagnosis_policy_violation") as error:
        DiagnosisAgent(session, model_client=FakeDiagnosisModel(result)).run(task)

    assert error.value.retryable is False
    assert session.scalar(select(func.count()).select_from(AIAnalysisRecord)) == 0


@pytest.mark.parametrize("invalid_kind", ["unregistered", "invalid_param"])
def test_diagnosis_rejects_unregistered_playbook_and_invalid_params(
    session: Session,
    invalid_kind: str,
) -> None:
    result = (
        _actionable_result().model_copy(
            update={
                "recommended_playbooks": [
                    RecommendedPlaybook(playbook_id="invented_fix", reason="不存在", params={})
                ]
            }
        )
        if invalid_kind == "unregistered"
        else _actionable_result().model_copy(
            update={
                "recommended_playbooks": [
                    RecommendedPlaybook(
                        playbook_id="nginx_config_test",
                        reason="参数越界",
                        params={"service_name": "apache"},
                    )
                ]
            }
        )
    )
    task = _claimed_task(session)
    with pytest.raises(ToolExecutionError, match="diagnosis_policy_violation") as error:
        DiagnosisAgent(session, model_client=FakeDiagnosisModel(result)).run(task)
    assert error.value.retryable is False


def test_replaying_diagnosis_does_not_spend_another_call(session: Session) -> None:
    task = _claimed_task(session)
    model = FakeDiagnosisModel(_actionable_result())
    agent = DiagnosisAgent(session, model_client=model)
    initial = agent.run(task)
    model.result = model.result.model_copy(update={"severity": "low"})

    replay = agent.run(task)

    assert len(model.calls) == 1
    assert replay.output_summary == initial.output_summary
    assert session.scalar(select(func.count()).select_from(AIAnalysisRecord)) == 1
    assert session.scalar(select(func.count()).select_from(AgentEvent)) == 1


@pytest.mark.parametrize("change", ["context", "policy", "prompt", "response", "provenance"])
def test_diagnosis_replay_fails_closed_on_changed_inputs(session: Session, change: str) -> None:
    task = _claimed_task(session)
    model = FakeDiagnosisModel(_actionable_result())
    agent = DiagnosisAgent(session, model_client=model)
    agent.run(task)
    record = session.scalar(select(AIAnalysisRecord))
    if change == "context":
        session.get(Asset, "asset_diag").health_status = "offline"
    elif change == "policy":
        task.input_refs["data_policy"] = "controlled_raw"
    elif change == "prompt":
        record.prompt_version = "other"
    elif change == "provenance":
        record.request_audit = {}
    else:
        record.response_payload = {**record.response_payload, "evidence": [{"evidence_id": "invented", "summary": "x"}]}
    session.commit()

    with pytest.raises(ToolExecutionError):
        agent.run(task)
    assert len(model.calls) == 1


@pytest.mark.parametrize("change", ["lease", "stage", "revoked", "revision", "closed"])
def test_diagnosis_rechecks_authority_before_persisting(
    session: Session, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    task = _claimed_task(session)
    available = True

    class ChangingModel(FakeDiagnosisModel):
        def call(self, **kwargs: Any) -> DiagnosisResult:
            nonlocal available
            if change == "lease":
                session.get(AgentTask, task.task_id).lease_token = "agtc_replaced"
            elif change == "stage":
                monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "shadow")
            elif change == "revision":
                session.get(Incident, "inc_diag").evidence_revision = 3
            elif change == "closed":
                session.get(Incident, "inc_diag").status = "resolved"
            else:
                available = False
            session.commit()
            return super().call(**kwargs)

    model = ChangingModel(_actionable_result())
    agent = DiagnosisAgent(session, model_client=lambda _: model if available else None)
    with pytest.raises(ToolExecutionError):
        agent.run(task)
    assert len(model.calls) == 1
    assert session.scalar(select(AIAnalysisRecord)) is None
    assert session.scalar(select(AgentEvent)) is None


def test_diagnosis_cannot_run_after_rollout_downgrade(session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    task = _claimed_task(session)
    model = FakeDiagnosisModel(_actionable_result())
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "shadow")
    with pytest.raises(ValueError, match="disabled"):
        DiagnosisAgent(session, model_client=model).run(task)
    assert model.calls == []


def test_completed_diagnosis_is_available_to_the_console_without_requeueing(
    session: Session,
) -> None:
    from center.backend.app.main import analyze_incident
    from center.backend.app.schemas import AIAnalyzeRequest

    model = FakeDiagnosisModel(_actionable_result())
    task = _claimed_task(session)
    output = DiagnosisAgent(session, model_client=model).run(task)
    result = analyze_incident("inc_diag", AIAnalyzeRequest(data_policy="strict"), session, None)
    assert result["analysis_id"] == output.output_summary["analysis_id"]
    assert result["approval_required"] is True
    assert result["possible_causes"][0]["supporting_evidence_ids"] == ["evt_diag"]
    assert result["evidence_gaps"] == []
    assert result["investigation_metrics"]["latency_ms"] >= 0
    assert result["investigation_metrics"]["round"] == 0
    assert result["investigation_metrics"]["session_model_calls"] == 0
    assert len(model.calls) == 1
    assert session.scalar(select(func.count()).select_from(AgentTask)) == 1


def test_public_metrics_use_only_the_validated_cloud_usage_for_this_diagnosis(session):
    from center.backend.app.agents.model_client import ManagedAgentModelClient
    from center.backend.app.services.incidents import analysis_to_dict

    task = _claimed_task(session)
    client = ManagedAgentModelClient(
        cloud_url="https://placeholder.invalid", installation_token="lab-only", session_id=task.session_id,
        session_factory=lambda: session,
        transport=lambda *_args, **_kwargs: {
            "workload": "incident_diagnosis", "request_id": "aireq:" + task.task_id,
            "decision": _actionable_result().model_dump(),
            "usage": {"prompt_tokens": 13, "completion_tokens": 8, "total_tokens": 21},
        },
    )
    client._repository = AgentRuntimeRepository(session)
    DiagnosisAgent(session, model_client=client).run(task)
    analysis = session.scalar(select(AIAnalysisRecord))
    metrics = analysis_to_dict(analysis)["investigation_metrics"]
    assert metrics["session_model_calls"] == 1 and metrics["total_tokens"] == 21
    assert set(metrics) == {"latency_ms", "round", "session_model_calls", "total_tokens"}
    assert "lab-only" not in str(analysis.request_audit)


def test_completed_diagnosis_with_tampered_hypothesis_cannot_be_replayed(session):
    from center.backend.app.services.diagnosis_requests import request_diagnosis
    from center.backend.app.services.manual_analysis import AnalysisConflict

    task = _claimed_task(session)
    DiagnosisAgent(session, model_client=FakeDiagnosisModel(_actionable_result())).run(task)
    stored = session.scalar(select(AIAnalysisRecord))
    stored.response_payload = {**stored.response_payload, "possible_causes": [
        {**stored.response_payload["possible_causes"][0], "supporting_evidence_ids": ["evt_unrelated"]},
    ]}
    session.flush()
    with pytest.raises(AnalysisConflict):
        request_diagnosis(session, session.get(Incident, "inc_diag"), data_policy="strict")


@pytest.mark.parametrize("when", ["before", "during", "replay"])
def test_diagnosis_revalidates_license_scope_without_storing_customer_identity(session, when):
    from center.backend.app.models import LicenseStatus

    task = _claimed_task(session)
    license_row = session.scalar(select(LicenseStatus))

    def change_customer():
        license_row.token_payload = {**license_row.token_payload, "customer_id": "different_company"}
        session.commit()

    class SwitchingModel(FakeDiagnosisModel):
        def call(self, **kwargs):
            if when == "during":
                change_customer()
            return super().call(**kwargs)

    model = SwitchingModel(_actionable_result())
    agent = DiagnosisAgent(session, model_client=model)
    if when == "before":
        license_row.status = "revoked"
        session.commit()
    if when == "replay":
        agent.run(task)
        change_customer()
    with pytest.raises(ToolExecutionError):
        agent.run(task)
    assert len(model.calls) == (0 if when == "before" else 1)
    record = session.scalar(select(AIAnalysisRecord))
    if when == "replay":
        assert len(record.request_audit["license_scope"]) == 64
        assert "customer_test" not in str(record.request_audit)
    else:
        assert record is None

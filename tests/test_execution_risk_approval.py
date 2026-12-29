from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from aiops_common.agent_contracts import RiskProposal
from aiops_common.crypto import canonical_json, sha256_hex
from center.backend.app.agents.execution_risk import (
    ExecutionRiskApprovalAgent,
    RiskPolicyEngine,
)
from center.backend.app.agents.repository import AgentRuntimeRepository
from center.backend.app.db.session import create_sqlite_memory_session_factory, initialize_database
from center.backend.app.models import (
    AgentEvent,
    AgentTask,
    Asset,
    User,
    ApprovalRequest,
    ExecutionGrant,
    ExecutionPlanSnapshot,
    ExecutionTask,
    RiskAssessment,
)

pytestmark = pytest.mark.usefixtures("active_agent_stage")


class _RiskModel:
    def __init__(self, proposal: RiskProposal) -> None:
        self.proposal = proposal
        self.calls: list[dict] = []

    def call(self, **kwargs):
        self.calls.append(kwargs)
        return self.proposal


def test_policy_engine_never_allows_model_to_lower_deterministic_risk() -> None:
    result = RiskPolicyEngine().assess(
        suggested_risk="R0",
        tool_risk="R1",
        playbook_risk="R2",
        command_policy_risk="R1",
        asset_criticality_risk="R0",
        actor_permission_risk="R0",
    )

    assert result.effective_risk == "R2"
    assert result.factors["suggested_risk"] == "R0"
    assert result.policy_version == "execution-risk-v1"
    assert len(result.policy_hash) == 64


def test_active_r0_assessment_issues_scoped_one_time_grant_and_queues_execution() -> None:
    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    enqueued: list[str] = []
    model = _RiskModel(
        RiskProposal(
            suggested_risk="R0",
            risk_reasons=["仅查询文件系统使用率"],
            affected_assets=["asset_000001"],
            change_scope="只读查询",
            possible_failures=["目标主机暂时不可达"],
            required_approval_role=None,
        )
    )
    with factory() as session:
        execution_task, risk_task = _seed_planned_workflow(
            session,
            risk_level="R0",
            tool_name="execution.observe.v1",
        )
        claimed = AgentRuntimeRepository(session).claim_task(risk_task.task_id)
        assert claimed is not None

        result = ExecutionRiskApprovalAgent(
            session,
            model_client=model,
            task_enqueuer=enqueued.append,
        ).run(claimed)

        assert result.state == "completed"
        assert result.output_summary["outcome"] == "auto_authorized"
        assert model.calls[0]["context"]["output_contract"] == {
            "affected_assets": {
                "allowed_exact_values": ["asset_000001"],
                "copy_ids_verbatim": True,
                "forbid_labels_or_hostnames": True,
            }
        }
        grant = session.scalar(select(ExecutionGrant))
        assert grant is not None
        assert grant.status == "active"
        assert grant.plan_id == execution_task.active_plan_id
        assert grant.allowed_tools == ["execution.observe.v1", "execution.verify.v1"]
        assert grant.max_tool_calls == 4
        expires_at = grant.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        assert expires_at > datetime.now(timezone.utc)
        session.expire_all()
        persisted = session.get(ExecutionTask, execution_task.execution_task_id)
        assert persisted is not None
        assert persisted.status == "execution_queued"
        assert len(enqueued) == 1
        event_types = list(
            session.scalars(
                select(AgentEvent.event_type)
                .where(AgentEvent.session_id == execution_task.agent_session_id)
                .order_by(AgentEvent.sequence)
            )
        )
        assert event_types == ["risk.started", "risk.completed", "execution.authorized"]


def test_active_r1_assessment_creates_plan_bound_approval_without_grant() -> None:
    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    model = _RiskModel(
        RiskProposal(
            suggested_risk="R0",
            risk_reasons=["模型认为风险较低"],
            affected_assets=["asset_000001"],
            change_scope="服务配置检测",
            possible_failures=["检测失败"],
            required_approval_role="operations_user",
        )
    )
    with factory() as session:
        execution_task, risk_task = _seed_planned_workflow(
            session,
            risk_level="R1",
            tool_name="execution.execute.v1",
        )
        claimed = AgentRuntimeRepository(session).claim_task(risk_task.task_id)
        assert claimed is not None

        result = ExecutionRiskApprovalAgent(session, model_client=model).run(claimed)

        assert result.state == "waiting_external"
        assert result.output_summary["outcome"] == "pending_approval"
        assessment = session.scalar(select(RiskAssessment))
        approval = session.scalar(select(ApprovalRequest))
        assert assessment is not None
        assert assessment.suggested_risk == "R0"
        assert assessment.effective_risk == "R1"
        assert approval is not None
        assert approval.plan_id == execution_task.active_plan_id
        assert approval.plan_hash == session.get(
            ExecutionPlanSnapshot,
            execution_task.active_plan_id,
        ).plan_hash
        assert approval.policy_hash == assessment.policy_hash
        assert approval.agent_task_id == risk_task.task_id
        assert session.scalar(select(ExecutionGrant)) is None
        session.expire_all()
        assert session.get(ExecutionTask, execution_task.execution_task_id).status == "pending_approval"


def test_r0_registered_tool_auto_approval_freezes_tool_and_command_scope() -> None:
    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    model = _RiskModel(
        RiskProposal(
            suggested_risk="R0",
            risk_reasons=["仅查看指定目录"],
            affected_assets=["asset_000001"],
            change_scope="只读目录查询",
            possible_failures=["目录不存在或权限不足"],
            required_approval_role=None,
        )
    )
    with factory() as session:
        execution_task, risk_task = _seed_capability_workflow(session)
        claimed = AgentRuntimeRepository(session).claim_task(risk_task.task_id)
        assert claimed is not None

        result = ExecutionRiskApprovalAgent(session, model_client=model).run(claimed)

        assert result.output_summary["outcome"] == "auto_authorized"
        approval = session.scalar(select(ApprovalRequest))
        grant = session.scalar(select(ExecutionGrant))
        assert approval is not None
        assert approval.playbook_id is None
        assert approval.capability_id == "host.filesystem_list.v1"
        assert approval.action_snapshot["schema_version"] == "execution_tool_v1"
        assert approval.action_snapshot["validated_params"] == {"path": "/root"}
        assert grant is not None
        assert grant.allowed_tools == ["host.filesystem_list.v1"]
        assert grant.max_tool_calls == 1
        assert grant.allowed_commands == [
            "find /root -mindepth 1 -maxdepth 1 -printf '%f\\n'"
        ]
        assert grant.allowed_paths == ["/root"]
        assert execution_task.playbook_id is None


def test_codex_agent_r0_grant_opens_runtime_tools_after_risk_assessment() -> None:
    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    model = _RiskModel(
        RiskProposal(
            suggested_risk="R0",
            risk_reasons=["仅查看服务、进程和状态信息"],
            affected_assets=["asset_000001"],
            change_scope="只读状态查询",
            possible_failures=["服务名称或运行方式未知"],
            required_approval_role=None,
        )
    )
    with factory() as session:
        execution_task, risk_task = _seed_codex_agent_workflow(session)
        claimed = AgentRuntimeRepository(session).claim_task(risk_task.task_id)
        assert claimed is not None

        result = ExecutionRiskApprovalAgent(session, model_client=model).run(claimed)

        assert result.output_summary["outcome"] == "auto_authorized"
        approval = session.scalar(select(ApprovalRequest))
        grant = session.scalar(select(ExecutionGrant))
        assert approval is not None
        assert approval.capability_id == "codex.agent.v1"
        assert approval.action_snapshot["schema_version"] == "codex_agent_v1"
        assert grant is not None
        assert grant.allowed_tools == ["host.shell.v1", "execution.verify.v1"]
        assert grant.max_tool_calls == 16
        assert grant.max_privilege == "read"


def _seed_codex_agent_workflow(session):
    runtime = AgentRuntimeRepository(session).create_session(
        kind="operator_execution",
        goal="查看 sdwnet 状态",
        trigger_source="console",
        asset_ids=["asset_000001"],
        runtime_mode="active",
    )
    task = ExecutionTask(
        execution_task_id="optask_codex_agent_r0",
        idempotency_key="risk-test-codex-agent-r0",
        description="查看下 sdwnet 运行状态",
        asset_id="asset_000001",
        asset_resolution="input_match",
        objective="查看 sdwnet 运行状态",
        details=["读取服务与进程状态"],
        playbook_id=None,
        capability_id="codex.agent.v1",
        risk_level="R0",
        status="planned",
        current_phase="risk",
        version=2,
        last_event_sequence=0,
        agent_session_id=runtime.session_id,
    )
    plan_payload = {
        "execution_task_id": task.execution_task_id,
        "objective": task.objective,
        "asset_ids": [task.asset_id],
        "steps": [{"sequence": 1, "summary": "读取服务与进程状态"}],
        "tool_intents": [{"tool_name": "codex.agent.v1"}],
        "command_scope": {"execution_mode": "codex_agent", "validated_params": {}},
        "required_privilege": "read",
        "expected_results": ["获得运行状态"],
        "verification_rules": [{"kind": "codex_result"}],
        "stop_conditions": ["tool_failed", "execution_uncertain"],
        "evidence_revision": None,
        "context_hash": "context-codex-agent-r0",
    }
    plan = ExecutionPlanSnapshot(
        plan_id="plan_codex_agent_r0",
        plan_version=1,
        plan_hash=sha256_hex(canonical_json(plan_payload)),
        **plan_payload,
    )
    task.active_plan_id = plan.plan_id
    session.add_all([task, plan])
    session.commit()
    risk_task = AgentRuntimeRepository(session).enqueue_task(
        runtime.session_id,
        "approval",
        "评估 Codex 任务风险",
        {
            "workflow_kind": "operator_execution",
            "execution_task_id": task.execution_task_id,
            "plan_id": plan.plan_id,
        },
        "execution-risk:codex-agent-r0",
        max_attempts=2,
    )
    return task, risk_task


def _seed_capability_workflow(session):
    runtime = AgentRuntimeRepository(session).create_session(
        kind="operator_execution",
        goal="查看目录",
        trigger_source="console",
        asset_ids=["asset_000001"],
        runtime_mode="active",
    )
    task = ExecutionTask(
        execution_task_id="optask_capability_r0",
        idempotency_key="risk-test-capability-r0",
        description="查看 /root 目录有什么文件",
        asset_id="asset_000001",
        asset_resolution="input_match",
        objective="查看 root 目录内容",
        details=["列出目录内容"],
        playbook_id=None,
        capability_id="host.filesystem_list.v1",
        risk_level="R0",
        status="planned",
        current_phase="risk",
        version=2,
        last_event_sequence=0,
        agent_session_id=runtime.session_id,
    )
    plan_payload = {
        "execution_task_id": task.execution_task_id,
        "objective": task.objective,
        "asset_ids": [task.asset_id],
        "steps": [{"sequence": 1, "summary": "列出目录内容"}],
        "tool_intents": [{"tool_name": "host.filesystem_list.v1"}],
        "command_scope": {
            "capability_id": "host.filesystem_list.v1",
            "validated_params": {"path": "/root"},
        },
        "required_privilege": "read",
        "expected_results": ["获得目录条目"],
        "verification_rules": [{"kind": "tool_result", "tool_name": "host.filesystem_list.v1"}],
        "stop_conditions": ["tool_failed"],
        "evidence_revision": None,
        "context_hash": "context-capability-r0",
    }
    plan = ExecutionPlanSnapshot(
        plan_id="plan_capability_r0",
        plan_version=1,
        plan_hash=sha256_hex(canonical_json(plan_payload)),
        **plan_payload,
    )
    task.active_plan_id = plan.plan_id
    session.add_all([task, plan])
    session.commit()
    risk_task = AgentRuntimeRepository(session).enqueue_task(
        runtime.session_id,
        "approval",
        "评估目录查看风险",
        {
            "workflow_kind": "operator_execution",
            "execution_task_id": task.execution_task_id,
            "plan_id": plan.plan_id,
        },
        "execution-risk:capability-r0",
        max_attempts=2,
    )
    return task, risk_task


def _seed_planned_workflow(session, *, risk_level: str, tool_name: str, mode: str = "active", requester: int | None = None):
    runtime = AgentRuntimeRepository(session).create_session(
        kind="operator_execution",
        goal="执行测试任务",
        trigger_source="console",
        asset_ids=["asset_000001"],
        runtime_mode=mode,
    )
    task = ExecutionTask(
        execution_task_id=f"optask_{risk_level.lower()}",
        idempotency_key=f"risk-test-{risk_level.lower()}",
        requested_by_user_id=requester,
        description="执行测试任务",
        asset_id="asset_000001",
        asset_resolution="input_match",
        objective="执行测试任务",
        details=["执行", "验证"],
        playbook_id="host_disk_usage" if risk_level == "R0" else "nginx_config_test",
        risk_level=risk_level,
        status="planned",
        current_phase="risk",
        version=2,
        last_event_sequence=0,
        agent_session_id=runtime.session_id,
    )
    plan_payload = {
        "execution_task_id": task.execution_task_id,
        "objective": task.objective,
        "asset_ids": [task.asset_id],
        "steps": [{"sequence": 1, "summary": "执行"}],
        "tool_intents": [{"tool_name": tool_name, "playbook_id": task.playbook_id}],
        "command_scope": {"playbook_id": task.playbook_id, "validated_params": {}},
        "required_privilege": "read" if risk_level == "R0" else "controlled_write",
        "expected_results": ["获得结果"],
        "verification_rules": [{"kind": "playbook_postcheck", "playbook_id": task.playbook_id}],
        "stop_conditions": ["tool_failed"],
        "evidence_revision": None,
        "context_hash": f"context-{risk_level.lower()}",
    }
    plan_hash = sha256_hex(canonical_json(plan_payload))
    plan = ExecutionPlanSnapshot(
        plan_id=f"plan_{risk_level.lower()}",
        plan_version=1,
        plan_hash=plan_hash,
        **plan_payload,
    )
    task.active_plan_id = plan.plan_id
    session.add_all([task, plan])
    session.commit()
    risk_task = AgentRuntimeRepository(session).enqueue_task(
        runtime.session_id,
        "approval",
        "评估风险并执行审批策略",
        {
            "workflow_kind": "operator_execution",
            "execution_task_id": task.execution_task_id,
            "plan_id": plan.plan_id,
        },
        f"execution-risk:{task.execution_task_id}:{plan.plan_hash}",
        max_attempts=2,
    )
    return task, risk_task


def test_risk_review_cannot_issue_a_grant_after_an_active_runtime_is_capped(monkeypatch):
    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "active")
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "diagnosis")
    with factory() as session:
        _, task = _seed_planned_workflow(session, risk_level="R0", tool_name="execution.observe.v1")
        claimed = AgentRuntimeRepository(session).claim_task(task.task_id)
        def forbidden(*args):
            pytest.fail("a downgraded session may not call a model or issue an execution task")
        with pytest.raises(ValueError, match="runtime mode"):
            ExecutionRiskApprovalAgent(session, model_client=forbidden, task_enqueuer=forbidden).run(claimed)
        assert session.scalar(select(ExecutionGrant)) is None
        assert session.scalar(select(ApprovalRequest)) is None


@pytest.mark.parametrize("mode", ["shadow", "diagnosis"])
def test_readonly_risk_assessment_never_issues_approval_or_execution(mode, monkeypatch):
    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", mode)
    enqueued = []
    model = _RiskModel(RiskProposal(
        suggested_risk="R0", risk_reasons=["只读"], affected_assets=["asset_000001"],
        change_scope="只读", possible_failures=["无法访问"], required_approval_role=None,
    ))
    with factory() as session:
        record, task = _seed_planned_workflow(session, risk_level="R0", tool_name="execution.observe.v1", mode=mode)
        claimed = AgentRuntimeRepository(session).claim_task(task.task_id)
        result = ExecutionRiskApprovalAgent(session, model_client=model, task_enqueuer=enqueued.append).run(claimed)
        assert result.output_summary["outcome"] == f"{mode}_assessed"
        assert session.get(ExecutionTask, record.execution_task_id, populate_existing=True).status == "planned"
        assert session.scalar(select(ExecutionGrant)) is None
        assert session.scalar(select(ApprovalRequest)) is None
        assert not enqueued


@pytest.fixture
def pending_r1(install_execution_license):
    from center.backend.app.agents import worker

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        install_execution_license(session)
        session.add(Asset(asset_id="asset_000001", hostname="web", ip="192.0.2.17", asset_type="nginx"))
        for uid in (1, 2, 3):
            session.add(User(id=uid, username=f"reviewer{uid}", password_hash="unused",
                             role="operations_user" if uid == 3 else "system_admin", is_active=True))
        session.commit()
        task, risk = _seed_planned_workflow(
            session, risk_level="R1", tool_name="execution.execute.v1", requester=1,
        )
        model = _RiskModel(RiskProposal(
            suggested_risk="R1", risk_reasons=["受控执行"], affected_assets=["asset_000001"],
            change_scope="检查配置", possible_failures=["检测失败"], required_approval_role="operations_user",
        ))
        dispatcher = worker.get_agent_dispatcher(
            session, execution_risk_model_factory=lambda _: model, agent_task_enqueuer=lambda _: None,
        )
        worker.run_agent_task_worker(session, risk.task_id, dispatcher)
        session.expire_all()
        approval = session.scalar(select(ApprovalRequest))
        assert approval.requested_by_user_id == 1
        assert risk.status == "waiting_external"
        yield session, task, risk, approval
    engine.dispose()


def _review_request(session, user_id=2):
    from types import SimpleNamespace
    from center.backend.app import main

    review = main.list_approvals(session)["items"][0]
    current = session.get(User, user_id) if user_id else None
    return SimpleNamespace(
        state=SimpleNamespace(current_user=current),
        headers={"if-match": review.get("review_hash", "")},
    )


@pytest.mark.parametrize("broker_offline", [True, False])
def test_approved_plan_reaches_mcp_after_durable_dispatch(pending_r1, broker_offline, monkeypatch):
    from center.backend.app import main
    from center.backend.app.agents import worker
    from center.backend.app.agents.mcp_adapter import SmartOpsMCPGateway, MCPBoundContext
    from center.backend.app.scheduler.agents import dispatch_agent_tasks

    session, task, risk, approval = pending_r1
    sent = []

    def dispatch(task_id):
        with session.get_bind().connect() as conn:
            assert conn.scalar(select(ExecutionTask.status)) == "execution_queued"
            assert conn.scalar(select(ApprovalRequest.decided_by_user_id)) == 2
            assert conn.scalar(select(AgentTask.status).where(AgentTask.task_id == risk.task_id)) == "succeeded"
        if broker_offline:
            raise ConnectionError("offline")
        sent.append(task_id)

    monkeypatch.setattr(worker, "enqueue_agent_task", dispatch)
    reply = main.approve_in_console(approval.approval_request_id, _review_request(session), session)
    session.expire_all()
    assert reply["status"] == "queued"
    assert task.status == "execution_queued"
    assert risk.status == "succeeded"
    queued = session.scalars(select(AgentTask).where(AgentTask.agent_type == "execution_verification")).one()
    assert queued.max_attempts == 1
    if broker_offline:
        assert sent == []
        dispatch_agent_tasks(session, datetime.now(timezone.utc), sent.append)
    assert sent == [queued.task_id]
    repo = AgentRuntimeRepository(session)
    claimed = repo.claim_task(queued.task_id)
    assert claimed and repo.claim_task(queued.task_id) is None
    context = MCPBoundContext(
        session_id=claimed.session_id, task_id=claimed.task_id,
        execution_task_id=task.execution_task_id, plan_id=approval.plan_id,
        grant_id=queued.input_refs["grant_id"],
    )
    assert SmartOpsMCPGateway(session, context)._claimed_task().task_id == queued.task_id


@pytest.mark.parametrize("user_id", [None, 1, 3])
@pytest.mark.parametrize("approve", [True, False])
def test_only_an_independent_active_administrator_can_decide(pending_r1, user_id, approve):
    from fastapi import HTTPException
    from center.backend.app import main

    session, task, risk, approval = pending_r1
    decide = main.approve_in_console if approve else main.reject_in_console
    with pytest.raises(HTTPException) as error:
        decide(approval.approval_request_id, _review_request(session, user_id), session)
    assert error.value.status_code in (401, 403)
    session.expire_all()
    assert approval.status == "pending" and risk.status == "waiting_external"
    assert task.status == "pending_approval"
    assert session.scalar(select(ExecutionGrant)) is None


def test_execution_decision_rolls_back_if_queue_record_fails(pending_r1, monkeypatch):
    from center.backend.app import main

    session, task, risk, approval = pending_r1

    def fail(*args, **kwargs):
        raise RuntimeError("queue storage unavailable")

    monkeypatch.setattr(AgentRuntimeRepository, "enqueue_task", fail)
    with pytest.raises(RuntimeError, match="queue storage"):
        main.approve_in_console(approval.approval_request_id, _review_request(session), session)
    session.rollback()
    assert approval.status == "pending" and approval.decided_by_user_id is None
    assert risk.status == "waiting_external" and task.status == "pending_approval"
    assert session.scalar(select(ExecutionGrant)) is None


def test_plan_rejection_is_terminal_and_replay_safe(pending_r1):
    from fastapi import HTTPException
    from center.backend.app import main

    session, task, risk, approval = pending_r1
    request = _review_request(session)
    main.reject_in_console(approval.approval_request_id, request, session)
    with pytest.raises(HTTPException) as conflict:
        main.approve_in_console(approval.approval_request_id, request, session)
    assert conflict.value.status_code == 409
    session.expire_all()
    assert task.status == approval.status == "rejected"
    assert approval.decided_by_user_id == 2 and risk.status == "failed"
    assert session.scalar(select(ExecutionGrant)) is None


@pytest.mark.parametrize("change", ["unconfirmed", "other_review", "expired", "disabled", "write_gate", "stage"])
def test_approval_requires_review_of_current_scope_and_live_authority(pending_r1, change, monkeypatch):
    from datetime import timedelta
    from fastapi import HTTPException
    from center.backend.app import main

    session, task, risk, approval = pending_r1
    request = _review_request(session)
    if change == "unconfirmed":
        request.headers.clear()
    elif change == "other_review":
        request.headers["if-match"] = "other-review"
    elif change == "expired":
        approval.created_at = datetime.now(timezone.utc) - timedelta(days=1)
        session.commit()
    elif change == "disabled":
        session.get(User, 2).is_active = False
        session.commit()
    elif change == "write_gate":
        monkeypatch.delenv("SMARTOPS_REMOTE_WRITES_ENABLED", raising=False)
    else:
        monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "diagnosis")
    with pytest.raises(HTTPException) as error:
        main.approve_in_console(approval.approval_request_id, request, session)
    assert error.value.status_code in (403, 409, 412)
    session.expire_all()
    assert approval.status == "pending" and risk.status == "waiting_external"
    assert task.status == "pending_approval"
    assert session.scalar(select(ExecutionGrant)) is None

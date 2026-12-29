"""Only outbound templates remain. Historical chats cannot trigger a model or an action."""

from sqlalchemy import select

import pytest

from center.backend.app.agents.interaction import InteractionAgent
from center.backend.app.agents.repository import AgentRuntimeRepository
from center.backend.app.agents.worker import get_agent_dispatcher, run_agent_task_worker
from center.backend.app.models import AgentStep, AgentTask, ApprovalRequest, DirectIMOutboundDelivery


@pytest.mark.parametrize("mode", ["off", "shadow", "diagnosis", "active"])
def test_existing_chat_task_is_terminated_without_replies_or_followup(wardfinch_sessions, monkeypatch, mode):
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", mode)
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", mode)
    with wardfinch_sessions() as session:
        repository = AgentRuntimeRepository(session)
        conversation = repository.create_session(
            kind="operator_conversation", goal="旧版会话", trigger_source="im", runtime_mode=mode,
        )
        task = repository.enqueue_task(
            conversation.session_id, "interaction", "旧版消息", {"event_id": "expired"}, "old-chat",
        )
        result = run_agent_task_worker(session, task.task_id, get_agent_dispatcher(session))
        assert result["status"] == "succeeded"
        session.refresh(task)
        assert task.status == "succeeded"
        assert session.scalar(select(AgentStep)).output_summary == {"status": "inbound_retired"}
        assert session.scalar(select(DirectIMOutboundDelivery)) is None
        assert session.scalar(select(ApprovalRequest)) is None
        assert list(session.scalars(select(AgentTask))) == [task]


@pytest.mark.parametrize("base", [
    "", "http://localhost:8000", "https://x:bad", "https://name:private@console.example.org",
    "https://console.example.org/?token=private", "https://console.example.org/#private",
    "https://console.example.org/api/public/approvals/private", "https://console.example.org\nprivate",
])
def test_only_the_console_origin_can_appear_in_a_reminder(base):
    message = InteractionAgent.reminder(
        "incident", public_base_url=base, locale="zh-CN", risk_level="private\n@all",
    )
    assert message["console_url"] == "" and message["risk_level"] == ""
    assert "private" not in str(message)


@pytest.mark.parametrize("locale", ["zh-CN", "en-US"])
def test_review_links_open_the_console_without_a_decision_token(locale):
    message = InteractionAgent.reminder(
        "approval", public_base_url="https://console.example.org:10443/", locale=locale, risk_level="R1",
    )
    assert message["console_url"] == "https://console.example.org:10443/#approvals"
    assert message["risk_level"] == "R1" and message["locale"] == locale

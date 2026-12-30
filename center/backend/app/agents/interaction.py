"""Create fixed, one-way reminders. Delivery belongs to the existing notification workers."""

from __future__ import annotations

import os
from typing import Literal
from urllib.parse import urlsplit

from center.backend.app.agents.repository import ClaimedAgentTask
from center.backend.app.agents.runtime import AgentDispatchResult

_TITLES = {
    "incident": ("玄雀 WardFinch 事件提醒", "WardFinch Incident"),
    "approval": ("玄雀 WardFinch 待审批提醒", "WardFinch approval required"),
    "recovery": ("玄雀 WardFinch 已验证恢复", "WardFinch recovery verified"),
    "test": ("玄雀 WardFinch 通知接入测试", "WardFinch notification test"),
}
_RISKS = frozenset(("R0", "R1", "R2", "R3", "R4", "critical", "high", "medium", "low", "warning", "info"))


def _console_url(base: str, section: str) -> str:
    # Allow only a configured console origin. Never forward a query, auth data or a record ID.
    try:
        parts = urlsplit(base)
        if (parts.scheme == "https" and parts.hostname and parts.username is None
                and parts.path in ("", "/") and not parts.query and not parts.fragment
                and "\\" not in base and not any(c.isspace() for c in base)
                and parts.port != 0):
            return f"https://{parts.netloc}/#{section}"
    except ValueError:
        pass
    return ""


class InteractionAgent:
    """The default queue and console call the same deterministic, non-model projection."""

    @staticmethod
    def inspection_reminder(*, locale: str, severity: str, findings: int, hosts: int) -> dict[str, str]:
        if not 1 <= hosts <= findings or severity not in {"critical", "high"}:
            raise ValueError("invalid inspection summary")
        english = locale == "en-US"
        title = (f"WardFinch · {findings} finding{'s' if findings != 1 else ''} on "
                 f"{hosts} host{'s' if hosts != 1 else ''}") if english else (
            f"玄雀 WardFinch · {hosts} 台主机发现 {findings} 项风险")
        return {"locale": "en-US" if english else "zh-CN", "title": title, "risk_level": severity,
                "console_url": _console_url(os.getenv("SMARTOPS_PUBLIC_BASE_URL", ""), "security")}

    @staticmethod
    def reminder(
        kind: Literal["incident", "approval", "recovery", "test"], *, locale: str, risk_level: str = "",
        public_base_url: str | None = None,
    ) -> dict[str, str]:
        base = os.getenv("SMARTOPS_PUBLIC_BASE_URL", "") if public_base_url is None else public_base_url
        section = "approvals" if kind == "approval" else "incidents"
        return {
            "locale": "en-US" if locale == "en-US" else "zh-CN",
            "title": _TITLES[kind][locale == "en-US"],
            "risk_level": risk_level if risk_level in _RISKS else "",
            "console_url": _console_url(base, section),
        }

    def run(self, task: ClaimedAgentTask) -> AgentDispatchResult:
        # Only pre-upgrade chats have persisted interaction tasks. Drain them without inspecting
        # their text, calling a model, writing a reply or creating a new diagnosis/approval.
        if task.agent_type != "interaction":
            raise ValueError("消息任务类型无效。")
        return AgentDispatchResult.completed({"status": "inbound_retired"})

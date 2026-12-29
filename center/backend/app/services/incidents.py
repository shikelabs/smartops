from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session, aliased

from aiops_common.rules import Incident as RuleIncident
from aiops_common.rules import LogEvent as RuleLogEvent
from aiops_common.rules import RuleEngine, default_rules
from aiops_common.safe_text import assert_no_secret_material

from center.backend.app.agents.modes import configured_agent_runtime_mode
from center.backend.app.analyzer.provider import AIAnalysisProvider
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import AIAnalysisRecord, ActionRun, ApprovalRequest, Incident
from center.backend.app.schemas import ApprovalRequestCreate
from center.backend.app.services.auth_log_windows import authentication_target_is_current
from center.backend.app.services.audit import record_audit as record_structured_audit
from center.backend.app.services.smtp_notifications import enqueue_policy_email
from center.backend.app.services.login_investigation import review_for_evidence


def build_incidents_from_log_events(events: list[RuleLogEvent]) -> list[RuleIncident]:
    return RuleEngine(default_rules()).evaluate(events)


class IncidentRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def list(self) -> list[Incident]:
        return list(self.session.scalars(select(Incident).order_by(Incident.incident_id)))

    def get(self, incident_id: str) -> Incident | None:
        return self.session.get(Incident, incident_id)

    @staticmethod
    def _current_analyses():
        """Use the same evidence and finality checks for display and approval."""
        current = AIAnalysisRecord.evidence_revision == Incident.evidence_revision
        if configured_agent_runtime_mode() in {"off", "shadow"}:
            # Before evidence tracking, records had no revision. Retain them only
            # for untouched incidents that have never had a versioned analysis.
            tracked = aliased(AIAnalysisRecord)
            has_provenance = select(tracked.analysis_id).where(
                tracked.incident_id == Incident.incident_id,
                tracked.evidence_revision.is_not(None),
            ).correlate(Incident).exists()
            current = or_(current, and_(
                Incident.evidence_revision == 1,
                AIAnalysisRecord.evidence_revision.is_(None),
                ~has_provenance,
            ))
        return (
            select(AIAnalysisRecord)
            .join(Incident, Incident.incident_id == AIAnalysisRecord.incident_id)
            .where(AIAnalysisRecord.is_final.is_(True), current)
            .order_by(AIAnalysisRecord.created_at.desc(), AIAnalysisRecord.analysis_id.desc())
        )

    def latest_final_analysis(self, incident: Incident) -> AIAnalysisRecord | None:
        return self.session.scalar(
            self._current_analyses().where(Incident.incident_id == incident.incident_id).limit(1)
        )

    def latest_analyses_by_incident(self) -> dict[str, AIAnalysisRecord]:
        analyses: dict[str, AIAnalysisRecord] = {}
        for record in self.session.scalars(self._current_analyses()):
            analyses.setdefault(record.incident_id, record)
        return analyses

    def ensure_approval_is_actionable(self, incident_id: str, playbook_id: str) -> None:
        incident = self.get(incident_id)
        if incident is None:
            raise ApprovalEligibilityError("事件不存在。")
        if incident.status != "open":
            raise ApprovalEligibilityError("事件已关闭，无法申请审批。")
        if not authentication_target_is_current(self.session, incident):
            raise ApprovalEligibilityError("巡检目标已变化，请重新巡检。")
        analysis = self.latest_final_analysis(incident)
        if analysis is None:
            raise ApprovalEligibilityError("请先完成 AI 分析；当前事件没有可审批的处理建议。")
        original_scope = (analysis.request_audit or {}).get("license_scope")
        if original_scope is not None and original_scope != GuardClient().authorization_scope(self.session, "ai_analysis"):
            raise ApprovalEligibilityError("授权范围已变化，请刷新后重新分析。")
        payload = analysis.response_payload if isinstance(analysis.response_payload, dict) else {}
        if not analysis_requires_approval(payload):
            raise ApprovalEligibilityError("该事件最新 AI 分析显示无需审批，不能创建审批请求。")
        if playbook_id not in recommended_playbook_ids(payload):
            raise ApprovalEligibilityError("所选 Playbook 不在最新 AI 分析的推荐执行项中。")

    def get_or_create_manual(self, incident_id: str) -> Incident:
        incident = self.get(incident_id)
        if incident is not None:
            return incident
        incident = Incident(
            incident_id=incident_id,
            title="Manual incident",
            severity="medium",
            status="open",
            asset_ids=[],
            evidence={"items": []},
        )
        self.session.add(incident)
        self.session.flush()
        return incident

    def create_analysis(self, incident_id: str, data_policy: str, provider: AIAnalysisProvider) -> dict[str, Any]:
        from center.backend.app.services.manual_analysis import analyze

        return analyze(self.session, self.get_or_create_manual(incident_id), data_policy, provider)


def bind_approval_license(session: Session, snapshot: dict[str, Any]) -> dict[str, Any]:
    # A later license cannot retroactively authorize a request made without one.
    # Keep the scope outside the versioned playbook/tool snapshots.
    scope = GuardClient().authorization_scope(session, "playbook_execution")
    return {**snapshot, "license_scope": scope}


class ApprovalRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def list(self) -> list[ApprovalRequest]:
        return list(self.session.scalars(select(ApprovalRequest).order_by(ApprovalRequest.approval_request_id)))

    def get(self, approval_request_id: str) -> ApprovalRequest | None:
        return self.session.get(ApprovalRequest, approval_request_id)

    def next_approval_id(self) -> str:
        count = int(self.session.scalar(select(func.count()).select_from(ApprovalRequest)) or 0)
        return f"apr_{count + 1:06d}"

    def create(
        self,
        approval_request_id: str,
        incident_id: str,
        payload: ApprovalRequestCreate,
        *,
        requested_by_user_id: int | None = None,
        agent_task_id: str | None = None,
    ) -> ApprovalRequest:
        # Console and IM requests freeze server-owned facts at creation.
        try:
            assert_no_secret_material(payload.params, path="approval.params")
            assert_no_secret_material(payload.action_snapshot, path="approval.snapshot")
        except ValueError as exc:
            raise ApprovalEligibilityError("审批参数不得包含凭据或密钥。") from exc
        snapshot = payload.action_snapshot
        incident = self.session.get(Incident, incident_id, populate_existing=True, with_for_update=True)
        if incident is not None and incident.status != "open":
            raise ApprovalEligibilityError("事件已关闭，无法申请审批。")
        if incident is not None and not authentication_target_is_current(self.session, incident):
            raise ApprovalEligibilityError("巡检目标已变化，请重新巡检。")
        if payload.playbook_id and snapshot is None:
            from center.backend.app.agents.approval import (
                ApprovalAgentRequest, _extract_asset_ids, build_approval_snapshot,
            )

            if incident is None:
                raise ApprovalEligibilityError("事件不存在。")
            targets = _extract_asset_ids(payload.params)
            if incident.asset_ids and (len(targets) != 1 or targets[0] not in incident.asset_ids):
                raise ApprovalEligibilityError("审批目标不在事件关联的资产范围内。")
            if len({"asset_id", "target_asset_id", "asset_ids"} & payload.params.keys()) > 1:
                raise ApprovalEligibilityError("审批请求只能指定一个目标资产。")
            snapshot = build_approval_snapshot(ApprovalAgentRequest(
                incident_id=incident_id,
                evidence_revision=incident.evidence_revision,
                playbook_id=payload.playbook_id,
                risk_level=payload.risk_level,
                params=payload.params,
                channel_id=payload.channel_id or "console",
                approval_group=payload.approval_group or "admins",
            )).model_dump(mode="json")
        approval = ApprovalRequest(
            approval_request_id=approval_request_id,
            incident_id=incident_id,
            playbook_id=payload.playbook_id,
            capability_id=payload.capability_id,
            risk_level=payload.risk_level,
            status="pending",
            channel_id=payload.channel_id,
            approval_group=payload.approval_group,
            requested_by_user_id=requested_by_user_id,
            agent_task_id=agent_task_id,
            params=payload.params,
            action_snapshot=bind_approval_license(self.session, snapshot) if snapshot else None,
        )
        self.session.add(approval)
        record_audit(self.session, "approval_requested", {"approval_request_id": approval_request_id, "incident_id": incident_id})
        execution_name = payload.capability_id or payload.playbook_id or "受控执行项"
        enqueue_policy_email(
            self.session,
            "pending_approval",
            f"玄雀 WardFinch 待审批：{execution_name}",
            f"事件 {incident_id} 请求执行 {execution_name}，风险等级 {payload.risk_level}，请登录本地中心处理。",
            english=lambda: (
                f"WardFinch Approval required · {execution_name}",
                f"Incident {incident_id} requires approval for {execution_name} ({payload.risk_level}). Review it in Center.",
                None,
            ),
            idempotency_key=f"pending_approval:{approval_request_id}",
        )
        self.session.commit()
        self.session.refresh(approval)
        return approval

    def require_execution_license(self) -> None:
        if not GuardClient().check_persisted_feature(self.session, "playbook_execution"):
            raise ApprovalEligibilityError("当前许可不允许执行，请先在本地中心检查授权。")

    def verify_pending(self, approval: ApprovalRequest) -> None:
        from center.backend.app.agents.execution import _verify_approval_snapshot

        if approval.status != "pending":
            raise ApprovalEligibilityError("审批已处理，不能重复处理。")
        self.require_execution_license()
        try:
            _verify_approval_snapshot(approval, self.session)
        except ValueError as exc:
            record_audit(self.session, "approval_revalidation_failed",
                         {"approval_request_id": approval.approval_request_id})
            raise ApprovalEligibilityError("审批快照缺失或已失效，请重新申请审批。") from exc

    def set_status_if_pending(self, approval_request_id: str, status: str) -> tuple[ApprovalRequest | None, bool]:
        """Compare-and-set a pending approval to ``status``.

        Returns ``(approval, True)`` when the transition was applied, or
        ``(current, False)`` when the approval was already decided so a replay
        never re-executes the action.
        """
        result = self.session.execute(
            update(ApprovalRequest)
            .where(
                ApprovalRequest.approval_request_id == approval_request_id,
                ApprovalRequest.status == "pending",
            )
            .values(
                status=status,
                decided_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
            )
            .execution_options(synchronize_session=False)
            .returning(ApprovalRequest.approval_request_id)
        )
        if result.scalar_one_or_none() is None:
            self.session.rollback()
            return self.get(approval_request_id), False
        self.session.commit()
        self.session.expire_all()
        approval = self.get(approval_request_id)
        record_audit(self.session, "approval_status_changed", {"approval_request_id": approval_request_id, "status": status})
        self.session.commit()
        return approval, True

    def decide_public_approval(
        self,
        approval_request_id: str,
        action: str,
        audit_identity: dict[str, Any],
    ) -> tuple[ApprovalRequest, ActionRun] | None:
        approval = self.get(approval_request_id)
        if approval is None:
            return None
        decision_status = "approved" if action == "approve" else "rejected"
        applied = self.session.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.approval_request_id == approval_request_id,
                   ApprovalRequest.status == "pending")
            .values(status=decision_status, decided_at=datetime.utcnow())
        )
        if applied.rowcount != 1:
            raise ApprovalEligibilityError("审批已处理，不能重复处理。")
        action_run = ActionRun(
            action_run_id=self._next_action_id(),
            approval_request_id=approval_request_id,
            status="queued" if action == "approve" else "cancelled",
            stdout=None,
            stderr=None,
            exit_code=None,
        )
        self.session.add(action_run)
        record_audit(
            self.session,
            "public_approval_decided",
            {"approval_request_id": approval_request_id, "action": action, **audit_identity},
        )
        self.session.commit()
        self.session.refresh(approval)
        self.session.refresh(action_run)
        return approval, action_run

    def list_action_runs(self) -> list[ActionRun]:
        return list(self.session.scalars(select(ActionRun).order_by(ActionRun.action_run_id)))

    def create_action_run(self, approval_request_id: str, status: str = "queued") -> ActionRun:
        action_run = ActionRun(
            action_run_id=self._next_action_id(),
            approval_request_id=approval_request_id,
            status=status,
            stdout=None,
            stderr=None,
            exit_code=None,
        )
        self.session.add(action_run)
        record_audit(
            self.session,
            "action_run_created",
            {"action_run_id": action_run.action_run_id, "approval_request_id": approval_request_id, "status": status},
        )
        self.session.commit()
        self.session.refresh(action_run)
        return action_run

    def complete_action_run(self, action_run_id: str, summary: dict[str, Any]) -> ActionRun | None:
        action_run = self.session.get(ActionRun, action_run_id)
        if action_run is None:
            return None
        steps = list(summary.get("steps") or [])
        action_run.status = str(summary.get("status") or "failed")
        now = datetime.utcnow()
        action_run.started_at = action_run.started_at or action_run.created_at or now
        action_run.ended_at = now
        action_run.stdout = "\n".join(_format_step_output(step, "stdout") for step in steps if isinstance(step, dict))
        action_run.stderr = "\n".join(str(step.get("stderr") or "") for step in steps if isinstance(step, dict))
        action_run.exit_code = 0 if action_run.status == "success" else 1
        action_run.verification_result = _build_verification_result(action_run.status, steps)
        record_audit(
            self.session,
            "action_run_completed",
            {"action_run_id": action_run_id, "status": action_run.status, "step_count": len(steps)},
        )
        status_label = "成功" if action_run.status == "success" else "失败"
        enqueue_policy_email(
            self.session,
            "action_result",
            f"玄雀 WardFinch 执行{status_label}：{action_run_id}",
            f"执行记录 {action_run_id} 已结束，结果：{status_label}。请登录本地中心查看验证详情。",
            english=lambda: (
                f"WardFinch Execution result · {action_run_id}",
                f"Execution {action_run_id} finished with status {action_run.status}. Review verification details in Center.",
                None,
            ),
            idempotency_key=f"action_result:{action_run_id}:{action_run.status}",
        )
        self.session.commit()
        self.session.refresh(action_run)
        return action_run

    def _next_action_id(self) -> str:
        count = int(self.session.scalar(select(func.count()).select_from(ActionRun)) or 0)
        return f"act_{count + 1:06d}"


class ApprovalEligibilityError(ValueError):
    pass


def incident_to_dict(incident: Incident, latest_analysis: AIAnalysisRecord | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "asset_ids": incident.asset_ids or [],
        "evidence": _evidence_items(incident.evidence),
        "evidence_revision": incident.evidence_revision,
    }
    review = review_for_evidence(incident.evidence)
    if review is not None:
        result["login_investigation"] = review
    if latest_analysis is not None:
        result["latest_analysis"] = analysis_to_dict(latest_analysis)
    return result


def analysis_to_dict(analysis: AIAnalysisRecord) -> dict[str, Any]:
    payload = analysis.response_payload if isinstance(analysis.response_payload, dict) else {}
    return {
        "analysis_id": analysis.analysis_id,
        "summary": str(payload.get("summary") or "暂无 AI 摘要"),
        "severity": str(payload.get("severity") or "unknown"),
        "confidence": payload.get("confidence"),
        "possible_causes": _analysis_items(payload.get("possible_causes")),
        "evidence": _analysis_items(payload.get("evidence")),
        "suggested_actions": _analysis_items(payload.get("suggested_actions")),
        "recommended_playbooks": _analysis_items(payload.get("recommended_playbooks")),
        "need_human_approval": bool(payload.get("need_human_approval")),
        "approval_required": analysis_requires_approval(payload),
        "data_policy": analysis.data_policy,
        "created_at": analysis.created_at.isoformat(),
    }


def analysis_requires_approval(payload: dict[str, Any]) -> bool:
    return (
        bool(payload.get("need_human_approval"))
        and bool(_analysis_items(payload.get("suggested_actions")))
        and bool(recommended_playbook_ids(payload))
    )


def recommended_playbook_ids(payload: dict[str, Any]) -> set[str]:
    return {
        str(item["playbook_id"])
        for item in _analysis_items(payload.get("recommended_playbooks"))
        if isinstance(item, dict) and isinstance(item.get("playbook_id"), str) and item["playbook_id"]
    }


def _analysis_items(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else []


def approval_to_dict(approval: ApprovalRequest, public_approval_token: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "approval_request_id": approval.approval_request_id,
        "incident_id": approval.incident_id,
        "playbook_id": approval.playbook_id,
        "capability_id": approval.capability_id,
        "risk_level": approval.risk_level,
        "status": approval.status,
        "channel_id": approval.channel_id,
        "approval_group": approval.approval_group,
        "params": approval.params or {},
        "plan_id": approval.plan_id,
        "plan_hash": approval.plan_hash,
        "policy_version": approval.policy_version,
        "policy_hash": approval.policy_hash,
        "decided_by_user_id": approval.decided_by_user_id,
    }
    if public_approval_token is not None:
        result["public_approval_token"] = public_approval_token
    return result


def action_run_to_dict(action_run: ActionRun) -> dict[str, Any]:
    return {
        "action_run_id": action_run.action_run_id,
        "approval_request_id": action_run.approval_request_id,
        "status": action_run.status,
        "stdout": action_run.stdout,
        "stderr": action_run.stderr,
        "exit_code": action_run.exit_code,
        "verification_result": action_run.verification_result or _empty_verification_result(),
        "session_id": action_run.session_id,
        "plan_id": action_run.plan_id,
        "grant_id": action_run.grant_id,
        "agent_task_id": action_run.agent_task_id,
        "result_summary": action_run.result_summary or {},
        "output_redacted": action_run.output_redacted,
    }


def record_audit(session: Session, event_type: str, payload: dict[str, Any], **fields: Any) -> None:
    record_structured_audit(session, event_type, payload, **fields)


def _format_step_output(step: dict[str, Any], field: str) -> str:
    command = str(step.get("command") or "")
    output = str(step.get(field) or "")
    if not command:
        return output
    if not output:
        return f"$ {command}"
    return f"$ {command}\n{output}"


def _build_verification_result(status: str, steps: list[Any]) -> dict[str, Any]:
    checks = [_step_to_check(step) for step in steps if isinstance(step, dict)]
    passed = sum(1 for check in checks if check["status"] == "success")
    total = len(checks)
    if total == 0:
        return _empty_verification_result()
    return {
        "status": "success" if status == "success" and passed == total else "failed",
        "summary": f"{passed} 项检查通过" if passed == total else f"{passed}/{total} 项检查通过",
        "checks": checks,
    }


def _step_to_check(step: dict[str, Any]) -> dict[str, str]:
    command = str(step.get("command") or "")
    stdout = str(step.get("stdout") or "").strip()
    stderr = str(step.get("stderr") or "").strip()
    exit_code = int(step.get("exit_code") or 0)
    return {
        "name": _check_name(command),
        "status": "success" if exit_code == 0 else "failed",
        "message": _check_message(exit_code, stdout, stderr),
    }


def _check_name(command: str) -> str:
    if "command -v" in command:
        return "命令可用性"
    if "nginx -t" in command or "caddy validate" in command:
        return "配置检测"
    if "systemctl reload" in command:
        return "服务重载"
    if "systemctl restart" in command:
        return "服务重启"
    if "systemctl is-active" in command:
        return "服务状态"
    return "命令执行"


def _check_message(exit_code: int, stdout: str, stderr: str) -> str:
    detail = stderr or stdout
    if detail:
        return f"退出码 {exit_code}：{detail}"
    return f"退出码 {exit_code}"


def _empty_verification_result() -> dict[str, Any]:
    return {"status": "not_verified", "summary": "尚未执行验证", "checks": []}


def _evidence_items(evidence: Any) -> Any:
    if isinstance(evidence, dict) and "items" in evidence:
        return evidence["items"]
    if isinstance(evidence, dict) and "login_investigation" in evidence:
        return {key: value for key, value in evidence.items() if key != "login_investigation"}
    return evidence or []

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session, aliased

from aiops_common.rules import Incident as RuleIncident
from aiops_common.rules import LogEvent as RuleLogEvent
from aiops_common.rules import RuleEngine, default_rules
from aiops_common.safe_text import assert_no_secret_material

from center.backend.app.action.authority import REVIEW_TTL, review_hash, target_fingerprint
from center.backend.app.agents.modes import configured_agent_runtime_mode
from center.backend.app.analyzer.provider import AIAnalysisProvider
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import AIAnalysisRecord, ActionRun, ApprovalRequest, Asset, Incident
from center.backend.app.schemas import ApprovalRequestCreate
from center.backend.app.services.auth_log_windows import authentication_target_is_current
from center.backend.app.services.audit import record_audit as record_structured_audit
from center.backend.app.services.notification_outbox import create_approval_reminder, publish_notification_deliveries
from center.backend.app.services.smtp_notifications import enqueue_policy_email
from center.backend.app.services.risk_policies import active_policy_snapshot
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
    targets = snapshot.get("asset_ids") or []
    fingerprint = target_fingerprint(session, targets)
    asset = session.get(Asset, targets[0]) if fingerprint else None
    display = None if not asset else {
        "asset_id": asset.asset_id, "hostname": asset.hostname, "ip": asset.ip, "port": asset.ssh_port,
    }
    return {**snapshot, "license_scope": scope, "target_fingerprint": fingerprint, "review_target": display}


class ApprovalRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def list(self) -> list[ApprovalRequest]:
        return list(self.session.scalars(select(ApprovalRequest).order_by(ApprovalRequest.approval_request_id)))

    def get(self, approval_request_id: str) -> ApprovalRequest | None:
        return self.session.get(ApprovalRequest, approval_request_id)

    def next_approval_id(self) -> str:
        return f"apr_{uuid4().hex}"

    def create(
        self,
        approval_request_id: str,
        incident_id: str,
        payload: ApprovalRequestCreate,
        *,
        requested_by_user_id: int | None = None,
        agent_task_id: str | None = None,
        commit: bool = True,
    ) -> ApprovalRequest:
        # Console and Agent requests freeze server-owned facts at creation.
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
            if len(targets) != 1 or targets[0] not in (incident.asset_ids or []):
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
        policy = active_policy_snapshot(self.session)
        approval = ApprovalRequest(
            approval_request_id=approval_request_id,
            policy_version=policy.version,
            policy_hash=policy.policy_hash,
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
        deliveries = create_approval_reminder(self.session, incident, approval) if incident else []
        if not commit:
            self.session.flush()
            return approval
        self.session.commit()
        self.session.refresh(approval)
        # The Agent publishes after its task has entered waiting_external.
        if deliveries and not agent_task_id:
            publish_notification_deliveries(self.session, deliveries)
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

    def cancel_if_pending(self, approval_request_id: str) -> tuple[ApprovalRequest | None, bool]:
        """A cancellation cannot grant permission or overwrite an administrator's decision."""
        result = self.session.execute(
            update(ApprovalRequest)
            .where(
                ApprovalRequest.approval_request_id == approval_request_id,
                ApprovalRequest.status == "pending",
            )
            .values(
                status="cancelled",
                decided_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
            .execution_options(synchronize_session=False)
            .returning(ApprovalRequest.approval_request_id)
        )
        if result.scalar_one_or_none() is None:
            self.session.rollback()
            return self.get(approval_request_id), False
        record_audit(self.session, "approval_status_changed",
                     {"approval_request_id": approval_request_id, "status": "cancelled"})
        self.session.commit()
        self.session.expire_all()
        return self.get(approval_request_id), True

    def list_action_runs(self) -> list[ActionRun]:
        return list(self.session.scalars(select(ActionRun).order_by(ActionRun.action_run_id)))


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
    audit = analysis.request_audit or {}
    metrics = {
        "latency_ms": audit.get("latency_ms"),
        "session_model_calls": audit.get("session_model_calls"),
        "round": analysis.diagnosis_round,
        **({"total_tokens": audit["total_tokens"]} if "total_tokens" in audit else {}),
    }
    return {
        **({"investigation_metrics": metrics} if analysis.agent_task_id and all(
            type(value) is int and value >= 0 for value in metrics.values()
        ) else {}),
        "analysis_id": analysis.analysis_id,
        "summary": str(payload.get("summary") or "暂无 AI 摘要"),
        "severity": str(payload.get("severity") or "unknown"),
        "confidence": payload.get("confidence"),
        "possible_causes": _analysis_items(payload.get("possible_causes")),
        "evidence_gaps": _analysis_items(payload.get("evidence_gaps")),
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


def approval_to_dict(approval: ApprovalRequest) -> dict[str, Any]:
    snapshot = approval.action_snapshot or {}
    created = approval.created_at
    if created and created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    result: dict[str, Any] = {
        "approval_request_id": approval.approval_request_id,
        "review_target": snapshot.get("review_target"),
        "playbook_sha256": snapshot.get("playbook_sha256"),
        "evidence_revision": snapshot.get("evidence_revision"),
        "review_expires_at": (created + REVIEW_TTL).isoformat() if created else None,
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
        "requested_by_user_id": approval.requested_by_user_id,
        "decided_by_user_id": approval.decided_by_user_id,
        "review_hash": review_hash(approval),
    }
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


def _empty_verification_result() -> dict[str, Any]:
    return {"status": "not_verified", "summary": "尚未执行验证", "checks": []}


def _evidence_items(evidence: Any) -> Any:
    if isinstance(evidence, dict) and "items" in evidence:
        return evidence["items"]
    if isinstance(evidence, dict) and "login_investigation" in evidence:
        return {key: value for key, value in evidence.items() if key != "login_investigation"}
    return evidence or []

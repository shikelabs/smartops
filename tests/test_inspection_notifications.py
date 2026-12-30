"""Use the real outbox transaction and sending worker. Never contact a messaging provider."""
import json

import pytest
from sqlalchemy import select

from center.backend.app.im.webhook import build_webhook_payload
from center.backend.app.models import (
    DetectionFinding, Incident, InspectionDigest, NotificationOutboxDelivery, NotificationOutboxEvent,
)
from center.backend.app.worker.notifications import send_incident_notification, IncidentNotificationDeliveryError
from tests.test_inspection_governance import rows, decide, detail
from tests.test_inspection_health import FAST, stats, events
from tests.test_inspection_inventory import collect
from tests.test_inspection_profiles import enroll, fleet


def channel(admin, language, key="test-secret"):
    response = admin.post("/api/im/channels", json={
        "channel_type": "feishu", "webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/" + key,
        "locale": language,
    })
    assert response.is_success, response.text
    return response.json()["channel_id"]


def test_one_digest_per_run_destination_and_original_language(fleet, tmp_path, monkeypatch):
    admin, _, sessions = fleet
    monkeypatch.setenv("SMARTOPS_PUBLIC_BASE_URL", "https://console.example.org")
    chinese = channel(admin, "zh-CN")
    english = channel(admin, "en-US")
    channel(admin, "en-US")
    job = enroll(admin, asset_ids=["host", "node"], tiers=["fast"])["jobs"]["fast"]
    sent = []
    bad = FAST | {"resources": stats(1, disk=96),
                  "system_events": events("Out of memory: secret-data")}
    result = collect(sessions, tmp_path, job, bad, source="scheduled", notify=sent.append)
    assert len(sent) == 2
    with sessions() as db:
        assert not db.scalar(select(Incident))
        event = db.scalars(select(NotificationOutboxEvent)).one()
        assert event.event_kind == "inspection" and event.source_run_id == result["run_id"]
        digest = db.get(InspectionDigest, result["run_id"])
        assert len(digest.findings) == 4 and set(digest.findings.values()) == {1}
        assert len(list(db.scalars(select(DetectionFinding)))) == 4
        deliveries = list(db.scalars(select(NotificationOutboxDelivery)))
        assert {d.channel_id for d in deliveries} == {chinese, english}
    assert admin.put(f"/api/im/channels/{english}/locale", json={"locale": "zh-CN"}).is_success
    messages = []

    def record(provider, endpoint, message, signing_key):
        messages.append(build_webhook_payload(provider, message)["content"]["text"])

    collect(sessions, tmp_path, job, bad, source="scheduled", notify=sent.append)
    assert len(sent) == 2
    for delivery in sent:
        assert send_incident_notification(delivery, session_factory=sessions, adapter=record)["status"] == "delivered"
        assert send_incident_notification(delivery, session_factory=sessions, adapter=record)["status"] == "ignored"
    assert len(messages) == 2 and any("4 项" in s and "2 台" in s for s in messages)
    assert any("4 findings" in s and "2 hosts" in s for s in messages)
    assert all("https://console.example.org/#security" in s for s in messages)
    for secret in ("test-secret", "secret-data", "192.0.2", "node", "oom", result["run_id"]):
        assert secret not in json.dumps(messages)


def test_retry_rechecks_scope_and_pending_exception_before_delivery(fleet, tmp_path):
    admin, _, sessions = fleet
    channel(admin, "en-US")
    job = enroll(admin, tiers=["fast"])["jobs"]["fast"]
    sent = []
    bad = FAST | {"resources": stats(1, disk=96)}
    collect(sessions, tmp_path, job, bad, notify=sent.append)
    assert len(sent) == 1
    attempts = []

    def fail(*args):
        attempts.append(1)
        raise TimeoutError("test-secret")

    with pytest.raises(IncidentNotificationDeliveryError):
        send_incident_notification(sent[0], session_factory=sessions, adapter=fail)
    item = detail(admin, rows(admin)[0])
    assert decide(admin, item, "maintenance", hours=1, reason="planned_work").is_success
    assert send_incident_notification(sent[0], session_factory=sessions, adapter=fail)["status"] == "superseded"
    collect(sessions, tmp_path, job, bad | {"system_events": events("kernel panic")}, notify=sent.append)
    assert len(sent) == 2
    profile = admin.get("/api/inspection/profiles").json()["items"][0]["profile_id"]
    assert admin.post(f"/api/inspection/profiles/{profile}/disable").is_success
    assert send_incident_notification(sent[1], session_factory=sessions, adapter=fail)["status"] == "superseded"
    assert len(attempts) == 1


def test_medium_findings_stay_local_and_no_delivery_without_new_high_risk(fleet, tmp_path):
    admin, _, sessions = fleet
    channel(admin, "zh-CN")
    job = enroll(admin, tiers=["fast"])["jobs"]["fast"]
    sent = []
    collect(sessions, tmp_path, job, FAST | {"system_events": events("Time has been changed")}, notify=sent.append)
    assert not sent and len(rows(admin)) == 1
    with sessions() as db:
        assert not db.scalar(select(InspectionDigest))
        assert not db.scalar(select(NotificationOutboxEvent))

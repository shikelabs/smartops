from datetime import date

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from center.backend.app.db.session import get_session
from center.backend.app.im.webhook import build_webhook_payload
from center.backend.app.main import app
from center.backend.app.models import (
    CollectionRun, EmailOutboxDelivery, IMChannel, Incident, NotificationOutboxDelivery, SystemAuditLog,
)
from center.backend.app.services.notification_outbox import create_incident_notification_event
from center.backend.app.services.reports import WeeklyReportRepository
from center.backend.app.services.smtp_notifications import SMTPNotificationRepository
from center.backend.app.worker.notifications import IncidentNotificationDeliveryError, send_incident_notification


@pytest.fixture
def delivery_store(monkeypatch, wardfinch_sessions):
    factory = wardfinch_sessions

    def scoped():
        with factory() as session:
            yield session

    monkeypatch.setitem(app.dependency_overrides, get_session, scoped)
    monkeypatch.setenv("SMARTOPS_CENTER_ENCRYPTION_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY")
    return TestClient(app), factory


def test_channel_language_is_validated_and_frozen_before_retry(delivery_store):
    client, factory = delivery_store
    data = {"channel_type": "feishu", "webhook_url": "https://example.test/notify"}
    assert client.post("/api/im/channels", json={**data, "locale": "bad"}).status_code == 422
    channel = client.post("/api/im/channels", json={**data, "locale": "en-US"}).json()
    assert channel["locale"] == "en-US" and "webhook_url" not in channel
    with factory() as session:
        session.add(Incident(incident_id="inc_local", title="SSH 密码登录失败", severity="high",
                             status="open", asset_ids=["a"], evidence={"rule_id": "ssh_failed_password"}))
        session.add(CollectionRun(run_id="r", job_id="j", status="success"))
        session.commit()
        args = dict(incident_id="inc_local", source_run_id="r", event_kind="new", severity="high")
        [delivery_id] = create_incident_notification_event(session, **args)
        assert create_incident_notification_event(session, **args) == [delivery_id]
        session.commit()
        assert session.get(NotificationOutboxDelivery, delivery_id).locale == "en-US"
    messages = []

    def recorder(channel_type, url, message, signing_secret):
        messages.append(build_webhook_payload(channel_type, message)["content"]["text"])
        if len(messages) == 1:
            raise TimeoutError()

    with pytest.raises(IncidentNotificationDeliveryError):
        send_incident_notification(delivery_id, session_factory=factory, adapter=recorder)
    response = client.put(f"/api/im/channels/{channel['channel_id']}/locale", json={"locale": "zh-CN"})
    assert response.status_code == 200 and response.json()["locale"] == "zh-CN"
    with factory() as session:
        assert create_incident_notification_event(session, **args) == [delivery_id]
        session.commit()
        assert session.get(IMChannel, channel["channel_id"]).locale == "zh-CN"
    send_incident_notification(delivery_id, session_factory=factory, adapter=recorder)
    assert messages[0] == messages[1]
    assert "WardFinch" in messages[1] and "Incident" in messages[1]
    assert "风险等级" not in messages[1] and "password" not in messages[1].lower().replace("ssh_failed_password", "")


def test_old_policy_request_keeps_language_and_retries_keep_the_original_report(delivery_store):
    client, factory = delivery_store
    with factory() as session:
        SMTPNotificationRepository(session).save_configuration(
            host="smtp.example.test", port=587, tls_mode="starttls", username=None, password=None,
            sender="wardfinch@example.test", reply_to=None, enabled=True,
        )
    policy = {"recipient_groups": {"Ops": ["oncall@example.test"]},
              "event_groups": {"weekly_report": ["Ops"]}, "enabled_events": {"weekly_report": True}}
    url = "/api/notification-policies"
    assert client.put(url, json={**policy, "event_locales": {"weekly_report": "bad"}}).status_code == 422
    assert client.put(url, json={**policy, "event_locales": {"weekly_report": "en-US"}}).status_code == 200
    assert client.put(url, json=policy).json()["event_locales"] == {"weekly_report": "en-US"}
    with factory() as session:
        report = WeeklyReportRepository(session).generate(target_date=date(2026, 9, 9))
        delivery = session.scalar(select(EmailOutboxDelivery))
        assert report.report_id in delivery.idempotency_key
        assert "WardFinch Weekly" in delivery.subject
        assert "Issues found" in delivery.body_text
        assert "Issues found" in delivery.body_html
        assert "玄雀" in report.content_markdown
        original = (delivery.subject, delivery.body_text, delivery.body_html)
        delivery.status = "failed"
        session.commit()
        assert client.put(url, json={**policy, "event_locales": {"weekly_report": "zh-CN"}}).status_code == 200
        SMTPNotificationRepository(session).requeue_failed_delivery(delivery.delivery_id)
        session.refresh(delivery)
        assert original == (delivery.subject, delivery.body_text, delivery.body_html)


def test_channel_test_message_and_audit_use_the_saved_locale(delivery_store, monkeypatch):
    client, factory = delivery_store
    messages = []
    monkeypatch.setattr("center.backend.app.main.send_webhook",
                        lambda kind, url, message, **kwargs: messages.append(build_webhook_payload(kind, message)))
    channel = client.post("/api/im/channels", json={
        "channel_type": "wecom", "webhook_url": "https://example.test/test-secret",
    }).json()
    url = f"/api/im/channels/{channel['channel_id']}"
    assert channel["locale"] == "zh-CN"
    assert client.put(f"{url}/locale", json={"locale": "other"}).status_code == 422
    assert client.put(f"{url}/locale", json={"locale": "en-US"}).status_code == 200
    assert client.post(f"{url}/test").status_code == 200
    assert "WardFinch notification test" in messages[0]["text"]["content"]
    assert "test-secret" not in str(messages)
    with factory() as session:
        audit = session.scalar(select(SystemAuditLog).where(SystemAuditLog.event_type == "im_channel_locale_updated"))
        assert audit.payload == {"locale": "en-US", "channel_id": channel["channel_id"]}
        assert "test-secret" not in str([row.payload for row in session.scalars(select(SystemAuditLog))])
    assert client.put("/api/notification-policies", json={"event_locales": {"unsupported": "en-US"}}).status_code == 422

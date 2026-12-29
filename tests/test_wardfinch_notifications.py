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
    data = {"channel_type": "feishu", "webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/demo"}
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
        "channel_type": "wecom", "webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-secret",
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


@pytest.mark.parametrize("path", [
    "/api/im/commands", "/api/im/direct-connections", "/api/im/direct-bindings",
    "/api/internal/im/direct-messages", "/api/im/direct-connections/old/wechat/qr",
    "/api/im/direct-connections/old/wechat/qr/poll",
])
def test_no_inbound_messaging_surface(delivery_store, path):
    client, _ = delivery_store
    assert client.post(path, json={}).status_code == 404
    assert not any("direct-" in name or name.endswith("/im/commands") for name in app.openapi()["paths"])


@pytest.mark.parametrize(("provider", "endpoint"), [
    ("feishu", "https://open.feishu.cn/open-apis/bot/v2/hook/demo"),
    ("feishu", "https://open.larksuite.com/open-apis/bot/v2/hook/demo"),
    ("dingtalk", "https://oapi.dingtalk.com/robot/send?access_token=demo"),
    ("wecom", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=demo"),
    ("telegram", None),
])
def test_group_notifications_are_one_way_and_do_not_echo_secrets(delivery_store, monkeypatch, provider, endpoint):
    from center.backend.app.im import webhook

    client, factory = delivery_store
    token = "123456789:" + "a" * 35
    chat = "-100123456789"
    fields = {"webhook_url": endpoint} if endpoint else {"telegram_bot_token": token, "telegram_chat_id": chat}
    created = client.post("/api/im/channels", json={"channel_type": provider, **fields})
    assert created.status_code == 201
    channel = created.json()["channel_id"]
    requests = []
    monkeypatch.setenv("SMARTOPS_PUBLIC_BASE_URL", "https://console.example.org")
    monkeypatch.setattr(webhook, "_urllib_transport", lambda url, payload, timeout: requests.append((url, payload)) or 200)
    base = "/api/im/channels/" + channel
    sent = client.post(base + "/test")
    assert sent.status_code == 200 and len(requests) == 1
    url, payload = requests[0]
    if provider == "telegram":
        assert url == f"https://api.telegram.org/bot{token}/sendMessage"
        assert payload["chat_id"] == chat and payload["link_preview_options"]["is_disabled"] is True
        assert "reply_markup" not in payload and "parse_mode" not in payload
    else:
        assert url == endpoint
    assert "登录" in str(payload) and "WardFinch" in str(payload)
    assert "https://console.example.org/#incidents" in str(payload)
    assert token not in str(payload)
    paused = client.put(base + "/enabled", json={"enabled": False})
    assert paused.status_code == 200 and paused.json()["enabled"] is False
    assert client.post(base + "/test").status_code == 409 and len(requests) == 1
    assert client.put(base + "/enabled", json={"enabled": True}).json()["enabled"] is True
    with factory() as session:
        row = session.get(IMChannel, channel)
        seen = str([audit.payload for audit in session.scalars(select(SystemAuditLog))])
        seen += created.text + sent.text + client.get("/api/im/channels").text
        seen += row.webhook_url_encrypted + str(row.signing_secret_encrypted)
        assert all(value not in seen for value in fields.values())


@pytest.mark.parametrize("bad", [
    {"channel_type": "qq", "webhook_url": "https://example.org/private"},
    {"channel_type": "wechat", "webhook_url": "https://example.org/private"},
    {"channel_type": "telegram", "webhook_url": "https://example.org/private"},
    {"channel_type": "telegram", "telegram_chat_id": "-100", "telegram_bot_token": "private"},
    {"channel_type": "telegram", "telegram_chat_id": "private\n@all", "telegram_bot_token": "123456:" + "X" * 35},
    {"channel_type": "dingtalk", "webhook_url": "https://oapi.dingtalk.com.example.org/robot/send?access_token=private"},
    {"channel_type": "wecom", "webhook_url": "http://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=private"},
    {"channel_type": "wecom", "webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=private&key=x"},
    {"channel_type": "feishu", "webhook_url": "https://open.feishu.cn@private.example.org/open-apis/bot/v2/hook/key"},
    {"channel_type": "feishu", "webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/private", "telegram_chat_id": "34"},
])
def test_channel_inputs_are_provider_specific_and_redacted(delivery_store, bad):
    client, _ = delivery_store
    rejected = client.post("/api/im/channels", json=bad)
    assert rejected.status_code == 422 and "private" not in rejected.text
    assert client.get("/api/im/channels").json()["items"] == []


def test_worker_discards_incident_detail_and_only_links_to_signed_in_console(delivery_store, monkeypatch):
    client, factory = delivery_store
    monkeypatch.setenv("SMARTOPS_PUBLIC_BASE_URL", "https://console.example.org/")
    data = {"channel_type": "wecom", "webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=demo"}
    assert client.post("/api/im/channels", json=data).status_code == 201
    with factory() as session:
        session.add(Incident(incident_id="inc_local", title="private name @all", severity="high",
                             status="open", asset_ids=["secret-server"], evidence={"raw": "private sample"}))
        session.add(CollectionRun(run_id="r", job_id="j", status="success"))
        session.commit()
        [delivery] = create_incident_notification_event(
            session, incident_id="inc_local", source_run_id="r", event_kind="new", severity="high"
        )
        session.commit()
    calls = []
    def record(kind, url, message, signing_secret):
        calls.append(build_webhook_payload(kind, message)["text"]["content"])

    send_incident_notification(delivery, session_factory=factory, adapter=record)
    send_incident_notification(delivery, session_factory=factory, adapter=record)
    assert len(calls) == 1 and "登录" in calls[0] and "https://console.example.org/#incidents" in calls[0]
    assert not any(fragment in calls[0] for fragment in ("private", "secret-server", "@all", "inc_local", delivery))


def test_provider_failure_does_not_leak_credentials(delivery_store, monkeypatch):
    from center.backend.app.im import webhook

    client, factory = delivery_store
    url = "https://open.larksuite.com/open-apis/bot/v2/hook/private"
    item = client.post("/api/im/channels", json={"channel_type": "feishu", "webhook_url": url}).json()

    def fail(*_):
        raise OSError(url)

    monkeypatch.setattr(webhook, "_urllib_transport", fail)
    result = client.post("/api/im/channels/" + item["channel_id"] + "/test")
    assert result.status_code == 502 and "private" not in result.text
    with factory() as session:
        audit = session.scalar(select(SystemAuditLog).where(SystemAuditLog.event_type == "im_channel_test_failed"))
        assert audit and "private" not in str(audit.payload)


@pytest.mark.parametrize(("provider", "endpoint", "ok", "rejected"), [
    ("dingtalk", "https://oapi.dingtalk.com/robot/send?access_token=demo", {"errcode": 0}, {"errcode": 310000}),
    ("wecom", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=demo", {"errcode": 0}, {"errcode": 93000}),
    ("feishu", "https://open.feishu.cn/open-apis/bot/v2/hook/demo", {"code": 0}, {"code": 19021}),
    ("feishu", "https://open.larksuite.com/open-apis/bot/v2/hook/demo", {"StatusCode": 0}, {"StatusCode": 1}),
    ("telegram", '{"bot_token":"1234567:aaaaaaaaaaaaaaaaaaaaaaaa","chat_id":"-100"}', {"ok": True}, {"ok": False}),
])
def test_delivery_requires_provider_acknowledgement_and_never_follows_redirects(monkeypatch, provider, endpoint, ok, rejected):
    import json
    from center.backend.app.agents.interaction import InteractionAgent
    from center.backend.app.im import webhook

    message = InteractionAgent.reminder("test", locale="en-US")
    responses = []
    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def read(self, limit):
            return responses.pop(0)[:limit]

        def open(self, req, *, timeout):
            assert req.method == "POST" and 0 < timeout <= 10
            assert endpoint.encode() not in req.data
            return self

    def opener(handler):
        assert handler.redirect_request(None, None, 302, None, None, "https://redirect.example.org") is None
        return Response()

    monkeypatch.setattr(webhook.request, "build_opener", opener)
    responses.append(json.dumps(ok).encode())
    webhook.send_webhook(provider, endpoint, message)
    for invalid in (json.dumps({**rejected, "description": "private"}).encode(), b"{}", b"[]", b"private", json.dumps(ok).encode() + b" " * 16384):
        responses.append(invalid)
        with pytest.raises(webhook.IMWebhookError) as exc:
            webhook.send_webhook(provider, endpoint, message)
        assert "private" not in str(exc.value) and endpoint not in str(exc.value)
    assert not responses
    with pytest.raises(webhook.IMWebhookError):
        webhook.send_webhook(provider, endpoint, message, transport=lambda *_: 302)


def test_pause_blocks_already_queued_notifications_and_future_events(delivery_store):
    client, factory = delivery_store
    data = {"channel_type": "dingtalk", "webhook_url": "https://oapi.dingtalk.com/robot/send?access_token=demo"}
    channel_id = client.post("/api/im/channels", json=data).json()["channel_id"]
    with factory() as session:
        session.add(Incident(incident_id="event", title="test", severity="high", status="open", asset_ids=[], evidence={}))
        session.add_all([CollectionRun(run_id=key, job_id="job", status="success") for key in ("before", "after")])
        session.commit()
        event = dict(incident_id="event", event_kind="new", severity="high")
        [queued] = create_incident_notification_event(session, source_run_id="before", **event)
        session.commit()
    assert client.put(f"/api/im/channels/{channel_id}/enabled", json={"enabled": False}).status_code == 200
    with factory() as session:
        assert create_incident_notification_event(session, source_run_id="after", **event) == []
    calls = []
    result = send_incident_notification(queued, session_factory=factory, adapter=lambda *args: calls.append(args))
    assert result["status"] == "failed" and calls == []


@pytest.mark.parametrize("kind", ["feishu", "dingtalk", "wecom", "telegram", "qq", "wechat"])
def test_legacy_configuration_is_revalidated_at_send_time(kind):
    from center.backend.app.agents.interaction import InteractionAgent
    from center.backend.app.im import webhook

    calls = []
    with pytest.raises(webhook.IMWebhookError):
        webhook.send_webhook(kind, "https://private.example.org/legacy", InteractionAgent.reminder("test", locale="zh-CN"),
                             transport=lambda *args: calls.append(args) or 200)
    assert not calls


def test_channels_are_admin_managed_and_never_echo_the_destination(delivery_store, login_center, monkeypatch):
    client, _ = delivery_store
    monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "0")
    monkeypatch.setattr("center.backend.app.im.webhook._urllib_transport", lambda *_: pytest.fail("unexpected send"))
    path = "/api/im/channels"
    data = {"channel_type": "wecom", "webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=private"}
    assert client.get(path).status_code == 401
    login_center(client)
    channel = client.post(path, json=data)
    assert channel.status_code == 201
    base = path + "/" + channel.json()["channel_id"]
    login_center(client, "operator")
    listing = client.get(path)
    assert listing.status_code == 200 and "private" not in listing.text
    assert client.post(path, json=data).status_code == 403
    assert client.put(base + "/locale", json={"locale": "en-US"}).status_code == 403
    assert client.put(base + "/enabled", json={"enabled": False}).status_code == 403
    assert client.post(base + "/test").status_code == 403


@pytest.mark.parametrize(("locale", "risk"), [("zh-CN", "高风险"), ("en-US", "High")])
def test_incident_risk_uses_the_saved_channel_language(locale, risk):
    from center.backend.app.agents.interaction import InteractionAgent

    message = InteractionAgent.reminder("incident", risk_level="high", locale=locale)
    text = build_webhook_payload("wecom", message)["text"]["content"]
    assert risk in text

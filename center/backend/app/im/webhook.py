"""One-way delivery to the four supported group providers. No callback or polling."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from http.client import HTTPException
from time import time
from typing import Any, Callable
from urllib import parse, request

WebhookTransport = Callable[[str, dict[str, Any], int], int]
PROVIDERS = ("dingtalk", "wecom", "feishu", "telegram")
_ENDPOINTS = {
    "dingtalk": re.compile(r"https://oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9._~-]+"),
    "wecom": re.compile(r"https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9._~-]+"),
    "feishu": re.compile(r"https://open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/[A-Za-z0-9_-]+"),
}
_LEVELS = {
    "critical": ("严重", "Critical"), "high": ("高风险", "High"), "medium": ("中风险", "Medium"),
    "low": ("低风险", "Low"), "warning": ("警告", "Warning"), "info": ("提示", "Info"),
}
_BOT_TOKEN = re.compile(r"[1-9][0-9]{4,19}:[A-Za-z0-9_-]{20,100}")
_CHAT_ID = re.compile(r"(?:-?[1-9][0-9]{0,18}|@[A-Za-z][A-Za-z0-9_]{4,31})")


class IMWebhookError(Exception):
    pass


def valid_webhook(provider: str, url: str) -> bool:
    pattern = _ENDPOINTS.get(provider)
    return bool(pattern and len(url) <= 2048 and pattern.fullmatch(url))


def valid_telegram(token: str, chat_id: str) -> bool:
    return bool(_BOT_TOKEN.fullmatch(token) and _CHAT_ID.fullmatch(chat_id))


def send_webhook(
    channel_type: str,
    webhook_url: str,
    message: dict[str, str],
    signing_secret: str | None = None,
    transport: WebhookTransport | None = None,
    timeout_seconds: int = 10,
) -> None:
    sender = transport or _urllib_transport
    delivery_url, payload = build_webhook_delivery(channel_type, webhook_url, message, signing_secret)
    try:
        status_code = sender(delivery_url, payload, timeout_seconds)
    except (OSError, HTTPException, ValueError, IMWebhookError):
        # Network errors and provider messages can contain the full URL or credentials.
        raise IMWebhookError("通知发送失败，请检查机器人配置和网络。") from None
    if not 200 <= status_code < 300:
        raise IMWebhookError("通知服务拒绝了本次请求。")


def build_webhook_delivery(
    channel_type: str,
    webhook_url: str,
    message: dict[str, str],
    signing_secret: str | None = None,
) -> tuple[str, dict[str, Any]]:
    payload = build_webhook_payload(channel_type, message)
    if channel_type == "telegram":
        # The encrypted destination contains both fields. No caller can choose a Bot API method.
        try:
            config = json.loads(webhook_url)
            token, chat = config["bot_token"], config["chat_id"]
            if signing_secret or not valid_telegram(token, chat):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise IMWebhookError("Telegram 机器人配置无效。") from None
        payload["chat_id"] = chat
        return f"https://api.telegram.org/bot{token}/sendMessage", payload
    if not valid_webhook(channel_type, webhook_url):
        raise IMWebhookError("请配置对应平台的 HTTPS 群机器人地址。")
    if signing_secret:
        timestamp = int(time())
        if channel_type == "feishu":
            payload["timestamp"] = str(timestamp)
            payload["sign"] = _feishu_sign(timestamp, signing_secret)
        elif channel_type == "dingtalk":
            webhook_url = _append_dingtalk_sign(webhook_url, timestamp * 1000, signing_secret)
    return webhook_url, payload


def build_webhook_payload(channel_type: str, message: dict[str, str]) -> dict[str, Any]:
    english = message.get("locale") == "en-US"
    lines = [message["title"]]
    if level := message.get("risk_level"):
        label = _LEVELS[level][english] if level in _LEVELS else level
        lines.append(("Risk level · " if english else "风险等级 · ") + label)
    lines.append("Sign in to WardFinch to review and act." if english else "请登录玄雀控制台查看与处理。")
    if message.get("console_url"):
        lines.append(message["console_url"])
    text = "\n".join(lines)
    if channel_type == "feishu":
        return {"msg_type": "text", "content": {"text": text}}
    if channel_type in {"dingtalk", "wecom"}:
        return {"msgtype": "text", "text": {"content": text}}
    if channel_type == "telegram":
        return {"text": text, "link_preview_options": {"is_disabled": True}}
    raise IMWebhookError("不支持的通知通道。")


def _feishu_sign(timestamp: int, secret: str) -> str:
    string_to_sign = f"{timestamp}\n{secret}".encode("utf-8")
    digest = hmac.new(string_to_sign, b"", digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8")


def _append_dingtalk_sign(webhook_url: str, timestamp_ms: int, secret: str) -> str:
    string_to_sign = f"{timestamp_ms}\n{secret}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), string_to_sign, digestmod=hashlib.sha256).digest()
    sign = parse.quote_plus(base64.b64encode(digest).decode("utf-8"))
    return f"{webhook_url}&timestamp={timestamp_ms}&sign={sign}"


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _urllib_transport(webhook_url: str, payload: dict[str, Any], timeout_seconds: int) -> int:
    req = request.Request(
        webhook_url, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with request.build_opener(_NoRedirect()).open(req, timeout=timeout_seconds) as response:
        if not 200 <= response.status < 300:
            return response.status
        body = response.read(16_385)
        if len(body) > 16_384:
            raise IMWebhookError("通知服务返回数据过长。")
        result = json.loads(body)
        if not isinstance(result, dict):
            raise IMWebhookError("通知服务返回了无效的结果。")
        # All four providers can report a rejected message in an HTTP 200 response.
        if "chat_id" in payload:
            accepted = result.get("ok") is True
        else:
            code = result.get("code", result.get("StatusCode")) if "msg_type" in payload else result.get("errcode")
            accepted = type(code) is int and code == 0
        if not accepted:
            raise IMWebhookError("通知服务未确认接收。")
        return response.status

from __future__ import annotations

import re
from dataclasses import dataclass, field
from hashlib import sha256
from datetime import datetime
from typing import Callable


@dataclass(frozen=True)
class LogEvent:
    asset_id: str
    source_type: str
    timestamp: datetime
    severity: str
    message: str
    event_id: str | None = None
    occurred_at: datetime | None = None
    source_timezone: str | None = None
    fingerprint: str = ""


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    predicate: Callable[[LogEvent], bool]
    source_types: tuple[str, ...] = ()
    version: int = 1


@dataclass(frozen=True)
class Incident:
    incident_id: str
    rule_id: str
    title: str
    severity: str
    status: str
    asset_ids: list[str]
    related_events: list[LogEvent] = field(default_factory=list)
    rule_version: int = 1


def incident_identifier(rule_id: str, asset_id: str) -> str:
    key = f"inc_{rule_id}_{asset_id}"
    return key if len(key) <= 64 else "inc_" + sha256(key.encode()).hexdigest()[:60]


class RuleEngine:
    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules

    def evaluate(self, events: list[LogEvent]) -> list[Incident]:
        incidents: list[Incident] = []
        for rule in self.rules:
            # A finding belongs to one asset. Correlation must not replace
            # another asset's incident or extend its approval scope.
            matched: dict[str, list[LogEvent]] = {}
            for event in events:
                if rule.source_types and event.source_type not in rule.source_types:
                    continue
                if rule.predicate(event):
                    matched.setdefault(event.asset_id, []).append(event)
            for asset_id, related in sorted(matched.items()):
                incidents.append(Incident(
                    incident_id=incident_identifier(rule.id, asset_id),
                    rule_id=rule.id,
                    rule_version=rule.version,
                    title=rule.title,
                    severity=rule.severity,
                    status="open",
                    asset_ids=[asset_id],
                    related_events=related,
                ))
        return incidents


def default_rules() -> list[Rule]:
    return [
        Rule(
            id="nginx_5xx_detected",
            source_types=("nginx_access_5xx",),
            title="Nginx 5xx 响应异常",
            severity="high",
            predicate=_nginx_5xx_detected,
        ),
        Rule(
            id="nginx_upstream_timeout",
            source_types=("nginx_error_log",),
            title="Nginx 上游超时",
            severity="high",
            predicate=lambda event: event.source_type == "nginx_error_log" and "upstream timed out" in event.message.lower(),
        ),
        Rule(
            id="nginx_service_inactive",
            source_types=("nginx_service_status",),
            title="Nginx 服务未运行",
            severity="high",
            predicate=lambda event: _service_check_failed(event, "nginx_service_status"),
        ),
        Rule(
            id="nginx_config_invalid",
            source_types=("nginx_config_status",),
            title="Nginx 配置验证失败",
            severity="high",
            predicate=lambda event: _config_check_failed(event, "nginx_config_status"),
        ),
        Rule(
            id="caddy_5xx_detected",
            source_types=("caddy_access_5xx",),
            title="Caddy 5xx 响应异常",
            severity="high",
            predicate=_caddy_5xx_detected,
        ),
        Rule(
            id="caddy_upstream_error",
            source_types=("caddy_error_log", "caddy_journal"),
            title="Caddy 上游服务异常",
            severity="high",
            predicate=_caddy_upstream_error,
        ),
        Rule(
            id="caddy_tls_certificate_error",
            source_types=("caddy_error_log", "caddy_journal"),
            title="Caddy TLS 证书异常",
            severity="medium",
            predicate=_caddy_tls_certificate_error,
        ),
        Rule(
            id="caddy_service_inactive",
            source_types=("caddy_service_status",),
            title="Caddy 服务未运行",
            severity="high",
            predicate=lambda event: _service_check_failed(event, "caddy_service_status"),
        ),
        Rule(
            id="caddy_config_invalid",
            source_types=("caddy_config_status",),
            title="Caddy 配置验证失败",
            severity="high",
            predicate=lambda event: _config_check_failed(event, "caddy_config_status"),
        ),
        Rule(
            id="ssh_failed_password",
            source_types=("auth_log",),
            title="SSH 密码登录失败",
            severity="medium",
            predicate=lambda event: event.source_type == "auth_log" and "failed password" in event.message.lower(),
        ),
        Rule(
            id="disk_usage_high",
            source_types=("host_status",),
            title="磁盘使用率超过阈值",
            severity="medium",
            predicate=_disk_usage_high,
        ),
    ]


def _nginx_5xx_detected(event: LogEvent) -> bool:
    return event.source_type == "nginx_access_5xx" and bool(re.search(r"\b5\d\d\b", event.message))


def _caddy_5xx_detected(event: LogEvent) -> bool:
    if event.source_type != "caddy_access_5xx":
        return False
    return bool(re.search(r'"status"\s*:\s*5\d\d|\b5\d\d\b', event.message))


def _caddy_upstream_error(event: LogEvent) -> bool:
    if event.source_type not in {"caddy_error_log", "caddy_journal"}:
        return False
    lower = event.message.lower()
    return any(
        token in lower
        for token in (
            "reverse_proxy",
            "dial tcp",
            "connect: connection refused",
            "upstream",
            " 502",
            " 503",
            " 504",
        )
    )


def _caddy_tls_certificate_error(event: LogEvent) -> bool:
    if event.source_type not in {"caddy_error_log", "caddy_journal"}:
        return False
    lower = event.message.lower()
    return any(token in lower for token in ("tls", "certificate", "acme")) and any(
        token in lower for token in ("error", "failed", "unable", "denied")
    )


def _disk_usage_high(event: LogEvent) -> bool:
    if event.source_type != "host_status":
        return False
    percentages = [int(match) for match in re.findall(r"(\d{2,3})%", event.message)]
    return any(percent >= 90 for percent in percentages)


def _service_check_failed(event: LogEvent, source_type: str) -> bool:
    if event.source_type != source_type:
        return False
    lower = event.message.lower()
    return _has_nonzero_exit_code(event.message) or bool(re.search(r"\b(inactive|failed|deactivating|unknown)\b", lower))


def _config_check_failed(event: LogEvent, source_type: str) -> bool:
    if event.source_type != source_type:
        return False
    lower = event.message.lower()
    return _has_nonzero_exit_code(event.message) or any(
        token in lower
        for token in (
            "test failed",
            "syntax error",
            "invalid configuration",
            "adapting config",
            "validation failed",
            "emerg",
        )
    )


def _has_nonzero_exit_code(message: str) -> bool:
    match = re.search(r"\bSMARTOPS_EXIT_CODE\s*=\s*(-?\d+)\b", message)
    return match is not None and int(match.group(1)) != 0

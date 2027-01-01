"""Inspect an operator-selected MCP JSON configuration locally. Print only a SARIF summary."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from aiops_common.strict_json import object_from_bytes

_LIMIT = 1024 * 1024
_RULES = {
    "WF-MCP-001": ("error", "检查明文连接 / Check unencrypted transport"),
    "WF-MCP-002": ("error", "检查凭据字面量 / Check a possible literal credential"),
    "WF-MCP-003": ("note", "复核本地命令及其权限 / Review a local command and its permissions"),
    "WF-MCP-004": ("warning", "复核全量工具授权 / Review access to all tools"),
    "WF-MCP-005": ("warning", "无法判定连接方式 / Unrecognized connection settings"),
}
_SENSITIVE = re.compile(r"token|secret|password|passwd|api[_-]?key|authorization|cookie|credential|private[_-]?key", re.I)
_VARIABLE = re.compile(r"(?:Bearer\s+)?\$(?:[A-Za-z_]\w*|\{(?:env:|input:)?[A-Za-z_][\w.-]*\})", re.I)


def _literal(values):
    if not isinstance(values, dict) or not all(isinstance(v, str) for v in values.values()):
        raise ValueError
    return any(_SENSITIVE.search(k) and v.strip() and not _VARIABLE.fullmatch(v.strip()) for k, v in values.items())


def _rules(server):
    if not isinstance(server, dict) or type(server.get("disabled", False)) is not bool:
        raise ValueError
    if server.get("disabled"):
        return
    local, url = server.get("command"), server.get("url")
    secret = _literal(server.get("headers", {})) or _literal(server.get("env", {}))
    if local:
        if not isinstance(local, str):
            raise ValueError
        yield "WF-MCP-003"
    unknown = bool(local) == bool(url)
    if url:
        if not isinstance(url, str):
            raise ValueError
        endpoint = urlsplit(url)
        unknown |= endpoint.scheme not in {"https", "http", "ws", "wss"} or not endpoint.hostname
        if endpoint.scheme in {"http", "ws"}:
            yield "WF-MCP-001"
        secret |= bool(endpoint.username or endpoint.password or _SENSITIVE.search(endpoint.query))
    if secret:
        yield "WF-MCP-002"
    if server.get("autoApprove") is True or any(
        value == "*" or isinstance(value, list) and "*" in value
        for value in (server.get("autoApprove"), server.get("allowedTools"))
    ):
        yield "WF-MCP-004"
    if unknown:
        yield "WF-MCP-005"


def audit(path: Path):
    if path.is_symlink() or not path.is_file():
        raise ValueError
    with path.open("rb") as handle:
        raw = handle.read(_LIMIT + 1)
    if len(raw) > _LIMIT:
        raise ValueError
    config = object_from_bytes(raw)
    if ("mcpServers" in config) == ("servers" in config):
        raise ValueError
    servers = config.get("mcpServers", config.get("servers"))
    if not isinstance(servers, dict) or not 1 <= len(servers) <= 500:
        raise ValueError
    results = []
    for server in servers.values():
        for rule in _rules(server):
            level, text = _RULES[rule]
            results.append({"ruleId": rule, "level": level, "message": {"text": text}})
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "WardFinch", "rules": [{"id": rule} for rule in _RULES]}},
        "invocations": [{"executionSuccessful": True, "endTimeUtc": datetime.now(timezone.utc).isoformat()}],
        "results": results,
    }]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="本地 MCP JSON 配置 / Local MCP JSON configuration")
    try:
        print(json.dumps(audit(parser.parse_args().config), ensure_ascii=False, indent=2))
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        parser.exit(2, "无法读取或识别配置。 / Unsupported or unreadable configuration.\n")

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import yaml

from aiops_common.catalog import verify_playbook
from aiops_common.playbooks import Playbook, PlaybookError, load_playbook


@dataclass(frozen=True)
class CommandResult:
    command: str
    stdout: str
    stderr: str
    exit_code: int


PlaybookCommandExecutor = Callable[[str, int], CommandResult]


class PlaybookExecutionError(ValueError):
    pass


def summarize_action_results(results: list[CommandResult]) -> dict[str, object]:
    return {
        "status": "success" if all(result.exit_code == 0 for result in results) else "failed",
        "steps": [result.__dict__ for result in results],
    }


def execute_playbook(
    playbook_id: str,
    params: dict[str, str],
    executor: PlaybookCommandExecutor,
    playbook_root: Path | None = None,
    phase_callback: Callable[[str], None] | None = None,
) -> dict[str, object]:
    playbook = load_registered_playbook(playbook_id, playbook_root=playbook_root)
    results: list[CommandResult] = []
    rendered_commands = iter(playbook.render_commands(params))
    for phase, steps in (
        ("precheck", playbook.precheck),
        ("execute", playbook.execute),
        ("postcheck", playbook.postcheck),
    ):
        for step in steps:
            if phase_callback is not None:
                phase_callback(phase)
            result = executor(next(rendered_commands), step.timeout)
            if result.exit_code == 0 and step.expected_stdout is not None and result.stdout.strip() != step.expected_stdout:
                result = CommandResult(result.command, "", "操作结果未满足已签名的验证条件。", 1)
            results.append(result)
            if result.exit_code != 0:
                return summarize_action_results(results)
    return summarize_action_results(results)


def _registered_files(playbook_root: Path | None = None) -> dict[str, tuple[Path, Playbook]]:
    root = playbook_root or Path(__file__).resolve().parents[4] / "playbooks"
    seen: set[str] = set()
    available = {}
    for path in sorted(root.glob("**/*.yaml")):
        try:
            if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
                continue
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
                continue
            playbook_id = raw["id"]
            if playbook_id in seen:
                available.pop(playbook_id, None)
                continue
            seen.add(playbook_id)
            available[playbook_id] = path, load_playbook(raw, verify_signature=verify_playbook)
        except (OSError, yaml.YAMLError, PlaybookError, UnicodeError):
            continue
    return available


def list_playbook_metadata(playbook_root: Path | None = None) -> list[dict[str, object]]:
    items: list[dict[str, object]] = []
    for _, playbook in _registered_files(playbook_root).values():
        rendered_commands = playbook.render_commands(
            {
                name: schema.default or ("example.com" if schema.type == "network_target" else "")
                for name, schema in playbook.params.items()
            }
        )
        is_read_only = all(_is_read_only_command(command) for command in rendered_commands)
        items.append(
            {
                "playbook_id": playbook.id,
                "name": playbook.name,
                "asset_types": playbook.asset_types,
                "risk_level": playbook.risk_level,
                "risk_label": "只读 R0" if playbook.risk_level == "R0" else "低风险 R1",
                "requires_approval": playbook.requires_approval,
                "is_read_only": is_read_only,
                "audit_category": "只读验证" if is_read_only else "服务变更",
                "safety_summary": "需人工审批，执行后记录验证结果" if playbook.requires_approval else "只读操作，策略自动授权",
                "default_params": {name: schema.default for name, schema in playbook.params.items()},
                "param_schema": {
                    name: {
                        "type": schema.type,
                        "allowed": list(schema.allowed),
                        "default": schema.default,
                    }
                    for name, schema in playbook.params.items()
                },
            }
        )
    return items


def unavailable_playbook_executor(command: str, timeout: int) -> CommandResult:
    return CommandResult(
        command=command,
        stdout="",
        stderr=f"Playbook SSH executor is not configured: {command}",
        exit_code=1,
    )


def registered_playbook_path(playbook_id: str) -> Path:
    item = _registered_files().get(playbook_id)
    if item is None:
        raise FileNotFoundError("playbook unavailable or signature invalid")
    return item[0]


def load_registered_playbook(playbook_id: str, playbook_root: Path | None = None) -> Playbook:
    item = _registered_files(playbook_root).get(playbook_id)
    if item is None:
        raise PlaybookExecutionError("playbook not found or signature invalid")
    return item[1]


def _is_read_only_command(command: str) -> bool:
    normalized = command.strip()
    read_only_prefixes = ("command -v ", "tail ", "journalctl ", "cat ", "grep ", "ping ", "df ")
    read_only_exact = {"nginx -t"}
    read_only_contains = (" validate ", " is-active ", " status ")
    if normalized in read_only_exact:
        return True
    if normalized.startswith(read_only_prefixes):
        return True
    return any(token in f" {normalized} " for token in read_only_contains)

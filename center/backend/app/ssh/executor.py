from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Iterator
from contextlib import AsyncExitStack, contextmanager
from dataclasses import dataclass, field
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from center.backend.app.collector.runner import CommandOutput
from center.backend.app.models import Asset, AssetCredentialBinding, Credential
from center.backend.app.services.credentials import open_credential_secret


@dataclass(frozen=True)
class SSHConnectionConfig:
    asset_id: str
    host: str
    port: int
    username: str
    auth_type: str
    secret: str = field(repr=False)
    passphrase: str | None = field(default=None, repr=False)
    credential_id: str | None = None
    binding_id: str | None = None


class SSHRemoteRunner(Protocol):
    def run(self, config: SSHConnectionConfig, command: str, timeout: int) -> CommandOutput:
        ...


class DatabaseSSHCommandExecutor:
    def __init__(self, session: Session, runner: SSHRemoteRunner) -> None:
        self.session = session
        self.runner = runner

    def __call__(self, asset_id: str, command: str, timeout: int) -> CommandOutput:
        config_or_error = resolve_ssh_connection_config(self.session, asset_id)
        if isinstance(config_or_error, CommandOutput):
            return config_or_error
        return self.runner.run(config_or_error, command, timeout)


def trusted_host_options() -> dict[str, str]:
    """Absent a pin file, retain AsyncSSH's normal known_hosts verification."""
    hosts = os.getenv("SMARTOPS_SSH_KNOWN_HOSTS", "").strip()
    return {"known_hosts": hosts} if hosts else {}


class AsyncSSHRemoteRunner:
    def run(self, config: SSHConnectionConfig, command: str, timeout: int) -> CommandOutput:
        try:
            return asyncio.run(self._run(config, command, timeout))
        except Exception:
            # Before dispatch no remote write was attempted. Never relay third-party exceptions.
            return CommandOutput("", "SSH connection failed", 1)

    @staticmethod
    def _connect(config: SSHConnectionConfig, timeout: int):
        import asyncssh

        connection_kwargs: dict[str, object] = {
            "host": config.host,
            "port": config.port,
            "username": config.username,
            "connect_timeout": timeout,
            # Never inherit ~/.ssh/config, local identity files or an operator's SSH agent.
            "config": None,
            "agent_path": None,
            "client_keys": None,
        }
        connection_kwargs.update(trusted_host_options())
        if config.auth_type == "password":
            connection_kwargs["password"] = config.secret
        elif config.auth_type == "private_key":
            secret = config.secret
            if "-----BEGIN OPENSSH PRIVATE KEY-----" in secret and "\n" not in secret:
                lines = []
                parts = secret.split("-----")
                for part in parts:
                    if part.strip():
                        if "BEGIN OPENSSH PRIVATE KEY" in part or "END OPENSSH PRIVATE KEY" in part:
                            lines.append(f"-----{part.strip()}-----")
                        else:
                            content = part.strip()
                            for i in range(0, len(content), 70):
                                lines.append(content[i:i+70])
                secret = "\n".join(lines) + "\n"
            connection_kwargs["client_keys"] = [asyncssh.import_private_key(secret, passphrase=config.passphrase)]
        else:
            raise ValueError("Unsupported SSH authentication type")
        return asyncssh.connect(**connection_kwargs)

    async def _run(self, config: SSHConnectionConfig, command: str, timeout: int) -> CommandOutput:
        sent = False
        try:
            async with self._connect(config, timeout) as connection:
                sent = True
                result = await connection.run(command, check=False, timeout=timeout)
                if type(result.exit_status) is int and result.exit_status >= 0:
                    return CommandOutput(result.stdout or "", result.stderr or "", result.exit_status)
        except Exception:
            if not sent:
                raise
        # A timeout, disconnect, signal or missing exit status cannot prove the outcome.
        return CommandOutput("", "SSH command outcome unknown", 1, outcome_unknown=True)


def _report_read_failure(phase: str, exc: Exception) -> None:
    # Report only stable error categories. Exception text may contain sensitive details.
    name = type(exc).__name__
    if name not in {
        "OSError", "TimeoutError", "ConnectionRefusedError", "ConnectionResetError", "PermissionDenied",
        "HostKeyNotVerifiable", "ConnectionLost", "DisconnectError", "ChannelOpenError", "RuntimeError",
        "ValueError", "FileNotFoundError", "KeyExchangeFailed", "ProtocolError", "BrokenPipeError",
    }:
        name = "TransportError"
    logging.getLogger(__name__).warning("SSH observation %s failed (%s)", phase, name)


async def _read_bytes(stream, limit: int) -> bytes:
    data = bytearray()
    while len(data) <= limit:
        chunk = await stream.read(min(65_536, limit + 1 - len(data)))
        if not chunk:
            return bytes(data)
        data.extend(chunk)
    raise ValueError("observation stream exceeded its byte budget")


class SSHReadSession:
    """A single asset's read-only transport. Never shared with the action runner."""

    def __init__(self, loop: asyncio.Runner, stack: AsyncExitStack) -> None:
        self.loop = loop
        self.stack = stack
        self.connection = None
        self.failed = False
        self.attempts = 0

    async def _open(self, config: SSHConnectionConfig, timeout: int):
        return await self.stack.enter_async_context(AsyncSSHRemoteRunner._connect(config, timeout))

    def connect(self, config: SSHConnectionConfig, timeout: int) -> bool:
        if self.failed:
            return False
        if self.connection is None:
            self.attempts += 1
            try:
                self.connection = self.loop.run(self._open(config, timeout))
            except Exception as exc:
                self.failed = True
                _report_read_failure("connect", exc)
                return False
        return True

    async def _bounded(self, command: str, timeout: int, stdout_limit: int) -> CommandOutput:
        # Drain both streams concurrently. Reject the entire receipt on overflow,
        # timeout or a missing exit status, even if its prefix looks complete.
        async with asyncio.timeout(timeout):
            process = await self.connection.create_process(command, encoding=None)
            try:
                async with asyncio.TaskGroup() as group:
                    stdout = group.create_task(_read_bytes(process.stdout, stdout_limit))
                    stderr = group.create_task(_read_bytes(process.stderr, 16_384))
                await process.wait_closed()
                if type(process.exit_status) is not int or process.exit_status < 0:
                    raise ValueError("missing observation exit status")
                diagnostic = "SSH diagnostic" if stderr.result().strip() else ""
                return CommandOutput(stdout.result().decode("utf-8"), diagnostic, process.exit_status)
            finally:
                process.close()

    def read(self, command: str, timeout: int, *, stdout_limit: int | None = None) -> CommandOutput:
        if not self.failed and self.connection is not None:
            try:
                if stdout_limit is not None:
                    return self.loop.run(self._bounded(command, timeout, stdout_limit))
                result = self.loop.run(self.connection.run(command, check=False, timeout=timeout))
                if type(result.exit_status) is int and result.exit_status >= 0:
                    return CommandOutput(result.stdout or "", result.stderr or "", result.exit_status)
            except Exception as exc:
                _report_read_failure("response", exc)
        # Do not reconnect or replay a command in the middle of an observation.
        self.failed = True
        return CommandOutput("", "SSH read failed", 1, outcome_unknown=True)


@contextmanager
def ssh_read_session() -> Iterator[SSHReadSession]:
    with asyncio.Runner() as loop:
        stack = AsyncExitStack()
        try:
            yield SSHReadSession(loop, stack)
        finally:
            loop.run(stack.aclose())


def resolve_ssh_connection_config(session: Session, asset_id: str, binding_id: str | None = None, *, refresh: bool = False) -> SSHConnectionConfig | CommandOutput:
    asset = session.get(Asset, asset_id, populate_existing=refresh)
    if asset is None:
        return CommandOutput(stdout="", stderr=f"asset not found for SSH execution: {asset_id}", exit_code=1)
    bindings = list(session.scalars(
        select(AssetCredentialBinding).where(AssetCredentialBinding.asset_id == asset_id)
        .execution_options(populate_existing=refresh)
    ))
    binding: AssetCredentialBinding | None = None
    if binding_id is not None:
        binding = next((item for item in bindings if item.binding_id == binding_id), None)
        if binding is None or binding.protocol != "ssh":
            return CommandOutput(stdout="", stderr="SSH credential binding not found", exit_code=1)
    elif bindings:
        binding = next((item for item in bindings if item.protocol == "ssh" and item.is_default), None)
        if binding is None:
            return CommandOutput(stdout="", stderr=f"asset has no default SSH credential binding: {asset_id}", exit_code=1)
    elif not asset.credential_id:
        return CommandOutput(stdout="", stderr=f"asset has no SSH credential: {asset_id}", exit_code=1)

    credential_id = binding.credential_id if binding is not None else asset.credential_id
    credential = session.get(Credential, credential_id, populate_existing=refresh)
    if credential is None:
        return CommandOutput(stdout="", stderr="SSH credential not found", exit_code=1)
    if not credential.is_active:
        return CommandOutput(stdout="", stderr="SSH credential is inactive", exit_code=1)

    try:
        envelope = open_credential_secret(credential)
        secret_fields = envelope["secret"]
        if not isinstance(secret_fields, dict):
            raise ValueError("credential secret is invalid")
        secret_key = "password" if credential.auth_type == "password" else "private_key"
        secret = secret_fields.get(secret_key)
        if not isinstance(secret, str):
            raise ValueError("credential secret is missing")
        passphrase = secret_fields.get("passphrase")
        if passphrase is not None and not isinstance(passphrase, str):
            raise ValueError("credential passphrase is invalid")
    except ValueError:
        return CommandOutput(stdout="", stderr="SSH credential cannot be opened", exit_code=1)

    return SSHConnectionConfig(
        asset_id=asset.asset_id,
        credential_id=credential_id,
        binding_id=binding.binding_id if binding else None,
        host=asset.ip,
        port=asset.ssh_port,
        username=binding.username_override if binding is not None and binding.username_override is not None else credential.username,
        auth_type=credential.auth_type,
        secret=secret,
        passphrase=passphrase,
    )

"""Run with python tests/verify_ssh_receipts.py and Center dependencies installed.

The loopback-only SSH fixture recognizes four test labels. No OS commands run.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

import asyncssh

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from center.backend.app.ssh.executor import AsyncSSHRemoteRunner, SSHConnectionConfig, ssh_read_session
from scripts.check_release_readiness import _pinned


class FixtureServer(asyncssh.SSHServer):
    def begin_auth(self, username: str) -> bool:
        return False


async def exercise() -> None:
    calls = []

    async def handle(process):
        calls.append(process.command)
        if process.command == "fixture-success":
            process.stdout.write("confirmed\n")
            process.exit(0)
        elif process.command == "fixture-failure":
            process.exit(124)
        elif process.command == "fixture-disconnect":
            process.channel.get_connection().abort()
        elif process.command == "fixture-timeout":
            await process.wait_closed()
        else:
            process.exit(1)

    host = "127.0.0.1"
    key = asyncssh.generate_private_key("ssh-ed25519")
    with TemporaryDirectory(prefix="wf-ssh-") as work:
        pins = Path(work) / "known_hosts"
        with patch.dict(os.environ, {"SMARTOPS_SSH_KNOWN_HOSTS": str(pins)}):
            async with asyncssh.listen(host, 0, server_factory=FixtureServer,
                                       server_host_keys=[key], process_factory=handle) as server:
                port = server.get_port()
                config = SSHConnectionConfig("fixture", host, port, "fixture", "password", "")
                runner = AsyncSSHRemoteRunner()

                async def execute(label):
                    return await asyncio.wait_for(asyncio.to_thread(runner.run, config, label, 2), timeout=8)

                pins.write_text("", encoding="utf-8")
                assert not _pinned(host, port)
                for server_key in (None, asyncssh.generate_private_key("ssh-ed25519")):
                    if server_key:
                        pins.write_bytes(f"[{host}]:{port} ".encode() + server_key.export_public_key())
                    rejected = await execute("fixture-success")
                    assert rejected.exit_code != 0 and not rejected.outcome_unknown and calls == []
                pins.write_bytes(f"[{host}]:{port} ".encode() + key.export_public_key())
                assert _pinned(host, port)
                good = await execute("fixture-success")
                assert good.exit_code == 0 and good.stdout.strip() == "confirmed" and not good.outcome_unknown
                failed = await execute("fixture-failure")
                assert failed.exit_code == 124 and not failed.outcome_unknown
                for label in ("fixture-disconnect", "fixture-timeout"):
                    interrupted = await execute(label)
                    assert interrupted.outcome_unknown and not interrupted.stdout
                assert calls == ["fixture-success", "fixture-failure", "fixture-disconnect", "fixture-timeout"]
                def bounded_reads():
                    with ssh_read_session() as session:
                        assert session.connect(config, 2)
                        ok = session.read("fixture-success", 2, stdout_limit=10)
                        assert ok.exit_code == 0 and ok.stdout == "confirmed\n"
                        short = session.read("fixture-success", 2, stdout_limit=9)
                        assert short.outcome_unknown and not short.stdout
                        assert session.read("fixture-success", 2, stdout_limit=10).outcome_unknown
                        assert session.attempts == 1
                    with ssh_read_session() as session:
                        assert session.connect(config, 2)
                        response = session.read("fixture-timeout", 1, stdout_limit=20)
                        assert response.outcome_unknown and not response.stdout

                await asyncio.wait_for(asyncio.to_thread(bounded_reads), timeout=10)
                assert calls[4:] == ["fixture-success", "fixture-success", "fixture-timeout"]
    print("Verified host pins, byte limits, explicit exit statuses, missing receipts and no replay on loopback.")


if __name__ == "__main__":
    asyncio.run(exercise())

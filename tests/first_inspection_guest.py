"""Runs only inside the isolated containers created by verify_first_inspection.py."""

import asyncio
from datetime import datetime, timezone
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import socket
import sys
import time
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener


async def fixture():
    import asyncssh

    class Service(asyncssh.SSHServer):
        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            return username == "readcheck" and password == Path("/fixture/password").read_text()

    async def sample(process):
        # The command is only a label. No process is ever started.
        label = process.command or ""
        stamp = datetime.now(timezone.utc).isoformat()
        if "/var/log/auth.log" in label:
            response = stamp + " fixture sshd[52]: Accepted publickey for readcheck from 192.0.2.7 port 50000 ssh2"
        elif "/var/log/syslog" in label:
            response = stamp + " fixture service[75]: healthy"
        else:
            response = "smartops-ssh-ok"
        process.stdout.write(response + "\n")
        process.exit(0)

    async with asyncssh.listen("0.0.0.0", 2222, server_factory=Service,
                               server_host_keys=["/fixture/key"], process_factory=sample):
        await asyncio.Event().wait()


def visit(role, phase):
    client = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))

    def api(path, payload=None):
        body = json.dumps(payload).encode() if payload is not None else None
        request = Request(f"http://{role}-frontend/api/{path}", data=body, headers={"Content-Type": "application/json"})
        with client.open(request, timeout=15) as response:
            return json.loads(response.read())

    prefix = f"SMARTOPS_{role.upper()}_ADMIN_"
    api("auth/login", {"username": os.environ[prefix + "USERNAME"], "password": os.environ[prefix + "PASSWORD"]})
    api("auth/me")
    if role == "cloud":
        issued = api("cloud/licenses", {
            "customer_id": "local-test", "partner_id": "test", "max_assets": 100,
            "enabled_features": ["collection"], "allowed_modes": ["playbook"], "expires_in_days": 1,
        })
        # The caller captures this pipe and passes the synthetic key to Center over stdin.
        sys.stdout.write(issued["license_key"])
        return

    if phase == "enroll":
        inputs = json.load(sys.stdin)
        status = api("license/activate-key", {
            "license_key": inputs["key"], "machine_fingerprint_hash": inputs["fingerprint"],
            "center_version": inputs["version"], "asset_count": 0,
        })
    else:
        status = api("license/status")
    assert status["status"] == "active" and status["max_assets"] == 100
    assert api("license/heartbeat", {})["status"] == "active"
    if phase == "enroll":
        credential = api("credentials", {
            "name": "temporary", "username": "readcheck", "auth_type": "password",
            "secret": {"password": inputs["password"]},
        })
        assert inputs["password"] not in json.dumps(credential)
        asset = api("assets", {
            "hostname": "fixture", "ip": socket.gethostbyname("checkhost"), "ssh_port": 2222,
            "asset_type": "host_linux", "credential_id": credential["credential_id"],
        })
        asset_id = asset["asset_id"]
        assert api(f"assets/{asset_id}/test-ssh", {})["ssh_status"] == "success"
        job = api("collection/jobs", {
            "name": "First visit", "asset_ids": [asset_id], "schedule": "0 0 1 1 *",
            "timezone": "UTC", "template_id": "linux_basic_collect",
        })
        run = api(f"collection/jobs/{job['job_id']}/run", {})
        for _ in range(60):
            result = api(f"collection/runs/{run['run_id']}")
            if result["status"] not in {"queued", "running"}:
                break
            time.sleep(1)
        assert result["status"] == "success" and result["success_assets"] == 1
    identity = api("security/coverage")["identity"]
    assert identity["applicable"] == 1 and identity["counts"]["recent"] == 1
    brief = api("dashboard/brief")
    assert brief["coverage"]["assets"] == 1 and brief["pending_approvals"] == 0
    print("verified")


if __name__ == "__main__":
    if not __debug__:
        sys.exit(1)
    if sys.argv[1] == "fixture":
        asyncio.run(fixture())
    else:
        visit(sys.argv[1], sys.argv[2])

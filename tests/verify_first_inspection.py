"""Rehearse first use on a local Docker engine with two verified, extracted releases.

Pass --cloud and --center package roots from this checkout with the packaged
images already loaded. Never use production configuration, keys or networks.
This is an automated integration check, not the timed human onboarding trial.
"""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import yaml

ROOT = Path(__file__).resolve().parents[1]
GUEST = Path(__file__).with_name("first_inspection_guest.py").read_text()
sys.path.insert(0, str(ROOT))

from aiops_common.secret_envelope import generate_secret_key
from license_support import create_test_keys


def docker(*args, data=None):
    # Never inherit deployment overrides, print subprocess output or log key material.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
    result = subprocess.run(["docker", *args], input=data or "", text=True, env=env,
                            capture_output=True, timeout=200)
    if result.returncode:
        raise RuntimeError(f"Docker {args[0]} failed ({result.returncode})")
    return result.stdout.strip()


def image_id(ref):
    return docker("image", "inspect", ref, "--format", "{{.Id}}")


def verified_inputs(package, role):
    """Check the local image IDs and refuse a foreign Compose file or configuration."""
    manifest = yaml.safe_load((package / "manifest.yaml").read_text())
    version = str(manifest["version"])
    if (manifest["platform"] != role or manifest["architecture"] != "amd64"
            or manifest["signed"] is not True or manifest["image_inventory"] != "verified"
            or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", version)):
        raise ValueError("Expected a signed, inventoried amd64 release")
    source = (ROOT / f"deploy/release/{role}.env.example").read_text()
    template = (package / "bundle.env").read_text()
    if template != source.replace("VERSION_PLACEHOLDER", version):
        raise ValueError("Unexpected environment template")
    compose = yaml.safe_load((ROOT / f"deploy/docker-compose/docker-compose.{role}.yaml").read_text())
    for service in compose["services"].values():
        service["image"] = service["image"].split("@")[0]
        service["pull_policy"] = "never"
    if yaml.safe_load((package / "compose.yaml").read_text()) != compose:
        raise ValueError("Compose differs from the current checkout")
    identities = {}
    for line in (package / "images/identities").read_text().splitlines():
        ids, ref = line.split()
        if ref in identities:
            raise ValueError("Duplicate image identity")
        identities[ref] = ids.split(",")
    services = compose["services"]
    refs = {name: service["image"].replace("${SMARTOPS_IMAGE_TAG:-latest}", version)
            for name, service in services.items()}
    if set(refs.values()) != set(manifest["images"]) or set(refs.values()) != set(identities):
        raise ValueError("Incomplete release inventory")
    resolved = {}
    for ref in identities:
        current = image_id(ref)
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", current) or current not in identities[ref]:
            raise ValueError("Local image differs from the packaged image")
        resolved[ref] = current
    for name, ref in refs.items():
        services[name]["image"] = resolved[ref]
    values = dict(line.split("=", 1) for line in template.splitlines() if "=" in line and not line.startswith("#"))
    return compose, values


class Project:
    def __init__(self, package, role, root, prefix):
        doc, values = verified_inputs(package, role)
        self.name = prefix + "-" + role
        self.role = role
        self.folder = root / role
        self.folder.mkdir()
        self.version = values["SMARTOPS_IMAGE_TAG"]
        for key, value in values.items():
            if value == "generate-on-install" or key.endswith("_PASSWORD"):
                values[key] = secrets.token_hex(32)
        values[f"SMARTOPS_{role.upper()}_ENCRYPTION_KEY"] = generate_secret_key()
        values.update(
            COMPOSE_PROJECT_NAME=self.name, SMARTOPS_CONFIG_DIR=str(self.folder),
            SMARTOPS_PUBLIC_BASE_URL=f"http://{role}-frontend", SMARTOPS_CLOUD_URL="http://cloud-frontend",
            SMARTOPS_AUTH_DISABLED="0", SMARTOPS_SECURE_COOKIES="0", SMARTOPS_LICENSE_KEY="",
            SMARTOPS_AGENT_RUNTIME_MODE="off", SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE="off",
            SMARTOPS_REMOTE_WRITES_ENABLED="0", SMARTOPS_CODEX_EXECUTION_ENABLED="false",
        )
        (self.folder / "site.env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))

        doc["name"] = self.name
        networks = doc.setdefault("networks", {})
        networks["default"] = {"internal": True}
        if not all(net.get("internal") for net in networks.values()):
            raise ValueError("An external network was requested")
        flag = "internal" if role == "cloud" else "external"
        networks["handoff"] = {"name": prefix + "-handoff", flag: True}
        for name, service in doc["services"].items():
            service.pop("ports", None)
            service["restart"] = "no"
            if name in {"cloud-frontend", "center-backend"}:
                service.setdefault("networks", ["default"]).append("handoff")
            if "healthcheck" in service:
                service["healthcheck"].update(interval="4s", timeout="7s", retries=12, start_period="4s")
        if role == "center":
            doc["services"]["checkhost"] = {
                "image": doc["services"]["center-backend"]["image"], "pull_policy": "never",
                "command": ["python", "-c", GUEST, "fixture"], "read_only": True,
                "cap_drop": ["ALL"], "volumes": [f"{root}/fixture:/fixture:ro"], "pids_limit": 64,
            }
        (self.folder / "compose.yaml").write_text(yaml.safe_dump(doc))

    def run(self, *args, data=None):
        try:
            return docker("compose", "--project-name", self.name, "--env-file", str(self.folder / "site.env"),
                          "-f", str(self.folder / "compose.yaml"), *args, data=data)
        except (RuntimeError, subprocess.TimeoutExpired):
            raise RuntimeError(f"{self.role} {args[0]} failed in {self.name}") from None

    def start(self):
        self.run("config", "--quiet")
        storage = ["postgres", "redis"] if self.role == "center" else ["postgres"]
        self.run("up", "-d", "--wait", "--wait-timeout", "60", *storage)
        self.run("run", "--rm", "--no-deps", self.role + "-backend", "python", "-m", "scripts.migrate_database", self.role)
        self.run("up", "-d", "--wait", "--wait-timeout", "140")

    def visit(self, phase, **inputs):
        result = self.run("exec", "-T", self.role + "-backend", "python", "-c", GUEST, self.role, phase,
                          data=json.dumps(inputs))
        if self.role == "cloud" and 0 < len(result) < 512:
            return result
        if result != "verified":
            raise RuntimeError(f"Unexpected response during {phase}")


def rehearse(root, args):
    import asyncssh

    prefix = "wf-visit-" + secrets.token_hex(6)
    cloud = Project(args.cloud, "cloud", root, prefix)
    center = Project(args.center, "center", root, prefix)
    if cloud.version != center.version:
        raise ValueError("Use the same release version for both platforms")
    issuer, trust = cloud.folder / "issuer", center.folder / "trust"
    issuer.mkdir()
    trust.mkdir()
    private, public = create_test_keys(issuer)
    private.rename(issuer / "license-signing.pem")
    shutil.copy(public, trust)
    pin = trust / "known_hosts"
    pin.touch()
    (root / "fixture").mkdir()
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    password = secrets.token_hex(32)
    (root / "fixture/key").write_bytes(host_key.export_private_key())
    (root / "fixture/password").write_text(password)

    start = time.monotonic()

    def mark(label):
        print(f"{time.monotonic() - start:.2f}s  {label}", flush=True)

    with ExitStack() as stack:
        for project in (cloud, center):
            stack.callback(project.run, "down", "--volumes", "--timeout", "10")
            project.start()
            if project is cloud:
                key = cloud.visit("issue")
                mark("Cloud issued a temporary 100-host license")
            else:
                mark("Center healthy")
        ip = center.run("exec", "-T", "center-backend", "python", "-c",
                        "import socket; print(socket.gethostbyname('checkhost'))")
        if not re.fullmatch(r"[0-9.]{7,15}", ip):
            raise ValueError("Unexpected fixture address")
        pin.write_bytes(f"[{ip}]:2222 ".encode() + host_key.export_public_key())
        center.visit("enroll", key=key, password=password, version=center.version, fingerprint=secrets.token_hex(32))
        mark("First inspection and recent authentication evidence")
        for project in (cloud, center):
            project.run("restart", project.role + "-backend")
            project.run("up", "-d", "--wait", "--wait-timeout", "90")
        center.visit("recover")
        mark("License, heartbeat and evidence retained after restart")
    mark("Isolated projects removed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for platform in ("cloud", "center"):
        parser.add_argument("--" + platform, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if not docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}").startswith("unix://"):
        parser.error("Select a local Docker engine")
    with TemporaryDirectory(prefix="wf-visit-") as directory:
        rehearse(Path(directory).resolve(), args)

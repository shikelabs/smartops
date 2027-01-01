from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]


def _build_bundle(tmp_path: Path, platform: str) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    image_archive = tmp_path / f"{platform}-images.tar"
    image_archive.write_bytes(f"fixture images for {platform}\n".encode())
    env = {
        **os.environ,
        "SMARTOPS_BUNDLE_IMAGES_ARCHIVE": str(image_archive),
        "SMARTOPS_BUNDLE_VERSION": "1.2.3-test",
        "SMARTOPS_BUNDLE_GIT_COMMIT": "0123456789abcdef",
        "SMARTOPS_ALLOW_UNSIGNED_BUNDLE": "1",
        "SMARTOPS_SKIP_IMAGE_ARCH_CHECK": "1",
    }
    result = subprocess.run(
        ["sh", str(ROOT / f"deploy/release/build_{platform}_bundle.sh"), str(tmp_path / "dist")],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    bundle = Path(result.stdout.strip().splitlines()[-1])
    assert bundle.is_file()
    assert hashlib.sha256(bundle.read_bytes()).hexdigest() in result.stderr
    return bundle


@pytest.mark.parametrize("platform", ["cloud", "center"])
def test_single_file_bundle_verifies_and_extracts_platform_payload(tmp_path: Path, platform: str) -> None:
    bundle = _build_bundle(tmp_path, platform)
    assert bundle.name == f"smartops-{platform}-linux-amd64-1.2.3-test.run"
    assert os.access(bundle, os.X_OK)

    verified = subprocess.run(
        [str(bundle), "verify"], check=True, capture_output=True, text=True
    )
    assert "校验通过" in verified.stdout
    assert "unsigned" in verified.stdout.lower()
    assert subprocess.run([bundle, "verify", "--require-signed"], capture_output=True).returncode != 0

    target = tmp_path / "extracted"
    subprocess.run(
        [str(bundle), "extract", "--target", str(target)],
        check=True,
        capture_output=True,
        text=True,
    )
    payload = target / f"smartops-{platform}-1.2.3-test"
    assert (payload / "bundle.env").is_file()
    tour = (payload / "docs/wardfinch-preview.html").read_text()
    assert set(re.findall(r'data-guide="([\w-]+)"', tour)) == {
        "quick-start", "host-inspections", "security-updates", "security-integrations",
    }
    assert "brand/preview.html" not in tour and "frontend_shared" not in tour
    assert not (payload / "docs/en-US/implementation-plan.md").exists()
    scenes = re.findall(r"^  \['([a-z-]+)',", tour, re.M)
    assert {"brief", "review", "approval", "setup", "deliveries"} <= set(scenes)
    sums = (payload / "SHA256SUMS").read_text()
    for name in ("icon", "reverse"):
        assert (payload / f"docs/brand/wardfinch-{name}.svg").is_file()
    for locale in ("zh-CN", "en-US"):
        quick_start = payload / "docs" / locale / "quick-start.md"
        assert "WardFinch" in quick_start.read_text()
        assert (ROOT / "docs" / locale / "quick-start.md").read_bytes() == quick_start.read_bytes()
        assert "host-inspections.md" in quick_start.read_text()
        for name in ("host-inspections", "security-updates", "security-integrations"):
            relative = f"docs/{locale}/{name}.md"
            guide = (payload / relative).read_bytes()
            assert guide == (ROOT / relative).read_bytes()
            assert f"{hashlib.sha256(guide).hexdigest()}  ./{relative}" in sums
            for href in re.findall(r"\]\(([^)#]+)", guide.decode()):
                if not href.startswith("https://"):
                    assert (quick_start.parent / href).is_file(), href
        for relative in re.findall(r"\]\((\.\./[^)#]+)", quick_start.read_text()):
            assert (quick_start.parent / relative).is_file(), relative
        for scene in scenes:
            suffix = "" if scene == "sign-in-report" else f"-{locale}"
            image = f"docs/images/wardfinch-{scene}{suffix}.png"
            data = (payload / image).read_bytes()
            assert data.startswith(b"\x89PNG") and f"{hashlib.sha256(data).hexdigest()}  ./{image}" in sums
    assert (payload / "images/images.tar").read_bytes().startswith(b"fixture images")
    assert (payload / "runtime/platformctl.sh").is_file()
    assert (payload / "compose.yaml").is_file()
    assert (payload / "SHA256SUMS").is_file()

    metadata = yaml.safe_load((payload / "manifest.yaml").read_text())
    assert metadata["platform"] == platform
    assert metadata["architecture"] == "amd64"
    assert metadata["version"] == "1.2.3-test"
    assert metadata["git_commit"] == "0123456789abcdef"
    assert metadata["signed"] is False
    assert metadata.get("notification_contract") == ("wardfinch-outbox-v2" if platform == "center" else None)


def test_cloud_and_center_bundles_contain_only_their_own_services(tmp_path: Path) -> None:
    for platform, expected, forbidden in (
        ("cloud", {"postgres", "cloud-backend", "cloud-frontend"}, {"redis", "center-backend"}),
        (
            "center",
            {
                "postgres",
                "redis",
                "guard",
                "center-backend",
                "center-codex-runtime",
                "center-worker",
                "center-agent-runtime",
                "center-agent-actions",
                "center-scheduler",
                "center-frontend",
            },
            {"cloud-backend", "cloud-frontend"},
        ),
    ):
        bundle = _build_bundle(tmp_path / platform, platform)
        target = tmp_path / f"extract-{platform}"
        subprocess.run([str(bundle), "extract", "--target", str(target)], check=True)
        compose = yaml.safe_load(
            (target / f"smartops-{platform}-1.2.3-test/compose.yaml").read_text()
        )
        assert set(compose["services"]) == expected
        assert not (set(compose["services"]) & forbidden)
        if platform == "center":
            for service, queue in (
                ("center-worker", "default"),
                ("center-agent-runtime", "agent-runtime"),
                ("center-agent-actions", "agent-actions"),
            ):
                assert compose["services"][service]["command"][2:] == [
                    "--processes", "1", "--threads", "2", "--queues", queue,
                ]


def test_bundle_runtime_has_fail_closed_lifecycle_and_never_echoes_secrets() -> None:
    runtime = (ROOT / "deploy/release/runtime/platformctl.sh").read_text()

    for command in ("install", "upgrade", "health", "rollback", "uninstall"):
        assert f"{command})" in runtime
    assert "docker load" in runtime
    assert "pg_dump" in runtime
    assert 'compose up -d --wait postgres redis' in runtime
    assert 'compose up -d --wait postgres' in runtime
    assert "chmod 600" in runtime
    assert 'wardfinch_replace_setting "$env_file"' in runtime
    assert 'chmod 600 "$temp"' in (ROOT / "scripts/preflight.sh").read_text()
    assert "center-agent-runtime" in runtime
    assert "center-agent-actions" in runtime
    assert "center-worker" in runtime
    assert "center-scheduler" in runtime
    assert "SMARTOPS_CLOUD_AI_API_KEY" not in runtime
    assert "cat \"$ENV_FILE\"" not in runtime
    assert '. "$env_file"' not in runtime
    assert 'replace_setting SMARTOPS_IMAGE_TAG "$version"' in runtime
    assert 'rollback_version="$(manifest_value_from "$previous/manifest.yaml" version)"' in runtime
    assert 'replace_setting SMARTOPS_IMAGE_TAG "$rollback_version"' in runtime
    assert 'docker load -i "$previous/images/images.tar"' in runtime


def test_bundle_build_requires_explicit_unsigned_mode_without_signing_key(tmp_path: Path) -> None:
    image_archive = tmp_path / "images.tar"
    image_archive.write_bytes(b"fixture")
    env = {
        **os.environ,
        "SMARTOPS_BUNDLE_IMAGES_ARCHIVE": str(image_archive),
        "SMARTOPS_BUNDLE_VERSION": "unsigned-rejected",
        "SMARTOPS_BUNDLE_GIT_COMMIT": "0123456789abcdef",
        "SMARTOPS_SKIP_IMAGE_ARCH_CHECK": "1",
    }
    env.pop("SMARTOPS_RELEASE_SIGNING_KEY", None)
    env.pop("SMARTOPS_ALLOW_UNSIGNED_BUNDLE", None)
    result = subprocess.run(
        ["sh", str(ROOT / "deploy/release/build_cloud_bundle.sh"), str(tmp_path / "dist")],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "SMARTOPS_RELEASE_SIGNING_KEY" in result.stderr


def test_signed_bundle_verifies_with_embedded_public_key(tmp_path: Path) -> None:
    private_key = tmp_path / "release-key.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(private_key)],
        check=True,
        capture_output=True,
    )
    image_archive = tmp_path / "images.tar"
    image_archive.write_bytes(b"signed fixture")
    env = {
        **os.environ,
        "SMARTOPS_BUNDLE_IMAGES_ARCHIVE": str(image_archive),
        "SMARTOPS_BUNDLE_VERSION": "signed-test",
        "SMARTOPS_BUNDLE_GIT_COMMIT": "0123456789abcdef",
        "SMARTOPS_RELEASE_SIGNING_KEY": str(private_key),
        "SMARTOPS_ALLOW_UNSIGNED_BUNDLE": "1",
        "SMARTOPS_SKIP_IMAGE_ARCH_CHECK": "1",
    }
    result = subprocess.run(
        ["sh", str(ROOT / "deploy/release/build_cloud_bundle.sh"), str(tmp_path / "dist")],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    bundle = Path(result.stdout.strip().splitlines()[-1])
    verified = subprocess.run([str(bundle), "verify"], capture_output=True, text=True)
    assert verified.returncode == 0, verified.stderr
    subprocess.run([bundle, "verify", "--require-signed"], capture_output=True, check=True)
    assert subprocess.run([bundle, "verify", "--require-release"], capture_output=True).returncode != 0
    assert "校验通过" in verified.stdout

    # A signed installation must not be downgraded to an unsigned test package.
    isolated = _isolated_installer(tmp_path)
    args = ["--install-root", "relative-install", "--lang", "en-US"]
    subprocess.run([bundle, "install", *args], env=isolated, cwd=tmp_path,
                   input="", capture_output=True, text=True, check=True)
    current = tmp_path / "relative-install/current"
    assert (current / "manifest.yaml").is_file()
    unsigned = _build_bundle(tmp_path / "unsigned", "cloud")
    trace = tmp_path / "trace"
    trace.write_text("")
    rejected = subprocess.run([unsigned, "upgrade", *args], env=isolated, cwd=tmp_path,
                              capture_output=True, text=True)
    assert rejected.returncode != 0
    assert not any(token in trace.read_text() for token in ("stop ", "load -i", "up -d"))
    assert "signed-test" in (current / "manifest.yaml").read_text()


@pytest.mark.parametrize("damage", ["body", "timestamp", "extra_bytes", "truncated"])
def test_bundle_rejects_corrupted_payload(tmp_path: Path, damage: str) -> None:
    bundle = _build_bundle(tmp_path, "cloud")
    damaged = tmp_path / "damaged.run"
    content = bytearray(bundle.read_bytes())
    if damage == "timestamp":
        # Gzip metadata can change without altering any decompressed files.
        payload = content.index(b"\n__SMARTOPS_PAYLOAD_BELOW__\n") + len(b"\n__SMARTOPS_PAYLOAD_BELOW__\n")
        content[payload + 4] ^= 0xFF
    elif damage == "extra_bytes":
        content.extend(bytes(32))
    elif damage == "truncated":
        del content[-8:]
    else:
        content[-16] ^= 0xFF
    damaged.write_bytes(content)
    damaged.chmod(0o755)

    result = subprocess.run([str(damaged), "verify"], capture_output=True, text=True)
    assert result.returncode != 0
    assert "payload checksum" in result.stderr.lower()
    target = tmp_path / "extracted"
    assert subprocess.run([damaged, "extract", "--target", target], capture_output=True).returncode != 0
    assert not target.exists()


def test_release_compose_images_are_pinned_by_bundle_environment() -> None:
    for platform in ("cloud", "center"):
        compose = (ROOT / f"deploy/docker-compose/docker-compose.{platform}.yaml").read_text()
        assert ":latest" not in compose
        assert "SMARTOPS_IMAGE_TAG" in compose


def test_documentation_uses_two_single_file_delivery_artifacts() -> None:
    readme = (ROOT / "README.md").read_text()
    release_readme = (ROOT / "deploy/release/README.md").read_text()
    guide = (ROOT / "docs/single_package_deployment_guide.md").read_text()

    for source in (readme, release_readme, guide):
        assert "smartops-cloud-linux-amd64-<version>.run" in source
        assert "smartops-center-linux-amd64-<version>.run" in source
    for command in ("verify", "install", "upgrade", "health", "rollback", "uninstall"):
        assert command in guide
    assert "SMARTOPS_RELEASE_SIGNING_KEY" in release_readme
    assert "SMARTOPS_SKIP_IMAGE_ARCH_CHECK" in release_readme


def test_cloud_shared_agent_contracts_do_not_import_center_package() -> None:
    script = """
import sys
from aiops_common.agent_contracts import AgentModelResponse
assert AgentModelResponse is not None
assert not any(name == 'center' or name.startswith('center.') for name in sys.modules), sorted(
    name for name in sys.modules if name == 'center' or name.startswith('center.')
)
"""
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=ROOT, env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr


def _isolated_installer(tmp_path: Path) -> dict[str, str]:
    commands = tmp_path / "tools"
    commands.mkdir()
    scripts = {
        "uname": 'case "$1" in -m) echo x86_64 ;; -s) echo Linux ;; *) echo Linux ;; esac',
        "curl": 'echo "$*" >> "$TRACE"; cat >/dev/null',
        "docker": """
echo "$*" >> "$TRACE"
if [ "$1" = "info" ] && [ "${ENGINE_DOWN:-}" = "1" ]; then exit 1; fi
case "$*" in
  *"compose up --help"*) [ "${OLD_COMPOSE:-}" = "1" ] || echo "   --wait   Wait for services" ;;
  *"config --quiet"*) [ "${BAD_CONFIG:-}" != "1" ] || { echo "private-docker-error" >&2; exit 1; } ;;
  *"ps --all --orphans"*)
    if [ "${LEGACY_GATEWAY:-}" = "1" ]; then
      printf '%s\\n' 'center-im-gateway deadbeef0001' 'a-different-service deadbeef0002'
    fi ;;
  "stop deadbeef0001") [ "${GATEWAY_STOP_FAILED:-}" != "1" ] || exit 1 ;;
  *"stop center-worker"*) [ "${STOP_FAILED:-}" != "1" ] || exit 1 ;;
  *pg_dump*) [ "${EMPTY_BACKUP:-}" = "1" ] || echo "synthetic database backup" ;;
  *pg_restore*)
    [ "$(cat)" = "synthetic database backup" ] || exit 1
    [ "${BAD_ARCHIVE:-}" != "1" ] || { echo "private archive detail" >&2; exit 1; } ;;
esac
""",
    }
    for name, content in scripts.items():
        command = commands / name
        command.write_text("#!/bin/sh\n" + content + "\n")
        command.chmod(0o755)
    return {
        **os.environ, "PATH": str(commands) + os.pathsep + os.environ["PATH"],
        "SMARTOPS_CONFIG_DIR": str(tmp_path / "config"),
        "SMARTOPS_ALLOW_NON_ROOT": "1", "TRACE": str(tmp_path / "trace"),
    }


@pytest.mark.parametrize("platform", ["center", "cloud"])
def test_installed_authenticator_uses_only_local_terminal_and_rollback_stays_compatible(tmp_path, platform):
    bundle = _build_bundle(tmp_path, platform)
    env = _isolated_installer(tmp_path)
    root = tmp_path / "install"
    args = ["--install-root", root, "--lang", "en-US"]
    subprocess.run([bundle, "install", *args], env=env, input="", capture_output=True, text=True, check=True)
    installed = (root / "current").resolve()
    trace = tmp_path / "trace"
    for verb in ("enable", "rotate", "disable"):
        trace.write_text("")
        result = subprocess.run([bundle, f"mfa-{verb}", *args], env=env, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        calls = trace.read_text()
        assert f"exec {platform}-backend python -m scripts.manage_mfa {platform} {verb} --lang en-US" in calls
        assert " -T " not in calls and "stop " not in calls and "run --rm" not in calls
    assert yaml.safe_load((installed / "manifest.yaml").read_text())["authorization_contract"] == "wardfinch-v1"
    previous = installed.parent / "previous"
    shutil.copytree(installed, previous)
    (root / "previous-release").write_text(str(previous))
    manifest = previous / "manifest.yaml"
    compatible = manifest.read_text()
    incompatible = [compatible.replace("authorization_contract: wardfinch-v1", ""),
                    compatible.replace(f"platform: {platform}", "platform: incorrect")]
    if platform == "center":
        # Older consumers treat pending approvals and recoveries as new incidents.
        incompatible.append(compatible.replace("notification_contract: wardfinch-outbox-v2", ""))
    for bad in incompatible:
        manifest.write_text(bad)
        trace.write_text("")
        result = subprocess.run([bundle, "rollback", *args], env=env, capture_output=True, text=True)
        assert result.returncode != 0 and "incompatible" in result.stderr
        assert not any(token in trace.read_text() for token in ("stop ", "load -i", "up -d"))
        assert (root / "current").resolve() == installed
    manifest.write_text(compatible)
    result = subprocess.run([bundle, "rollback", *args], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert (root / "current").resolve() == previous


@pytest.mark.parametrize("platform", ["center", "cloud"])
def test_bundle_check_is_bilingual_read_only_and_runs_before_install(tmp_path, platform):
    bundle = _build_bundle(tmp_path, platform)
    env = _isolated_installer(tmp_path)
    root = tmp_path / "install"
    args = ["--install-root", str(root), "--lang", "en-US"]
    checked = subprocess.run([bundle, "check", *args], env=env, capture_output=True, text=True)
    assert checked.returncode == 0, checked.stderr
    assert "WardFinch" in checked.stdout and "Preflight passed" in checked.stdout
    assert platform in checked.stdout and "unsigned" in checked.stdout.lower()
    trace = (tmp_path / "trace").read_text()
    assert "config --quiet" in trace
    assert all(word not in trace for word in ("load -i", "up -d", "stop ", "activate-key", "run --rm"))
    assert not root.exists() and not (tmp_path / "config").exists()

    unavailable = subprocess.run([bundle, "install", *args], env={**env, "ENGINE_DOWN": "1"},
                                 capture_output=True, text=True)
    assert unavailable.returncode != 0
    assert "Docker" in unavailable.stderr and "unavailable" in unavailable.stderr
    assert not root.exists()
    invalid = subprocess.run([bundle, "check", *args], env={**env, "BAD_CONFIG": "1"}, capture_output=True, text=True)
    assert invalid.returncode != 0 and "Compose" in invalid.stderr
    assert "private-docker-error" not in invalid.stderr
    assert not root.exists()


def test_bundle_first_login_guidance_and_secret_preserving_upgrade(tmp_path):
    bundle = _build_bundle(tmp_path, "center")
    env = _isolated_installer(tmp_path)
    root = tmp_path / "install"
    config = tmp_path / "customer.env"
    template = (ROOT / "deploy/release/center.env.example").read_text()
    config.write_text(template.replace("SMARTOPS_LICENSE_KEY=", "SMARTOPS_LICENSE_KEY=private-license-fixture")
                     .replace("CENTER_FRONTEND_PORT=3000", "CENTER_FRONTEND_PORT=4300"))
    args = ["--install-root", root, "--config", config]
    result = subprocess.run([bundle, "install", *args], env=env, input="", capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    env_file = tmp_path / "config" / "center.env"
    assert "玄雀 WardFinch" in result.stdout and "http://127.0.0.1:4300" in result.stdout
    assert "SMARTOPS_CENTER_ADMIN_PASSWORD" in result.stdout and "首次巡检" in result.stdout
    original = env_file.read_text()
    assert env_file.stat().st_mode & 0o777 == 0o600
    password = next(s.split("=", 1)[1] for s in original.splitlines() if s.startswith("SMARTOPS_CENTER_ADMIN_PASSWORD="))
    assert password and password != "generate-on-install"
    update = subprocess.run([bundle, "upgrade", *args, "--lang", "en-US"], env=env, input="", capture_output=True, text=True)
    assert update.returncode == 0, update.stderr
    assert "ignoring --config" in update.stderr and "unbound" not in update.stderr
    assert env_file.read_text() == original
    log = (tmp_path / "trace").read_text()
    assert "private-license-fixture" not in log + result.stdout + update.stdout + result.stderr + update.stderr
    assert password not in log + result.stdout + update.stdout
    assert "SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE=off" in original
    assert "SMARTOPS_AGENT_RUNTIME_MODE=off" in original
    assert log.index("stop center-worker") < log.rindex("pg_dump")
    assert not (root / "previous-release").read_text().strip()


def _checkout_installer(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for filename in ("install.sh", "preflight.sh", "migrate.sh"):
        shutil.copy(ROOT / "scripts" / filename, scripts)
    compose = tmp_path / "deploy/docker-compose"
    compose.mkdir(parents=True)
    for filename in (".env.example", "docker-compose.yaml"):
        shutil.copy(ROOT / "deploy/docker-compose" / filename, compose)
    return scripts / "install.sh", compose


def test_checkout_installer_preflight_does_not_write_or_source_configuration(tmp_path):
    env = _isolated_installer(tmp_path)
    script, compose = _checkout_installer(tmp_path)
    result = subprocess.run(["sh", script, "--check"], env=env, capture_output=True, text=True)
    assert result.returncode == 0 and "预检通过" in result.stdout
    assert not (compose / ".env").exists()
    sentinel = tmp_path / "sourced"
    config = f"SMARTOPS_CLOUD_AI_API_KEY=$(touch {sentinel})\n"
    (compose / ".env").write_text(config)
    result = subprocess.run(["sh", script, "--check", "--lang", "en-US"], env=env, capture_output=True, text=True)
    assert result.returncode == 0 and "Preflight passed" in result.stdout
    assert not sentinel.exists() and (compose / ".env").read_text() == config
    assert subprocess.run(["sh", script, "--help"], env=env, capture_output=True).returncode == 0
    assert subprocess.run(["sh", script, "--unknown"], env=env, capture_output=True).returncode == 2
    assert not sentinel.exists()


def test_upgrade_aborts_if_the_previous_consumers_cannot_stop(tmp_path):
    bundle = _build_bundle(tmp_path, "center")
    env = _isolated_installer(tmp_path)
    root = tmp_path / "install"
    args = ["--install-root", root, "--lang", "en-US"]
    subprocess.run([bundle, "install", *args], env=env, input="", capture_output=True, text=True, check=True)
    installed = (root / "current").resolve()
    config = tmp_path / "config/center.env"
    original = config.read_bytes()
    trace = tmp_path / "trace"
    trace.write_text("")
    result = subprocess.run([bundle, "upgrade", *args], env={**env, "STOP_FAILED": "1"},
                            input="", capture_output=True, text=True)
    assert result.returncode != 0
    assert "stop" in result.stderr.lower() and "ready" not in result.stdout
    assert "stop center-worker" in trace.read_text()
    assert all(action not in trace.read_text() for action in ("load -i", "up -d", "pg_dump", "migrate_database"))
    assert config.read_bytes() == original and (root / "current").resolve() == installed


def test_source_install_preserves_legacy_accounts_and_reuses_generated_keys(tmp_path):
    env = _isolated_installer(tmp_path)
    script, compose = _checkout_installer(tmp_path)
    settings = compose / ".env"
    settings.write_text((compose / ".env.example").read_text()
                        + "\nSMARTOPS_CENTER_AUDITOR_USERNAME=legacy\nSMARTOPS_CENTER_AUDITOR_PASSWORD=legacy-private-fixture\n")
    for lang in ("zh-CN", "en-US"):
        result = subprocess.run(["sh", script, "--lang", lang], env=env, input="", capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        assert "SmartOps" not in result.stdout and "WardFinch" in result.stdout
        assert "legacy-private-fixture" not in result.stdout + result.stderr + (tmp_path / "trace").read_text()
        current = settings.read_text()
        assert current.count("SMARTOPS_CENTER_ENCRYPTION_KEY=") == 1
        assert "SMARTOPS_CENTER_OPERATOR_USERNAME=legacy" in current
        assert "SMARTOPS_CENTER_OPERATOR_PASSWORD=legacy-private-fixture" in current
        assert settings.stat().st_mode & 0o777 == 0o600
        assert "generate-on-install" not in current
        if lang == "zh-CN":
            original = current
        else:
            assert current == original


@pytest.mark.parametrize("failure", ["openssl", "empty_backup", "unreadable"])
def test_checkout_installer_never_proceeds_after_failed_secret_or_backup(tmp_path, failure):
    env = _isolated_installer(tmp_path)
    script, compose = _checkout_installer(tmp_path)
    if failure == "openssl":
        program = tmp_path / "tools/openssl"
        program.write_text("#!/bin/sh\nexit 1\n")
        program.chmod(0o755)
    else:
        env["EMPTY_BACKUP" if failure == "empty_backup" else "BAD_ARCHIVE"] = "1"
    result = subprocess.run(["sh", script, "--lang", "en-US"], env=env,
                            input="", capture_output=True, text=True)
    assert result.returncode != 0
    trace = (tmp_path / "trace").read_text()
    assert "migrate_database" not in trace and "up -d --no-build" not in trace
    if failure == "openssl":
        assert "OpenSSL" in result.stderr and "stop center-worker" not in trace
        assert "SMARTOPS_CENTER_ENCRYPTION_KEY=\n" not in (compose / ".env").read_text()
    else:
        assert "backup" in result.stderr.lower() and "pg_dump" in trace
        assert "private archive detail" not in result.stderr
        assert not list((tmp_path / "backups").glob("*.dump"))

def test_center_quick_install_only_uses_public_addresses_and_preserves_existing_configuration(tmp_path):
    bundle = _build_bundle(tmp_path, "center")
    env = _isolated_installer(tmp_path)
    root = tmp_path / "install"
    args = ["--lang", "en-US", "--install-root", str(root), "--cloud-url", "https://cloud.example.test:8443/",
            "--public-url", "https://center.example.test"]
    config = tmp_path / "config" / "center.env"
    preflight = subprocess.run([bundle, "check", *args], env=env, capture_output=True, text=True)
    assert preflight.returncode == 0, preflight.stderr
    assert not root.exists() and not config.exists()
    installed = subprocess.run([bundle, "install", *args], env=env, capture_output=True, text=True)
    assert installed.returncode == 0, installed.stderr
    contents = config.read_text()
    assert "SMARTOPS_CLOUD_URL=https://cloud.example.test:8443\n" in contents
    assert "SMARTOPS_PUBLIC_BASE_URL=https://center.example.test\n" in contents
    assert "SMARTOPS_LICENSE_KEY=\n" in contents and "SMARTOPS_AGENT_RUNTIME_MODE=off" in contents
    assert "generate-on-install" not in contents
    assert config.stat().st_mode & 0o777 == 0o600
    assert "activate-key" not in (tmp_path / "trace").read_text()
    for action in ["check", "install", "upgrade"]:
        retry = subprocess.run([bundle, action, *args], env=env, capture_output=True, text=True)
        assert retry.returncode != 0 and "--cloud-url" in retry.stderr
        assert config.read_text() == contents
    assert (tmp_path / "trace").read_text().count("pg_dump") == 1


def test_center_check_rejects_unsafe_shortcuts_before_touching_docker_or_disk(tmp_path):
    env = _isolated_installer(tmp_path)
    root = tmp_path / "install"
    bundle = _build_bundle(tmp_path, "center")
    urls = [
        "", "http://cloud.example.test", "https://", "https://invalid..test", "https://-cloud.test",
        "https://cloud:0", "https://cloud:65536", "https://cloud.test/path", "https://cloud.test?k=private",
        "https://user:private@cloud.test", "https://cloud.test#private", "https://cloud.test\nOTHER=private",
    ]
    for args in [
        *(["--cloud-url", url] for url in urls),
        ["--cloud-url", "https://cloud.example.test", "--config", str(tmp_path / "private")],
        ["--cloud-url", "https://cloud.example.test", "--public-url", "https://address:private@test"],
        ["--cloud-url", "https://cloud.test", "--cloud-url", "https://other.test"],
        ["--public-url", "https://center.test"],
    ]:
        result = subprocess.run([bundle, "check", "--install-root", root, *args], env=env, capture_output=True, text=True)
        assert result.returncode != 0
        assert "private" not in result.stderr + result.stdout
    cloud = _build_bundle(tmp_path / "cloud", "cloud")
    assert subprocess.run([cloud, "install", "--install-root", root, "--cloud-url", "https://cloud.test"],
                          env=env, capture_output=True).returncode != 0
    assert not root.exists() and not (tmp_path / "trace").exists() and not (tmp_path / "config").exists()


def test_preflight_stops_before_install_if_compose_lacks_wait(tmp_path):
    env = {**_isolated_installer(tmp_path), "OLD_COMPOSE": "1"}
    bundle = _build_bundle(tmp_path, "center")
    root = tmp_path / "install"
    result = subprocess.run([bundle, "install", "--lang", "en-US", "--install-root", root],
                            env=env, capture_output=True, text=True)
    assert result.returncode != 0 and "--wait" in result.stderr
    assert not root.exists() and not (tmp_path / "config").exists()


@pytest.mark.parametrize("locale", ["zh-CN", "en-US"])
def test_cloud_command_checks_the_whole_file_before_running_it(tmp_path, monkeypatch, locale):
    # The browser suite compares the displayed command against this same fixture.
    script = (ROOT / "tests/fixtures" / f"center-install-{locale}.txt").read_text()
    script = script.replace('sudo "$bundle"', '"$bundle"')
    for verb in ["check", "install", "health"]:
        script = script.replace(f'"$bundle" {verb} ', f'"$bundle" {verb} --install-root "$TEST_ROOT" ')
    assert "sudo" not in script
    env = _isolated_installer(tmp_path)
    env["TEST_ROOT"] = str(tmp_path / "local")
    directory = tmp_path / "dist"
    directory.mkdir()

    def replay(digest):
        return subprocess.run(
            ["sh", "-c", script.replace("@CHECKSUM@", digest)],
            cwd=directory, env=env, capture_output=True, text=True, timeout=30,
        )

    wrong = "0" * 64
    assert replay(wrong).returncode != 0
    private_key = tmp_path / "ephemeral.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", private_key],
        check=True, capture_output=True,
    )
    monkeypatch.setenv("SMARTOPS_RELEASE_SIGNING_KEY", str(private_key))
    bundle = _build_bundle(tmp_path, "center")
    bundle.chmod(0o600)
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    mismatch = replay(wrong)
    assert mismatch.returncode != 0 and "SHA-256" in mismatch.stderr
    assert bundle.stat().st_mode & 0o111 == 0
    second = directory / "smartops-center-linux-amd64-stale.run"
    second.write_text("not a release")
    assert replay(digest).returncode != 0
    second.unlink()
    assert not (tmp_path / "trace").exists()
    installed = replay(digest)
    assert installed.returncode == 0, installed.stderr
    config = tmp_path / "config" / "center.env"
    original = config.read_bytes()
    assert b"SMARTOPS_CLOUD_URL=https://cloud.example.test:8443\n" in original
    assert b"SMARTOPS_PUBLIC_BASE_URL=https://center.example.test\n" in original
    assert b"SMARTOPS_LICENSE_KEY=\n" in original
    assert f"SMARTOPS_DIAGNOSIS_LOCALE={locale}\n".encode() in original
    assert replay(digest).returncode != 0
    assert config.read_bytes() == original


@pytest.mark.parametrize("platform", ["center", "cloud"])
def test_bundle_upgrade_blocks_corrupt_archives_without_overwriting_previous_backup(tmp_path, platform):
    bundle = _build_bundle(tmp_path, platform)
    env = _isolated_installer(tmp_path)
    clock = tmp_path / "tools/date"
    clock.write_text("#!/bin/sh\necho 20261228T080000Z\n")
    clock.chmod(0o755)
    root = tmp_path / "install"
    args = ["--install-root", root, "--lang", "en-US"]
    subprocess.run([bundle, "install", *args], env=env, input="", capture_output=True, text=True, check=True)
    backups = root / "backups"
    [original] = backups.glob("*.dump")
    assert original.stat().st_mode & 0o777 == 0o600
    original.write_text("protected first backup")
    trace = tmp_path / "trace"
    trace.write_text("")
    upgrade = subprocess.run([bundle, "upgrade", *args], env={**env, "BAD_ARCHIVE": "1"},
                             input="", capture_output=True, text=True)
    assert upgrade.returncode != 0 and "backup" in upgrade.stderr.lower()
    assert "private archive detail" not in upgrade.stderr + upgrade.stdout
    log = trace.read_text()
    assert "migrate_database" not in log and "up -d --no-build" not in log
    assert log.index(f"{platform}-backend") < log.index("pg_dump") < log.index("pg_restore")
    assert "--file=/dev/null" in log and "--exit-on-error" in log
    assert original.read_text() == "protected first backup"
    assert list(backups.iterdir()) == [original]
    subprocess.run([bundle, "upgrade", *args], env=env, input="", capture_output=True, text=True, check=True)
    assert original.read_text() == "protected first backup"
    assert len(list(backups.glob("*.dump"))) == 2


@pytest.mark.parametrize("platform", ["center", "cloud", "combined"])
def test_install_provisions_only_the_expected_trust_material(tmp_path, platform, monkeypatch):
    from aiops_common.license import trusted_license_keys
    from cloud.backend.app.license_signer import load_issuer

    config = tmp_path / "settings folder"
    command = ["sh", "-ec", '. "$1"; SMARTOPS_LANG=en-US; wardfinch_prepare_trust "$2" "$3"',
               "sh", ROOT / "scripts/preflight.sh", platform, config]

    def prepare():
        result = subprocess.run(command, capture_output=True, text=True)
        assert "PRIVATE KEY" not in result.stdout + result.stderr
        return result

    assert prepare().returncode == 0
    signing = config / "issuer/license-signing.pem"
    public = config / "issuer/license-public.pem"
    pinned = config / "trust/license-public.pem"
    hosts = config / "trust/known_hosts"
    assert signing.is_file() == public.is_file() == (platform != "center")
    assert hosts.is_file() == (platform != "cloud")
    assert pinned.is_file() == (platform == "combined")
    if hosts.exists():
        hosts.write_text("# customer inventory")
    if signing.exists():
        monkeypatch.setenv("SMARTOPS_LICENSE_SIGNING_KEY_FILE", str(signing))
        monkeypatch.setenv("SMARTOPS_LICENSE_PUBLIC_KEY_FILE", str(pinned if pinned.exists() else public))
        assert load_issuer().public_key() in trusted_license_keys()
        assert signing.stat().st_mode & 0o777 == 0o600
    before = {f: f.read_bytes() for f in config.rglob("*") if f.is_file()}
    assert prepare().returncode == 0
    assert before == {f: f.read_bytes() for f in config.rglob("*") if f.is_file()}
    if signing.exists():
        signing.unlink()
        assert prepare().returncode != 0
        assert not signing.exists()


@pytest.mark.parametrize("suffix", ["", ".center", ".cloud"])
def test_compose_isolates_issuer_and_mounts_center_pins_read_only(suffix):
    services = yaml.safe_load((ROOT / f"deploy/docker-compose/docker-compose{suffix}.yaml").read_text())["services"]
    for name, spec in services.items():
        mounts = spec.get("volumes", [])
        env = spec.get("environment", {})
        issuer = name == "cloud-backend"
        assert any("/issuer:/etc/wardfinch/issuer:ro" in item for item in mounts) == issuer
        assert ("SMARTOPS_LICENSE_SIGNING_KEY_FILE" in env) == issuer
        if name in {"center-backend", "center-worker", "center-agent-runtime", "center-agent-actions", "center-scheduler"}:
            assert any("/trust:/etc/wardfinch/trust:ro" in item for item in mounts)
            assert env["SMARTOPS_LICENSE_PUBLIC_KEY_FILE"] == "/etc/wardfinch/trust/license-public.pem"
            assert env["SMARTOPS_SSH_KNOWN_HOSTS"] == "/etc/wardfinch/trust/known_hosts"
            assert env["SMARTOPS_REMOTE_WRITES_ENABLED"] == "${SMARTOPS_REMOTE_WRITES_ENABLED:-0}"
        if issuer:
            assert env["SMARTOPS_LICENSE_PUBLIC_KEY_FILE"] == "/etc/wardfinch/issuer/license-public.pem"


@pytest.mark.parametrize("failed", [False, True])
def test_upgrade_stops_only_the_retired_gateway_and_aborts_if_it_cannot_stop(tmp_path, failed):
    env = _isolated_installer(tmp_path)
    env.update(LEGACY_GATEWAY="1", GATEWAY_STOP_FAILED=str(int(failed)))
    script = '. ./scripts/preflight.sh; wardfinch_stop_legacy_gateway demo.env compose.yaml'
    run = subprocess.run(["sh", "-c", script], cwd=ROOT, env=env, capture_output=True, text=True)
    assert (run.returncode != 0) == failed
    trace = Path(env["TRACE"]).read_text()
    assert "stop deadbeef0001" in trace
    assert "stop deadbeef0002" not in trace
    for path in ("scripts/migrate.sh", "scripts/install.sh", "deploy/release/runtime/platformctl.sh"):
        assert "wardfinch_stop_legacy_gateway" in (ROOT / path).read_text()


def test_corrupted_previous_image_is_rejected_before_rollback_stops_writers(tmp_path):
    package = _build_bundle(tmp_path, "cloud")
    env = _isolated_installer(tmp_path)
    root = tmp_path / "installation"
    args = ["--install-root", root, "--lang", "en-US"]
    subprocess.run([package, "install", *args], env=env, input="", capture_output=True, text=True, check=True)
    current = (root / "current").resolve()
    previous = current.parent / "previous"
    shutil.copytree(current, previous)
    (root / "previous-release").write_text(str(previous))
    (previous / "images/images.tar").write_bytes(b"truncated")
    trace = tmp_path / "trace"
    trace.write_text("")
    failed = subprocess.run([package, "rollback", *args], env=env, capture_output=True, text=True)
    assert failed.returncode != 0 and "integrity" in failed.stderr
    assert (root / "current").resolve() == current
    assert "load -i" not in trace.read_text() and "stop " not in trace.read_text()

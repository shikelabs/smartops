"""Run with python tests/verify_postgres_restore.py and PostgreSQL tools on PATH.

This drill creates its own private Unix socket and databases. It never accepts
connection strings, customer dumps, credentials or encryption keys as input.
"""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from importlib import import_module
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.orm import Session

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aiops_common import mfa
from aiops_common.auth import hash_password
from aiops_common.secret_envelope import SecretEnvelopeError, generate_secret_key
from center.backend.app.models import Asset, Credential, User
from center.backend.app.services.credentials import decrypt_secret_ref, encrypt_secret_ref
from cloud.backend.app.models import AIModel, CloudAdminUser
from cloud.backend.app.services.model_catalog import ModelCatalogError, decrypt_api_key, encrypt_api_key

# Replace just the Compose transport, keeping the production archive and verification commands.
_DUMP = """
set -eu
. scripts/preflight.sh
compose() {
  [ "$1" = exec ] && [ "$2" = -T ] && [ "$3" = postgres ] || exit 2
  shift 3
  "$@"
}
wardfinch_pg_dump "$1" "$2"
"""


def seed_inspection(db: Session, root: Path, actor_id: int) -> str:
    from aiops_common.license import LicenseClaims
    from tests.license_support import create_test_keys, install_signed_license
    from center.backend.app.collector.runner import CommandOutput, FileRawLogStore
    from center.backend.app.inspection import reports
    from center.backend.app.inspection.profiles import CommitProfile, ProfileRequest, create_profile, preview
    from center.backend.app.license.guard_client import GuardClient
    from center.backend.app.services.collection_jobs import CollectionRunRepository
    from center.backend.app.worker.collection import run_collection_job_worker

    private, public = create_test_keys(root)
    os.environ.update(SMARTOPS_LICENSE_SIGNING_KEY_FILE=str(private), SMARTOPS_LICENSE_PUBLIC_KEY_FILE=str(public))
    now = datetime.now(UTC)
    install_signed_license(db, LicenseClaims(
        license_id="restore", customer_id="restore", partner_id="restore", installation_id="restore",
        max_assets=10, enabled_features=["collection"], allowed_modes=["active"],
        issued_at=now - timedelta(minutes=1), expires_at=now + timedelta(hours=1), grace_period_days=0,
    ), "active", now)
    db.add(Asset(asset_id="restore-host", hostname="restore-host", ip="192.0.2.41", asset_type="host_linux"))
    db.commit()
    assert GuardClient().check_persisted_feature(db, "collection")
    request = ProfileRequest(asset_ids=["restore-host"], tiers=["software"])
    config = CommitProfile(**request.model_dump(), preview_id=preview(db, request, actor_id)["preview_id"])
    job = create_profile(db, config, actor_id)["jobs"]["software"]
    run = CollectionRunRepository(db).create_queued(job, "manual")
    replies = {
        "platform": "os\tdebian\t12\t6.1.0-10-amd64\tx86_64\t1700000000",
        "packages": "deb\tnginx\t1.24.0-1\tamd64\tnginx\t1.24.0-1",
        "components": "active\tnginx\tnginx\t1.20.0-1",
    }

    def synthetic(asset_id, command, timeout):
        assert asset_id == "restore-host" and command.startswith("# wardfinch ")
        return CommandOutput(replies[command.splitlines()[0].split()[-1]], "", 0)

    with patch.dict(os.environ, {"SMARTOPS_AGENT_RUNTIME_MODE": "off"}):
        result = run_collection_job_worker(db, run.run_id, FileRawLogStore(root), synthetic)
    assert result["status"] == "success"
    items = reports.list_reports(db, db.get(Asset, "restore-host"))["items"]
    revision = next(item["revision"] for item in items if item["format"] == "cyclonedx")
    reports.save(
        db, "restore-host", "cyclonedx",
        b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":['
        b'{"type":"library","name":"restore-package","version":"1","purl":"pkg:deb/debian/restore-package@1"}]}',
        f'"{revision}"', actor_id,
    )
    return result["run_id"]


def verify_inspection(db: Session, run_id: str, root: Path) -> None:
    from center.backend.app.inspection import coverage, engine, governance, reports
    from center.backend.app.license.guard_client import GuardClient

    with patch.dict(os.environ, {"SMARTOPS_LICENSE_PUBLIC_KEY_FILE": str(root / "license-public.pem")}):
        assert GuardClient().check_persisted_feature(db, "collection")

    host = db.get(Asset, "restore-host")
    checks = next(t["checks"] for t in coverage.describe(db, host)["tiers"] if t["tier"] == "software")
    assert len(checks) == 3 and all(c["run_id"] == run_id and c["status"] == "ok" for c in checks)
    inventory = engine.inventory_response(db, host, "nginx", 0, 10)
    assert inventory["run_id"] == run_id and inventory["items"][0]["version"] == "1.24.0-1"
    [finding] = governance.list_findings(db, host.asset_id, None, "open", 10, 0)["items"]
    assert finding["rule_id"] == "component_mismatch" and finding["run_id"] == run_id
    assert governance.detail(db, finding["finding_id"])["facts"]["running"] == "1.20.0-1"
    items = {item["format"]: item for item in reports.list_reports(db, host)["items"]}
    assert items["cyclonedx"]["revision"] and items["cyclonedx"]["report"]
    summary = items["cyclonedx"]["report"]["summary"]
    assert summary["components"] == summary["versioned"] == 1 and summary["ecosystems"] == {"deb": 1}
    assert all(items[k]["revision"] is None for k in ("ecs", "sarif"))
    assert "restore-package" not in str(items)
    print("center · inspection scope, package inventory, receipts, external summary and finding history verified")


def exercise(service: str, root: Path, env: dict[str, str]) -> None:
    original = f"wf_{service}"
    restored = f"{original}_restored"
    for name in (original, restored):
        subprocess.run(["createdb", name], env=env, check=True)
    suffix = f"?host={root}&port={env['PGPORT']}&user={env['PGUSER']}"
    url = f"postgresql+psycopg:///{original}{suffix}"
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT / service / "backend",
        env={**env, "DATABASE_URL": url},
        check=True,
    )
    center = service == "center"
    auth_service = import_module(f"{service}.backend.app.auth.service")
    key_name = f"SMARTOPS_{service.upper()}_ENCRYPTION_KEY"
    key, value = generate_secret_key(), secrets.token_urlsafe(32)
    login = {"username": "recovery-fixture", "password": secrets.token_urlsafe(24)}
    seed = secrets.token_bytes(20)
    authenticator = TOTP(seed, 6, SHA1(), 30)
    binding_time = 1_800_000_005
    admin = {
        f"SMARTOPS_{service.upper()}_ADMIN_USERNAME": login["username"],
        f"SMARTOPS_{service.upper()}_ADMIN_PASSWORD": login["password"],
    }
    version_query = text(f"SELECT version_num FROM {service}_alembic_version")
    # Use the service's production connection options. Center stores legacy
    # heartbeat times in UTC, including on PostgreSQL hosts in other zones.
    open_database = import_module(f"{service}.backend.app.db.session").create_engine_for_url
    source = open_database(url)
    source.hide_parameters = True
    try:
        with Session(source) as session, patch.dict(os.environ, {key_name: key, **admin}):
            head = session.scalar(version_query)
            if center:
                session.add(
                    Credential(
                        credential_id="restore",
                        name="Restore drill",
                        username="fixture",
                        auth_type="password",
                        encrypted_secret=encrypt_secret_ref(value),
                    )
                )
            else:
                session.add(
                    AIModel(
                        model_id="restore",
                        provider_name="fixture",
                        endpoint="https://test.invalid",
                        upstream_model_id="test",
                        display_name="Restore drill",
                        encrypted_api_key=encrypt_api_key(value),
                    )
                )
            account = User if center else CloudAdminUser
            user = account(username=login["username"], password_hash=hash_password(login["password"]))
            session.add(user)
            session.commit()
            if center:
                run_id = seed_inspection(session, root, user.id)
            with patch.object(mfa, "_now", return_value=binding_time):
                mfa.configure(
                    session,
                    auth_service.MFA,
                    **login,
                    seed=seed,
                    confirmation=authenticator.generate(binding_time).decode(),
                )
    finally:
        source.dispose()
    folder = root / f"{service} backups"
    subprocess.run(
        ["sh", "-c", _DUMP, "restore-drill", str(folder), service],
        cwd=ROOT,
        check=True,
        env={**env, "POSTGRES_DB": original, "POSTGRES_USER": env["PGUSER"], "SMARTOPS_LANG": "en-US"},
    )
    [archive] = folder.glob("*.dump")
    assert archive.stat().st_mode & 0o777 == 0o600
    subprocess.run(
        ["pg_restore", "--exit-on-error", "--single-transaction", "--dbname", restored, str(archive)],
        check=True,
        env=env,
    )
    target = open_database(f"postgresql+psycopg:///{restored}{suffix}")
    target.hide_parameters = True
    try:
        with Session(target) as session:
            assert head and session.scalar(version_query) == head
            if center:
                encrypted = session.get(Credential, "restore").encrypted_secret
                decrypt = decrypt_secret_ref
            else:
                encrypted = session.get(AIModel, "restore").encrypted_api_key
                decrypt = decrypt_api_key
            assert encrypted and value not in encrypted
            with patch.dict(os.environ, {key_name: generate_secret_key()}):
                try:
                    decrypt(encrypted)
                except (SecretEnvelopeError, ModelCatalogError):
                    pass
                else:
                    raise AssertionError("Decryption should fail without the corresponding key")
            with patch.dict(os.environ, {key_name: key}):
                assert decrypt(encrypted) == value
                if center:
                    verify_inspection(session, run_id, root)
        authenticate = auth_service.authenticate
        challenge_time = binding_time + 30
        request = mfa.LoginRequest(**login, otp=authenticator.generate(challenge_time).decode())
        barrier = Barrier(2, timeout=10)

        def concurrent_login() -> int:
            with Session(target) as session:
                session.execute(text("SELECT 1"))
                barrier.wait()
                try:
                    authenticate(request, session)
                except HTTPException as exc:
                    return exc.status_code
                return 200

        with patch.dict(os.environ, {**admin, key_name: key}), patch.object(
            mfa, "_now", return_value=challenge_time
        ):
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [pool.submit(concurrent_login) for _ in range(2)]
                assert sorted(job.result(timeout=20) for job in results) == [200, 403]
        if center:
            subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "--tb=short", "tests/test_decision_races.py"],
                cwd=ROOT,
                env={**env, "SMARTOPS_RESTORE_TEST_URL": f"postgresql+psycopg:///{restored}{suffix}"},
                check=True,
            )
    finally:
        target.dispose()
    print(f"{service} {head} · schema, separate-key recovery and single-use MFA verified")


def main() -> None:
    with TemporaryDirectory(prefix="wf-restore-", dir="/tmp") as work:
        env = {
            name: os.environ[name] for name in ("PATH", "PYTHONPATH", "LANG", "VIRTUAL_ENV") if name in os.environ
        }
        env.update(PGHOST=work, PGUSER="wf_restore", PGPORT="54781", HOME=work)
        data = Path(work) / "data"
        subprocess.run(
            ["initdb", "-U", env["PGUSER"], "-D", data, "--no-locale", "--encoding=UTF8", "-A", "trust"],
            check=True,
            env=env,
            stdout=subprocess.DEVNULL,
        )
        ctl = ["pg_ctl", "-D", data, "-w"]
        subprocess.run(
            [*ctl, "-l", Path(work) / "postgres.log", "-o", f"-k {work} -h '' -p {env['PGPORT']}", "start"],
            env=env,
            check=True,
        )
        try:
            for service in ("center", "cloud"):
                exercise(service, Path(work), env)
        finally:
            subprocess.run([*ctl, "-m", "fast", "stop"], env=env, check=True)


if __name__ == "__main__":
    main()

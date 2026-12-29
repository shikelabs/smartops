from __future__ import annotations

import base64
from pathlib import Path
import secrets

import pytest
from sqlalchemy import select

from aiops_common.secret_envelope import generate_secret_key, seal_secret
from center.backend.app.models import User
from cloud.backend.app.models import CloudAdminUser


def enroll_fixture(session, platform, account, monkeypatch):
    key = generate_secret_key()
    monkeypatch.setenv(f"SMARTOPS_{platform.upper()}_ENCRYPTION_KEY", key)
    session.add(account)
    session.flush()
    seed = base64.b32encode(secrets.token_bytes(20)).decode()
    account.encrypted_totp = seal_secret(f"totp:{platform}:{account.id}:{seed}", key)
    account.mfa_revision = 1
    session.commit()


def test_center_gate_reports_missing_controls_without_disclosing_configuration(
    wardfinch_sessions, install_execution_license, monkeypatch, tmp_path,
):
    from scripts.check_release_readiness import checks

    with wardfinch_sessions() as session:
        assert not checks(session, "center")["admin_mfa"]
        admin = User(username="admin-fixture", password_hash="unused", role="system_admin")
        enroll_fixture(session, "center", admin, monkeypatch)
        install_execution_license(session)
        monkeypatch.setenv("SMARTOPS_PUBLIC_BASE_URL", "http://private-host.invalid")
        monkeypatch.setenv("SMARTOPS_CLOUD_URL", "https://private-host.invalid")
        monkeypatch.setenv("SMARTOPS_SSH_KNOWN_HOSTS", str(tmp_path / "not-present"))
        monkeypatch.setenv("SMARTOPS_SECURE_COOKIES", "0")
        monkeypatch.setenv("SMARTOPS_REMOTE_WRITES_ENABLED", "0")
        initial = checks(session, "center")
        assert initial["admin_mfa"] and initial["license"] and initial["catalog"]
        assert not any(initial[key] for key in ("https", "cookies", "authentication", "ssh", "issuer_isolation"))
        assert initial["write_mode"]
        assert not checks(session, "center", writes=True)["write_mode"]
        assert "private-host" not in repr(initial)
        monkeypatch.delenv("SMARTOPS_LICENSE_SIGNING_KEY_FILE")
        monkeypatch.setenv("SMARTOPS_PUBLIC_BASE_URL", "https://center.example.test")
        monkeypatch.setenv("SMARTOPS_SECURE_COOKIES", "1")
        monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "0")
        current = checks(session, "center")
        assert all(current[key] for key in ("https", "cookies", "authentication", "issuer_isolation"))
        session.add(User(username="second-admin", password_hash="unused", role="system_admin"))
        session.commit()
        assert not checks(session, "center")["admin_mfa"]
        assert session.scalar(select(User).where(User.username == "admin-fixture")).totp_step is None


def test_cloud_readiness_requires_authentication_mfa_and_matching_issuer(monkeypatch, tmp_path):
    from scripts.check_release_readiness import checks
    from cloud.backend.app.db.session import create_sqlite_memory_session_factory, initialize_database

    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        account = CloudAdminUser(username="cloud-fixture", password_hash="unused")
        enroll_fixture(session, "cloud", account, monkeypatch)
        monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "0")
        monkeypatch.setenv("SMARTOPS_SECURE_COOKIES", "1")
        assert all(checks(session, "cloud", public_url="https://cloud.example.test").values())
        monkeypatch.setenv("SMARTOPS_LICENSE_PUBLIC_KEY_FILE", str(tmp_path / "missing"))
        monkeypatch.setenv("SMARTOPS_CLOUD_ENCRYPTION_KEY", generate_secret_key())
        result = checks(session, "cloud", public_url="https://fixture:private@cloud.example.test")
        assert not result["issuer"] and not result["admin_mfa"] and not result["https"]
        assert "private" not in repr(result)


@pytest.mark.parametrize("service", ["center", "cloud"])
def test_readiness_is_packaged_without_a_legacy_trust_root(service):
    root = Path(__file__).resolve().parents[1]
    docker = (root / service / "backend/Dockerfile").read_text()
    assert "COPY scripts/check_release_readiness.py /app/scripts/check_release_readiness.py" in docker
    assert not (root / "deploy/release/license_public_key.pem").exists()

"""Cloud activation must survive key migration without restoring stale authority."""

import secrets

import pytest
from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select

from aiops_common import mfa
from aiops_common.auth import hash_password
from aiops_common.crypto import sha256_hex
from aiops_common.secret_envelope import generate_secret_key
from center.backend.app import main as center
from center.backend.app.db import session as center_db
from center.backend.app.license.guard_client import GuardClient
from cloud.backend.app import main as cloud
from cloud.backend.app.auth.service import MFA
from cloud.backend.app.db import session as cloud_db
from cloud.backend.app.models import CloudAdminUser, CloudAuditLog, Installation, License
from license_support import create_test_keys


@pytest.fixture
def issuer(monkeypatch):
    engine, factory = cloud_db.create_sqlite_memory_session_factory()
    cloud_db.initialize_database(engine)

    def database():
        with factory() as session:
            yield session

    monkeypatch.setitem(cloud.app.dependency_overrides, cloud_db.get_session, database)
    client = TestClient(cloud.app)
    response = client.post("/api/cloud/licenses", json={
        "customer_id": "customer", "partner_id": "partner", "max_assets": 8,
        "enabled_features": ["collection", "playbook_execution"], "allowed_modes": ["playbook"],
    })
    assert response.status_code == 201
    yield factory, client, response.json()
    engine.dispose()


def _activate(client, code):
    return client.post("/api/cloud/installations/activate", json={
        "license_key": code, "machine_fingerprint_hash": "test-installation", "center_version": "2",
        "asset_count": 1,
    })


def test_activation_codes_are_opaque_and_legacy_codes_cannot_mint_new_tokens(issuer):
    factory, client, created = issuer
    code, identifier = created["license_key"], created["license_id"]
    assert identifier not in code and len(code) >= 43
    assert code not in client.get("/api/cloud/licenses").text
    assert _activate(client, code).status_code == 200
    with factory() as session:
        row = session.get(License, identifier)
        assert row.license_key_hash == sha256_hex(code)
        row.license_key_hash = sha256_hex("obsolete")
        session.commit()
    assert _activate(client, "obsolete").status_code == 404


def test_cloud_rejects_a_mismatched_issuer_and_center_revalidates_after_rotation(
    issuer, tmp_path, monkeypatch, license_keys,
):
    factory, client, created = issuer
    code = created["license_key"]
    old = _activate(client, code).json()["signed_license_token"]
    new_private, new_public = create_test_keys(tmp_path)
    monkeypatch.setenv("SMARTOPS_LICENSE_SIGNING_KEY_FILE", str(new_private))
    assert _activate(client, code).status_code == 503
    with factory() as session:
        assert len(session.scalars(select(Installation)).all()) == 1
    public = tmp_path / "trust.pem"
    public.write_bytes(license_keys[1].read_bytes() + new_public.read_bytes())
    monkeypatch.setenv("SMARTOPS_LICENSE_PUBLIC_KEY_FILE", str(public))
    current = _activate(client, code).json()["signed_license_token"]
    engine, local = center_db.create_sqlite_memory_session_factory()
    center_db.initialize_database(engine)
    guard = GuardClient()
    with local() as session:
        center._activate_signed_license_token(old, session)
        scope = guard.authorization_scope(session, "playbook_execution")
        assert scope
        public.write_bytes(new_public.read_bytes())
        assert guard.current(session).state.status == "read_only"
        center._activate_signed_license_token(current, session)
        assert guard.current(session).claims.license_id == created["license_id"]
        assert guard.check_persisted_feature(session, "playbook_execution")
        assert guard.authorization_scope(session, "playbook_execution") != scope


def test_local_code_rotation_requires_live_admin_and_single_use_mfa(issuer, monkeypatch, capsys):
    from scripts.rotate_activation import rotate

    factory, client, created = issuer
    uid = created["license_id"]
    password, seed, now = secrets.token_urlsafe(24), secrets.token_bytes(20), 1_900_000_000
    authenticator = TOTP(seed, 6, SHA1(), 30)
    monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "0")
    monkeypatch.setenv("SMARTOPS_CLOUD_ADMIN_PASSWORD", password)
    monkeypatch.setenv("SMARTOPS_CLOUD_ADMIN_USERNAME", "test-admin")
    monkeypatch.setenv("SMARTOPS_CLOUD_ENCRYPTION_KEY", generate_secret_key())
    monkeypatch.setattr(mfa, "_now", lambda: now)
    with factory() as session:
        user = CloudAdminUser(username="test-admin", password_hash=hash_password(password))
        session.add(user)
        session.commit()
        with pytest.raises(PermissionError):
            rotate(session, uid, user.username, password, "")
        mfa.configure(session, MFA, username=user.username, password=password, seed=seed,
                      confirmation=authenticator.generate(now).decode())
    now += 30
    code = authenticator.generate(now).decode()
    with factory() as session:
        with pytest.raises(PermissionError):
            rotate(session, uid, "test-admin", "wrong", code)
        fresh = rotate(session, uid, "test-admin", password, code)
        assert fresh != created["license_key"]
    with factory() as session:
        with pytest.raises(HTTPException):
            rotate(session, uid, "test-admin", password, code)
        events = list(session.scalars(select(CloudAuditLog)))
        assert len([row for row in events if row.event_type == "license_key_rotated"]) == 1
        assert all(fresh not in str(row.payload) and code not in row.payload.values() for row in events)
    assert fresh not in str(capsys.readouterr())
    assert _activate(client, created["license_key"]).status_code == 404
    issued = _activate(client, fresh)
    assert issued.status_code == 200 and issued.json()["license_id"] == uid


def test_installer_uses_private_stdin_and_verifies_cloud_reply(issuer, monkeypatch, capsys):
    import io
    import json
    from scripts import activate_center

    _, client, created = issuer
    token = _activate(client, created["license_key"]).json()["signed_license_token"]
    engine, local = center_db.create_sqlite_memory_session_factory()
    center_db.initialize_database(engine)
    monkeypatch.setattr(activate_center, "SessionLocal", local)
    monkeypatch.setenv("SMARTOPS_CLOUD_URL", "https://cloud.example.test")
    reply = "invalid"
    payload = json.dumps({"license_key": created["license_key"], "machine_fingerprint_hash": "pilot"})

    def activate(self, request):
        assert request.license_key == created["license_key"]
        return reply

    monkeypatch.setattr(activate_center.HTTPCloudLicenseActivator, "activate", activate)
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    assert activate_center.main() == 1
    with local() as session:
        assert GuardClient.current(session).state.status == "unlicensed"
    reply = token
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    assert activate_center.main() == 0
    with local() as session:
        assert GuardClient.current(session).state.status == "active"
    captured = str(capsys.readouterr())
    assert token not in captured and created["license_key"] not in captured

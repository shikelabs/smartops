"""Exercise both real login routes with per-account, opt-in authenticator codes."""

from __future__ import annotations

import base64
from importlib import import_module
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from types import SimpleNamespace

from alembic import command
from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, inspect, select, text

from aiops_common.secret_envelope import generate_secret_key
from scripts.migrate_database import _config_for

ROOT = Path(__file__).resolve().parents[1]


def _code(seed: bytes, at: int) -> str:
    from cryptography.hazmat.primitives.hashes import SHA1
    from cryptography.hazmat.primitives.twofactor.totp import TOTP

    return TOTP(seed, 6, SHA1(), 30).generate(at).decode("ascii")


@pytest.fixture(params=["center", "cloud"])
def console(request, monkeypatch):
    service = request.param
    app = import_module(f"{service}.backend.app.main").app
    db = import_module(f"{service}.backend.app.db.session")
    models = import_module(f"{service}.backend.app.models")
    engine, factory = db.create_sqlite_memory_session_factory()
    db.initialize_database(engine)

    def local_session():
        with factory() as session:
            yield session

    monkeypatch.setitem(app.dependency_overrides, db.get_session, local_session)
    prefix = f"SMARTOPS_{service.upper()}_"
    monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "0")
    monkeypatch.setenv(prefix + "ADMIN_USERNAME", "fixture-admin")
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv(prefix + "ADMIN_PASSWORD", password)
    monkeypatch.setenv(prefix + "ENCRYPTION_KEY", generate_secret_key())
    client = TestClient(app)
    login = {"username": "fixture-admin", "password": password}
    assert client.post("/api/auth/login", json=login).status_code == 200
    account = models.User if service == "center" else models.CloudAdminUser
    audit = models.SystemAuditLog if service == "center" else models.CloudAuditLog
    sessions = models.AuthSession if service == "center" else models.CloudAuthSession
    try:
        yield SimpleNamespace(
            policy=import_module(f"{service}.backend.app.auth.service").MFA,
            factory=factory,
            login=login,
            client=client,
            account=account,
            key=prefix + "ENCRYPTION_KEY",
            audit=audit,
            sessions=sessions,
        )
    finally:
        client.close()
        engine.dispose()


def _bind(c, monkeypatch):
    from aiops_common import mfa

    now = [1_800_000_005]
    monkeypatch.setattr(mfa, "_now", lambda: now[0])
    seed = secrets.token_bytes(20)
    with c.factory() as session:
        mfa.configure(session, c.policy, **c.login, seed=seed, confirmation=_code(seed, now[0]))
    return seed, now


def test_factor_binding_revokes_sessions_and_consumes_each_step_once(console, monkeypatch):
    c = console
    seed, now = _bind(c, monkeypatch)
    client = c.client
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/login", json={**c.login, "password": "incorrect"}).status_code == 401
    challenge = client.post("/api/auth/login", json=c.login)
    assert challenge.status_code == 428
    assert "set-cookie" not in challenge.headers
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/login", json={**c.login, "otp": _code(seed, now[0])}).status_code == 403
    now[0] += 30
    otp = _code(seed, now[0])
    result = client.post("/api/auth/login", json={**c.login, "otp": otp})
    assert result.status_code == 200
    assert result.json()["username"] == c.login["username"]
    assert client.get("/api/auth/me").status_code == 200
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={**c.login, "otp": otp}).status_code == 403
    encoded = base64.b32encode(seed).decode()
    with c.factory() as session:
        user = session.scalar(select(c.account))
        assert user.encrypted_totp.startswith("enc:v2:") and encoded not in user.encrypted_totp
        assert not list(session.scalars(select(c.sessions)))
        entries = session.scalars(select(c.audit).where(c.audit.event_type.like("mfa_%"))).all()
        assert {"mfa_enabled", "mfa_verified", "mfa_rejected"} <= {e.event_type for e in entries}
        public = json.dumps([e.payload for e in entries]) + result.text + challenge.text
        for private in (encoded, c.login["password"], otp, user.encrypted_totp):
            assert private not in public


def test_enrolled_account_fails_closed_and_throttles_invalid_submissions(console, monkeypatch):
    c = console
    seed, now = _bind(c, monkeypatch)
    now[0] += 30
    real_key = os.environ[c.key]
    monkeypatch.setenv(c.key, generate_secret_key())
    payload = {**c.login, "otp": _code(seed, now[0])}
    assert c.client.post("/api/auth/login", json=payload).status_code == 503
    monkeypatch.delenv(c.key)
    assert c.client.post("/api/auth/login", json=payload).status_code == 503
    monkeypatch.setenv(c.key, real_key)
    for i in range(5):
        denied = c.client.post("/api/auth/login", json={**c.login, "otp": "invalid"})
        assert denied.status_code == (403 if i < 4 else 429)
        assert "set-cookie" not in denied.headers
    locked = c.client.post("/api/auth/login", json=payload)
    assert locked.status_code == 429 and int(locked.headers["Retry-After"]) > 0
    assert c.client.get("/api/auth/me").status_code == 401
    now[0] += 301
    assert c.client.post("/api/auth/login", json=payload).status_code == 403
    payload["otp"] = _code(seed, now[0])
    assert c.client.post("/api/auth/login", json=payload).status_code == 200


def test_rotation_and_removal_require_current_code_and_password(console, monkeypatch):
    c = console
    seed, now = _bind(c, monkeypatch)
    from aiops_common import mfa

    now[0] += 30
    new_seed = secrets.token_bytes(20)
    new_code = _code(new_seed, now[0])
    with c.factory() as session:
        with pytest.raises(HTTPException):
            mfa.configure(session, c.policy, **c.login, seed=None)
        with pytest.raises(HTTPException):
            mfa.configure(
                session, c.policy, **{**c.login, "password": "bad"}, seed=None, current=_code(seed, now[0])
            )
        with pytest.raises(HTTPException):
            mfa.configure(
                session, c.policy, **c.login, seed=new_seed, confirmation="invalid", current=_code(seed, now[0])
            )
        session.rollback()
        mfa.configure(
            session, c.policy, **c.login, seed=new_seed, confirmation=new_code, current=_code(seed, now[0])
        )
    now[0] += 30
    assert c.client.post("/api/auth/login", json={**c.login, "otp": _code(new_seed, now[0])}).status_code == 200
    now[0] += 30
    with c.factory() as session:
        mfa.configure(session, c.policy, **c.login, seed=None, current=_code(new_seed, now[0]))
    assert c.client.get("/api/auth/me").status_code == 401
    assert c.client.post("/api/auth/login", json=c.login).status_code == 200


def test_login_validation_never_echoes_invalid_secrets(console):
    marker = secrets.token_urlsafe(20)
    response = console.client.post("/api/auth/login", json={**console.login, "otp": {"private": marker}})
    assert response.status_code == 422
    assert marker not in response.text and console.login["password"] not in response.text


@pytest.mark.parametrize(
    ("service", "table", "previous"),
    [
        ("center", "users", "d31b60a574ef"),
        ("cloud", "cloud_admin_users", "d9e0f1a2b3c4"),
    ],
)
def test_mfa_upgrade_is_opt_in_and_refuses_unsafe_downgrade(tmp_path, service, table, previous):
    url = f"sqlite+pysqlite:///{tmp_path / 'auth.db'}"
    cfg = _config_for(service, url)
    command.upgrade(cfg, previous)
    engine = create_engine(url)
    with engine.begin() as conn:
        role = ",role" if service == "center" else ""
        role_value = ",'system_admin'" if role else ""
        conn.execute(
            text(
                f"INSERT INTO {table} (username,password_hash,is_active,created_at{role}) "
                f"VALUES ('test','unusable',true,CURRENT_TIMESTAMP{role_value})"
            )
        )
    command.upgrade(cfg, "head")
    with engine.begin() as conn:
        assert conn.execute(text(f"SELECT encrypted_totp,mfa_revision FROM {table}")).one() == (None, 0)
        conn.execute(text(f"UPDATE {table} SET encrypted_totp='present'"))
    with pytest.raises(RuntimeError, match="MFA"):
        command.downgrade(cfg, previous)
    with engine.begin() as conn:
        conn.execute(text(f"UPDATE {table} SET encrypted_totp=NULL"))
    command.downgrade(cfg, previous)
    assert "encrypted_totp" not in {c["name"] for c in inspect(engine).get_columns(table)}
    engine.dispose()


def test_factor_management_refuses_redirected_terminal():
    result = subprocess.run(
        [sys.executable, "-m", "scripts.manage_mfa", "center", "enable", "--lang", "en-US"],
        cwd=ROOT,
        input="",
        capture_output=True,
        text=True,
        env={**os.environ, "DATABASE_URL": "sqlite://"},
    )
    assert result.returncode != 0 and "terminal" in result.stderr.lower()
    assert not result.stdout and "Traceback" not in result.stderr


def test_factor_handling_keeps_the_common_layer_independent_of_either_backend():
    for package in ("center", "cloud"):
        assert f"from {package}." not in (ROOT / "aiops_common/mfa.py").read_text()
        assert "COPY scripts/manage_mfa.py" in (ROOT / package / "backend/Dockerfile").read_text()


def test_rotate_cannot_enroll_an_unbound_account(console):
    from aiops_common import mfa

    seed = secrets.token_bytes(20)
    policy = console.policy
    with console.factory() as session:
        with pytest.raises(HTTPException) as rejected:
            mfa.configure(
                session, policy, **console.login, current="000000", seed=seed, confirmation=_code(seed, mfa._now())
            )
        assert rejected.value.status_code == 409
        assert session.scalar(select(console.account)).encrypted_totp is None


@pytest.mark.parametrize("field", ["otp", "totp", "encrypted_totp", "mfaCode", "authenticator_code"])
def test_authenticator_values_cannot_enter_runtime_audit_or_ai_inputs(field):
    from aiops_common.safe_text import assert_no_secret_material, redact_secret_material
    from center.backend.app.agents.contracts import ensure_safe_runtime_payload
    from center.backend.app.services.audit import sanitize_audit_payload

    samples = [
        {field: "654321"},
        {"note": f'{field}="654321"'},
        {"note": "otpauth://totp/example?secret=do-not-copy&issuer=WardFinch"},
    ]
    for payload in samples:
        with pytest.raises(ValueError):
            ensure_safe_runtime_payload(payload)
        with pytest.raises(ValueError):
            assert_no_secret_material(payload, path="message")
        if "note" in payload:
            for safe in (sanitize_audit_payload(payload["note"]), redact_secret_material(payload["note"])):
                assert "654321" not in safe and "do-not-copy" not in safe
    assert redact_secret_material("job 654321 finished") == "job 654321 finished"


@pytest.mark.parametrize("field", ["apiKey", "privateKey", "API_KEY", "AccessToken"])
def test_ai_input_rejects_case_variants_of_secret_names(field):
    from aiops_common.safe_text import assert_no_secret_material

    with pytest.raises(ValueError):
        assert_no_secret_material({field: "private-fixture"}, path="payload")
    assert_no_secret_material({"jobNumber": "654321"}, path="payload")

from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from aiops_common.license import LicenseClaims, LicenseTokenError, verify_license_token
from center.backend.app.db.session import create_sqlite_memory_session_factory, initialize_database
from center.backend.app.license.guard_client import GuardClient
from center.backend.app.models import LicenseStatus


def _public(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _claims():
    now = datetime.now(timezone.utc)
    return LicenseClaims(
        license_id="license", customer_id="customer", partner_id="partner", installation_id="installation",
        max_assets=3, enabled_features=["playbook_execution"], allowed_modes=["active"],
        issued_at=now - timedelta(minutes=2), expires_at=now + timedelta(days=1), grace_period_days=1,
    )


@pytest.mark.parametrize("change", ["unsigned", "claims", "bad_verifier", "missing_verifier", "future_heartbeat"])
def test_guard_rechecks_license_on_every_dispatch(monkeypatch, tmp_path, install_execution_license, change):
    engine, factory = create_sqlite_memory_session_factory()
    initialize_database(engine)
    with factory() as session:
        install_execution_license(session)
        guard = GuardClient()
        assert guard.check_persisted_feature(session, "playbook_execution")
        row = session.scalar(select(LicenseStatus))
        if change == "unsigned":
            row.encrypted_license_token = None
        elif change == "claims":
            row.token_payload = {**row.token_payload, "max_assets": 12345}
        elif change == "future_heartbeat":
            row.last_heartbeat_at = datetime.now(timezone.utc) + timedelta(days=9)
        else:
            keys = tmp_path / "untrusted.pem"
            if change == "bad_verifier":
                keys.write_bytes(_public(Ed25519PrivateKey.generate()))
            monkeypatch.setenv("SMARTOPS_LICENSE_PUBLIC_KEY_FILE", str(keys))
        session.commit()
        assert not guard.check_persisted_feature(session, "playbook_execution")
        assert not guard.check_persisted_feature(session, "ai_analysis")
        assert guard.current(session).state.status == "read_only"


def test_only_cloud_holds_the_issuer_and_rotation_requires_an_explicit_trust_set(tmp_path, monkeypatch):
    from cloud.backend.app.license_signer import sign_license_token

    first, second = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    public = tmp_path / "license-public.pem"
    monkeypatch.setenv("SMARTOPS_LICENSE_PUBLIC_KEY_FILE", str(public))
    public.write_bytes(_public(first))
    claims = _claims()
    original = sign_license_token(claims, signing_key=first)
    renewed = sign_license_token(claims, signing_key=second)
    monkeypatch.delenv("SMARTOPS_LICENSE_SIGNING_KEY_FILE", raising=False)
    assert verify_license_token(original) == claims
    with pytest.raises(LicenseTokenError):
        verify_license_token(renewed)
    with pytest.raises(LicenseTokenError):
        sign_license_token(claims)
    public.write_bytes(_public(first) + _public(second))
    assert verify_license_token(original) == verify_license_token(renewed) == claims
    public.write_bytes(_public(second))
    with pytest.raises(LicenseTokenError):
        verify_license_token(original)
    with pytest.raises(LicenseTokenError):
        verify_license_token(renewed, now=claims.expires_at + timedelta(seconds=1))
    assert not hasattr(__import__("aiops_common.license", fromlist=["license"]), "sign_license_token")


def test_issuer_requires_private_permissions_and_never_exposes_key_errors(monkeypatch, tmp_path):
    from cloud.backend.app.license_signer import sign_license_token

    path = tmp_path / "issuer.pem"
    path.write_text("untrusted-issuer-canary")
    monkeypatch.setenv("SMARTOPS_LICENSE_SIGNING_KEY_FILE", str(path))
    for mode in (0o644, 0o600):
        path.chmod(mode)
        with pytest.raises(LicenseTokenError) as exc:
            sign_license_token(_claims())
        assert "canary" not in str(exc.value) and str(path) not in str(exc.value)


@pytest.mark.parametrize("problem", ["different_customer", "untrusted", "undecryptable"])
def test_heartbeat_does_not_forward_invalid_installation_token(
    monkeypatch, tmp_path, install_execution_license, wardfinch_sessions, problem,
):
    from center.backend.app.services.cloud_heartbeat import HeartbeatConflict, refresh_heartbeat

    class Offline:
        def send(self, **kwargs):
            pytest.fail("an unverified installation token was forwarded")

    with wardfinch_sessions() as session:
        install_execution_license(session)
        row = session.scalar(select(LicenseStatus))
        if problem == "different_customer":
            row.token_payload = {**row.token_payload, "customer_id": "elsewhere"}
        elif problem == "undecryptable":
            row.encrypted_license_token = "invalid"
        else:
            monkeypatch.setenv("SMARTOPS_LICENSE_PUBLIC_KEY_FILE", str(tmp_path / "missing.pem"))
        session.commit()
        with pytest.raises(HeartbeatConflict):
            refresh_heartbeat(session, Offline(), "1.0")

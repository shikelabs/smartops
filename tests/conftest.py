from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os

import pytest
from sqlalchemy.orm import Session, sessionmaker

from aiops_common.license import LicenseClaims
from license_support import create_test_keys, install_signed_license


@pytest.fixture(scope="session")
def license_keys(tmp_path_factory):
    return create_test_keys(tmp_path_factory.mktemp("license-keys"))


@pytest.fixture(autouse=True)
def smartops_test_encryption_key(monkeypatch: pytest.MonkeyPatch, license_keys) -> None:
    private, public = license_keys
    monkeypatch.setenv("SMARTOPS_LICENSE_SIGNING_KEY_FILE", str(private))
    monkeypatch.setenv("SMARTOPS_LICENSE_PUBLIC_KEY_FILE", str(public))
    monkeypatch.setenv(
        "SMARTOPS_CENTER_ENCRYPTION_KEY",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    )
    monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "1")


@pytest.fixture
def active_agent_stage(monkeypatch):
    """Explicitly opt into action processing for tests of the active-only worker path."""
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "active")
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE", "active")
    monkeypatch.setenv("SMARTOPS_REMOTE_WRITES_ENABLED", "1")


@pytest.fixture
def install_execution_license():
    """Provision an active Center record only in tests that exercise authorized execution."""
    def install(session: Session) -> None:
        now = datetime.now(timezone.utc)
        install_signed_license(
            session,
            LicenseClaims(
                license_id="lic_execution_test",
                customer_id="customer_test",
                partner_id="partner_test",
                installation_id="installation_execution_test",
                max_assets=10,
                enabled_features=["collection", "ai_analysis", "playbook_execution"],
                allowed_modes=["active"],
                issued_at=now - timedelta(minutes=1),
                expires_at=now + timedelta(days=1),
                grace_period_days=1,
            ),
            "active",
            now,
        )

    return install


@pytest.fixture
def wardfinch_sessions():
    """Use FK-enforcing SQLite or a migrated, disposable PostgreSQL test database."""
    from center.backend.app.db.session import (
        create_engine_for_url, create_sqlite_memory_session_factory, initialize_database,
    )

    url = os.environ.get("SMARTOPS_TEST_POSTGRES_URL")
    if not url:
        engine, factory = create_sqlite_memory_session_factory(enforce_foreign_keys=True)
        try:
            initialize_database(engine)
            yield factory
        finally:
            engine.dispose()
        return

    engine = create_engine_for_url(url)
    try:
        assert engine.dialect.name == "postgresql"
        with engine.connect() as connection:
            outer = connection.begin()
            try:
                yield sessionmaker(bind=connection, autoflush=False, expire_on_commit=False,
                                   join_transaction_mode="create_savepoint")
            finally:
                outer.rollback()
    finally:
        engine.dispose()


@pytest.fixture
def login_center(monkeypatch):
    """Log in through the same local accounts used by the access-control tests."""
    def login(client, name="admin"):
        monkeypatch.setenv("SMARTOPS_AUTH_DISABLED", "0")
        for username in ("admin", "operator"):
            monkeypatch.setenv(f"SMARTOPS_CENTER_{username.upper()}_USERNAME", username)
            monkeypatch.setenv(f"SMARTOPS_CENTER_{username.upper()}_PASSWORD", f"Center-{username.title()}-2026!")
        result = client.post("/api/auth/login", json={"username": name, "password": f"Center-{name.title()}-2026!"})
        assert result.status_code == 200

    return login

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os

import pytest
from sqlalchemy.orm import Session, sessionmaker

from aiops_common.license import LicenseClaims
from center.backend.app.services.licenses import LicenseStatusRepository


@pytest.fixture(autouse=True)
def smartops_test_encryption_key(monkeypatch: pytest.MonkeyPatch) -> None:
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


@pytest.fixture
def install_execution_license():
    """Provision an active Center record only in tests that exercise authorized execution."""
    def install(session: Session) -> None:
        now = datetime.now(timezone.utc)
        LicenseStatusRepository(session).upsert(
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
            signed_license_token="signed-installation-token",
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

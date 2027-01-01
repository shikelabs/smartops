"""Exercise the built Center with Chrome, PostgreSQL, Redis and synthetic SSH on loopback.

After building Center and installing the UI test dependencies, run
python tests/verify_inspection_console.py as a non-root user. No customer input is accepted.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import socket
import subprocess
from threading import Thread
import time
from types import SimpleNamespace

from verify_inspection_capacity import main, provision, synthetic_catalog

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def serve_center():
    import uvicorn
    from fastapi.staticfiles import StaticFiles
    from center.backend.app.main import app

    app.mount("/", StaticFiles(directory=ROOT / "center/frontend/dist", html=True))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        config = uvicorn.Config(app, access_log=False, log_level="error", proxy_headers=False, ws="none")
        server = uvicorn.Server(config)
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started:
                    break
                time.sleep(0.025)
            if not server.started:
                raise RuntimeError("Local Center did not start")
            yield str(port)
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()


def console(options, root, port, stats):
    import dramatiq
    from sqlalchemy import func, select
    from center.backend.app.db.session import engine, SessionLocal
    from center.backend.app.models import (
        ActionRun, ApprovalRequest, DetectionFinding, InspectionAssignment, InspectionDigest, InspectionProfile,
        InspectionReport,
        NotificationOutboxDelivery,
    )
    from center.backend.app.worker.collection import collection_broker

    provision(options, root, port, enroll=False)
    public, signed = synthetic_catalog(root, options.packages)
    bundle = root / "local-advisories.json"
    bundle.write_bytes(signed)
    os.environ.update(
        SMARTOPS_SECURITY_UPDATE_KEY_FILE=str(public), SMARTOPS_SECURITY_UPDATE_URL="",
        SMARTOPS_AUTH_DISABLED="0", SMARTOPS_SECURE_COOKIES="0",
        SMARTOPS_CENTER_ADMIN_USERNAME="lab-reviewer", SMARTOPS_CENTER_ADMIN_PASSWORD=secrets.token_urlsafe(24),
    )
    worker = dramatiq.Worker(collection_broker, queues={"default"}, worker_threads=1, worker_timeout=100)
    worker.start()
    try:
        with serve_center() as http_port:
            env = {k: os.environ[k] for k in (
                "HOME", "PATH", "TMPDIR", "LANG", "CHROME_BIN", "WARDFINCH_SCREENSHOTS",
                "SMARTOPS_CENTER_ADMIN_USERNAME", "SMARTOPS_CENTER_ADMIN_PASSWORD",
            ) if k in os.environ}
            subprocess.run(["node", "inspection-local.cjs", http_port, str(bundle)],
                           env=env, cwd=ROOT / "tests/ui", check=True, timeout=180)
        with SessionLocal() as db:
            for model in (ActionRun, ApprovalRequest, InspectionAssignment, InspectionReport, NotificationOutboxDelivery):
                assert db.scalar(select(func.count()).select_from(model)) == 0
            assert not db.scalars(select(InspectionProfile)).one().enabled
            assert sorted(db.scalars(select(DetectionFinding.state))) == ["confirmed", "open"]
            assert len(db.scalars(select(InspectionDigest)).one().findings) == 2
        assert stats == {"connections": 14, "checks": 56}
        print("Verified five schedules, KEV, external evidence, review and withdrawal without execution or delivery")
    finally:
        worker.stop()
        collection_broker.close()
        engine.dispose()


if __name__ == "__main__":
    settings = SimpleNamespace(hosts=2, packages=50, width=4, delay_ms=5)
    asyncio.run(main(settings, console))

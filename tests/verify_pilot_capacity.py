"""Schedule synthetic assets via Redis/Dramatiq, PostgreSQL and a loopback SSH fixture.

Example: python tests/verify_pilot_capacity.py --hosts 100 --width 4 --rounds 24
The SSH server emits synthetic text for fixed check labels. No shell or customer
service is used. Set --period 300 for real-time cycles instead of accelerated ones.
Use --scheduled linux or --scheduled nginx to test the unmodified cron schedule
and the field acceptance report across 24 complete five-minute UTC windows.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import resource
import secrets
import sys
import time

import asyncssh
import dramatiq
from sqlalchemy import event, func, select

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collection_lab import local_database, local_redis


def exercise_schedule(options, stats, broker):
    """Drive the normal 30-second scheduler tick without editing run times or claims."""
    from center.backend.app.db.session import SessionLocal
    from center.backend.app.models import LogEvent
    from center.backend.app.scheduler.service import _scheduled_collection
    from center.backend.app.services.collection_capacity import pilot_report
    from center.backend.app.services.collection_jobs import CollectionJobRepository

    template = options.scheduled
    with SessionLocal() as session:
        job = CollectionJobRepository(session).set_enabled(template, True)
        start = job.next_run_at.replace(tzinfo=timezone.utc)
    end = start + timedelta(hours=2)
    print(template, "scheduled UTC", start.isoformat(), end.isoformat(), flush=True)
    tick = time.monotonic()
    observed = 0
    while (remaining := (end - datetime.now(timezone.utc)).total_seconds()) > 0:
        _scheduled_collection()
        if stats["connections"] != observed:
            observed = stats["connections"]
            print(template, "connections", observed, flush=True)
        tick += 30
        time.sleep(max(0, min(remaining, tick - time.monotonic())))

    broker.join("default", timeout=options.timeout * 1000)
    with SessionLocal() as session:
        report = pilot_report(session, template, datetime.now(timezone.utc))
        print(json.dumps(report, sort_keys=True), flush=True)
        assert report["passed"] and report["from_utc"] == start.isoformat()
        count = report["ssh_connections"]
        checks = {"linux": 3, "nginx": 4}[template]
        assert stats == {"connections": count, "checks": count * checks}
        assert session.scalar(select(func.count()).select_from(LogEvent)) == count * (checks - 1 + options.lines)


def exercise(options, root, port, stats, restart_redis):
    # Import after the test-only sockets and keys have replaced the environment.
    from license_support import create_test_keys, install_signed_license
    from aiops_common.license import LicenseClaims
    from center.backend.app.db.session import engine, SessionLocal
    from center.backend.app.models import (
        ActionRun, Asset, CollectionJob, CollectionRun, Credential, LogEvent, SystemAuditLog,
    )
    from center.backend.app.scheduler.collection import dispatch_due_collection_jobs
    from center.backend.app.services.collection_jobs import CollectionRunRepository
    from center.backend.app.services.credentials import encrypt_credential_secret
    from center.backend.app.worker.collection import collection_broker, enqueue_collection_run

    private, public = create_test_keys(root)
    os.environ.update(SMARTOPS_LICENSE_SIGNING_KEY_FILE=str(private), SMARTOPS_LICENSE_PUBLIC_KEY_FILE=str(public),
                      SMARTOPS_COLLECTION_CONCURRENCY=str(options.width))
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        install_signed_license(session, LicenseClaims(
            license_id="fixture", customer_id="fixture", partner_id="fixture", installation_id="fixture",
            max_assets=options.hosts * 2, enabled_features=["collection"], allowed_modes=["active"],
            issued_at=now - timedelta(minutes=1), expires_at=now + timedelta(days=1), grace_period_days=1,
        ), "active", now)
        session.add(Credential(credential_id="local", name="fixture", username="fixture", auth_type="password",
                               encrypted_secret=encrypt_credential_secret("password", {"password": secrets.token_hex(16)})))
        session.flush()
        for template, kind in (("linux", "host_linux"), ("nginx", "nginx")):
            if options.scheduled and template != options.scheduled:
                continue
            ids = [f"{template}-{i}" for i in range(options.hosts)]
            session.add_all(Asset(asset_id=key, hostname=key, ip="127.0.0.1", ssh_port=port,
                                  asset_type=kind, credential_id="local") for key in ids)
            session.add(CollectionJob(job_id=template, name=template, template_id=f"{template}_basic_collect",
                                      asset_ids=ids, schedule="*/5 * * * *", timezone="UTC", enabled=False))
        session.commit()

    queries = 0

    @event.listens_for(engine, "before_cursor_execute")
    def count_queries(*_):
        nonlocal queries
        queries += 1

    worker = dramatiq.Worker(collection_broker, queues={"default"}, worker_threads=1, worker_timeout=100)
    if not options.restart:
        worker.start()
    try:
        if options.scheduled:
            return exercise_schedule(options, stats, collection_broker)
        results = {"linux": [], "nginx": []}
        for iteration in range(options.rounds):
            cycle = time.monotonic()
            for template, checks in (("linux", 3), ("nginx", 4)):
                with SessionLocal() as session:
                    job = session.get(CollectionJob, template)
                    job.enabled = True
                    job.next_run_at = datetime.now(timezone.utc)
                    session.commit()
                    old_queries, old_connections = queries, stats["connections"]
                    start, cpu = time.monotonic(), time.process_time()
                    runs = dispatch_due_collection_jobs(session, datetime.now(timezone.utc), enqueue_collection_run)
                    assert len(runs) == 1, runs
                    # Exercise duplicate delivery and the durable claim on the actual broker.
                    enqueue_collection_run(runs[0])
                if options.restart and iteration == 0 and template == "linux":
                    # Crash boundary after claim but before a read. No test inserts or
                    # edits a lease. The new scheduler uses the actual stale deadline.
                    with SessionLocal() as first:
                        claimed = CollectionRunRepository(first).claim(runs[0])
                        assert claimed is not None
                        old_lease = claimed.lease_token
                        job = first.get(CollectionJob, template)
                        job.schedule, job.next_run_at = "manual", None
                        first.commit()
                    restart_redis()
                    with SessionLocal() as second:
                        later = datetime.now(timezone.utc) + timedelta(seconds=301)
                        recovered = dispatch_due_collection_jobs(second, later, enqueue_collection_run)
                        assert recovered == runs
                        assert not CollectionRunRepository(second).heartbeat(runs[0], old_lease)
                    worker.start()
                collection_broker.join("default", timeout=options.timeout * 1000)
                wall = time.monotonic() - start
                with SessionLocal() as session:
                    job = session.get(CollectionJob, template)
                    job.enabled = False
                    job.schedule = "*/5 * * * *"
                    session.commit()
                    run = session.get(CollectionRun, runs[0])
                    assert run.status == "success" and run.success_assets == options.hosts, (
                        run.status, run.success_assets, run.error_summary
                    )
                    metrics = session.scalars(select(SystemAuditLog).where(
                        SystemAuditLog.event_type == "collection_capacity", SystemAuditLog.object_id == runs[0],
                    )).one().payload
                    assert stats["connections"] - old_connections == metrics["ssh_connection_count"] == options.hosts
                    assert metrics["queued_count"] == 0
                    assert session.scalar(select(func.count()).select_from(LogEvent).where(
                        LogEvent.collection_run_id == runs[0],
                    )) == (checks - 1 + options.lines) * options.hosts
                    assert not session.scalar(select(func.count()).select_from(ActionRun))
                peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                data = dict(template=template, round=iteration + 1, hosts=options.hosts, width=options.width,
                            seconds=round(wall, 3), cpu_s=round(time.process_time() - cpu, 3),
                            peak_mib=round(peak / (1048576 if sys.platform == "darwin" else 1024), 1),
                            sql=queries - old_queries, **{k: v for k, v in metrics.items() if k != "run_id"})
                print(json.dumps(data), flush=True)
                results[template].append(wall)
                assert wall < options.timeout, "missed collection window"
            if options.period:
                remaining = cycle + options.period - time.monotonic()
                assert remaining > 0, "combined workload missed the schedule"
                if iteration + 1 < options.rounds:
                    time.sleep(remaining)
        for template, times in results.items():
            print(template, "P95 (s)", round(sorted(times)[math.ceil(len(times) * .95) - 1], 3))
    finally:
        worker.stop()
        collection_broker.close()
        engine.dispose()


async def main(options):
    stats = {"connections": 0, "checks": 0}

    class Fixture(asyncssh.SSHServer):
        def begin_auth(self, username):
            stats["connections"] += 1
            return False

    async def reply(process):
        # Never run or echo incoming shell text.
        stats["checks"] += 1
        await asyncio.sleep((options.delay_ms + stats["checks"] % 5) / 1000)
        command = process.command or ""
        if "/var/log/syslog" in command or "/var/log/nginx/error.log" in command:
            process.stdout.write("".join(f"fixture {i}\n" for i in range(options.lines)))
        else:
            process.stdout.write("ok\n")
        process.exit(0)

    key = asyncssh.generate_private_key("ssh-ed25519")
    with local_database() as root, ExitStack() as services:
        def restart_redis():
            services.close()
            services.enter_context(local_redis(root))

        restart_redis()
        async with asyncssh.listen("127.0.0.1", 0, server_factory=Fixture, server_host_keys=[key],
                                   process_factory=reply) as server:
            port = server.get_port()
            pins = root / "known_hosts"
            pins.write_bytes(f"[127.0.0.1]:{port} ".encode() + key.export_public_key())
            os.environ["SMARTOPS_SSH_KNOWN_HOSTS"] = str(pins)
            await asyncio.to_thread(exercise, options, root, port, stats, restart_redis)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hosts", type=int, default=100)
    parser.add_argument("--width", type=int, choices=(1, 4, 8, 16), default=1)
    parser.add_argument("--rounds", type=int)
    parser.add_argument("--lines", type=int, default=100)
    parser.add_argument("--delay-ms", type=int, default=20)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--restart", action="store_true", help="restart Redis and recover a stranded worker claim")
    parser.add_argument("--period", type=int, default=0)
    parser.add_argument("--scheduled", choices=("linux", "nginx"),
                        help="Run the two-hour field gate for one 100-host template on its UTC schedule")
    args = parser.parse_args()
    if args.scheduled and (args.hosts != 100 or args.restart or args.period or args.rounds is not None):
        parser.error("--scheduled requires 100 hosts and sets its own rounds, cadence and worker startup")
    if args.rounds is None:
        args.rounds = 1
    if not (1 <= args.hosts <= 1000 and 1 <= args.lines <= 1000 and args.rounds > 0):
        parser.error("invalid fixture size")
    asyncio.run(main(args))

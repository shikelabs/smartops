"""Opt-in Linux inspection capacity rehearsal. Uses only local, disposable services.

python tests/verify_inspection_capacity.py --hosts 10 --width 4
python tests/verify_inspection_capacity.py --scheduled --hosts 100 --width 4 --with-advisories --web nginx caddy apache

The scheduled run lasts two hours plus alignment. It uses the application's
normal schedule without changing job times. If no six-hour or daily tick falls
inside the window, exercise that tier once via a separately labelled manual run.
"""
from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import resource
import secrets
import sys
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from center.backend.app.inspection.catalog import DEFAULT_TIERS, TIERS, WEB_SERVERS

UTC = timezone.utc


def utc(at):
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)


def evaluate(runs, start, end, *, actions=0, backlog=0, web=()):
    """A short burst of successful runs must never pass the field gate."""
    by_tier = {k: [r for r in runs if r["tier"] == k] for k in TIERS}
    fast = by_tier["fast"]
    windows = Counter((r["created"] - start) // timedelta(minutes=5) for r in fast)
    complete = len(fast) == 24 and windows == Counter(range(24))
    valid = (start.second == start.microsecond == 0 and start.minute % 5 == 0 and
             end - start == timedelta(hours=2) and actions == backlog == 0 and complete
             and len(by_tier["security"]) == 4 and len(by_tier["software"]) == len(by_tier["daily"]) == 1)
    half_hours = Counter((r["created"] - start) // timedelta(minutes=30) for r in by_tier["security"])
    valid &= half_hours == Counter(range(4))
    valid &= len(set(web)) == len(web) and set(web) <= set(WEB_SERVERS)
    for name in WEB_SERVERS:
        web_windows = Counter((r["created"] - start) // timedelta(minutes=5) for r in by_tier[name])
        valid &= web_windows == (Counter(range(24)) if name in web else Counter())
    for row in runs:
        offset = row["created"] - start
        boundary = start + timedelta(minutes=5) * (1 + offset // timedelta(minutes=5))
        valid &= (row["tier"] in TIERS and row["complete"] and row["hosts"] == row["ssh_connections"] == 100
                  and row["receipts"] == len(TIERS[row["tier"]].checks) * 100
                  and start <= row["created"] <= row["ended"] < min(end, boundary)
                  and row["queued_count"] == 0 and 0 <= row["duration_ms"] < 300000
                  and 0 <= row["queue_wait_ms"] < 300000
                  and (row["source"] == "schedule" or (
                      row["tier"] in {"software", "daily"} and row["source"] == "manual")))
    p95 = sorted(r["duration_ms"] for r in fast)
    return {"passed": bool(valid), "from_utc": start.isoformat(), "until_utc": end.isoformat(),
            "total_windows": len(windows), "missing_windows": len(set(range(24)) - set(windows)),
            "duplicates": sum(max(0, count - 1) for count in windows.values()), "actions": actions, "backlog": backlog,
            "manual": [r["tier"] for r in runs if r["source"] == "manual"],
            "rounds": {k: len(v) for k, v in by_tier.items()}, "checks": sum(r["receipts"] for r in runs),
            "fast_p95_ms": p95[math.ceil(len(p95) * .95) - 1] if p95 else None,
            "max_wait_ms": max((r["queue_wait_ms"] for r in runs), default=0),
            "peak_queued": max((r["queued_count"] for r in runs), default=0),
            "ssh_connections": sum(r["ssh_connections"] for r in runs)}


def replies(count):
    """Synthetic formats only. These are never shell commands or actual logs."""
    digest = "a" * 64
    packages = "".join(f"deb\tsample-{i}\t1.0-1\tamd64\tsample-{i}\t1.0-1\n" for i in range(count - 2))
    return {
        "platform": "os\tdebian\t12\t6.1.0-generic\tx86_64\t1650000000\n",
        "packages": packages + "deb\tnginx\t1.22.1-1\tamd64\tnginx\t1.22.1-1\n"
                    "deb\topenssh-server\t1:9.2p1-2\tamd64\topenssh\t1:9.2p1-2\n",
        "components": "active\tnginx\t-\t1.22.1-1\ncomplete\n", "reboot": "marker_absent\n",
        "services": "nginx\tloaded\tactive\t0\nssh\tloaded\tactive\t0\n",
        "processes": "nginx\t5.0\t2.0\n" + "other\t0.4\t0.1\n" * 150,
        "accounts": f"users\t30\t{digest}\nadmins\t1\t{digest}\nuid_zero\t1\nkeys\tok\t600\t{digest}\n",
        "bindings": "wf_tcp_v1 1 1 1\n",
        "network_policy": f"connections\t12\nfirewall\tnft\t{digest}\n",
        "ssh_policy": "root\tno\npassword\tno\npublickey\tyes\nempty\tno\ncomplex\t0\n",
        "file_policy": "".join(f"{k}\tok\t644\t{digest}\n" for k in ("hosts", "passwd", "group", "sshd")),
    }


def sample(name, fixed):
    if name.endswith("_access") and name.removesuffix("_access") in WEB_SERVERS:
        return f"wf_web {int(time.time()) // 300 * 300} 0 80 5 3 0 2 0 1 1 0\n"
    if name in {"system_events", "authentication"}:
        minute = int(time.time() // 60)
        rows = [f"journal\t1650000000\t0"]
        for i in range(minute - 60, minute):
            rows.append(datetime.fromtimestamp(i * 60, UTC).isoformat() + " synthetic activity")
        return "\n".join(rows + ["WF_END", ""])
    if name == "resources":
        step = int(time.monotonic() * 10)
        return (f"cpu\t{100*step}\t{70*step}\t{3*step}\t1650000000\nmem\t1000\t500\t200\t200\n"
                "load\t1.0\t0.8\t0.6\nfs\t53\t12\n")
    return fixed.get(name)


def synthetic_catalog(root, count):
    """Create a temporary signed fixture with invented package names."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from aiops_common.crypto import b64url_encode, canonical_json
    from center.backend.app.inspection import updates

    key = Ed25519PrivateKey.generate()
    public = root / "catalog-public.pem"
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo))
    active = min(120, count - 2)
    notices = [
        {"package": f"sample-{i}" if i < active else f"not-installed-{i}", "advisory_id": f"FIXTURE-{i}",
         "cves": [], "severity": "high", "status": "affected", "fix": "1.0-2" if i == 0 else "1.0-1"}
        for i in range(1200)
    ]
    now = int(time.time())
    payload = {
        "schema": "wardfinch-security-v2", "version": 1, "issued_at": now - 60, "expires_at": now + 86400,
        "catalogs": [{"distro": "debian", "release": "12", "notices": notices}],
    }
    notices[0]["cves"] = ["CVE-2099-43210"]
    payload["kev"] = {"catalog_version": "2026.12.28", "cves": notices[0]["cves"],
                      "sha256": "a" * 64, "released_at": now - 3600}
    payload["catalogs"][0]["lifecycle"] = [
        {"package": f"sample-{i}", "start": "1.0", "before": "2.0", "support_end": "2099-12-31"}
        for i in range(active)
    ]
    envelope = {"payload": payload, "signature": b64url_encode(key.sign(updates.message(payload)))}
    return public, canonical_json(envelope).encode()


def install_catalog(db, root, count):
    from center.backend.app.inspection import updates

    public, signed = synthetic_catalog(root, count)
    with patch.dict(os.environ, {"SMARTOPS_SECURITY_UPDATE_KEY_FILE": str(public)}):
        updates.install(db, signed, "offline")


def review_coverage(db, names):
    from center.backend.app.inspection.coverage import summary

    report = summary(db)
    complete = {r["asset_id"] for r in report["assets"] if r["status"] == "ok"}
    return {"complete_hosts": len(complete),
            "coverage_ok": report["applicable"] == report["assigned"] == len(names) and complete == set(names)}


def review_matches(db, names, count):
    from sqlalchemy import func, select
    from center.backend.app.models import DetectionFinding, InspectionDigest, SoftwareAdvisoryMatch, SoftwareInventory

    per_host = min(120, count - 2)
    matched = list(db.execute(select(
        SoftwareInventory.asset_id, func.json_array_length(SoftwareInventory.packages),
        func.json_array_length(SoftwareAdvisoryMatch.matches),
    ).join(SoftwareAdvisoryMatch, SoftwareInventory.target_id == SoftwareAdvisoryMatch.target_id).where(
        SoftwareInventory.run_id == SoftwareAdvisoryMatch.run_id, SoftwareAdvisoryMatch.version == 1)))
    critical = list(db.scalars(select(DetectionFinding)))
    digests = list(db.scalars(select(InspectionDigest)))
    passed = (len(matched) == len(critical) == len(names) and len(digests) == 1
              and set(matched) == {(name, count, per_host) for name in names}
              and {r.asset_id for r in critical} == set(names)
              and all(r.rule_id == "vendor_advisory" and r.state == "open" and r.revision == 1
                      and r.evidence["facts"]["package"] == "sample-0"
                      and r.severity == "critical" and r.evidence["facts"]["kev_cves"] == ["CVE-2099-43210"]
                      and r.evidence["facts"]["state"] == "fix_available" for r in critical)
              and digests[0].findings == {r.finding_id: 1 for r in critical})
    return {"catalog_ok": passed, "advisory_matches": sum(n for _, _, n in matched),
            "kev_critical": sum(r.severity == "critical" for r in critical), "digests": len(digests)}


def provision(options, root, port, *, enroll=True):
    from tests.license_support import create_test_keys, install_signed_license
    from aiops_common.license import LicenseClaims
    from center.backend.app.db.session import SessionLocal
    from center.backend.app.inspection.profiles import ProfileRequest, CommitProfile, preview, create_profile
    from center.backend.app.models import Asset, Credential
    from center.backend.app.services.credentials import encrypt_credential_secret

    private, public = create_test_keys(root)
    os.environ.update(SMARTOPS_LICENSE_SIGNING_KEY_FILE=str(private), SMARTOPS_LICENSE_PUBLIC_KEY_FILE=str(public),
                      SMARTOPS_COLLECTION_CONCURRENCY=str(options.width))
    now = datetime.now(UTC)
    with SessionLocal() as db:
        install_signed_license(db, LicenseClaims(
            license_id="fixture", customer_id="fixture", partner_id="fixture", installation_id="fixture",
            max_assets=options.hosts, enabled_features=["collection"], allowed_modes=["active"],
            issued_at=now - timedelta(minutes=1), expires_at=now + timedelta(days=1), grace_period_days=1,
        ), "active", now)
        db.add(Credential(credential_id="local", name="fixture", username="fixture", auth_type="password",
                          encrypted_secret=encrypt_credential_secret("password", {"password": secrets.token_hex(16)})))
        db.flush()
        names = [f"linux-{i:04d}" for i in range(options.hosts)]
        db.add_all(Asset(asset_id=key, hostname=key, ip="127.0.0.1", ssh_port=port,
                         asset_type="host_linux", credential_id="local") for key in names)
        db.commit()
        if not enroll:
            return names, {}
        if options.with_advisories:
            install_catalog(db, root, options.packages)
        request = ProfileRequest(asset_ids=names, tiers=[*DEFAULT_TIERS, *options.web])
        preview_id = preview(db, request, 1)["preview_id"]
        config = CommitProfile(**request.model_dump(), preview_id=preview_id)
        jobs = create_profile(db, config, 1)["jobs"]
    return names, jobs


def receipts(db, jobs, names, start):
    from sqlalchemy import select
    from center.backend.app.models import CollectionRun, InspectionCheckResult, SystemAuditLog

    tiers = {key: name for name, key in jobs.items()}
    results = []
    for row in db.scalars(select(CollectionRun).where(
            CollectionRun.created_at >= start.replace(tzinfo=None)).order_by(CollectionRun.created_at)):
        tier = tiers[row.job_id]
        metrics = db.scalars(select(SystemAuditLog).where(
            SystemAuditLog.event_type == "collection_capacity", SystemAuditLog.object_id == row.run_id,
        )).one().payload
        evidence = list(db.execute(select(
            InspectionCheckResult.asset_id, InspectionCheckResult.check_id, InspectionCheckResult.status,
        ).where(InspectionCheckResult.run_id == row.run_id, InspectionCheckResult.job_id == row.job_id)))
        checks = TIERS[tier].checks
        expected = {(key, label, "ok") for key in names for label in checks}
        valid = (row.status == "success" and row.failed_assets == 0
                 and row.total_assets == row.success_assets == metrics["asset_count"] == len(names)
                 and len(row.asset_results) == len(names)
                 and {a["asset_id"] for a in row.asset_results if a["status"] == "success"
                      and a["command_count"] == len(checks) and a["failed_command_count"] == 0} == set(names)
                 and len(evidence) == len(expected) and set(evidence) == expected
                 and metrics["run_id"] == row.run_id and row.started_at and row.ended_at
                 and metrics["queue_wait_ms"] == int((row.started_at - row.created_at).total_seconds() * 1000)
                 and metrics["duration_ms"] <= math.ceil((row.ended_at - row.started_at).total_seconds() * 1000))
        results.append(dict(tier=tier, source=row.trigger_source, created=utc(row.created_at), ended=utc(row.ended_at),
                            queue_wait_ms=metrics["queue_wait_ms"], duration_ms=metrics["duration_ms"],
                            queued_count=metrics["queued_count"], hosts=len(names), complete=bool(valid),
                            ssh_connections=metrics["ssh_connection_count"], receipts=len(evidence)))
    return results


def manual(job_id):
    from center.backend.app.db.session import SessionLocal
    from center.backend.app.services.collection_jobs import CollectionRunRepository
    from center.backend.app.worker.collection import enqueue_collection_run

    with SessionLocal() as db:
        repo = CollectionRunRepository(db)
        run = repo.create_queued(job_id, "manual")
        now = datetime.now(UTC)
        if not repo.claim_enqueue(run.run_id, now, stale_before=now - timedelta(minutes=2)):
            raise RuntimeError("manual claim failed")
        enqueue_collection_run(run.run_id)
        enqueue_collection_run(run.run_id)  # the duplicate must be inert


def scheduled(jobs, stats):
    from center.backend.app.db.session import SessionLocal
    from center.backend.app.models import CollectionJob
    from center.backend.app.scheduler.service import _scheduled_collection

    with SessionLocal() as db:
        times = {k: utc(db.get(CollectionJob, v).next_run_at) for k, v in jobs.items()}
    start = times["fast"]
    end = start + timedelta(hours=2)
    # For out-of-window tiers use a vacant slow slot. Never mask scheduler contention.
    slots = (start + timedelta(minutes=minute) for minute in range(6, 30, 5)
             if start + timedelta(minutes=minute) not in times.values())
    extra = {name: next(slots) for name in ("software", "daily") if not start <= times[name] < end}
    print(json.dumps(dict(start=start, end=end, scheduled=times, manual=extra), default=str), flush=True)
    while datetime.now(UTC) < start:
        time.sleep(min(1, max(0, (start - datetime.now(UTC)).total_seconds())))
    tick = time.monotonic()
    last = -1
    while datetime.now(UTC) < end:
        _scheduled_collection()
        now = datetime.now(UTC)
        for key in list(extra):
            if now >= extra[key]:
                manual(jobs[key])
                del extra[key]
        if last != stats["connections"]:
            print(json.dumps({"at": now.isoformat(), **stats}), flush=True)
            last = stats["connections"]
        tick += 30
        time.sleep(max(0, min((end - now).total_seconds(), tick - time.monotonic())))
    return start, end


def exercise(options, root, port, stats):
    import dramatiq
    from sqlalchemy import event, func, select, text
    from center.backend.app.db.session import engine, SessionLocal
    from center.backend.app.models import ActionRun, CollectionRun, NotificationOutboxDelivery, SoftwareInventory
    from center.backend.app.worker.collection import collection_broker

    if options.scheduled:
        # Enroll during the last minute of a five-minute interval. This avoids
        # a slower tier coming due before the first measured fast run.
        now = datetime.now(UTC)
        alignment = now.replace(second=0, microsecond=0) + timedelta(minutes=(4 - now.minute % 5))
        if now >= alignment + timedelta(seconds=45):
            alignment += timedelta(minutes=5)
        delay = max(0, (alignment - now).total_seconds())
        print("Enrolling in", round(delay, 1), "seconds", flush=True)
        time.sleep(delay)
    names, jobs = provision(options, root, port)
    size_query = text("SELECT pg_database_size(current_database())")
    with SessionLocal() as db:
        start_size = db.scalar(size_query)
    query_count = 0

    @event.listens_for(engine, "before_cursor_execute")
    def count(*_):
        nonlocal query_count
        query_count += 1

    worker = dramatiq.Worker(collection_broker, queues={"default"}, worker_threads=1, worker_timeout=100)
    worker.start()
    cpu = time.process_time()
    try:
        if options.scheduled:
            start, end = scheduled(jobs, stats)
        else:
            start = datetime.now(UTC)
            for tier in jobs:
                manual(jobs[tier])
                collection_broker.join("default", timeout=300000)
            end = datetime.now(UTC)
        collection_broker.join("default", timeout=300000)
        with SessionLocal() as db:
            rows = receipts(db, jobs, names, start)
            actions = db.scalar(select(func.count()).select_from(ActionRun))
            pending = db.scalar(select(func.count()).select_from(CollectionRun).where(
                CollectionRun.status.in_(("queued", "running"))))
            packages = db.scalar(select(func.count()).select_from(SoftwareInventory))
            deliveries = db.scalar(select(func.count()).select_from(NotificationOutboxDelivery))
            catalog = review_matches(db, names, options.packages) if options.with_advisories else {}
            # First samples in a short smoke test cannot demonstrate continuity.
            evidence = review_coverage(db, names) if options.scheduled else {}
            growth = db.scalar(size_query) - start_size
        for row in rows:
            print(json.dumps(row, default=str), flush=True)
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        correct = (catalog.get("catalog_ok", True) and evidence.get("coverage_ok", True)
                   and all(r["complete"] and r["ssh_connections"] == options.hosts for r in rows)
                   and not deliveries and not pending and not actions and packages == options.hosts
                   and stats["connections"] == len(rows) * options.hosts
                   and stats["checks"] == sum(r["receipts"] for r in rows))
        result = (evaluate(rows, start, end, actions=actions, backlog=pending, web=options.web) if options.scheduled else
                  {"smoke": True, "passed": {r["tier"] for r in rows} == set(jobs) and len(rows) == len(jobs)})
        result.update(passed=bool(result["passed"] and correct), sql=query_count, width=options.width,
                      packages_per_host=options.packages, delay_ms=options.delay_ms, hosts=options.hosts,
                      peak_mib=round(peak / (1048576 if sys.platform == "darwin" else 1024), 1),
                      cpu_seconds=round(time.process_time() - cpu, 3), workers=1, **stats, **catalog,
                      database_growth_bytes=growth, **evidence)
        print(json.dumps(result, sort_keys=True), flush=True)
        if not result["passed"]:
            raise RuntimeError("inspection gate failed")
    finally:
        worker.stop()
        collection_broker.close()
        engine.dispose()


async def main(options, exercise_lab=exercise):
    import asyncssh
    from tests.collection_lab import local_database, local_redis

    stats = {"connections": 0, "checks": 0}
    fixed = replies(options.packages)

    class Fixture(asyncssh.SSHServer):
        def begin_auth(self, username):
            stats["connections"] += 1
            return False

    async def reply(process):
        stats["checks"] += 1
        await asyncio.sleep((options.delay_ms + stats["checks"] % 5) / 1000)
        # Do not run or echo the received text.
        label = (process.command or "").partition("\n")[0]
        answer = sample(label.removeprefix("# wardfinch "), fixed) if label.startswith("# wardfinch ") else None
        if answer is not None:
            process.stdout.write(answer)
        process.exit(int(answer is None))

    key = asyncssh.generate_private_key("ssh-ed25519")
    # Do not inherit a deployment's credentials, webhook URLs or update endpoints.
    keep = ("PATH", "PYTHONPATH", "VIRTUAL_ENV", "HOME", "LANG", "TMPDIR", "CHROME_BIN", "WARDFINCH_SCREENSHOTS")
    env = {name: os.environ[name] for name in keep if name in os.environ}
    with patch.dict(os.environ, env, clear=True), local_database() as root, local_redis(root):
        async with asyncssh.listen("127.0.0.1", 0, server_factory=Fixture, server_host_keys=[key],
                                   process_factory=reply) as server:
            port = server.get_port()
            pins = root / "known_hosts"
            pins.write_bytes(f"[127.0.0.1]:{port} ".encode() + key.export_public_key())
            os.environ["SMARTOPS_SSH_KNOWN_HOSTS"] = str(pins)
            await asyncio.to_thread(exercise_lab, options, root, port, stats)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hosts", type=int, default=100)
    parser.add_argument("--scheduled", action="store_true")
    parser.add_argument("--web", choices=WEB_SERVERS, nargs="+", default=[], help="Web tiers to enroll and measure")
    parser.add_argument("--with-advisories", action="store_true",
                        help="Install a synthetic signed catalog and verify grouped findings without sending messages")
    parser.add_argument("--width", type=int, choices=(1, 4, 8, 16), default=4)
    parser.add_argument("--packages", type=int, default=1200)
    parser.add_argument("--delay-ms", type=int, default=20)
    args = parser.parse_args()
    if len(set(args.web)) != len(args.web):
        parser.error("list each Web tier once")
    if not 1 <= args.hosts <= 500 or not 2 <= args.packages <= 5000 or not 0 <= args.delay_ms <= 500:
        parser.error("unsupported lab size")
    if args.with_advisories and args.packages < 3:
        parser.error("the synthetic catalog requires at least three packages")
    if args.scheduled and args.hosts != 100:
        parser.error("the field schedule requires 100 targets")
    asyncio.run(main(args))

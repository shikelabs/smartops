"""Rehearse serial collection locally. No network, remote commands or customer databases."""

from __future__ import annotations

from math import ceil
import os
from pathlib import Path
from statistics import median
import sys
from tempfile import TemporaryDirectory
from time import perf_counter, process_time, sleep

from sqlalchemy import func, select

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from center.backend.app.collector.runner import CommandOutput, FileRawLogStore
from center.backend.app.collector.templates import NGINX_BASIC_COLLECT
from center.backend.app.db.session import create_sqlite_memory_session_factory, initialize_database
from center.backend.app.models import ActionRun, Asset, CollectionJob, CollectionRun, LogEvent
from center.backend.app.services.collection_execution import execute_claimed_collection_run


def sample(hosts: int, delay_ms: int, root: Path) -> tuple[float, float, float]:
    engine, factory = create_sqlite_memory_session_factory(enforce_foreign_keys=True)
    initialize_database(engine)
    assets = [f"web-{i}" for i in range(1, hosts + 1)]
    responses = {
        "nginx_error_log": "\n".join(f"synthetic notice {i}" for i in range(100)),
        "nginx_access_5xx": "",
        "nginx_service_status": "active",
        "nginx_config_status": "ok",
    }
    sources = {item["command"]: item["source_type"] for item in NGINX_BASIC_COLLECT["commands"]}
    timestamps = []
    calls = 0

    def start_asset() -> bool:
        timestamps.append(perf_counter())
        return True

    def fixture(asset_id: str, command: str, timeout: int) -> CommandOutput:
        nonlocal calls
        calls += 1
        if delay_ms:
            sleep(delay_ms / 1000)
        return CommandOutput(responses[sources[command]], "", 0)

    try:
        with factory() as session:
            for i, name in enumerate(assets, start=1):
                session.add(Asset(asset_id=name, hostname=name, ip=f"192.0.2.{i}", asset_type="nginx"))
            session.add(CollectionJob(job_id="demo", name="local", asset_ids=assets, template_id="nginx_basic_collect"))
            run = CollectionRun(run_id="run", job_id="demo", status="running", total_assets=hosts)
            session.add(run)
            session.commit()
            begin, cpu = perf_counter(), process_time()
            results = execute_claimed_collection_run(
                session, run, FileRawLogStore(root), fixture, heartbeat=start_asset,
            )
            end = perf_counter()
            cpu = process_time() - cpu
            assert len(results) == len(timestamps) == hosts
            assert calls == 4 * hosts and all(r.status == "success" for r in results)
            assert session.scalar(select(func.count()).select_from(LogEvent)) == 103 * hosts
            assert not session.scalar(select(func.count()).select_from(ActionRun))
            timestamps.append(end)
            elapsed = sorted(b - a for a, b in zip(timestamps, timestamps[1:]))
            return end - begin, cpu, 1000 * elapsed[ceil(0.95 * hosts) - 1]
    finally:
        engine.dispose()


def main() -> None:
    os.environ["SMARTOPS_AGENT_RUNTIME_MODE"] = "off"
    os.environ["SMARTOPS_REMOTE_WRITES_ENABLED"] = "0"
    print("assets   mock_ms/check   total_s   cpu_s   p95_ms/asset (medians of 3 runs)", flush=True)
    for hosts in (10, 50, 200):
        for delay in (0, 20):
            trials = []
            for _ in range(3):
                with TemporaryDirectory(prefix="wf-collection-") as root:
                    trials.append(sample(hosts, delay, Path(root)))
            wall, cpu, p95 = map(median, zip(*trials))
            print(f"{hosts:6} {delay:15} {wall:9.3f} {cpu:7.3f} {p95:14.2f}", flush=True)


if __name__ == "__main__":
    main()

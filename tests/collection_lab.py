"""Disposable Center database and local Redis for capacity and recovery rehearsals."""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aiops_common.secret_envelope import generate_secret_key


@contextmanager
def local_database():
    # Private directory and socket only. Never read a customer connection string.
    with TemporaryDirectory(prefix="wf-lab-", dir="/tmp") as tmp:
        root = Path(tmp)
        data = root / "pg"
        env = {key: os.environ[key] for key in ("PATH", "LANG", "PYTHONPATH", "VIRTUAL_ENV") if key in os.environ}
        env.update(PGHOST=tmp, PGUSER="wf_lab", PGPORT="54782", HOME=tmp)
        url = f"postgresql+psycopg:///wf_lab?host={tmp}&port=54782&user=wf_lab"
        ctl = ["pg_ctl", "-w", "-D", data]

        def command(*args):
            subprocess.run(args, check=True, env=env, stdout=subprocess.DEVNULL)

        command("initdb", "-D", data, "-U", "wf_lab", "--no-locale", "--encoding=UTF8", "-A", "trust")
        command(*ctl, "-l", root / "pg.log", "-o", f"-k {tmp} -h '' -p 54782", "start")
        try:
            command("createdb", "wf_lab")
            subprocess.run(
                [sys.executable, "-m", "alembic", "upgrade", "head"],
                cwd=Path(__file__).resolve().parents[1] / "center/backend", check=True,
                env={**env, "DATABASE_URL": url}, stdout=subprocess.DEVNULL,
            )
            with patch.dict(os.environ, {
                "DATABASE_URL": url, "REDIS_URL": f"unix://{tmp}/redis.sock",
                "SMARTOPS_RAW_LOG_ROOT": f"{tmp}/raw", "SMARTOPS_AGENT_RUNTIME_MODE": "off",
                "SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE": "off", "SMARTOPS_REMOTE_WRITES_ENABLED": "0",
                "SMARTOPS_CENTER_ENCRYPTION_KEY": generate_secret_key(),
            }):
                yield root
        finally:
            command(*ctl, "-m", "fast", "stop")


@contextmanager
def local_redis(root: Path):
    from redis import Redis, RedisError

    server = subprocess.Popen([
        "redis-server", "--port", "0", "--dir", str(root), "--appendonly", "yes",
        "--unixsocket", str(root / "redis.sock"), "--unixsocketperm", "700",
    ], stdout=subprocess.DEVNULL)
    try:
        with Redis(unix_socket_path=str(root / "redis.sock")) as client:
            for _ in range(100):
                try:
                    if client.ping():
                        break
                except RedisError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("The isolated Redis service did not start")
        yield
    finally:
        server.terminate()
        server.wait(timeout=15)


if __name__ == "__main__":
    with local_database():
        # Run just the suites which opt into the transaction-isolated fixture.
        os.environ["SMARTOPS_TEST_POSTGRES_URL"] = os.environ.pop("DATABASE_URL")
        raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", *sys.argv[1:]]))

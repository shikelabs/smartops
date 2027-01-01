"""Run the shipped read templates against a disposable, offline, locally cached Linux image.

Use python -m tests.verify_inspection_linux [--image python:3.11-slim] [--with-web].
A minimal image lacks some system tools. Their absence must be explicit, never a green result.
"""
from __future__ import annotations

import argparse
import json
from pathlib import PurePosixPath
import re
import subprocess

from center.backend.app.inspection import engine, web


# No bind mounts. Only disposable, size-limited tmpfs directories receive data.
_FIXTURE = r"""
python3 -I -S - WF_SERVER WF_PATH <<'END_FIXTURE' || exit 1
from datetime import datetime, timezone
import json
import sys
import time

server, path = sys.argv[1:]
end = int(time.time()) // 300 * 300
with open(path, "x", encoding="utf-8") as stream:
    for offset, status in [(-340, 200), (-180, 200)] + [(-100, 502)] * 5:
        ts = end + offset
        uri = "/fixture?value=local-only"
        if server == "caddy":
            line = json.dumps({"ts": ts, "status": status, "request": {"uri": uri}})
        else:
            when = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
            line = f'192.0.2.4 - - [{when}] "GET {uri} HTTP/1.1" {status} 10 "-" "local-only"'
        print(line, file=stream)
END_FIXTURE
"""


def exercise(image="python:3.11-slim", *, with_web=False):
    if not re.fullmatch(r"[a-z0-9][a-zA-Z0-9./:@_-]{0,200}", image):
        raise ValueError("invalid image")
    checks = {item["id"]: item["command"] for spec in engine.templates() for item in spec["commands"]
              if not with_web or item["id"] in web.CHECKS}
    script = []
    mounts = []
    if with_web:
        # Official Python containers put Python in /usr/local/bin. Model a distro
        # interpreter on the fixed system PATH only for the three Web checks.
        mounts.extend(["--tmpfs", "/usr/sbin:rw,noexec,nosuid,nodev,size=1m"])
        script.append('ln -s "$(command -v python3)" /usr/sbin/python3 || exit 1')
    for key, command in checks.items():
        if with_web and key in web.CHECKS:
            server = key.removesuffix("_access")
            path = web.PATHS[server]
            mounts.extend(["--tmpfs", f"{PurePosixPath(path).parent}:rw,noexec,nosuid,nodev,size=1m"])
            script.append(_FIXTURE.replace("WF_SERVER", server).replace("WF_PATH", path))
        script.append(f"printf '\\nWF_SECTION {key}\\n'\n(\n{command.replace('WF_SINCE','')}\n)\n"
                      "printf '\\nWF_EXIT %d\\n' \"$?\"")
    result = subprocess.run(
        ["docker", "run", "--pull=never", "-i", "--rm", "--network=none", "--read-only",
         "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=256m",
         *mounts, "--entrypoint=/bin/sh", image, "-s"],
        input="\n".join(script), text=True, capture_output=True, timeout=90, check=True,
    )
    output = {}
    if "local-only" in result.stdout or "local-only" in result.stderr:
        raise RuntimeError("Web reader returned a raw log field")
    for block in result.stdout.split("\nWF_SECTION ")[1:]:
        key, _, block = block.partition("\n")
        raw, _, code = block.rpartition("\nWF_EXIT ")
        if key not in checks or key in output:
            raise RuntimeError("invalid task receipt")
        if int(code) != 0:
            output[key] = {43: "denied", 44: "unsupported", 127: "unsupported"}.get(int(code), "failed")
        else:
            try:
                data = engine.CHECKS[key][1](raw)
            except (ValueError, TypeError, IndexError, KeyError, OSError, OverflowError):
                output[key] = "invalid"
            else:
                output[key] = "incomplete" if data.get("gaps") else "ok"
                if with_web and key in web.CHECKS:
                    hits = [item.rule for item in web.detect(key, data)]
                    if data["requests"] != 6 or hits != ["web_server_errors"]:
                        raise RuntimeError("unexpected Web findings")
    print(json.dumps(output, sort_keys=True))
    required = web.CHECKS if with_web else ("resources", "accounts", "platform", "packages")
    if not (output.keys() == checks.keys() and all(output.get(k) == "ok" for k in required)
            and not {"failed", "invalid"} & set(output.values())):
        raise RuntimeError("invalid Linux inspection output")
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="python:3.11-slim")
    parser.add_argument("--with-web", action="store_true", help="Seed synthetic logs in private tmpfs mounts")
    args = parser.parse_args()
    exercise(args.image, with_web=args.with_web)

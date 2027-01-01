"""Opt-in, host-side HTTP summaries. Do not send request content over SSH."""
from __future__ import annotations

from datetime import datetime, timezone
from functools import partial
import re
import time

from center.backend.app.inspection.signals import Signal

PATHS = {"nginx": "/var/log/nginx/access.log", "apache": "/var/log/apache2/access.log",
         "caddy": "/var/log/caddy/access.log"}

# The only arguments are compiled constants. Isolated Python skips site packages
# and startup files. No scripts, checkpoints or raw logs are written on the host.
_READER = r"""
command -v python3 >/dev/null || exit 44
python3 -I -S - WF_SERVER WF_PATH <<'WARD_WEB'
from datetime import datetime
import json
import math
import os
import re
import stat
import sys
import time

server, path = sys.argv[1:]

def unique(pairs):
    item = dict(pairs)
    if len(item) != len(pairs):
        raise ValueError
    return item

end = int(time.time()) // 300 * 300
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            sys.exit(44)
        start = max(0, info.st_size - 655360)
        f.seek(start)
        raw = f.read(info.st_size - start)
        if len(raw) != info.st_size - start or not os.path.samestat(info, os.stat(path)):
            sys.exit(45)
except FileNotFoundError:
    sys.exit(44)
except OSError:
    sys.exit(43)

gap = not raw.endswith(b"\n")
lines = raw.split(b"\n")
if start:
    lines = lines[1:]
counts = [0, 0, 0, 0, 0]
denied = limited = missing = previous = 0
paths = set()
covered = False
combined = re.compile(r'^\S+ \S+ \S+ \[([^\]]+)\] "[^ "\s]+ ([^ "\s]+) [^"]+" ([1-5][0-9]{2}) ')
for line in lines[:-1][-5000:]:
    try:
        if len(line) > 16384:
            raise ValueError
        text = line.decode("utf8")
        if server == "caddy":
            obj = json.loads(text, object_pairs_hook=unique)
            ts, status, uri = obj["ts"], obj["status"], obj["request"]["uri"]
            if type(ts) not in (float, int) or not math.isfinite(ts) or type(status) is not int:
                raise ValueError
        else:
            match = combined.match(text)
            if not match:
                raise ValueError
            ts = datetime.strptime(match[1], "%d/%b/%Y:%H:%M:%S %z").timestamp()
            uri, status = match[2], int(match[3])
        if not isinstance(uri, str) or not uri or not 100 <= status < 600 or ts <= 0:
            raise ValueError
        if ts < previous or ts > time.time() + 5:
            gap = True
        previous = ts
        if ts < end - 300:
            covered = True
            continue
        if ts >= end:
            continue
        counts[status // 100 - 1] += 1
        if status in (401, 403):
            denied += 1
        if status == 429:
            limited += 1
        if status == 404:
            missing += 1
            paths.add(uri.partition("?")[0])
    except (ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError, OSError):
        gap = True
print("wf_web", end, *counts, denied, limited, missing, len(paths), int(gap or not covered or not any(counts)))
WARD_WEB
"""

_FIELDS = ("informational", "successes", "redirects", "client_errors", "server_errors",
           "denied", "limited", "missing", "missing_paths", "gaps")


def parse(raw: str, *, server: str) -> dict:
    parts = raw.strip().split(" ")
    if (len(parts) != 12 or parts[0] != "wf_web" or not re.fullmatch("[0-9]{10}", parts[1])
            or any(not re.fullmatch("[0-9]{1,4}", value) for value in parts[2:])):
        raise ValueError
    end = int(parts[1])
    data = dict(zip(_FIELDS, map(int, parts[2:]), strict=True))
    count = sum(data[k] for k in _FIELDS[:5])
    if (end % 300 or not -10 <= time.time() - end <= 330 or count > 5000
            or data["gaps"] > 1 or data["missing_paths"] > data["missing"]
            or data["limited"] + data["denied"] + data["missing"] > data["client_errors"]):
        raise ValueError
    # A quiet window cannot establish that the log is still being written.
    return {**data, "server": server, "requests": count, "gaps": bool(data["gaps"] or count == 0),
            "window_end": datetime.fromtimestamp(end, timezone.utc).isoformat().replace("+00:00", "Z")}


def matches(row):
    return {"web_denials": row["denied"] >= 10,
            "web_missing_paths": row["missing"] >= 20 and row["missing_paths"] >= 10,
            "web_rate_limited": row["limited"] >= 5,
            "web_server_errors": row["server_errors"] >= 5}


def detect(check, row):
    return [Signal(rule, check, "high" if rule == "web_server_errors" else "medium", row, row["server"])
            for rule, hit in matches(row).items() if hit]


CHECKS = {server + "_access": (_READER.replace("WF_SERVER", server).replace("WF_PATH", path),
                               partial(parse, server=server), 15) for server, path in PATHS.items()}

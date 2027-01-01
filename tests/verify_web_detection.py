"""Replay labeled, synthetic access windows locally through the compiled host checks.

Run with python -m tests.verify_web_detection. No live targets, access logs or network.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import time

from center.backend.app.inspection import web


def _line(server, when, status, n=0, *, fixed=False):
    uri = f"/item-{0 if fixed else n}?sample=local-only-{n}"
    if server == "caddy":
        return json.dumps({"ts": when, "status": status, "request": {"uri": uri}})
    dt = datetime.fromtimestamp(when, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'192.0.2.1 - - [{dt}] "GET {uri} HTTP/1.1" {status} 101 "-" "synthetic"'


def _windows(server, end):
    def batch(codes, **kwargs):
        return [_line(server, end - 240 + i, code, i, **kwargs) for i, code in enumerate(codes)]

    before = [_line(server, end - 301, 200)]
    no_alert = set()
    denied = [401, 403] * 5
    limited = [429] * 5
    missing = [404] * 20
    upstream = [503] * 5
    yield before + batch([200, 204, 302, 304]), no_alert
    yield before + batch([403] * 9 + [429] * 4 + [404] * 19 + [502] * 4), no_alert
    yield before + batch([404] * 48, fixed=True), no_alert
    yield [_line(server, end - 305, 501)] * 10 + batch([200]) + [_line(server, end, 501)] * 10, no_alert
    yield before + batch(denied), {"web_denials"}
    yield before + batch(missing), {"web_missing_paths"}
    yield before + batch(limited), {"web_rate_limited"}
    yield before + batch(upstream), {"web_server_errors"}
    yield before + batch(denied + limited + missing + upstream), {
        "web_denials", "web_missing_paths", "web_rate_limited", "web_server_errors",
    }
    # Idle/stale logs, rotation past the start, invalid data and clock reversals are unknown.
    yield before, None
    yield batch([200]), None
    yield before + ["incomplete"] + batch([200]), None
    yield before + batch([200, 204])[::-1], None


def _read(server, lines, path):
    check = server + "_access"
    command, parse, seconds = web.CHECKS[check]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    # Use only a temporary file. Never fall back to the production log if the template changes.
    original = web.PATHS[server]
    if command.count(original) != 1:
        raise RuntimeError("unexpected reader")
    result = subprocess.run(
        ["/bin/sh", "-c", command.replace(original, '"$1"'), "replay", str(path)],
        capture_output=True, text=True, timeout=seconds,
    )
    if result.returncode or result.stderr or "local-only" in result.stdout:
        raise RuntimeError("reader did not return a private aggregate")
    row = parse(result.stdout)
    return None if row["gaps"] else {item.rule for item in web.detect(check, row)}


def evaluate():
    windows = gaps = gap_errors = tp = fp = fn = positives = 0
    with TemporaryDirectory() as root:
        path = Path(root) / "temporary log"
        for server in ("nginx", "apache", "caddy"):
            # Retry this format if the wall clock crosses a five-minute boundary.
            for _ in range(2):
                end = int(time.time()) // 300 * 300
                pairs = [(_read(server, lines, path), label) for lines, label in _windows(server, end)]
                if int(time.time()) // 300 * 300 == end:
                    break
            else:
                raise RuntimeError("unstable clock")
            for actual, label in pairs:
                windows += 1
                gaps += label is None
                gap_errors += (actual is None) != (label is None)
                if label is None:
                    continue
                positives += len(label)
                tp += len((actual or set()) & label)
                fp += len((actual or set()) - label)
                fn += len(label - (actual or set()))
    return {
        "formats": 3, "windows": windows, "gaps": gaps, "gap_errors": gap_errors, "positives": positives,
        "true_positives": tp, "false_positives": fp, "false_negatives": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / positives if positives else None,
    }


if __name__ == "__main__":
    report = evaluate()
    print(json.dumps(report, indent=2))
    raise SystemExit(int(any(report[key] for key in ("gap_errors", "false_positives", "false_negatives"))))

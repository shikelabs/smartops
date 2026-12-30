"""Bounded overlap reads. Only classifications, timestamps and continuity fingerprints survive."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import re

from center.backend.app.collector.runner import parse_source_time
from center.backend.app.inspection.health import integer
from center.backend.app.inspection.signals import Signal
from center.backend.app.models import LogSourceCheckpoint

# Journal output has an explicit offset. Traditional syslog dates without a year or
# offset can still indicate trouble but cannot support a timed correlation.
_READ = r"""
read_file() {
    test -f "$1" && test -r "$1" || return 1
    meta=$(stat -Lc '%i %s' -- "$1") || exit 1
    printf '%s\t%s\t%s\n' "$2" "${meta% *}" "${meta#* }"
    tail -c 655360 -- "$1" | tail -n 301 || exit 1
    test "$(stat -Lc '%i' -- "$1")" = "${meta% *}" || exit 1
    printf '\nWF_END\n'
    exit 0
}
if command -v journalctl >/dev/null && test -d /run/systemd/system &&
    { test "$(id -u)" = 0 || id -Gn | grep -Eq '(^| )(systemd-journal|adm|wheel)( |$)'; }; then
    boot=$(awk '/^btime / {print $2}' /proc/stat) || exit 1
    logs=$(journalctl --system --no-pager -q -n 301 --output=short-iso-precise WF_SINCE WF_FILTER) || exit 43
    printf 'journal\t%s\t0\n' "$boot"
    printf '%s\n' "$logs" | tail -c 655360
    printf '\nWF_END\n'
    exit 0
fi
WF_FILES
exit 43
"""
SYSTEM = _READ.replace("WF_FILTER", "").replace("WF_FILES", """
read_file /var/log/syslog syslog
read_file /var/log/messages messages""")
AUTH = _READ.replace("WF_FILTER", "_COMM=sshd + _COMM=sshd-session + _COMM=sudo + _COMM=su").replace("WF_FILES", """
read_file /var/log/auth.log auth
read_file /var/log/secure secure""")
PATTERNS = [
    ("log_oom", r"\bout of memory\b|\boom[-_ ]kill(?:er)?\b|memory cgroup out of memory"),
    ("log_io", r"\bi/o error\b|buffer i/o error|blk_update_request:|nvme.*\btimeout\b"),
    ("log_readonly", r"read-only file system|remounting filesystem read-only|remount.*read.only"),
    ("log_kernel", r"\bkernel (?:panic|bug|oops)\b|\boops:|soft lockup|hard lockup|watchdog: bug:"),
    ("log_crash", r"\bsegfault\b|\bsegmentation fault\b|dumped core|core dumped"),
    ("log_service", r"failed with result|failed to start |scheduled restart job|start request repeated too quickly"),
    ("log_clock", r"time has been changed|clock (?:jump|change|step)|time (?:jump|went backwards)|no suitable source"),
    ("log_restart", r"\bsystem reboot\b|\blinux version \d|\breboot: restarting system\b|systemd-shutdown\["),
]
AUTH_PATTERNS = [
    ("auth_failure", r"\bfailed (?:password|publickey|keyboard-interactive)\b|authentication failure|invalid user "),
    ("auth_root", r"\baccepted \S+ for root\b"),
    ("auth_success", r"\baccepted (?:publickey|password|keyboard-interactive)\b"),
    ("auth_privilege", r"sudo:.*(?:not in sudoers|incorrect password|command not allowed)|su:.*failed"),
]
EXPRESSIONS = {k: [(rule, re.compile(pattern, re.I)) for rule, pattern in patterns]
               for k, patterns in (("system_events", PATTERNS), ("authentication", AUTH_PATTERNS))}


def command(db, target, job_id, check, template):
    row = db.get(LogSourceCheckpoint, (target, job_id, check))
    since = ""
    if row and row.state.get("source") == "journal":
        value = row.state.get("epoch")
        # Only a constrained integer from a parsed timestamp may enter a command.
        if type(value) is int and 60 < value <= datetime.utcnow().replace(tzinfo=timezone.utc).timestamp():
            since = f"--since=@{value - 60}"
    return template.replace("WF_SINCE", since)


def parse(raw: str, check: str):
    lines = raw.rstrip("\n").split("\n")
    if lines.pop() != "WF_END":
        raise ValueError
    source, inode, size = lines.pop(0).split("\t")
    allowed = {"auth", "secure"} if check == "authentication" else {"syslog", "messages"}
    if source not in allowed | {"journal"} or len(lines) > 302:
        raise ValueError
    rows = []
    for line in lines:
        if not line:
            continue
        if len(line) > 16384:
            raise ValueError
        when, _ = parse_source_time(line)
        category = next((rule for rule, regex in EXPRESSIONS[check] if regex.search(line)), None)
        rows.append((sha256(line.encode()).hexdigest(), when, category))
    return dict(source=source, inode=integer(inode), size=integer(size), rows=rows,
                capped=len(rows) >= 301 or len(raw.encode()) >= 655360)


def _fingerprint(hashes):
    return sha256("".join(hashes).encode("ascii")).hexdigest()


def _burst(previous, failures, now):
    """Count new failures plus up to four preceding timestamps across a continuous read."""
    current = int(now.replace(tzinfo=timezone.utc).timestamp())
    window = 30 * 60
    recent = sorted(t for t in previous if type(t) is int and current - 2 * window <= t <= current)
    hit = None
    for epoch in sorted(failures):
        if not current - window <= epoch <= current:
            continue
        recent = [t for t in recent if epoch - window <= t <= epoch]
        recent.append(epoch)
        if len(recent) >= 5 and (hit is None or len(recent) >= hit["count"]):
            hit = {"count": len(recent), "window_minutes": 30,
                   "first": datetime.utcfromtimestamp(recent[0]).isoformat() + "Z",
                   "last": datetime.utcfromtimestamp(epoch).isoformat() + "Z"}
    return hit, recent[-4:]


def advance(db, assignment, run_id, now, check, data):
    raw = data[check]
    key = (assignment.target_id, assignment.job_id, check)
    checkpoint = db.get(LogSourceCheckpoint, key)
    previous = checkpoint.state if checkpoint else {}
    rows = raw.pop("rows")
    fingerprints = [r[0] for r in rows]
    anchor = previous.get("tail", [])
    start = 0
    continuity = "initial"
    if checkpoint:
        if previous["source"] != raw["source"] or raw["inode"] != previous["inode"]:
            continuity = "rotated"
        elif raw["size"] < previous["size"]:
            continuity = "truncated"
        elif not anchor and not raw["capped"]:
            continuity = "continuous"
        elif (raw["source"] != "journal" and not (raw["capped"] or previous.get("capped"))
              and 0 < previous.get("lines", 0) <= len(fingerprints)
              and previous.get("sequence") == _fingerprint(fingerprints[:previous["lines"]])):
            # An uncapped file starts at byte zero. Its exact old prefix takes
            # precedence over a suffix repeated by multiple identical lines.
            continuity, start = "continuous", previous["lines"]
        else:
            continuity = "gap"
            # A bounded tail may contain the same journal entry more than once.
            # Count only the suffix after the last possible boundary. Multiple
            # candidates cannot prove continuity or support a cross-read burst.
            for end in range(len(fingerprints), 0, -1):
                n = min(len(anchor), end)
                if n and fingerprints[end - n:end] == anchor[-n:]:
                    if start:
                        continuity = "ambiguous"
                        break
                    continuity, start = "continuous", end
        if continuity == "continuous" and (
            checkpoint.run_id != assignment.last_run_id or
            now - checkpoint.observed_at > timedelta(minutes=60 if check == "authentication" else 10)
        ):
            continuity = "interrupted"
    if not checkpoint:
        checkpoint = LogSourceCheckpoint(target_id=key[0], job_id=key[1], source=check)
        db.add(checkpoint)
    categories = {}
    failures = []
    undated_failures = 0
    out_of_order = False
    unknown = 0
    newest = None
    last = previous.get("epoch")
    for _, when, category in rows[start:]:
        if when is None or when.replace(tzinfo=None) > now + timedelta(minutes=5):
            unknown += 1
            timestamp = None
        else:
            epoch = int(when.timestamp())
            if last is not None and epoch < last:
                out_of_order = True
            last = max(last or 0, epoch)
            timestamp = when.isoformat(timespec="microseconds").replace("+00:00", "Z")
            newest = max(newest or timestamp, timestamp)
        if category == "auth_failure":
            if timestamp:
                failures.append(epoch)
            else:
                undated_failures += 1
        if category:
            item = categories.setdefault(category, {"count": 0, "first": None, "last": None})
            item["count"] += 1
            if timestamp:
                item["first"] = min(item["first"] or timestamp, timestamp)
                item["last"] = max(item["last"] or timestamp, timestamp)
    state = {**raw, "tail": fingerprints[-8:], "epoch": last,
             "sequence": _fingerprint(fingerprints), "lines": len(fingerprints)}
    burst = None
    if check == "authentication":
        recent = previous.get("recent_failures", []) if continuity == "continuous" and not out_of_order else []
        burst, state["recent_failures"] = _burst(recent, failures, now)
    checkpoint.state = state
    checkpoint.run_id, checkpoint.observed_at = run_id, now
    data[check] = dict(continuity=continuity, count=len(rows) - start, source=raw["source"], capped=raw["capped"],
                       categories=categories, out_of_order=out_of_order, unknown_time=unknown, newest=newest)
    signals = []
    for rule, facts in categories.items():
        if rule == "auth_success":
            continue
        if rule == "auth_failure":
            if burst:
                signals.append(Signal(rule, check, "high", {**burst, "continuity": continuity}))
            elif undated_failures >= 5:
                signals.append(Signal(rule, check, "medium", {
                    "count": undated_failures, "unknown_time": undated_failures, "continuity": continuity,
                }))
            continue
        severity = "medium" if rule in {"log_clock", "log_restart", "log_service", "auth_privilege"} else "high"
        signals.append(Signal(rule, check, severity, {**facts, "continuity": continuity}))
    return signals


CHECKS = {
    "system_events": (SYSTEM, lambda text: parse(text, "system_events"), 15),
    "authentication": (AUTH, lambda text: parse(text, "authentication"), 15),
}

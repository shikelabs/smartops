"""Read-only Linux health observations. No process arguments, units from input or mount paths."""
from __future__ import annotations

from datetime import datetime, timedelta
import math

from sqlalchemy import func, select

from center.backend.app.inspection.signals import Signal
from center.backend.app.models import HostMetricSample, InspectionCheckResult

RESOURCES = r"""
test -r /proc/stat && test -r /proc/meminfo || exit 44
awk '/^cpu / {for(i=2;i<=9;i++) sum+=$i; idle=$5; wait=$6}
     /^btime / {boot=$2}
     END {printf "cpu\t%.0f\t%.0f\t%.0f\t%s\n",sum,idle,wait,boot}' /proc/stat || exit 1
awk '/^MemTotal:/ {total=$2} /^MemAvailable:/ {avail=$2}
     /^SwapTotal:/ {swap=$2} /^SwapFree:/ {free=$2}
     END {print "mem\t"total"\t"avail"\t"swap"\t"free}' /proc/meminfo || exit 1
awk '{print "load\t"$1"\t"$2"\t"$3}' /proc/loadavg || exit 1
maxuse() {
    df -lP "$@" -x tmpfs -x devtmpfs -x squashfs |
        awk 'NR>1 && $5 ~ /^[0-9]+%$/ {n++; if($5+0>m) m=$5+0} END {if (!n) exit 1; print m+0}'
}
disk=$(maxuse) && inode=$(maxuse -i) || exit 1
printf 'fs\t%s\t%s\n' "$disk" "$inode"
"""
UNITS = ("sshd", "ssh", "nginx", "caddy", "apache2", "httpd", "mysql", "mysqld", "mariadb",
         "postgresql", "redis", "redis-server", "docker", "containerd", "cron", "crond", "rsyslog",
         "chronyd", "systemd-timesyncd", "firewalld")
SERVICES = r"""
command -v systemctl >/dev/null && test -d /run/systemd/system || exit 44
systemctl --no-pager show -p LoadState -p ActiveState -p NRestarts -p Id -- """ + " ".join(
    name + ".service" for name in UNITS) + r""" |
awk -F= 'BEGIN {RS=""; FS="\n"}
    { id=""; load=""; active=""; restarts="-"
      for (i=1;i<=NF;i++) {
        split($i,kv,"=")
        if (kv[1]=="Id") id=kv[2]
        if (kv[1]=="LoadState") load=kv[2]
        if (kv[1]=="ActiveState") active=kv[2]
        if (kv[1]=="NRestarts") restarts=kv[2]
      }
      sub(/[.]service$/,"",id)
      if (id != "" && !seen[id]++) print id"\t"load"\t"active"\t"restarts
    }'
"""
PROGRAMS = set(UNITS) | {"php-fpm", "node", "python", "python3", "java", "dockerd", "postgres", "other", "unknown"}
PROCESSES = r"""
command -v ps >/dev/null || exit 44
ps -eo pcpu=,pmem=,comm= | awk 'NF>=3 {
    name=$3
    if (name !~ /^(""" + "|".join(sorted(PROGRAMS)) + r""")$/ || NF>3) name="other"
    print name"\t"$1"\t"$2
}' | head -n 20001
"""


def number(text: str, *, maximum=10**6) -> float:
    value = float(text)
    if not math.isfinite(value) or not 0 <= value <= maximum:
        raise ValueError
    return value


def integer(text: str, maximum=2**63 - 1) -> int:
    if not text.isascii() or not text.isdigit() or int(text) > maximum:
        raise ValueError
    return int(text)


def percent(n, total):
    return round(n * 100 / total, 2) if total else None


def resources(raw: str) -> dict:
    cpu, mem, load, fs = [row.split("\t") for row in raw.splitlines()]
    if [cpu[0], mem[0], load[0], fs[0]] != ["cpu", "mem", "load", "fs"] or len(load) != 4:
        raise ValueError
    total, idle, wait, boot = map(integer, cpu[1:])
    memory, available, swap, free = map(integer, mem[1:])
    disk, inode = (integer(x, 100) for x in fs[1:])
    if not total or idle + wait > total or not boot or not memory or available > memory or free > swap:
        raise ValueError
    return dict(counters=[total, idle, wait], boot_epoch=boot, cpu=None, iowait=None, disk=disk,
                inode=inode, memory=percent(memory - available, memory), swap=percent(swap - free, swap),
                load=[number(x) for x in load[1:]])


def services(raw: str) -> dict:
    items = {}
    for row in raw.splitlines():
        name, load, state, n = row.split("\t")
        if (name not in UNITS or name in items
                or load not in {"loaded", "not-found", "masked", "error", "bad-setting", "stub", "merged"}
                or state not in {"active", "inactive", "failed", "reloading", "activating", "deactivating",
                                 "maintenance", "refreshing"}):
            raise ValueError
        items[name] = {"load": load, "state": state, "restarts": integer(n) if n != "-" else None}
    return {"items": items}


def processes(raw: str) -> dict:
    items = {}
    lines = raw.splitlines()
    if len(lines) > 20_000:
        raise ValueError
    for line in lines:
        name, pcpu, pmem = line.split("\t")
        if name not in PROGRAMS:
            raise ValueError
        group = items.setdefault(name, {"count": 0, "cpu_max": 0, "memory_max": 0})
        group["count"] += 1
        group["cpu_max"] = max(group["cpu_max"], number(pcpu))
        group["memory_max"] = max(group["memory_max"], number(pmem, maximum=100))
    return {"items": items, "count": len(lines)}


CHECKS = {"resources": (RESOURCES, resources, 10), "services": (SERVICES, services, 12),
          "processes": (PROCESSES, processes, 10)}


def previous_checks(db, assignment, name, limit=1):
    return list(db.scalars(select(InspectionCheckResult).where(
        InspectionCheckResult.target_id == assignment.target_id,
        InspectionCheckResult.job_id == assignment.job_id,
        InspectionCheckResult.check_id == name,
    ).order_by(InspectionCheckResult.observed_at.desc()).limit(limit)))


def metric_signals(db, assignment, run_id, now, sample, config):
    signals = []
    previous = previous_checks(db, assignment, "resources", limit=2)
    samples = [sample]
    latest = now
    for row in previous:
        if row.status != "ok" or not timedelta() <= latest - row.observed_at <= timedelta(minutes=10):
            break
        if row.details["boot_epoch"] != sample["boot_epoch"]:
            if len(samples) == 1:
                signals.append(Signal("host_restart", "resources", "medium",
                                      {"before": row.details["boot_epoch"], "after": sample["boot_epoch"]}))
            break
        latest = row.observed_at
        samples.append(row.details)
    if len(samples) > 1:
        total, idle, wait = [a - b for a, b in zip(sample["counters"], samples[1]["counters"])]
        if total > 0 and idle >= 0 and wait >= 0 and idle + wait <= total:
            sample.update(cpu=percent(total - idle - wait, total), iowait=percent(wait, total))
    if sample["cpu"] is None:
        sample["counter_status"] = "insufficient"
    for metric in ("cpu", "memory", "swap", "iowait", "disk", "inode"):
        required = 1 if metric in {"disk", "inode"} else 3
        threshold = config.get(metric + "_percent", 90)
        values = [item[metric] for item in samples[:required]]
        if len(values) == required and all(x is not None and x >= threshold for x in values):
            signals.append(Signal(metric + "_high", "resources", "high" if required == 1 else "medium",
                                  {"threshold": threshold, "samples": values}))
    db.add(HostMetricSample(target_id=assignment.target_id, job_id=assignment.job_id, run_id=run_id,
                            observed_at=now, values_json={k: v for k, v in sample.items() if k != "counters"}))
    return signals


def evaluate(db, assignment, run_id: str, now: datetime, data: dict, config: dict):
    signals = []
    if "resources" in data:
        signals.extend(metric_signals(db, assignment, run_id, now, data["resources"], config))
    if "services" in data:
        previous = previous_checks(db, assignment, "services")
        last = previous[0].details.get("items", {}) if previous else {}
        for name, state in data["services"]["items"].items():
            old = last.get(name, {})
            if (state["state"] == "failed" or (old.get("state") == "active" and state["state"] == "inactive")):
                signals.append(Signal("service_down", "services", "high",
                                      {**state, "previous": old.get("state")}, name))
            if state["restarts"] is not None and old.get("restarts") is not None:
                delta = state["restarts"] - old["restarts"]
                if delta > 0:
                    signals.append(Signal("service_restarts", "services", "high" if delta >= 3 else "medium",
                                          {"increase": delta}, name))
    for name, group in data.get("processes", {}).get("items", {}).items():
        if group["cpu_max"] >= config["cpu_percent"] or group["memory_max"] >= config["memory_percent"]:
            signals.append(Signal("process_high", "processes", "medium", group, name))
    return signals


def history(db, target, job_id, limit, offset):
    empty = {"total": 0, "items": [], "status": "pending" if job_id else "unassigned"}
    if not job_id:
        return empty
    filters = [HostMetricSample.target_id == target, HostMetricSample.job_id == job_id]
    latest = db.scalar(select(InspectionCheckResult).where(
        InspectionCheckResult.target_id == target, InspectionCheckResult.job_id == job_id,
        InspectionCheckResult.check_id == "resources",
    ).order_by(InspectionCheckResult.observed_at.desc()).limit(1))
    if not latest:
        return empty
    total = db.scalar(select(func.count()).select_from(HostMetricSample).where(*filters))
    status = "current" if latest.status == "ok" else "incomplete"
    newest = db.scalar(select(func.max(HostMetricSample.observed_at)).where(*filters))
    if status == "current" and (not newest or datetime.utcnow() - newest > timedelta(minutes=10)):
        status = "stale"
    samples = db.scalars(select(HostMetricSample).where(*filters)
                         .order_by(HostMetricSample.observed_at.desc()).offset(offset).limit(limit))
    return {"total": total, "status": status, "items": [
        {**row.values_json, "run_id": row.run_id, "observed_at": row.observed_at.isoformat() + "Z"} for row in samples
    ]}

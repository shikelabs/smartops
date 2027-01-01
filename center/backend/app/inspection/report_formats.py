"""Reduce untrusted local reports to bounded counts and optional public identifiers.

These adapters are intentionally narrower than the source schemas. They do not
interpret external references, names, locations, descriptions or remediation text.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import re

from aiops_common.strict_json import object_from_bytes

MAX_BYTES = 4 * 1024 * 1024
MAX_ITEMS = 5000
_ECOSYSTEMS = {"maven", "npm", "pypi", "golang", "composer", "nuget", "gem", "cargo", "deb", "rpm"}
_CATEGORIES = {
    "authentication", "configuration", "database", "driver", "email", "file", "host", "iam",
    "intrusion_detection", "malware", "network", "package", "process", "registry", "session",
    "threat", "vulnerability", "web",
}
_AUDIT_RULES = {"WF-MCP-001": "cleartext", "WF-MCP-002": "literal_secret", "WF-MCP-003": "local_command",
                "WF-MCP-004": "unrestricted", "WF-MCP-005": "unclassified"}


def _items(value, maximum=MAX_ITEMS):
    if not isinstance(value, list) or len(value) > maximum or any(not isinstance(v, dict) for v in value):
        raise ValueError
    return value


def _stamp(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})", value, re.ASCII,
    ):
        raise ValueError
    parsed = datetime.fromisoformat(value).astimezone(timezone.utc).replace(tzinfo=None)
    if parsed > datetime.utcnow() + timedelta(minutes=5):
        raise ValueError
    return parsed


def _vex_status(target, references):
    """Honor only exact declared versions. Do not interpret ecosystem-specific ranges."""
    ref = target["ref"]
    if not isinstance(ref, str) or not ref:
        raise ValueError
    if "versions" not in target:
        return "affected" if ref in references else "unknown"
    decisions = set()
    for item in _items(target["versions"]):
        status = item.get("status", "affected")
        if status not in {"affected", "unaffected", "unknown"} or ("version" in item) == ("range" in item):
            raise ValueError
        version = item.get("version", item.get("range"))
        if not isinstance(version, str) or not version:
            raise ValueError
        if "range" in item:
            decisions.add("unknown")
        elif version == references.get(ref):
            decisions.add(status)
    return decisions.pop() if len(decisions) == 1 else "unknown"


def _cyclonedx(raw):
    data = object_from_bytes(raw)
    if data["bomFormat"] != "CycloneDX" or data["specVersion"] not in {"1.4", "1.5", "1.6", "1.7"}:
        raise ValueError
    meta = data.get("metadata", {})
    if not isinstance(meta, dict):
        raise ValueError
    observed = _stamp(meta["timestamp"]) if "timestamp" in meta else None
    components = list(_items(data["components"]))
    if not components:
        raise ValueError
    references = {}
    groups = Counter()
    versioned = 0
    # Include nested components once without retaining any original package string.
    for item in components:
        children = _items(item.get("components", []))
        if (len(components) + len(children) > MAX_ITEMS or not isinstance(item["name"], str)
                or not item["name"].strip() or not isinstance(item["type"], str)):
            raise ValueError
        components.extend(children)
        version = item.get("version", "")
        if not isinstance(version, str):
            raise ValueError
        declared = version.strip().lower() not in {"", "unknown", "n/a", "unspecified", "none"}
        versioned += declared
        if "bom-ref" in item:
            ref = item["bom-ref"]
            if not isinstance(ref, str) or not ref or ref in references or len(ref) > 2048:
                raise ValueError
            references[ref] = version if declared else None
        # Classify a declared ecosystem only. No dependency or version matching by name.
        purl = item.get("purl", "")
        if isinstance(purl, str) and (m := re.match(r"^pkg:([a-z0-9]+)/[^?#\s]+", purl)):
            if m[1] in _ECOSYSTEMS:
                groups[m[1]] += 1
    linked = set()
    unlinked = excluded = 0
    for finding in _items(data.get("vulnerabilities", [])):
        analysis = finding.get("analysis", {})
        if not isinstance(analysis, dict):
            raise ValueError
        if analysis.get("state") in {"not_affected", "false_positive", "resolved", "resolved_with_pedigree"}:
            excluded += 1
            continue
        cve = finding.get("id", "")
        states = {_vex_status(a, references) for a in _items(finding.get("affects", []))}
        if states == {"unaffected"}:
            excluded += 1
        elif (isinstance(cve, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,16}", cve)
              and "affected" in states):
            linked.add(cve)
        else:
            unlinked += 1
    return observed, {
        "components": len(components), "versioned": versioned, "unknown_version": len(components) - versioned,
        "ecosystems": dict(groups), "unclassified": len(components) - groups.total(),
        "unlinked": unlinked, "excluded": excluded, "cves": sorted(linked)[:50], "cve_count": len(linked),
    }


def _ecs(raw):
    categories = Counter()
    alerts = unclassified = 0
    peak = None
    times = []
    if raw.count(b"\n") > MAX_ITEMS:
        raise ValueError
    for line in raw.splitlines():
        if len(line) > 65536 or len(times) >= MAX_ITEMS:
            raise ValueError
        entry = object_from_bytes(line)
        times.append(_stamp(entry["@timestamp"]))
        fields = {k[6:]: v for k, v in entry.items() if k.startswith("event.")}
        if fields and "event" in entry:
            raise ValueError
        event = entry.get("event", fields)
        if not isinstance(event, dict) or event["kind"] not in {"event", "alert"}:
            raise ValueError
        alerts += event["kind"] == "alert"
        tags = event.get("category", [])
        if not isinstance(tags, list) or len(tags) > 32 or not all(isinstance(k, str) for k in tags):
            raise ValueError
        known = set(tags) & _CATEGORIES
        unclassified += not known
        categories.update(known)
        # Vendor severity scales are not interchangeable.
        if "risk_score_norm" in event:
            value = event["risk_score_norm"]
            if type(value) not in (int, float) or not 0 <= value <= 100:
                raise ValueError
            peak = max(peak or 0, value)
    if not times or max(times) - min(times) > timedelta(days=7):
        raise ValueError
    return max(times), {"events": len(times), "alerts": alerts, "unclassified": unclassified,
                        "categories": dict(categories), "max_risk": peak}


def _sarif(raw):
    data = object_from_bytes(raw)
    runs = _items(data["runs"], 100)
    if data["version"] != "2.1.0" or not runs:
        raise ValueError
    checks, levels = Counter(), Counter()
    total = suppressed = 0
    end_times = []
    dated = True
    for run in runs:
        driver = run["tool"]["driver"]["name"]
        if not isinstance(driver, str) or not driver:
            raise ValueError
        invocations = _items(run.get("invocations", []), 100)
        if not invocations:
            dated = False
        for call in invocations:
            if call.get("executionSuccessful") is not True:
                raise ValueError
            if "endTimeUtc" in call:
                end_times.append(_stamp(call["endTimeUtc"]))
            else:
                dated = False
        results = _items(run["results"])
        total += len(results)
        if total > MAX_ITEMS:
            raise ValueError
        for item in results:
            if not isinstance(item["message"], dict):
                raise ValueError
            suppressions = _items(item.get("suppressions", []), 32)
            for entry in suppressions:
                if (entry["kind"] not in {"inSource", "external"}
                        or entry.get("status", "accepted") not in {"accepted", "rejected", "underReview"}):
                    raise ValueError
            if any(s.get("status", "accepted") == "accepted" for s in suppressions):
                suppressed += 1
                continue
            level = item.get("level", "unknown")
            if level not in {"error", "warning", "note", "none", "unknown"}:
                raise ValueError
            levels[level] += 1
            if driver == "WardFinch" and (rule := _AUDIT_RULES.get(item.get("ruleId"))):
                checks[rule] += 1
    return min(end_times) if dated else None, {
        "results": total, "suppressed": suppressed, "levels": dict(levels), "checks": dict(checks),
    }


READERS = {"cyclonedx": _cyclonedx, "ecs": _ecs, "sarif": _sarif}

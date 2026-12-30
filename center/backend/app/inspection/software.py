"""Normalize read-only Linux package manifests and selected version metadata."""
from __future__ import annotations

import re
from datetime import datetime

from aiops_common.crypto import canonical_json, sha256_hex
from aiops_common.safe_text import redact_secret_material
from center.backend.app.models import SoftwareInventory, SoftwareInventoryChange

# No sourcing of a remote file, PATH search for application code or execution
# of a discovered executable. Only fixed metadata and package indexes are read.
PLATFORM = r"""
test -r /etc/os-release || exit 44
awk -F= '$1 == "ID" {id=$2} $1 == "VERSION_ID" {v=$2}
END {gsub(/"/,"",id); gsub(/"/,"",v); printf "os\t%s\t%s\t",id,v}' /etc/os-release
printf '%s\t%s\t' "$(uname -r)" "$(uname -m)"
awk '$1 == "btime" {print $2}' /proc/stat
"""

PACKAGES = r"""
if command -v dpkg-query >/dev/null && test -r /var/lib/dpkg/status; then
    rows=$(dpkg-query -W -f='${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n') || exit 43
    printf '%s\n' "$rows" | awk -F '\t' '$1=="installed" {print "deb\t"$2"\t"$3"\t"$4"\t"$5"\t"$6}' | head -n 50001
elif command -v rpm >/dev/null; then
    rows=$(rpm -qa --queryformat 'rpm\t%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n') || exit 43
    printf '%s\n' "$rows" | head -n 50001
else
    exit 44
fi
"""

# A live process name alone is not evidence of its active version. Static
# metadata below describes an installation, not necessarily the process.
COMPONENTS = r"""
command -v ps >/dev/null || exit 44
rows=$(ps -e -o comm=) || exit 43
printf '%s\n' "$rows" | awk '
BEGIN {
 split("sshd nginx caddy apache2 httpd mysqld mariadbd postgres redis-server dockerd java python python3 node php php-fpm",p)
 split("openssh nginx caddy apache apache mysql mariadb postgresql redis docker java python python nodejs php php",v)
 for(i in p) m[p[i]]=v[i]
}
{ k=$1; sub(/^python3[.][0-9]+$/,"python3",k); sub(/^php-fpm[0-9.]+$/,"php-fpm",k);
  if (m[k] && !seen[m[k]]++) print "active\t"m[k]"\t-\t-" }
END { print "complete" }'
for f in /opt/java/release /usr/local/java/release /usr/local/jdk/release; do
    if test -r "$f" && test -f "$f"; then
        awk -F'"' '/^JAVA_VERSION="/ {print "present\tjava\t-\t"$2;exit}' "$f"
    fi
done
for f in /usr/local/include/node/node_version.h /opt/node/include/node/node_version.h; do
    if test -r "$f" && test -f "$f"; then
        awk '/^#define NODE_MAJOR_VERSION / {a=$3} /^#define NODE_MINOR_VERSION / {b=$3}
             /^#define NODE_PATCH_VERSION / {c=$3}
             END {if(a!="" && b!="" && c!="") print "present\tnodejs\t-\t"a"."b"."c}' "$f"
    fi
done
for f in /usr/local/include/python*/patchlevel.h; do
    if test -r "$f" && test -f "$f"; then
        awk -F'"' '/^#define[ \t]+PY_VERSION[ \t]+"/ {print "present\tpython\t-\t"$2;exit}' "$f"
    fi
done
# An administrator may provide a restricted manifest for unmanaged services.
if test -f /etc/wardfinch/software.tsv && test -r /etc/wardfinch/software.tsv; then
    head -n 129 /etc/wardfinch/software.tsv
fi
"""
REBOOT = r"""
if test -f /run/reboot-required; then echo required
elif test -d /run && test -x /run; then echo marker_absent
else exit 44; fi
"""

NAMES = {
    "kernel": r"linux-image-\d.*|kernel(?:-core)?",
    "openssh": r"openssh-server|openssh",
    "openssl": r"openssl|openssl-libs|libssl\d.*",
    "nginx": r"nginx(?:-core|-full|-light|-extras)?",
    "caddy": r"caddy",
    "apache": r"apache2|httpd",
    "mysql": r"(?:mysql|mysql-community)-server(?:-\d.*)?",
    "mariadb": r"mariadb-server(?:-\d.*)?",
    "postgresql": r"postgresql(?:-\d+|\d*-server)?",
    "redis": r"redis(?:-server)?",
    "docker": r"docker(?:-ce|[.]io|-engine)?|moby-engine",
    "java": r"openjdk-\d+-(?:jdk|jre)(?:-headless)?|java-[\d.]+-openjdk(?:-headless)?",
    "python": r"python(?:3(?:[.]\d+)?|2)?",
    "nodejs": r"nodejs(?:-\d+)?",
    "php": r"php[0-9.]*(?:-cli|-fpm)?",
}
_PATTERNS = [(key, re.compile(expr)) for key, expr in NAMES.items()]
NAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9+_.-]{0,191}")
VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9+_.:~^-]{0,159}")
ARCH = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}")


def platform(raw: str) -> dict:
    marker, distro, release, kernel, arch, boot = raw.strip().split("\t")
    if (marker != "os" or not re.fullmatch(r"[a-z0-9_-]{1,32}", distro)
            or not re.fullmatch(r"[0-9][0-9.]{0,30}", release) or not VERSION.fullmatch(kernel)
            or not ARCH.fullmatch(arch) or not re.fullmatch(r"\d{1,11}", boot)):
        raise ValueError
    return {"distro": distro, "release": release, "kernel": kernel, "arch": arch, "boot_epoch": int(boot)}


def packages(raw: str) -> dict:
    rows = []
    seen = set()
    family = None
    for line in raw.splitlines():
        if len(line) > 780 or redact_secret_material(line) != line:
            raise ValueError
        manager, name, version, arch, source, source_version = line.split("\t")
        # Co-installable kernel versions are independent rows.
        key = (name, arch, version)
        if (manager not in {"deb", "rpm"} or family not in (None, manager) or key in seen
                or not NAME.fullmatch(name) or not NAME.fullmatch(source)
                or not ARCH.fullmatch(arch) or not VERSION.fullmatch(version)
                or not VERSION.fullmatch(source_version) or len(rows) >= 50_000):
            raise ValueError
        seen.add(key)
        family = manager
        rows.append(dict(manager=manager, name=name, version=version, arch=arch, source=source,
                         source_version=source_version))
    if not rows:
        raise ValueError
    return {"items": sorted(rows, key=lambda r: (r["name"], r["arch"], r["version"]))}


def components(raw: str) -> dict:
    rows = []
    for line in raw.splitlines():
        if len(line) > 430 or redact_secret_material(line) != line:
            raise ValueError
        if line == "complete":
            continue
        state, name, package, version = line.split("\t")
        if (state not in {"active", "present"} or name not in NAMES or len(rows) >= 192
                or (package != "-" and not NAME.fullmatch(package))
                or (version != "-" and not VERSION.fullmatch(version))):
            raise ValueError
        rows.append((state, name, package, version))
    if not rows and raw.strip() != "complete":
        raise ValueError
    return {"observations": rows}


def reboot(raw: str) -> dict:
    if raw.strip() not in {"required", "marker_absent", "unknown"}:
        raise ValueError
    return {"reboot": raw.strip()}


CHECKS = {
    "platform": (PLATFORM, platform, 10),
    "packages": (PACKAGES, packages, 45),
    "components": (COMPONENTS, components, 15),
    "reboot": (REBOOT, reboot, 5),
}


def summarize(platform_data: dict, items: list[dict], evidence: dict) -> list[dict]:
    found = {name: set() for name in NAMES}
    for item in items:
        for name, pattern in _PATTERNS:
            if pattern.fullmatch(item["name"]):
                found[name].add(item["version"])
                break
    records = evidence.get("observations", [])
    result = []
    for name, versions in found.items():
        active, manual = set(), set()
        if name == "kernel":
            active.add(platform_data["kernel"])
        for mode, component, _, version in records:
            if component == name:
                (active if mode == "active" else manual).add(version)
        installed = sorted(versions | (manual - {"-"}))
        running = sorted(active - {"-"})
        state = "unverified"
        if installed and not active:
            state = "installed"
        elif installed and running and name != "kernel":
            # A process label corroborates activity, never a version. Keep the source
            # of an explicit administrator declaration visible in the evidence.
            state = "current" if set(running) <= set(installed) else "mismatch"
        result.append({"id": name, "installed": ", ".join(installed) or None, "active": bool(active),
                       "running": ", ".join(running) or None, "state": state,
                       "sources": [source for source, present in (
                           ("package", versions), ("metadata", manual), ("process", "-" in active),
                           ("kernel" if name == "kernel" else "declaration", running),
                       ) if present]})
    return result


def differences(before: list[dict], after: list[dict]) -> list[dict]:
    def group(rows):
        versions = {}
        for item in rows:
            versions.setdefault((item["name"], item["arch"]), []).append(item["version"])
        return versions

    old, new = group(before), group(after)
    return [{"name": key[0], "arch": key[1], "before": old.get(key, []), "after": new.get(key, []),
             "kind": "added" if key not in old else "removed" if key not in new else "changed"}
            for key in sorted(old.keys() | new.keys()) if old.get(key) != new.get(key)]


def reconcile(db, asset, target, job, run, observed: datetime, data: dict) -> SoftwareInventory | None:
    if "packages" not in data or "platform" not in data:
        return None
    packages_data = data["packages"]["items"]
    platform_data = data["platform"] | data.get("reboot", {"reboot": "unknown"})
    digest = sha256_hex(canonical_json(packages_data))
    inventory = db.get(SoftwareInventory, target, with_for_update=True)
    if inventory is None:
        inventory = SoftwareInventory(target_id=target, asset_id=asset.asset_id, digest=digest, packages=packages_data)
        db.add(inventory)
    elif inventory.observed_at >= observed:
        return None
    elif inventory.digest != digest:
        changes = differences(inventory.packages, packages_data)
        if changes:
            db.add(SoftwareInventoryChange(target_id=target, run_id=run.run_id, observed_at=observed, changes=changes))
        inventory.packages, inventory.digest = packages_data, digest
    inventory.job_id, inventory.run_id, inventory.observed_at = job.job_id, run.run_id, observed
    inventory.components = summarize(platform_data, packages_data, data.get("components", {}))
    inventory.platform = platform_data
    return inventory

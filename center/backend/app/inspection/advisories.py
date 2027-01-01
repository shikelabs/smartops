"""Assess locally installed packages against reviewed distribution data only."""
from __future__ import annotations

from bisect import bisect_right
from datetime import datetime
from typing import Literal

from sqlalchemy import select

from center.backend.app.inspection import updates
from center.backend.app.inspection.signals import LEVELS
from center.backend.app.inspection.versions import compare
from center.backend.app.models import SecurityAdvisory, SoftwareAdvisoryMatch, SoftwareInventory
from center.backend.app.services.baseline_scope import target_id


def catalog_for(snapshot, platform: dict, now=None):
    if updates.freshness(snapshot, now) != "current":
        return None
    # Exact releases only. No inferred RHEL coverage for rebuilds or derivatives.
    return next((c for c in snapshot.manifest["catalogs"] if c["distro"] == platform["distro"]
                 and c["release"] == platform["release"]), None)


def _assess(package: dict, notice: dict):
    state = notice["status"]
    installed = package["source_version"] if package["manager"] == "deb" else package["version"]
    if notice["fix"]:
        try:
            state = "fixed" if compare(package["manager"], installed, notice["fix"]) >= 0 else "fix_available"
        except ValueError:
            state = "review"
    return {k: notice[k] for k in ("advisory_id", "cves", "severity", "fix")} | {
        "kev_cves": notice["kev_cves"] if state in _AFFECTED else [],
        "state": state, "package": package["name"], "source": notice["package"],
        "arch": package["arch"], "version": package["version"], "compared_version": installed,
    }


def _matches(db, snapshot, inventory, catalog):
    # Limit each query to installed sources. Leave room for the three release
    # parameters even on SQLite builds with a small variable limit.
    sources = sorted({p["source"] if p["manager"] == "deb" else p["name"] for p in inventory.packages})
    indexed = {}
    query = select(SecurityAdvisory).where(
        SecurityAdvisory.version == snapshot.version, SecurityAdvisory.distro == catalog["distro"],
        SecurityAdvisory.release == catalog["release"],
    )
    for offset in range(0, len(sources), 900):
        batch = query.where(SecurityAdvisory.package.in_(sources[offset:offset + 900]))
        indexed.update((r.package, r.notices) for r in db.scalars(batch))
    rows = []
    for p in inventory.packages:
        name = p["source"] if p["manager"] == "deb" else p["name"]
        for notice in indexed.get(name, ()):
            if notice["arch"] in {"all", p["arch"]}:
                rows.append(_assess(p, notice))
    return rows


Scope = Literal["all", "affected", "review", "unmatched", "kev"]
_AFFECTED = {"affected", "fix_available"}


def lifecycle(catalog, inventory, now):
    """Keep support information independent of vulnerability applicability."""
    by_package = {}
    for window in catalog["lifecycle"]:
        by_package.setdefault(window["package"], []).append(window)
    rows = []
    today = now.date().isoformat()
    for item in inventory.packages:
        manager = item["manager"]
        source = item["source"] if manager == "deb" else item["name"]
        if source not in by_package:
            continue
        installed = item["source_version"] if manager == "deb" else item["version"]
        end = None
        try:
            windows = by_package[source]
            # Windows are disjoint and sorted at import. Find the last start <= installed.
            pos = bisect_right(windows, 0, key=lambda w: compare(manager, w["start"], installed))
            if pos and compare(manager, installed, windows[pos - 1]["before"]) < 0:
                end = windows[pos - 1]["support_end"]
        except ValueError:
            pass
        rows.append({"package": item["name"], "version": item["version"], "source": source, "arch": item["arch"],
                     "support_end": end, "support": "unknown" if not end else "expired" if today > end else "in_support"})
    return sorted(rows, key=lambda r: (r["support"] != "expired", r["support_end"] or "", r["package"]))


def _page(packages, matches, scope: Scope, query: str, offset: int, limit: int) -> dict:
    # Count package versions only once for coverage. A single package can match
    # multiple notices. Keep totals independent of the current filter and page.
    covered = {(m["package"], m["arch"], m["version"]) for m in matches}
    counts = {
        "all": len(matches),
        "affected": sum(m["state"] in _AFFECTED for m in matches),
        "review": sum(m["state"] == "review" for m in matches),
        "unmatched": len(packages) - len(covered),
    }
    term = query.strip().lower()
    if scope == "unmatched":
        selected = [p for p in packages if (p["name"], p["arch"], p["version"]) not in covered
                    and (not term or term in p["name"].lower() or term in p["source"].lower())]
        items = [{"package": p["name"], "arch": p["arch"], "version": p["version"], "source": p["source"],
                  "state": "unmatched", "advisory_id": None, "severity": None, "cves": [], "fix": None,
                  "compared_version": None} for p in selected[offset:offset + limit]]
    else:
        selected = [m for m in matches
                    if (scope == "all" or (scope == "affected" and m["state"] in _AFFECTED)
                        or (scope == "kev" and m["kev_cves"])
                        or (scope == "review" and m["state"] == "review"))
                    and (not term or any(term in v.lower()
                                        for v in (m["package"], m["source"], m["advisory_id"], *m["cves"])))]
        # Sort a copy. Search and paging must never change the persisted match order.
        selected.sort(key=lambda m: (not m["kev_cves"], m["state"] not in _AFFECTED, m["state"] != "review",
                                     -LEVELS.index(m["severity"]), m["package"], m["advisory_id"],
                                     m["arch"], m["version"]))
        items = selected[offset:offset + limit]
    return {"counts": counts, "uncovered": counts["unmatched"], "items": items, "total": len(selected)}


def response(db, asset, inventory_view, offset, limit, *, scope: Scope = "all", q: str = ""):
    snap = updates.latest(db)
    status = updates.freshness(snap)
    result = {"status": status, "items": [], "total": 0, "uncovered": inventory_view["total"],
              "inventory_status": inventory_view["status"], "support": "unknown",
              "version": snap.version if snap else None, "kev_count": None, "lifecycle": [], "lifecycle_count": 0}
    if status != "current":
        return result
    if inventory_view["package_status"] != "current":
        return result | {"status": inventory_view["package_status"]}
    inventory = db.get(SoftwareInventory, target_id(asset))
    catalog = catalog_for(snap, inventory.platform)
    if catalog is None:
        return result | {"status": "unsupported"}
    if catalog["support_end"]:
        result["support"] = ("expired" if datetime.utcnow().date().isoformat() > catalog["support_end"]
                             else "in_support")
    cached = db.get(SoftwareAdvisoryMatch, inventory.target_id)
    if cached and cached.version == snap.version and cached.run_id == inventory.run_id:
        rows = cached.matches
    else:
        # A new import takes effect immediately without a host request or a
        # write from this read-only endpoint. Scheduled collections refresh the cache.
        rows = _matches(db, snap, inventory, catalog)
    windows = lifecycle(catalog, inventory, datetime.utcnow())
    return result | _page(inventory.packages, rows, scope, q, offset, limit) | {
        "kev_count": sum(bool(m["kev_cves"]) for m in rows) if snap.manifest["kev"] else None,
        "lifecycle": windows[:100], "lifecycle_count": len(windows),
        "source": catalog["source"], "support_end": catalog["support_end"], "run_id": inventory.run_id,
        "issued_at": snap.issued_at.isoformat() + "Z", "expires_at": snap.expires_at.isoformat() + "Z",
    }


def signals_for(db, inventory, observed, snapshot):
    from aiops_common.crypto import sha256_hex
    from center.backend.app.inspection.signals import Signal

    result = []
    if inventory.platform["reboot"] == "required":
        result.append(Signal("reboot_required", "reboot", "medium",
                             {"reboot": "required", "boot_epoch": inventory.platform["boot_epoch"]}))
    for item in inventory.components:
        if item["state"] == "mismatch":
            result.append(Signal("component_mismatch", "components", "medium", item, item["id"]))
    catalog = catalog_for(snapshot, inventory.platform, observed)
    if not catalog:
        return result
    if catalog["support_end"] and observed.date().isoformat() > catalog["support_end"]:
        result.append(Signal("platform_eol", "platform", "high", {
            "distro": catalog["distro"], "release": catalog["release"], "support_end": catalog["support_end"],
        }))
    for item in lifecycle(catalog, inventory, observed):
        if item["support"] == "expired":
            result.append(Signal("package_eol", "packages", "high", item,
                                 f"{item['package']}:{item['arch']}"))
    matches = _matches(db, snapshot, inventory, catalog)
    db.merge(SoftwareAdvisoryMatch(target_id=inventory.target_id, run_id=inventory.run_id, version=snapshot.version,
                                  assessed_at=observed, matches=matches))
    for row in matches:
        if row["state"] not in _AFFECTED:
            continue
        key = f"{row['advisory_id']}:{row['package']}:{row['arch']}"
        result.append(Signal("vendor_advisory", "packages", "critical" if row["kev_cves"] else row["severity"], row,
                             key if len(key) <= 256 else sha256_hex(key)))
    return result

"""Assess locally installed packages against reviewed distribution data only."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import select

from center.backend.app.inspection import updates
from center.backend.app.inspection.versions import compare
from center.backend.app.models import SecurityAdvisory, SoftwareAdvisoryMatch, SoftwareInventory
from center.backend.app.services.baseline_scope import target_id


def catalog_for(snapshot, platform: dict):
    if updates.freshness(snapshot) != "current":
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
        "state": state, "package": package["name"], "source": notice["package"],
        "arch": package["arch"], "version": package["version"], "compared_version": installed,
    }


def evaluate(db, snapshot, inventory):
    catalog = catalog_for(snapshot, inventory.platform)
    if not catalog:
        return []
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


def remember(db, inventory, observed):
    snapshot = updates.latest(db)
    if not catalog_for(snapshot, inventory.platform):
        return []
    matches = evaluate(db, snapshot, inventory)
    db.merge(SoftwareAdvisoryMatch(target_id=inventory.target_id, run_id=inventory.run_id, version=snapshot.version,
                                  assessed_at=observed, matches=matches))
    return matches


def response(db, asset, inventory_view, offset, limit):
    snap = updates.latest(db)
    status = updates.freshness(snap)
    result = {"status": status, "items": [], "total": 0, "uncovered": inventory_view["total"],
              "inventory_status": inventory_view["status"], "support": "unknown",
              "version": snap.version if snap else None}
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
        rows = evaluate(db, snap, inventory)
    covered = len({(r["package"], r["arch"], r["version"]) for r in rows})
    return result | {
        "items": rows[offset:offset + limit], "total": len(rows), "uncovered": len(inventory.packages) - covered,
        "source": catalog["source"], "support_end": catalog["support_end"], "run_id": inventory.run_id,
        "issued_at": snap.issued_at.isoformat() + "Z", "expires_at": snap.expires_at.isoformat() + "Z",
    }


def signals_for(db, inventory, observed):
    from aiops_common.crypto import sha256_hex
    from center.backend.app.inspection.signals import Signal

    result = []
    if inventory.platform["reboot"] == "required":
        result.append(Signal("reboot_required", "reboot", "medium",
                             {"reboot": "required", "boot_epoch": inventory.platform["boot_epoch"]}))
    for item in inventory.components:
        if item["state"] == "mismatch":
            result.append(Signal("component_mismatch", "components", "medium", item, item["id"]))
    catalog = catalog_for(updates.latest(db), inventory.platform)
    if catalog and catalog["support_end"] and observed.date().isoformat() > catalog["support_end"]:
        result.append(Signal("platform_eol", "platform", "high", {
            "distro": catalog["distro"], "release": catalog["release"], "support_end": catalog["support_end"],
        }))
    for row in remember(db, inventory, observed):
        if row["state"] not in {"affected", "fix_available"}:
            continue
        key = f"{row['advisory_id']}:{row['package']}:{row['arch']}"
        result.append(Signal("vendor_advisory", "packages", row["severity"], row,
                             key if len(key) <= 256 else sha256_hex(key)))
    return result

"""Author, sign, deliver and assess entirely synthetic vendor and CISA records."""
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
import json
import sqlite3
import subprocess
import sys

from cryptography.hazmat.primitives import serialization
import pytest

from tests.test_inspection_inventory import collect, INVENTORY
from tests.test_inspection_profiles import enroll, fleet
from tests.test_inspection_updates import issuer, manifest, signed, STATUS, URL

CVE = "CVE-2099-12345"
SCHEMA_ROOT = "https://raw.githubusercontent.com/anchore/vunnel/main/schema/vulnerability/os/"
FINDINGS = "/api/security/findings"


def intel(version=7):
    payload = manifest(version)
    payload["kev"] = {"catalog_version": "2026.12.28", "released_at": payload["issued_at"] - 300,
                      "sha256": "d" * 64, "cves": [CVE, "CVE-2099-12346"]}
    catalog = payload["catalogs"][0]
    catalog["notices"][0]["severity"] = "low"
    catalog["notices"][1]["cves"] = ["CVE-2099-12346"]
    catalog["lifecycle"] = [
        {"package": "nginx", "start": "1.20", "before": "1.23", "support_end": "2021-01-01"},
        {"package": "nginx", "start": "1.23", "before": "1.25",
         "support_end": (date.today() + timedelta(days=120)).isoformat()},
    ]
    return payload


def test_policy_and_lifecycle_use_one_signed_version_during_publication(fleet, issuer, tmp_path, monkeypatch):
    from center.backend.app.inspection import updates

    admin, reader, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    assert admin.post(URL + "/import", json=signed(issuer, intel())).is_success
    current = updates.latest
    reads = []

    def refresh(db):
        reads.append(1)
        # Simulate a concurrent refresh removing coverage during a host assessment.
        return current(db) if len(reads) == 1 else None

    with monkeypatch.context() as patch:
        patch.setattr(updates, "latest", refresh)
        collect(sessions, tmp_path, job, INVENTORY)
    issues = {r["rule_id"] for r in reader.get(FINDINGS).json()["items"]}
    assert {"vendor_advisory", "package_eol"} <= issues
    assert len(reads) == 1


def test_lifecycle_search_is_bounded_for_long_release_histories(fleet, issuer, tmp_path, monkeypatch):
    from center.backend.app.inspection import advisories

    admin, reader, sessions = fleet
    publication = intel()
    history = [
        {"package": "nginx", "start": f"0.{n}", "before": f"0.{n+1}", "support_end": "2021-01-01"}
        for n in reversed(range(1000))
    ]
    publication["catalogs"][0]["lifecycle"][1:1] = history
    assert admin.post(URL + "/import", json=signed(issuer, publication)).is_success
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    collect(sessions, tmp_path, job, INVENTORY | {"packages": INVENTORY["packages"].replace("1.22.1-1", "1.23")})
    compare = advisories.compare
    comparisons = []

    def counting(*args):
        comparisons.append(1)
        return compare(*args)

    monkeypatch.setattr(advisories, "compare", counting)
    [row] = reader.get(STATUS).json()["lifecycle"]
    assert row["support"] == "in_support"
    assert len(comparisons) < 20


def test_kev_only_prioritizes_applicable_unfixed_notices_and_eol_is_independent(fleet, issuer, tmp_path):
    admin, reader, sessions = fleet
    publication = intel()
    resp = admin.post(URL + "/import", json=signed(issuer, publication))
    assert resp.status_code == 200
    assert resp.json()["kev"]["count"] == 2 and CVE not in resp.text
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    collect(sessions, tmp_path, job, INVENTORY)
    report = reader.get(STATUS).json()
    assert report["kev_count"] == 1
    assert report["items"][0]["package"] == "libssl3"
    [row] = reader.get(STATUS, params={"scope": "kev"}).json()["items"]
    assert row["kev_cves"] == [CVE] and row["severity"] == "low"
    [eol] = report["lifecycle"]
    assert eol["package"] == "nginx" and eol["support"] == "expired"
    assert report["support"] == "in_support"
    found = {r["rule_id"]: r for r in reader.get(FINDINGS).json()["items"]}
    assert found["vendor_advisory"]["severity"] == "critical"
    assert found["package_eol"]["severity"] == "high"
    collect(sessions, tmp_path, job, INVENTORY | {
        "packages": INVENTORY["packages"].replace("1.10", "1.11").replace("1.22.1-1", "1.23"),
    })
    result = reader.get(STATUS).json()
    assert result["kev_count"] == 0 and result["lifecycle"][0]["support"] == "in_support"
    assert reader.get(STATUS, params={"scope": "kev"}).json()["items"] == []
    # Update invalidates the match cache immediately, even before the next SSH read.
    missing = manifest(8)
    assert admin.post(URL + "/import", json=signed(issuer, missing)).is_success
    current = reader.get(STATUS).json()
    assert current["kev_count"] is None and current["lifecycle"] == []


@pytest.mark.parametrize("bad", ["version", "overlap", "range", "kev", "future", "url", "duplicate", "date",
                                  "catalog_date", "previous_schema"])
def test_publisher_and_center_reject_ambiguous_intelligence(fleet, issuer, bad):
    admin, _, _ = fleet
    doc = intel()
    lifecycle = doc["catalogs"][0]["lifecycle"]
    if bad == "version":
        doc["schema"] = "other"
    elif bad == "catalog_date":
        doc["kev"]["catalog_version"] = "2026.19.48"
    elif bad == "previous_schema":
        doc["schema"] = "wardfinch-security-v1"
    elif bad == "overlap":
        lifecycle[1]["start"] = "1.22"
    elif bad == "range":
        lifecycle[0]["start"] = lifecycle[0]["before"]
    elif bad == "date":
        lifecycle[0]["support_end"] = "20260101"
    elif bad == "future":
        doc["kev"]["released_at"] = doc["issued_at"] + 1
    elif bad == "url":
        doc["kev"]["url"] = "https://private.invalid/secret"
    elif bad == "duplicate":
        doc["kev"]["cves"].append(CVE)
    else:
        doc["kev"]["cves"].append("private")
    assert admin.post(URL + "/import", json=signed(issuer, doc)).status_code == 422
    assert admin.get(URL).json()["status"] == "missing"


def envelope(namespace, fixes):
    schema = "1.1.2" if namespace.startswith("rhel:") else "1.1.0"
    manager = "rpm" if namespace.startswith("rhel:") else "dpkg"
    return {"schema": SCHEMA_ROOT + "schema-" + schema + ".json", "identifier": namespace + "/" + CVE.lower(),
            "item": {"Vulnerability": {"Name": CVE, "NamespaceName": namespace, "Severity": "High",
                "Description": "never-copy-me", "Metadata": {}, "FixedIn": [
                    {"NamespaceName": namespace, "VersionFormat": manager, "Name": "openssl", **f} for f in fixes
                ]}}}


def test_publisher_accepts_realistic_vunnel_sqlite_and_marks_multi_stream_ambiguous(tmp_path):
    from scripts.prepare_security_updates import prepare

    base = intel()
    metadata = base.pop("kev")
    kev = json.dumps({"catalogVersion": metadata["catalog_version"], "count": 1,
                      "dateReleased": datetime.fromtimestamp(metadata["released_at"], timezone.utc).isoformat(),
                      "vulnerabilities": [{"cveID": CVE}]}).encode()
    base["catalogs"] = [{"distro": "ubuntu", "release": "22.04", "notices": []}]
    namespace = "ubuntu:22.04"
    db = tmp_path / "results.db"
    records = [envelope("ubuntu:20.04", [{"Version": "0"}]),
               envelope(namespace, [{"Version": "2.3"}, {"Version": "1.4"},
                                    {"Name": "cleared", "Version": "0"},
                                    {"Name": "pending", "Version": "None"}])]
    with sqlite3.connect(db) as source:
        source.execute("CREATE TABLE results (id TEXT PRIMARY KEY, record BLOB)")
        source.executemany("INSERT INTO results VALUES (?, ?)", [
            (item["identifier"], json.dumps(item).encode()) for item in records
        ])
    source.close()
    inputs = [namespace + "=" + str(db)]
    prepared = prepare(base, kev, inputs)
    assert "kev" not in base and not base["catalogs"][0]["notices"]
    by_name = {item["package"]: item for item in prepared["catalogs"][0]["notices"]}
    assert set(by_name) == {"openssl", "cleared", "pending"}
    assert by_name["openssl"]["status"] == "review" and by_name["openssl"]["fix"] is None
    assert by_name["cleared"]["status"] == "not_affected"
    assert by_name["pending"]["status"] == "review"
    assert prepared == prepare(base, kev, inputs)
    (tmp_path / "results.db-wal").write_bytes(b"not-frozen")
    with pytest.raises(ValueError):
        prepare(base, kev, inputs)


def test_publisher_validates_vunnel_schema_identity_and_rpm_streams():
    from scripts.prepare_security_updates import _notices

    ns = "rhel:9"
    doc = envelope(ns, [{"Version": "1:2.1-3.el9", "Arch": "aarch64"},
                        {"Version": "1:2.4-3.el9", "Arch": "x86_64", "Advisories": [{"Version": "1:1.0"}]}])
    rows = {item["arch"]: item for item in _notices(doc, ns)}
    assert rows["aarch64"]["fix"] == "1:2.1-3.el9" and rows["x86_64"]["status"] == "review"
    for invalid in ({"schema": "https://invalid.example"}, {"identifier": "rhel:8/" + CVE.lower()}):
        with pytest.raises(ValueError):
            list(_notices(doc | invalid, ns))


def test_release_machine_converts_vunnel_and_kev_then_offline_install(fleet, issuer, tmp_path):
    admin, _, sessions = fleet
    data = intel()
    kev = data.pop("kev")
    at = datetime.fromtimestamp(kev["released_at"], timezone.utc)
    source = {"catalogVersion": kev["catalog_version"], "count": 1, "dateReleased": at.isoformat(),
              "vulnerabilities": [{"cveID": CVE, "vendorProject": "never-copy-me"}]}
    catalog = data["catalogs"][0]
    catalog["notices"] = []
    namespace = "ubuntu:22.04"
    record = envelope(namespace, [{"Version": "3.0.2-0ubuntu1.11"}])
    for name, content in [("base", data), ("kev", source), ("vendor", record)]:
        (tmp_path / name).write_text(json.dumps(content))
    ready = tmp_path / "ready"
    cmd = [sys.executable, "-m", "scripts.prepare_security_updates", "--manifest", tmp_path / "base",
           "--kev", tmp_path / "kev", "--vunnel", f"{namespace}={tmp_path / 'vendor'}", "--output", ready]
    subprocess.run(cmd, check=True)
    assert "never-copy-me" not in ready.read_text()
    payload = json.loads(ready.read_text())
    assert payload["kev"]["cves"] == [CVE]
    assert payload["catalogs"][0]["vendor_sha256"]
    key = tmp_path / "key.pem"
    key.write_bytes(issuer.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    key.chmod(0o600)
    bundle = tmp_path / "signed"
    subprocess.run([sys.executable, "-m", "scripts.build_security_updates", "--manifest", ready,
                    "--private-key", key, "--output", bundle], check=True)
    assert admin.post(URL + "/import", content=bundle.read_bytes()).is_success
    collect(sessions, tmp_path, enroll(admin, tiers=["software"])["jobs"]["software"], INVENTORY)
    assert admin.get(STATUS).json()["items"][0]["kev_cves"] == [CVE]
    ambiguous = deepcopy(record)
    ambiguous["item"]["Vulnerability"]["FixedIn"][0]["Module"] = "other-stream"
    (tmp_path / "vendor").write_text(json.dumps(ambiguous))
    check = tmp_path / "other"
    subprocess.run([*cmd[:-1], check], check=True)
    assert json.loads(check.read_text())["catalogs"][0]["notices"][0]["status"] == "review"
    source["count"] = 5
    (tmp_path / "kev").write_text(json.dumps(source))
    failed = tmp_path / "bad"
    err = subprocess.run([*cmd[:-1], failed], capture_output=True)
    assert err.returncode and not failed.exists() and b"never-copy-me" not in err.stderr

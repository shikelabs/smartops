"""Exercise the trusted update boundary with short-lived keys and invented notices only."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from aiops_common.crypto import b64url_encode, canonical_json
from center.backend.app.models import SecurityAdvisory, SecurityUpdateSnapshot
from tests.test_inspection_profiles import enroll, fleet
from tests.test_inspection_inventory import collect, INVENTORY

URL = "/api/security/updates"
STATUS = "/api/assets/host/advisories"


def manifest(version=7):
    now = int(time.time())
    return {
        "schema": "wardfinch-security-v2", "version": version, "issued_at": now - 5,
        "expires_at": now + 100000,
        "rules": [{"rule_id": "log_oom", "severity": "high"}],
        "catalogs": [{
            "distro": "ubuntu", "release": "22.04",
            "support_end": (datetime.now(timezone.utc).date() + timedelta(days=90)).isoformat(),
            "notices": [
                {"advisory_id": "USN-999999-1", "cves": ["CVE-2099-12345"], "severity": "high",
                 "package": "openssl", "fix": "3.0.2-0ubuntu1.11", "status": "affected"},
                {"advisory_id": "USN-999999-2", "cves": [], "severity": "low",
                 "package": "nginx", "status": "not_affected"},
                {"advisory_id": "USN-999999-3", "cves": [], "severity": "medium",
                 "package": "openssh", "status": "review"},
            ],
        }],
    }


def signed(private, payload):
    signature = private.sign(("wardfinch/security/v2\n" + canonical_json(payload)).encode())
    return {"payload": payload, "signature": b64url_encode(signature)}


@pytest.fixture()
def issuer(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    pin = tmp_path / "trusted.pem"
    pin.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setenv("SMARTOPS_SECURITY_UPDATE_KEY_FILE", str(pin))
    monkeypatch.delenv("SMARTOPS_SECURITY_UPDATE_URL", raising=False)
    return key


def test_signed_snapshot_compares_source_versions_and_never_claims_unknown_coverage(fleet, issuer, tmp_path):
    admin, operator, sessions = fleet
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    collect(sessions, tmp_path, job, INVENTORY)
    assert operator.get(STATUS).json()["status"] == "missing"
    envelope = signed(issuer, manifest())
    assert operator.post(URL + "/import", json=envelope).status_code == 403
    response = admin.post(URL + "/import", json=envelope)
    assert response.status_code == 200 and response.json()["version"] == 7
    assert "signature" not in response.text and "openssl" not in response.text
    data = operator.get(STATUS).json()
    assert data["status"] == "current"
    by_package = {row["package"]: row for row in data["items"]}
    assert by_package["libssl3"]["state"] == "fix_available"
    assert by_package["libssl3"]["fix"] == "3.0.2-0ubuntu1.11"
    assert by_package["nginx"]["state"] == "not_affected"
    assert by_package["openssh-server"]["state"] == "review"
    assert data["uncovered"] == 0
    collect(sessions, tmp_path, job, INVENTORY | {"packages": INVENTORY["packages"].replace("1.10", "1.12")})
    assert next(r for r in admin.get(STATUS).json()["items"] if r["package"] == "libssl3")["state"] == "fixed"
    with sessions() as db:
        assert len(list(db.scalars(select(SecurityAdvisory)))) == 3
        snapshot = db.get(SecurityUpdateSnapshot, 7)
        snapshot.expires_at = datetime(2020, 1, 1)
        db.commit()
    assert admin.get(STATUS).json()["status"] == "expired"
    assert not admin.get(STATUS).json()["items"]


def test_untrusted_updates_are_atomic_and_do_not_accept_urls_or_command_rules(fleet, issuer):
    admin, _, sessions = fleet
    package = manifest()
    assert admin.post(URL + "/import", json=signed(issuer, package)).is_success
    assert admin.post(URL + "/import", json=signed(issuer, package)).is_success
    bad = signed(issuer, manifest(8))
    bad["payload"]["version"] = 9
    invalid = [
        bad, signed(Ed25519PrivateKey.generate(), manifest(8)), signed(issuer, manifest(6)),
        signed(issuer, manifest(8) | {"expires_at": 1}),
        signed(issuer, manifest(8) | {"rules": [{"rule_id": "new_shell_command", "severity":"high"}]}),
        signed(issuer, manifest(8) | {"url": "https://private.invalid/?token=never-echo"}),
        signed(issuer, package | {"rules": []}),
    ]
    for payload in invalid:
        r = admin.post(URL + "/import", json=payload)
        assert r.status_code in (409, 422) and "never-echo" not in r.text
    r = admin.post(URL + "/import", content='{"payload":{},"payload":{}}')
    assert r.status_code == 422
    assert admin.post(URL + "/sync", json={"url":"https://private.invalid"}).status_code in (409, 422)
    assert admin.get(URL).json()["version"] == 7
    with sessions() as db:
        assert len(list(db.scalars(select(SecurityUpdateSnapshot)))) == 1


def test_signed_online_updates_keep_last_good_snapshot_and_support_reviewed_rollback(fleet, issuer, monkeypatch):
    from center.backend.app.inspection import updates
    admin, _, sessions = fleet
    for address in ("http://updates.example.org/feed", "https://user:pass@updates.example.org/feed",
                    "https://updates.example.org/feed?token=private"):
        monkeypatch.setenv("SMARTOPS_SECURITY_UPDATE_URL", address)
        assert admin.post(URL + "/sync").status_code == 409
    address = "https://updates.example.org/production.json"
    monkeypatch.setenv("SMARTOPS_SECURITY_UPDATE_URL", address)
    feed = [json.dumps(signed(issuer, manifest(10))).encode(), b"bad"]
    seen = []

    def read(url):
        seen.append(url)
        return feed.pop(0)
    monkeypatch.setattr(updates, "download", read)
    assert admin.post(URL + "/sync").is_success
    assert admin.post(URL + "/sync").status_code == 422
    assert seen == [address, address] and admin.get(URL).json()["version"] == 10
    rollback = manifest(11) | {"rollback_of": 10}
    assert admin.post(URL + "/import", json=signed(issuer, rollback)).is_success
    assert not admin.post(URL + "/import", json=signed(issuer, manifest(12) | {"rollback_of": 10})).is_success


@pytest.mark.parametrize("manager,lower,higher", [
    ("deb", "1.0~rc2", "1.0"), ("deb","1.1-1+b1","1.1-1+b2"), ("deb","2.9","1:1.0"),
    ("deb","1.1.1f-1ubuntu2.9","1.1.1f-1ubuntu2.10"), ("rpm","2.0~rc1-1","2.0-1"),
    ("rpm","0:1.9-1.el9","1:1.0-1.el9"), ("rpm","1.0-1","1.0^git-1"),
    ("rpm","1.0^git-1","1.0.1-1"), ("rpm","2.0-9.el9","2.0-10.el9"),
])
def test_vendor_ordering(manager, lower, higher):
    from center.backend.app.inspection.versions import compare
    assert compare(manager, lower, higher) == -1
    assert compare(manager, higher, lower) == 1
    assert compare(manager, lower, lower) == 0


def test_publisher_rejects_invalid_and_signs_reviewed_input(tmp_path, issuer, fleet):
    source = tmp_path / "data.json"
    key = tmp_path / "key"
    key.write_bytes(issuer.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    key.chmod(0o600)
    target = tmp_path / "bundle.json"
    command = [sys.executable, "-m", "scripts.build_security_updates", "--manifest", source,
               "--private-key", key, "--output", target]
    source.write_text(json.dumps(manifest() | {"bad": "private-text"}))
    resp = subprocess.run(command, capture_output=True)
    assert resp.returncode and not target.exists() and b"private-text" not in resp.stderr
    source.write_text(json.dumps(manifest()))
    subprocess.run(command, check=True)
    assert fleet[0].post(URL + "/import", content=target.read_bytes()).is_success


def test_online_timer_is_opt_in_and_installs_signed_data_locally(fleet, issuer, monkeypatch):
    from center.backend.app.inspection import updates
    from center.backend.app.scheduler import service
    from tests.test_scheduler_service import _RecordingScheduler

    admin, _, sessions = fleet
    jobs = _RecordingScheduler()
    monkeypatch.setattr(service, "BlockingScheduler", lambda timezone: jobs)
    monkeypatch.setattr(service, "SessionLocal", sessions)
    monkeypatch.setenv("SMARTOPS_SECURITY_UPDATE_URL", "https://mirror.example.org/updates.json")
    service.main()
    [task] = [j for j in jobs.jobs if j["id"] == "wardfinch-security-updates"]
    assert task["max_instances"] == 1
    monkeypatch.setattr(updates, "download", lambda url: json.dumps(signed(issuer, manifest())).encode())
    service._scheduled_security_updates()
    assert admin.get(URL).json()["version"] == 7
    monkeypatch.setattr(updates, "download", lambda url: b"bad data")
    service._scheduled_security_updates()
    assert admin.get(URL).json()["version"] == 7


def test_compose_and_proxy_allow_updates_without_granting_other_workers_network_config():
    import yaml
    for config in ("docker-compose.yaml", "docker-compose.center.yaml"):
        services = yaml.safe_load((Path("deploy/docker-compose") / config).read_text())["services"]
        for role in ("center-backend", "center-scheduler"):
            assert "SMARTOPS_SECURITY_UPDATE_URL" in services[role]["environment"]
        for role in ("center-agent-actions", "center-worker", "center-agent-runtime"):
            assert "SMARTOPS_SECURITY_UPDATE_URL" not in services[role]["environment"]
    proxy = Path("center/frontend/nginx.conf").read_text()
    assert "location = /api/security/updates/import" in proxy and "client_max_body_size 32m;" in proxy


@pytest.mark.parametrize("distro,release,manager,name,version,fix,expected", [
    ("debian", "12", "deb", "openssl", "3.0.1-1+deb12u3", "3.0.1-1+deb12u3", "fixed"),
    ("rhel", "9.4", "rpm", "openssl-libs", "1:3.0-9.el9", "1:3.0-10.el9", "fix_available"),
    ("rocky", "9.4", "rpm", "openssl-libs", "1:3.0-9.el9", "1:3.0-10.el9", "unsupported"),
])
def test_version_evidence_is_bound_to_exact_distribution(fleet, issuer, tmp_path, distro, release, manager,
                                                          name, version, fix, expected):
    admin, _, sessions = fleet
    bundle = manifest()
    entry = bundle["catalogs"][0]
    entry.update(distro="rhel" if manager == "rpm" else "debian", release=release)
    entry["notices"] = [{"advisory_id": "TEST-001", "cves": [], "severity": "high", "package": name,
                         "status": "affected", "fix": fix}]
    assert admin.post(URL + "/import", json=signed(issuer, bundle)).is_success
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    collect(sessions, tmp_path, job, INVENTORY | {
        "platform": f"os\t{distro}\t{release}\t5.10\tx86_64\t1670000000",
        "packages": f"{manager}\t{name}\t{version}\tx86_64\t{name}\t{version}\n",
    })
    report = admin.get(STATUS).json()
    if expected == "unsupported":
        assert report["status"] == expected and not report["items"]
    else:
        assert report["items"][0]["state"] == expected


def test_package_evidence_survives_unavailable_component_tool_but_not_a_failed_index(fleet, issuer, tmp_path):
    from center.backend.app.collector.runner import CommandOutput
    from tests.test_inspection_inventory import SOFTWARE

    admin, operator, sessions = fleet
    assert admin.post(URL + "/import", json=signed(issuer, manifest())).is_success
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    missing = CommandOutput("", "", 44)
    collect(sessions, tmp_path, job, INVENTORY | {"components": missing})
    assert operator.get(SOFTWARE).json()["status"] == "incomplete"
    data = operator.get(STATUS).json()
    assert data["inventory_status"] == "incomplete"
    assert data["status"] == "current" and data["total"] == 3
    assert any(item["state"] == "fix_available" for item in data["items"])
    collect(sessions, tmp_path, job, INVENTORY | {"packages": missing})
    data = operator.get(STATUS).json()
    assert data["status"] == "incomplete" and not data["items"]


def test_advisory_lookup_only_loads_installed_sources_across_chunks(fleet, issuer, tmp_path):
    from sqlalchemy import event

    admin, operator, sessions = fleet
    payload = manifest()
    payload["catalogs"][0]["notices"].append({
        "advisory_id": "WF-UNRELATED", "cves": [], "severity": "low",
        "package": "absent-source", "status": "review",
    })
    assert admin.post(URL + "/import", json=signed(issuer, payload)).is_success
    job = enroll(admin, tiers=["software"])["jobs"]["software"]
    packages = INVENTORY["packages"] + "".join(
        f"deb\textra-{i}\t1.2\tamd64\textra-{i}\t1.2\n" for i in range(1200)
    )
    loaded = set()

    def track(row, context):
        loaded.add(row.package)

    event.listen(SecurityAdvisory, "load", track)
    try:
        collect(sessions, tmp_path, job, INVENTORY | {"packages": packages})
        data = operator.get(STATUS).json()
    finally:
        event.remove(SecurityAdvisory, "load", track)
    assert data["total"] == 3 and data["uncovered"] == 1200
    assert loaded == {"openssl", "openssh", "nginx"}


@pytest.mark.parametrize("bad", ["date", "overlapping_arch", "duplicate_cve"])
def test_vendor_update_rejects_ambiguous_or_noncanonical_notices(fleet, issuer, bad):
    admin, _, _ = fleet
    payload = manifest()
    catalog = payload["catalogs"][0]
    if bad == "date":
        catalog["support_end"] = "20260101"
    elif bad == "overlapping_arch":
        catalog["notices"].append(catalog["notices"][0] | {"arch": "amd64", "fix": "1.0"})
    else:
        catalog["notices"][0]["cves"] *= 2
    assert admin.post(URL + "/import", json=signed(issuer, payload)).status_code == 422
    assert admin.get(URL).json()["status"] == "missing"


def test_interrupted_https_feed_does_not_expose_transport_errors_or_replace_current_data(fleet, issuer, monkeypatch):
    from http.client import BadStatusLine, IncompleteRead
    from unittest.mock import Mock
    from center.backend.app.inspection import updates

    admin, _, _ = fleet
    assert admin.post(URL + "/import", json=signed(issuer, manifest())).is_success
    monkeypatch.setenv("SMARTOPS_SECURITY_UPDATE_URL", "https://mirror.example.org/snapshot")
    for failure in (BadStatusLine("untrusted-content"), IncompleteRead(b"untrusted-content")):
        opener = Mock()
        opener.open.side_effect = failure
        monkeypatch.setattr(updates, "build_opener", lambda handler: opener)
        reply = admin.post(URL + "/sync")
        assert reply.status_code == 502
        assert reply.json() == {"detail": "update_fetch_failed"}
        assert admin.get(URL).json()["version"] == 7


def test_advisory_filters_preserve_host_coverage_and_paginate_after_matching(fleet, issuer, tmp_path):
    admin, operator, sessions = fleet
    profile = enroll(admin, tiers=["software"])
    extras = ("deb\tcustom-a\t1.0\tarm64\tlocal-build\t1.0\n"
              "deb\tcustom-b\t1.0\tamd64\tlocal-build\t1.0\n"
              "deb\tlibssl3\t2.0\tarm64\topenssl\t2.0\n")
    collect(sessions, tmp_path, profile["jobs"]["software"], INVENTORY | {"packages": INVENTORY["packages"] + extras})
    assert operator.get(STATUS, params={"scope": "unmatched"}).json()["items"] == []
    catalog = manifest()
    notices = catalog["catalogs"][0]["notices"]
    notices[0]["arch"] = "amd64"
    # Two records for one installed package, with different assessment priorities.
    notices.append({"advisory_id": "WF-CRITICAL", "cves": [], "severity": "critical",
                    "status": "affected", "package": "nginx"})
    assert admin.post(URL + "/import", json=signed(issuer, catalog)).is_success
    groups = {"all": 4, "affected": 2, "review": 1, "unmatched": 3}
    for scope, query, offset, count, name in [
        ("all", "", 0, 4, "nginx"),
        ("affected", "", 1, 2, "libssl3"),
        ("all", " CVe-2099-12345 ", 0, 1, "libssl3"),
        ("affected", "wf-critical", 0, 1, "nginx"),
        ("review", "OPENSSH", 0, 1, "openssh-server"),
        ("unmatched", "LOCAL-build", 1, 2, "custom-b"),
        ("unmatched", "libssl", 0, 1, "libssl3"),
    ]:
        report = operator.get(STATUS, params={"scope": scope, "q": query, "offset": offset, "limit": 1}).json()
        assert report["counts"] == groups and report["uncovered"] == 3
        assert report["total"] == count
        [item] = report["items"]
        assert item["package"] == name
        if scope == "unmatched":
            assert item["state"] == "unmatched" and not item["advisory_id"] and not item["severity"]
    assert operator.get(STATUS, params={"scope": "review", "q": "nginx"}).json()["total"] == 0
    assert operator.get(STATUS, params={"scope": "unsupported"}).status_code == 422
    assert operator.get(STATUS, params={"q": "a" * 193}).status_code == 422
    assert admin.post("/api/inspection/profiles/" + profile["profile_id"] + "/disable").is_success
    hidden = operator.get(STATUS, params={"scope": "unmatched"}).json()
    assert hidden["items"] == [] and not hidden.get("counts")

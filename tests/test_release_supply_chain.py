"""Reproducible build inputs and offline verification contracts."""
from pathlib import Path
import re

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("service", ["center", "cloud"])
def test_backend_install_uses_hash_locked_transitive_dependencies(service):
    backend = ROOT / service / "backend"
    recipe = (backend / "Dockerfile").read_text()
    assert "--require-hashes" in recipe
    assert f"-r /app/{service}/backend/requirements.lock" in recipe
    copy_lock = f"COPY {service}/backend/requirements.lock /app/{service}/backend/requirements.lock"
    assert copy_lock in recipe
    # An application-only change must not invalidate the verified wheel layer.
    assert recipe.index(copy_lock) < recipe.index("RUN pip install") < recipe.index("COPY aiops_common ")
    assert recipe.index("RUN pip install") < recipe.index(f"COPY {service} /app/{service}")
    lock = (backend / "requirements.lock").read_text().replace("\\\n", " ")
    packages = {}
    for line in lock.splitlines():
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[.*?\])?==([^ ]+)", line)
        assert match and re.search(r"--hash=sha256:[a-f0-9]{64}\b", line)
        packages[match[1].lower()] = match[2]
    assert {"pydantic-core", "psycopg-binary", "alembic", "starlette", "argon2-cffi-bindings"} <= packages.keys()
    if service == "center":
        assert {"asyncssh", "openpyxl", "redis", "dramatiq", "python-multipart"} <= packages.keys()


@pytest.mark.parametrize("service", ["center", "cloud"])
def test_release_limits_runtime_tools_to_installed_applications(service):
    web = (ROOT / service / "frontend/Dockerfile").read_text()
    assert re.search(r"^FROM nginx:\d+\.\d+\.\d+-alpine-slim@sha256:[0-9a-f]{64}$", web, re.M)
    api = (ROOT / service / "backend/Dockerfile").read_text()
    assert api.index("pip check") < api.index("pip uninstall -y setuptools wheel pip")
    assert "find_spec" in api and "uvicorn" in api


def test_release_pins_every_base_image():
    for recipe in ROOT.glob("*/**/Dockerfile"):
        if recipe.relative_to(ROOT).parts[0] not in {"center", "cloud", "guard"} or "node_modules" in recipe.parts:
            continue
        for line in recipe.read_text().splitlines():
            if line.startswith("FROM "):
                assert re.match(r"FROM \S+@sha256:[0-9a-f]{64}(?: |$)", line), recipe


def test_offline_inventory_binds_each_image_and_validates_frozen_database(tmp_path, monkeypatch):
    import hashlib
    import json
    import subprocess
    from scripts.release_inventory import inventory, verify_snapshot

    db = tmp_path / "database"
    db.mkdir()
    frozen = db / "osv-scalibr/PyPI/all.zip"
    frozen.parent.mkdir(parents=True)
    frozen.write_bytes(b"fixture")
    sha = lambda data: hashlib.sha256(data).hexdigest()
    snapshot = {"version": "2026-12-30", "as_of": 100, "expires": 300,
                "files": {"osv-scalibr/PyPI/all.zip": sha(b"fixture")}}
    pin = sha(json.dumps(snapshot).encode())
    (db / "snapshot.json").write_text(json.dumps(snapshot))
    assert verify_snapshot(db, pin, 120) == "2026-12-30"
    for now, fingerprint in [(99, pin), (300, pin), (120, "0" * 64)]:
        with pytest.raises(ValueError):
            verify_snapshot(db, fingerprint, now)

    archive = tmp_path / "images.tar"
    images = _sample_images(archive)
    calls = []
    diagnostic = ""

    def run(args, **kwargs):
        calls.append(args)
        if args[0] == "syft":
            import tarfile
            assert args[2].startswith("docker-archive:")
            with tarfile.open(args[2].split(":", 1)[1]) as tar:
                manifest = json.load(tar.extractfile("manifest.json"))
                assert len(manifest) == 1
                assert len(manifest[0]["RepoTags"]) == 1
            assert kwargs["env"]["SYFT_CHECK_FOR_APP_UPDATE"] == "false"
            report = {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:pypi/demo@1"}]}
        else:
            assert args[0] == "osv-scanner" and "--offline" in args and "--all-packages" in args
            assert kwargs["env"]["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] == str(db)
            report = {"results": [{"packages": [
                {"package": {"name": "demo", "ecosystem": "PyPI", "version": "1"},
                 "vulnerabilities": [{"id": "SAMPLE"}]},
                {"package": {"name": "unavailable", "ecosystem": "Go", "version": "1"}},
                {"package": {"name": "unknown", "ecosystem": "", "version": "1"}},
            ]}]}
        return subprocess.CompletedProcess(
            args, 0 if args[0] == "syft" else 1, stdout=json.dumps(report), stderr=diagnostic,
        )

    monkeypatch.setattr(subprocess, "run", run)
    result = inventory(archive, list(images), tmp_path / "inventory", db, pin, now=200)
    assert len(calls) == 4
    assert result["advisory_version"] == "2026-12-30"
    assert {r["image_id"] for r in result["images"]} == set(images.values())
    for item in result["images"]:
        assert item["status"] == "review" and item["advisory_count"] == 1
        assert item["packages_checked"] == 1
        assert item["packages_reported"] == 3
        assert item["uncovered"] == {"Go": 1, "unknown": 1}
        assert (tmp_path / "inventory" / item["sbom"]).is_file()
    diagnostic = "Error running vulnmatch/osvlocal enricher: could not load db for npm ecosystem"
    with pytest.raises(ValueError, match="Offline advisory"):
        inventory(archive, list(images), tmp_path / "failed", db, pin, now=200)
    for problem in ("changed", "unlisted", "missing"):
        frozen.write_bytes(b"fixture")
        if problem == "changed":
            frozen.write_bytes(b"withdrawn")
        elif problem == "unlisted":
            (db / "unknown.zip").write_bytes(b"unexpected")
        else:
            (db / "unknown.zip").unlink()
            frozen.unlink()
        with pytest.raises(ValueError):
            verify_snapshot(db, pin, 200)


def test_offline_scan_distinguishes_partial_coverage_from_a_clear_result():
    from scripts.release_inventory import coverage

    databases = {"Debian", "Alpine", "PyPI"}
    base = [{"package": {"name": "example", "ecosystem": family, "version": "1"}}
            for family in ("Debian:12.15", "Alpine:v3.25", "PyPI")]
    assert coverage(base, databases, False)["status"] == "no_matches_in_snapshot"
    gaps = [{"package": {"name": "missing", "ecosystem": "PyPI"}},
            {"package": {"name": "unavailable", "version": "1.0", "ecosystem": "npm"}},
            {"package": {"name": "unrecognized", "version": "1.0", "ecosystem": "bad/path"}}]
    assert coverage(base + gaps, databases, False) == {
        "packages_checked": 3, "packages_reported": 6, "uncovered": {"npm": 1, "unknown": 2}, "status": "partial",
    }
    assert coverage(base + gaps, databases, True)["status"] == "review"
    with pytest.raises(ValueError):
        coverage(gaps, databases, False)


def test_builder_reports_review_and_coverage_gaps_without_dumping_inventory(tmp_path, monkeypatch, capsys):
    from scripts import release_inventory

    monkeypatch.setenv("SMARTOPS_ADVISORY_CACHE", str(tmp_path / "db"))
    monkeypatch.setenv("SMARTOPS_ADVISORY_SHA256", "0" * 64)
    (tmp_path / "images").mkdir()
    entries = [
        {"status": state, "image": "local-internal-tag", "accepted_ids": ["digest"]}
        for state in ("review", "partial", "no_matches_in_snapshot")
    ]
    monkeypatch.setattr(release_inventory, "inventory", lambda *_, **kw: {
        "advisory_expires": 4_000_000_000, "images": entries,
    })
    release_inventory.main(tmp_path, [])
    output = capsys.readouterr()
    assert "待复核" in output.err and "review=1" in output.err and "partial=1" in output.err
    assert "local-internal-tag" not in output.err and output.out == ""


def test_detached_signature_verified_before_running_bundle(tmp_path):
    import os
    import subprocess

    marker = tmp_path / "trace"
    package = tmp_path / "build.run"
    package.write_text('#!/bin/sh\necho "$*" >> "$TRACE"\n')
    package.chmod(0o755)
    for name in ["public.pem", "bundle.json", "trusted-root.json"]:
        (tmp_path / name).write_text("test")
    tool = tmp_path / "cosign"
    tool.write_text('#!/bin/sh\necho "$*" >> "$TRACE"\nexit "$VERIFY_CODE"\n')
    tool.chmod(0o755)
    env = {**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "TRACE": str(marker)}
    args = ["sh", ROOT / "deploy/release/verify_release.sh", package, tmp_path / "public.pem", tmp_path / "bundle.json", tmp_path / "trusted-root.json"]
    rejected = subprocess.run(args, env={**env, "VERIFY_CODE": "1"})
    assert rejected.returncode != 0
    assert len(marker.read_text().splitlines()) == 1
    assert "verify-blob" in marker.read_text() and "--trusted-root" in marker.read_text()
    assert "--offline" not in marker.read_text()
    subprocess.run(args, check=True, env={**env, "VERIFY_CODE": "0"})
    assert marker.read_text().splitlines()[-1] == "verify --require-release"


def test_archive_requires_the_exact_image_set_and_uses_saved_content(tmp_path):
    import hashlib
    import io
    import json
    import tarfile
    from scripts.release_inventory import archive_identities

    archive = tmp_path / "images.tar"
    config = b'{"os":"linux","architecture":"amd64"}'
    records = [{"Config": "config.json", "RepoTags": ["test:1"], "Layers": []}]
    with tarfile.open(archive, "w") as tar:
        for name, body in [("manifest.json", json.dumps(records).encode()), ("config.json", config)]:
            item = tarfile.TarInfo(name)
            item.size = len(body)
            tar.addfile(item, io.BytesIO(body))
    assert archive_identities(archive, ["test:1"]) == {"test:1": ("sha256:" + hashlib.sha256(config).hexdigest(),)}
    for invalid in ([], ["test:1", "missing:1"], ["other:1"]):
        with pytest.raises(ValueError):
            archive_identities(archive, invalid)


def _sample_images(archive, *, corrupt=False):
    import hashlib
    import io
    import json
    import tarfile

    with tarfile.open(archive, "w") as tar:
        def add(value, filename=None):
            body = json.dumps(value).encode()
            digest = hashlib.sha256(body).hexdigest()
            item = tarfile.TarInfo(filename or "blobs/sha256/" + digest)
            item.size = len(body)
            tar.addfile(item, io.BytesIO(body))
            return "sha256:" + digest

        tags, index, configs = [], [], {}
        for ref in ("fixture:1", "service:1"):
            config = add({"architecture": "amd64", "os": "linux", "comment": ref})
            tags.append({"Config": "blobs/" + config.replace(":", "/"), "RepoTags": [ref], "Layers": []})
            configs[ref] = config
            manifest = add({"config": {"digest": "sha256:" + "0" * 64 if corrupt else config}})
            root = add({"manifests": [{"digest": manifest, "platform": {"os": "linux", "architecture": "amd64"}}]})
            index.append({"digest": root, "annotations": {"io.containerd.image.name": "docker.io/library/" + ref}})
        add(tags, "manifest.json")
        add({"manifests": index}, "index.json")
    return configs


def test_docker_and_containerd_ids_must_belong_to_same_image(tmp_path):
    from scripts.release_inventory import archive_identities

    archive = tmp_path / "images.tar"
    configs = _sample_images(archive)
    ids = archive_identities(archive, list(configs))
    for tag, config in configs.items():
        assert ids[tag][0] == config and len(ids[tag]) == 3
    assert set(ids["fixture:1"]).isdisjoint(ids["service:1"])
    _sample_images(archive, corrupt=True)
    with pytest.raises(ValueError):
        archive_identities(archive, list(configs))


def test_frozen_advisory_snapshot_rejects_replacement_and_withdrawal(tmp_path):
    from scripts.release_inventory import freeze_snapshot, sha256, verify_snapshot
    import json

    db = tmp_path / "osv-scalibr/PyPI"
    db.mkdir(parents=True)
    (db / "all.zip").write_bytes(b"fixture")
    fingerprint = freeze_snapshot(tmp_path, "sample", 100, 200)
    assert verify_snapshot(tmp_path, fingerprint, 150) == "sample"
    with pytest.raises(FileExistsError):
        freeze_snapshot(tmp_path, "different", 120, 300)
    index = tmp_path / "snapshot.json"
    index.write_text(json.dumps({**json.loads(index.read_text()), "withdrawn": True}))
    with pytest.raises(ValueError):
        verify_snapshot(tmp_path, sha256(index), 150)

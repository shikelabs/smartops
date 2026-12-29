"""Generate per-image delivery records on the builder, never in a running Agent."""
from __future__ import annotations

from collections import Counter
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time


def sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _snapshot_files(root: Path) -> dict[str, str]:
    index = root / "snapshot.json"
    files = {}
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("Invalid advisory cache entry")
        if path != index and path.is_file():
            files[path.relative_to(root).as_posix()] = sha256(path)
    return files


def freeze_snapshot(root: Path, version: str, as_of: int, expires: int) -> str:
    """Index a new, approved local cache. Refuse to replace an existing snapshot."""
    files = _snapshot_files(root)
    if (not files or root.is_symlink() or not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", version)
            or not 0 < as_of < expires):
        raise ValueError("Supply a version, valid dates and a populated local advisory directory")
    index = root / "snapshot.json"
    with index.open("x", encoding="utf-8") as out:
        json.dump({"as_of": as_of, "expires": expires, "version": version, "files": files},
                  out, sort_keys=True, indent=2)
        out.write("\n")
    return sha256(index)


def verify_snapshot(root: Path, expected: str, now: int) -> str:
    """The expected digest comes from the release owner, independently of the cache."""
    index = root / "snapshot.json"
    if (root.is_symlink() or not index.is_file() or index.is_symlink()
            or sha256(index) != expected):
        raise ValueError("Unexpected advisory index")
    snapshot = json.loads(index.read_bytes())
    if (not isinstance(snapshot.get("as_of"), int) or not isinstance(snapshot.get("expires"), int)
            or not snapshot["as_of"] <= now < snapshot["expires"]
            or snapshot.get("withdrawn", False) is not False
            or not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", snapshot.get("version", ""))):
        raise ValueError("Expired or withdrawn advisory snapshot")
    files = _snapshot_files(root)
    if not files or files != snapshot.get("files"):
        raise ValueError("Missing or modified advisory files")
    return snapshot["version"]


def _metadata(tar: tarfile.TarFile, name: str) -> bytes:
    member = tar.getmember(name)
    if not member.isfile() or member.size > 16 * 1024 * 1024:
        raise ValueError("Invalid Docker metadata")
    return tar.extractfile(member).read()


def _oci_chain(tar: tarfile.TarFile, descriptor: dict, config: str) -> tuple[str, ...]:
    """Docker may expose the config, the platform manifest or a containerd index as .Id."""
    chain = []
    for _ in range(3):
        digest = descriptor["digest"]
        if not re.fullmatch("sha256:[a-f0-9]{64}", digest):
            raise ValueError("Invalid OCI digest")
        blob = _metadata(tar, "blobs/" + digest.replace(":", "/"))
        if hashlib.sha256(blob).hexdigest() != digest[7:]:
            raise ValueError("Inconsistent OCI descriptor")
        chain.append(digest)
        document = json.loads(blob)
        if "manifests" not in document:
            if document["config"]["digest"] != config:
                raise ValueError("OCI index refers to a different image")
            return (config, *reversed(chain))
        choices = [item for item in document["manifests"]
                   if item.get("platform", {}).get("architecture") == "amd64"
                   and item["platform"].get("os") == "linux"]
        if len(choices) != 1:
            raise ValueError("Missing or ambiguous Linux amd64 image")
        descriptor = choices[0]
    raise ValueError("Unexpected OCI index depth")


def archive_identities(archive: Path, refs: list[str]) -> dict[str, tuple[str, ...]]:
    """Bind each tag to the exact Linux image stored in docker save."""
    identities = {}
    with tarfile.open(archive) as tar:
        names = tar.getnames()
        if len(set(names)) != len(names):
            raise ValueError("Duplicate archive entry")
        for image in json.loads(_metadata(tar, "manifest.json")):
            content = _metadata(tar, image["Config"])
            config = json.loads(content)
            if config.get("architecture") != "amd64" or config.get("os") != "linux":
                raise ValueError("Unexpected image platform")
            for ref in image.get("RepoTags") or ():
                if ref in identities or ref not in refs:
                    raise ValueError("Unexpected or duplicate image tag")
                identities[ref] = ("sha256:" + hashlib.sha256(content).hexdigest(),)
        if "index.json" in names:
            seen = set()
            for descriptor in json.loads(_metadata(tar, "index.json"))["manifests"]:
                full_name = descriptor.get("annotations", {}).get("io.containerd.image.name")
                if not full_name:
                    continue
                ref = full_name.removeprefix("docker.io/library/")
                if ref in seen or ref not in identities:
                    raise ValueError("Unexpected OCI image tag")
                seen.add(ref)
                identities[ref] = _oci_chain(tar, descriptor, identities[ref][0])
    if not refs or set(identities) != set(refs) or len(refs) != len(identities):
        raise ValueError("Incomplete image archive")
    return {ref: identities[ref] for ref in refs}


def _save_one(source: Path, ref: str, target: Path) -> None:
    # Syft reads a single image. Never resolve mutable tags or contact a registry.
    with tarfile.open(source) as tar, tarfile.open(target, "w") as out:
        image = next(item for item in json.loads(_metadata(tar, "manifest.json")) if ref in (item.get("RepoTags") or ()))
        manifest = json.dumps([{**image, "RepoTags": [ref]}]).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest)
        out.addfile(info, io.BytesIO(manifest))
        for name in dict.fromkeys([image["Config"], *image["Layers"]]):
            if not re.fullmatch(r"[a-zA-Z0-9_./-]+", name) or Path(name).is_absolute() or ".." in Path(name).parts:
                raise ValueError("Invalid archive path")
            member = tar.getmember(name)
            if not member.isfile() or name == "manifest.json":
                raise ValueError("Invalid archive member")
            out.addfile(member, tar.extractfile(member))


def coverage(packages: list[dict], databases: set[str], has_matches: bool) -> dict:
    """OSV --all-packages includes unversioned entries and ecosystems with no database."""
    gaps = Counter()
    for row in packages:
        pkg = row["package"]
        # A release suffix such as Alpine:v3.25 uses the Alpine database.
        ecosystem = (pkg.get("ecosystem") or "").partition(":")[0]
        if (not re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", ecosystem)
                or not pkg.get("name") or not pkg.get("version")):
            gaps["unknown"] += 1
        elif ecosystem not in databases:
            gaps[ecosystem] += 1
    checked = len(packages) - sum(gaps.values())
    if not checked:
        raise ValueError("No packages could be checked against this snapshot")
    return {
        "packages_checked": checked, "packages_reported": len(packages), "uncovered": dict(gaps),
        "status": "review" if has_matches else "partial" if gaps else "no_matches_in_snapshot",
    }


def inventory(archive: Path, refs: list[str], destination: Path, cache: Path, pin: str, *, now: int) -> dict:
    version = verify_snapshot(cache, pin, now)
    snapshot = json.loads((cache / "snapshot.json").read_bytes())
    databases = {
        match[1] for name in snapshot["files"]
        if (match := re.fullmatch(r"osv-scalibr/([A-Za-z0-9_.+-]+)/all\.zip", name))
    }
    images = archive_identities(archive, refs)
    destination.mkdir(exist_ok=False)
    env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG") if key in os.environ}
    env.update(SYFT_CHECK_FOR_APP_UPDATE="false", OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=str(cache.resolve()))
    entries = []
    for seq, (ref, ids) in enumerate(images.items(), 1):
        sbom = destination / f"image-{seq}.cdx.json"
        with tempfile.TemporaryDirectory() as work:
            single = Path(work) / "image.tar"
            _save_one(archive, ref, single)
            scan = subprocess.run(
                ["syft", "scan", f"docker-archive:{single}", "-o", "cyclonedx-json@1.5"],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=True, timeout=600,
            )
        document = json.loads(scan.stdout)
        components = document.get("components")
        if document.get("bomFormat") != "CycloneDX" or not isinstance(components, list) or not components:
            raise ValueError("Empty or incomplete image inventory")
        sbom.write_text(scan.stdout, encoding="utf-8")
        check = subprocess.run(
            ["osv-scanner", "scan", "source", "--offline", "--all-packages", "--format", "json", "-L", str(sbom.resolve())],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=600,
        )
        # A partial database error can share exit code 1 with actual matches.
        if check.returncode not in (0, 1) or re.search(
            r"error running vulnmatch|could not load db for", check.stderr or "", re.IGNORECASE,
        ):
            raise ValueError("Offline advisory check unavailable")
        report = json.loads(check.stdout)
        packages = [pkg for item in report["results"] for pkg in item.get("packages", [])]
        matches = {v["id"] for package in packages for v in package.get("vulnerabilities", [])}
        if check.returncode == 1 and not matches:
            raise ValueError("Ambiguous advisory result")
        findings = destination / f"image-{seq}.osv.json"
        findings.write_text(check.stdout, encoding="utf-8")
        entries.append({
            "image": ref, "image_id": ids[0], "accepted_ids": ids, "sbom": sbom.name, "report": findings.name,
            "components": len(components), "without_purl": sum(not c.get("purl") for c in components),
            "advisory_count": len(matches), **coverage(packages, databases, bool(matches)),
        })
    verify_snapshot(cache, pin, now)
    record = {"advisory_version": version, "snapshot_sha256": pin, "databases": sorted(databases),
              "advisory_as_of": snapshot["as_of"],
              "advisory_expires": snapshot["expires"], "images": entries}
    (destination / "index.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def main(package: Path, refs: list[str]) -> None:
    cache = Path(os.environ["SMARTOPS_ADVISORY_CACHE"])
    result = inventory(package / "images/images.tar", refs, package / "inventory", cache,
                       os.environ["SMARTOPS_ADVISORY_SHA256"], now=int(time.time()))
    if int(time.time()) >= result["advisory_expires"]:
        raise ValueError("Snapshot expired during inventory")
    counts = Counter(entry["status"] for entry in result["images"])
    if counts["review"] or counts["partial"]:
        print(
            f"发布前待复核镜像 / Inspect inventory/index.json before release "
            f"(review={counts['review']}, partial={counts['partial']})",
            file=sys.stderr,
        )
    (package / "images/identities").write_text("".join(
        f"{','.join(entry['accepted_ids'])} {entry['image']}\n" for entry in result["images"]
    ))


if __name__ == "__main__":
    try:
        if len(sys.argv) == 6 and sys.argv[1] == "freeze":
            print(freeze_snapshot(Path(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5])))
        elif len(sys.argv) > 2 and sys.argv[1] != "freeze":
            main(Path(sys.argv[1]), sys.argv[2:])
        else:
            sys.exit("Usage: python -m scripts.release_inventory freeze CACHE VERSION AS_OF_EPOCH EXPIRES_EPOCH")
    except (KeyError, TypeError, AttributeError, ValueError, OSError, tarfile.TarError, subprocess.SubprocessError) as exc:
        sys.exit(f"Release inventory unavailable ({type(exc).__name__}). Check tools, image IDs and advisory snapshot.")

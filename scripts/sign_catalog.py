"""Offline publisher utility. Verify by default and keep signing material outside the checkout."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import stat

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aiops_common.catalog import PUBLISHER_PIN, catalog_message, verify_artifact, verify_playbook
from aiops_common.crypto import b64url_encode
from aiops_common.playbooks import load_playbook


ROOT = Path(__file__).resolve().parents[1]


def _artifacts(root: Path):
    for kind, id_field in (("playbooks", "id"), ("rules", "package_id")):
        seen = set()
        for path in sorted((root / kind).rglob("*.yaml")):
            if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
                raise ValueError("catalog file is outside the release")
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not data.get(id_field) or data[id_field] in seen:
                raise ValueError(f"missing or duplicate identifier in {path.name}")
            seen.add(data[id_field])
            signature = data.pop("signature", "")
            yield path, kind, data, signature
        if not seen:
            raise ValueError(f"empty {kind} catalog")


def verify_catalog(root: Path) -> int:
    count = 0
    for path, kind, data, signature in _artifacts(root):
        if not verify_artifact(kind, data, signature):
            raise ValueError(f"invalid publisher signature in {path.name}")
        if kind == "playbooks":
            load_playbook({**data, "signature": signature}, verify_signature=verify_playbook)
        count += 1
    return count


def sign_catalog(root: Path, key: Ed25519PrivateKey, *, replace_publisher: bool = False) -> None:
    pin = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    if not replace_publisher and (not PUBLISHER_PIN.exists() or pin != PUBLISHER_PIN.read_bytes()):
        raise ValueError("publisher mismatch, review and explicitly replace the pin before rebuilding")
    updates = {}
    for path, kind, data, _ in _artifacts(root):
        signature = b64url_encode(key.sign(catalog_message(kind, data)))
        text = path.read_text(encoding="utf-8")
        content, count = re.subn(r"(?m)^signature:.*$", f"signature: {signature}", text)
        if count > 1:
            raise ValueError(f"duplicate signature field in {path.name}")
        updates[path] = content if count else f"{text.rstrip()}\nsignature: {signature}\n"
    for path, text in updates.items():
        path.write_text(text, encoding="utf-8")
    if replace_publisher:
        PUBLISHER_PIN.write_bytes(pin)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sign-with", type=Path, help="owner-only, external Ed25519 PKCS8 PEM file")
    parser.add_argument("--replace-publisher", action="store_true", help="replace the public pin in the source tree")
    args = parser.parse_args()
    if args.sign_with:
        path = args.sign_with.resolve()
        mode = path.stat().st_mode
        if path.is_relative_to(ROOT) or not stat.S_ISREG(mode) or mode & 0o077:
            parser.error("use an external, owner-only publisher key")
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            parser.error("expected an Ed25519 key")
        sign_catalog(ROOT, key, replace_publisher=args.replace_publisher)
    elif args.replace_publisher:
        parser.error("--replace-publisher requires --sign-with")
    print(f"Verified {verify_catalog(ROOT)} WardFinch catalog signatures.")


if __name__ == "__main__":
    main()

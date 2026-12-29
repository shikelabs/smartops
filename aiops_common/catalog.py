"""Verify the signed, shipped artifacts against a publisher pin in the application image."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from aiops_common.crypto import b64url_decode, b64url_encode, canonical_json


PUBLISHER_PIN = Path(__file__).with_name("catalog_public.pem")


def catalog_message(kind: str, payload: dict[str, Any]) -> bytes:
    if kind not in {"playbooks", "rules"}:
        raise ValueError("unknown catalog")
    return f"wardfinch/{kind}/v1\n{canonical_json(payload)}".encode("utf-8")


def verify_artifact(kind: str, payload: dict[str, Any], signature: str) -> bool:
    if not isinstance(signature, str) or len(signature) != 86:
        return False
    try:
        public = serialization.load_pem_public_key(PUBLISHER_PIN.read_bytes())
        decoded = b64url_decode(signature)
        if not isinstance(public, Ed25519PublicKey) or b64url_encode(decoded) != signature:
            return False
        public.verify(decoded, catalog_message(kind, payload))
        return True
    except (OSError, InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        return False


def verify_playbook(payload: dict[str, Any], signature: str) -> bool:
    return verify_artifact("playbooks", payload, signature)

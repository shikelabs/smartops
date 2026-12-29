"""License issuance is available only to the Cloud service."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aiops_common.crypto import b64url_encode, canonical_json
from aiops_common.license import LICENSE_HEADER, LicenseClaims, LicenseTokenError


def load_issuer() -> Ed25519PrivateKey:
    try:
        path = Path(os.environ["SMARTOPS_LICENSE_SIGNING_KEY_FILE"])
        with path.open("rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 8192:
                raise ValueError
            key = serialization.load_pem_private_key(handle.read(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError
        return key
    except (OSError, KeyError, ValueError, TypeError, UnsupportedAlgorithm):
        raise LicenseTokenError("license issuer unavailable") from None


def sign_license_token(claims: LicenseClaims, *, signing_key: Ed25519PrivateKey | None = None) -> str:
    key = signing_key or load_issuer()
    payload = b64url_encode(canonical_json(claims.to_payload()).encode())
    message = f"{LICENSE_HEADER}.{payload}"
    return f"{message}.{b64url_encode(key.sign(message.encode('ascii')))}"

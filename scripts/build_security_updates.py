"""Sign reviewed, normalized distribution data on an isolated publisher machine."""
import argparse
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aiops_common.crypto import b64url_encode, canonical_json
from center.backend.app.inspection.updates import MAX_BYTES, Manifest, decode, message


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--private-key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.manifest.open("rb") as stream:
            payload = decode(stream.read(MAX_BYTES + 1))
        Manifest.model_validate(payload)
        if args.private_key.is_symlink() or os.stat(args.private_key).st_mode & 0o077:
            raise ValueError
        private = serialization.load_pem_private_key(args.private_key.read_bytes(), password=None)
        if not isinstance(private, Ed25519PrivateKey):
            raise ValueError
        content = canonical_json({"payload": payload, "signature": b64url_encode(private.sign(message(payload)))})
        if len(content) + 1 > MAX_BYTES:
            raise ValueError
        with args.output.open("x", encoding="ascii") as f:
            f.write(content + "\n")
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        parser.exit(2, "请核对公告、签名密钥权限和输出位置。 / Check input, key permissions and destination.\n")


if __name__ == "__main__":
    main()

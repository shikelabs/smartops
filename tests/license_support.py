"""Issue test licenses with a temporary key pair, exercising production verification."""

from datetime import datetime

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy.orm import Session

from aiops_common.license import LicenseClaims
from center.backend.app.services.licenses import LicenseStatusRepository
from cloud.backend.app.license_signer import sign_license_token


def create_test_keys(directory):
    private = directory / "issuer.pem"
    public = directory / "license-public.pem"
    issuer = Ed25519PrivateKey.generate()
    private.touch(mode=0o600)
    private.write_bytes(issuer.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    public.write_bytes(issuer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return private, public


def install_signed_license(session: Session, claims: LicenseClaims, status: str, heartbeat: datetime | None):
    return LicenseStatusRepository(session).upsert(
        claims, status, heartbeat, signed_license_token=sign_license_token(claims),
    )

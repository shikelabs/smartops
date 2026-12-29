"""Activate from local installer stdin without a public Center write endpoint."""

import os
import sys

from sqlalchemy.exc import SQLAlchemyError

from center.backend.app.db.session import SessionLocal
from center.backend.app.schemas import LicenseKeyActivateRequest
from center.backend.app.services.licenses import (
    CloudLicenseActivationError,
    HTTPCloudLicenseActivator,
    store_signed_license,
)


def main() -> int:
    try:
        payload = LicenseKeyActivateRequest.model_validate_json(sys.stdin.read(8192))
        token = HTTPCloudLicenseActivator(os.environ["SMARTOPS_CLOUD_URL"]).activate(payload)
        with SessionLocal() as session:
            store_signed_license(session, token)
    except (KeyError, ValueError, CloudLicenseActivationError, SQLAlchemyError):
        # Request validation errors and Cloud responses can contain private inputs.
        print("请核对激活码、云端连接及公钥。 / Check the activation code, Cloud and public key.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

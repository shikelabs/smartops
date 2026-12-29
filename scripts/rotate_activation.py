"""Replace an installation activation code from a private Cloud terminal."""

from __future__ import annotations

import argparse
from getpass import GetPassWarning, getpass
import os
import sys
import warnings

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from aiops_common.auth import verify_password
from aiops_common.crypto import sha256_hex
from aiops_common.mfa import factor_ready, verify_factor
from cloud.backend.app.auth.service import MFA
from cloud.backend.app.db.session import SessionLocal
from cloud.backend.app.models import CloudAdminUser, License
from cloud.backend.app.services.licenses import LicenseRepository, new_activation_code


def rotate(session: Session, license_id: str, username: str, password: str, otp: str) -> str:
    if os.environ.get("SMARTOPS_AUTH_DISABLED") == "1" or not MFA.accepts_login or not MFA.accepts_login(username, password):
        raise PermissionError
    user = session.scalar(select(CloudAdminUser).where(CloudAdminUser.username == username)
                          .with_for_update().execution_options(populate_existing=True))
    if not user or not user.is_active or not verify_password(user.password_hash, password) or not factor_ready("cloud", user):
        raise PermissionError
    verify_factor(session, MFA, user, otp)
    record = session.get(License, license_id, populate_existing=True, with_for_update=True)
    if not record or record.status != "active":
        raise PermissionError
    value = new_activation_code()
    record.license_key_hash = sha256_hex(value)
    LicenseRepository(session).record_audit("license_key_rotated", {"license_id": license_id, "user_id": user.id})
    session.commit()
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("license_id")
    parser.add_argument("--lang", choices=("zh-CN", "en-US"), default="zh-CN")
    args = parser.parse_args()

    def label(zh: str, en: str) -> str:
        return en if args.lang == "en-US" else zh

    if not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
        print(label("请使用受信的交互终端。", "Use a private interactive terminal."), file=sys.stderr)
        return 1
    warnings.simplefilter("error", GetPassWarning)
    try:
        with open("/dev/tty", "w", encoding="utf-8") as tty:
            print(label("请关闭录屏和共享。换码后原激活码立即失效。",
                        "Stop recording and screen sharing. Rotation invalidates the old activation code."), file=tty)
            if input(label("重新输入要换码的许可编号 > ", "Retype the license ID to rotate > ")).strip() != args.license_id:
                return 1
            username = input(label("管理员账号 > ", "Administrator > ")).strip()
            password = getpass(label("密码 > ", "Password > "), stream=tty)
            otp = getpass(label("动态码 > ", "Authenticator code > "), stream=tty)
            with SessionLocal() as session:
                code = rotate(session, args.license_id, username, password, otp)
            tty.write("\033[?1049h\033[H")
            try:
                print(label("新激活码仅显示一次。", "The new activation code is shown once."), file=tty)
                print(code, file=tty, flush=True)
                input(label("安全保存后按回车关闭。", "Save it securely and press Enter to close."))
            finally:
                tty.write("\033[?1049l")
                tty.flush()
    except (EOFError, GetPassWarning, HTTPException, KeyboardInterrupt, OSError, SQLAlchemyError):
        print(label("操作中断，请核对管理员身份、验证器及许可审计记录。",
                    "Check the administrator, authenticator and license audit log."), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

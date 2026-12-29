"""Configure a console authenticator from an interactive deployment terminal."""

from __future__ import annotations

import argparse
import base64
from getpass import GetPassWarning, getpass
import os
import secrets
import sys
import warnings

from fastapi import HTTPException

from aiops_common.mfa import configure


def main() -> int:
    parser = argparse.ArgumentParser(description="玄雀验证器管理 / WardFinch authenticator setup")
    parser.add_argument("service", choices=("center", "cloud"))
    parser.add_argument("action", choices=("enable", "rotate", "disable"))
    parser.add_argument("--lang", choices=("zh-CN", "en-US"), default="zh-CN")
    args = parser.parse_args()

    def message(chinese: str, english: str) -> str:
        return chinese if args.lang == "zh-CN" else english

    def fail(chinese: str, english: str) -> int:
        print(message(chinese, english), file=sys.stderr)
        return 1

    if not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
        return fail(
            "请在受信的交互终端操作，勿使用重定向。", "Use a private interactive terminal without redirection."
        )
    if os.getenv("SMARTOPS_AUTH_DISABLED") == "1":
        return fail("请先启用账号认证。", "Enable account authentication first.")

    if args.service == "center":
        from center.backend.app.auth.service import MFA
        from center.backend.app.db.session import SessionLocal
    else:
        from cloud.backend.app.auth.service import MFA
        from cloud.backend.app.db.session import SessionLocal

    warnings.simplefilter("error", GetPassWarning)
    try:
        # Keep the setup material out of stdout/stderr, command history and
        # redirected output. Leave the alternate screen as soon as setup ends.
        with open("/dev/tty", "w", encoding="utf-8") as tty:
            print(
                message("请停用终端录制和屏幕共享。", "Stop any terminal recording and screen sharing."), file=tty
            )
            username = input(message("账号 > ", "Username > ")).strip()
            password = getpass(message("当前密码 > ", "Current password > "), stream=tty)
            seed, confirmation, current = None, "", None
            if args.action != "disable":
                seed = secrets.token_bytes(20)
                tty.write("\033[?1049h\033[H")
                try:
                    print(
                        message(
                            "在验证器中新建基于时间的条目，使用 6 位动态码、30 秒、SHA-1。请将绑定密钥与密码分开保管。",
                            "Add a time-based entry to your authenticator. Use 6 digits, 30 seconds and SHA-1. "
                            "Back up the setup key separately from your password.",
                        ),
                        file=tty,
                    )
                    print("WardFinch", args.service.title(), file=tty)
                    print(base64.b32encode(seed).decode("ascii"), file=tty, flush=True)
                    confirmation = getpass(message("新验证器动态码 > ", "New authenticator code > "), stream=tty)
                finally:
                    tty.write("\033[?1049l")
                    tty.flush()
            if args.action in ("rotate", "disable"):
                current = getpass(message("原验证器动态码 > ", "Current authenticator code > "), stream=tty)
            with SessionLocal() as session:
                configure(
                    session,
                    MFA,
                    username=username,
                    password=password,
                    seed=seed,
                    confirmation=confirmation,
                    current=current,
                )
    except HTTPException as exc:
        if exc.status_code == 429:
            return fail("尝试次数过多，请稍后再试。", "Too many attempts. Try again later.")
        if exc.status_code == 503:
            return fail("请检查对应服务的加密密钥。", "Check the encryption key for this service.")
        if exc.status_code == 428:
            return fail(
                "已绑定验证器，请使用 rotate 并输入原动态码。",
                "Already enrolled. Use rotate with the current code.",
            )
        if exc.status_code == 409:
            return fail("请核对账号当前绑定状态。", "Check the account's enrollment status.")
        return fail("请核对账号、密码、动态码和系统时间。", "Check the account, password, codes and system time.")
    except (KeyboardInterrupt, EOFError, GetPassWarning, OSError):
        return fail("操作中止，请使用受信的交互终端。", "Cancelled. Use a private interactive terminal.")
    except Exception:
        return fail("请核对服务和数据库迁移状态。", "Check the service and database migrations.")
    print(
        message("验证器设置已更新，原会话已退出。", "Authenticator updated. Previous sessions have been revoked.")
    )
    if args.action != "disable":
        print(message("下次登录请等待下一个动态码。", "Wait for a new code before signing in."))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

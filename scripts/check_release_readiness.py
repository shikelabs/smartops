"""Read-only release checks inside an installed service. No network probes or secret output."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops_common.license import LicenseTokenError, trusted_license_keys
from aiops_common.mfa import factor_ready


LABELS = {
    "capacity": ("100 台巡检容量（最近 24 个完整周期）", "100-host capacity (last 24 complete windows)"),
    "authentication": ("已启用登录认证", "Authentication enabled"),
    "cookies": ("安全会话 Cookie", "Secure session cookies"),
    "admin_mfa": ("全部启用的管理员已绑定可读取的验证器", "All active administrators have usable MFA bindings"),
    "https": ("已配置 HTTPS 地址", "HTTPS origins configured"),
    "issuer": ("云端签发密钥和公钥匹配", "Cloud issuer matches its public key"),
    "issuer_isolation": ("本地中心未配置或挂载签发密钥", "No issuer key configured or mounted at the Center path"),
    "license": ("当前许可与心跳有效", "Current signed license and heartbeat"),
    "ssh": ("试点资产已登记 SSH 主机密钥", "Pilot asset has a trusted SSH key"),
    "catalog": ("内置操作通过发布方验签", "Built-in operations verified against publisher pin"),
    "write_mode": ("运行阶段与试点变更设置一致", "Runtime and write setting match the pilot"),
}


def _https(address: str) -> bool:
    try:
        parts = urlsplit(address)
        return bool(
            parts.scheme == "https" and parts.hostname and parts.username is None
            and parts.path in ("", "/") and not parts.query and not parts.fragment
            and (parts.port is None or parts.port > 0) and not any(c.isspace() for c in address)
        )
    except ValueError:
        return False


def _pinned(host: str, port: int) -> bool:
    try:
        import asyncssh

        hosts = asyncssh.read_known_hosts(os.environ["SMARTOPS_SSH_KNOWN_HOSTS"])
        keys, authorities, revoked, *_ = hosts.match(host, host, port)
        return any(key not in revoked for key in [*keys, *authorities])
    except (ImportError, ValueError, OSError, KeyError):
        return False


def checks(session: Session, service: str, *, public_url: str = "", asset_id: str = "", writes: bool = False) -> dict[str, bool]:
    if service == "center":
        from center.backend.app.auth.service import cookie_settings
        from center.backend.app.models import User

        admins = select(User).where(User.is_active.is_(True), User.role == "system_admin")
    else:
        from cloud.backend.app.auth.service import cookie_settings
        from cloud.backend.app.models import CloudAdminUser

        admins = select(CloudAdminUser).where(CloudAdminUser.is_active.is_(True))
    accounts = list(session.scalars(admins))
    cookies = cookie_settings()
    result = {
        "authentication": os.getenv("SMARTOPS_AUTH_DISABLED", "0") == "0",
        "cookies": bool(cookies["secure"] and cookies["httponly"] and cookies["samesite"] == "strict"),
        "admin_mfa": bool(accounts) and all(factor_ready(service, account) for account in accounts),
    }
    if service == "cloud":
        from cloud.backend.app.license_signer import load_issuer

        result["https"] = _https(public_url)
        try:
            result["issuer"] = load_issuer().public_key() in trusted_license_keys()
        except LicenseTokenError:
            result["issuer"] = False
        return result

    from center.backend.app.action.playbook_executor import list_playbook_metadata
    from center.backend.app.agents.modes import configured_agent_runtime_mode
    from center.backend.app.license.guard_client import GuardClient
    from center.backend.app.models import Asset

    asset = session.get(Asset, asset_id) if asset_id else None
    license_check = GuardClient.current(session)
    result["https"] = all(_https(os.getenv(key, "")) for key in ("SMARTOPS_PUBLIC_BASE_URL", "SMARTOPS_CLOUD_URL"))
    result["issuer_isolation"] = not os.getenv("SMARTOPS_LICENSE_SIGNING_KEY_FILE") and not Path("/etc/wardfinch/issuer").exists()
    result["license"] = license_check.state.status == "active" and license_check.state.can(
        "playbook_execution" if writes else "collection"
    )
    result["ssh"] = bool(asset and _pinned(asset.ip, asset.ssh_port))
    files = list((Path(__file__).resolve().parents[1] / "playbooks").rglob("*.yaml"))
    result["catalog"] = bool(files) and len(files) == len(list_playbook_metadata())
    if writes:
        result["write_mode"] = configured_agent_runtime_mode() == "active" and os.getenv("SMARTOPS_REMOTE_WRITES_ENABLED") == "1"
    else:
        result["write_mode"] = os.getenv("SMARTOPS_REMOTE_WRITES_ENABLED", "0") == "0"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=("center", "cloud"))
    parser.add_argument("--asset-id", default="", help="Center pilot asset ID")
    parser.add_argument("--capacity-job", help="Check a 100-host Center job scheduled every five minutes")
    parser.add_argument("--writes", action="store_true", help="check an isolated write pilot")
    parser.add_argument("--public-url", default="", help="Cloud HTTPS origin")
    parser.add_argument("--lang", choices=("zh-CN", "en-US"), default="zh-CN")
    args = parser.parse_args()
    english = args.lang == "en-US"
    if args.capacity_job is not None and (args.service != "center" or args.writes or not args.capacity_job.strip()):
        parser.error("Capacity requires a read-only Center job." if english else "容量检查仅适用于本地中心只读巡检任务。")
    if args.service == "center":
        from center.backend.app.db.session import SessionLocal
    else:
        from cloud.backend.app.db.session import SessionLocal

    report = None
    try:
        with SessionLocal() as session:
            results = checks(session, args.service, public_url=args.public_url, asset_id=args.asset_id, writes=args.writes)
            if args.capacity_job:
                from center.backend.app.services.collection_capacity import pilot_report

                report = pilot_report(session, args.capacity_job, datetime.now(timezone.utc))
                results["capacity"] = report["passed"]
    except Exception:
        print("Could not complete local checks." if english else "本地检查未完成，请核对服务和数据库配置。")
        return 1
    for key, passed in results.items():
        print("[OK]" if passed else "[!!]", LABELS[key][int(english)])
    if report is not None:
        print(json.dumps(report, sort_keys=True))
    print("Verify live TLS, sign-in and host identity separately." if english else "请另行现场验证 TLS、登录与主机身份。")
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())

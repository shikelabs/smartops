"""Printable login findings. Accept verified facts only, never raw logs or model text."""

from datetime import datetime, timezone
from html import escape
from typing import Any

from center.backend.app.report.generator import ReportLocale

_STYLE = """
*{box-sizing:border-box}body{margin:0;background:#edf5f5;color:#102d38;font:16px/1.6 system-ui,sans-serif}
article{max-width:760px;margin:32px auto;background:white;border-top:6px solid #187765;padding:36px 44px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;color:#116657;font-weight:700}
h1{font-size:1.7rem;line-height:1.25;margin:1.2em 0 .35em}h2{font-size:1.08rem;margin:1.4em 0 .45em}
p{margin:.4em 0}small,code{font-size:.84rem;color:#435c6a}code{display:block;overflow-wrap:anywhere}
ol{padding-left:1.5em}li{margin-bottom:1em;break-inside:avoid}time{font-variant-numeric:tabular-nums}
aside{border-left:3px solid #bd821c;background:#fff8eb;padding:12px 16px;margin:1em 0}
@media(max-width:600px){article{padding:22px;margin:0 0 10px}}
@page{size:auto;margin:15mm}
@media print{body{background:white}article{margin:0;padding:12pt 0;font-size:10pt;max-width:none}
article+article{break-before:page}h2{break-after:avoid}}
"""

_FINDINGS = {
    "failure_only": ("记录到 SSH 认证失败。", "SSH authentication failed."),
    "login_after_failure": (
        "认证失败后，同一账号从同一来源成功登录。",
        "A successful sign-in followed a failure for the same account and source.",
    ),
    "privilege_change_after_login": (
        "认证失败后，同一账号从同一来源成功登录，随后该账号被加入管理员组。",
        "The same account signed in from the same source after a failure and was then added to an admin group.",
    ),
}
_STEPS = {
    "failure": ("认证失败", "Authentication failed"),
    "success": ("登录成功", "Sign-in succeeded"),
    "privilege_change": ("账号加入管理员组", "Account added to an admin group"),
}
_RISK = {
    "critical": ("严重", "Critical"), "high": ("高", "High"),
    "medium": ("中", "Medium"), "low": ("低", "Low"),
}


def login_report_html(
    review: dict[str, Any], *, revision: int, severity: str, related: int | None, locale: ReportLocale,
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def section(language: str) -> str:
        en = language == "en-US"
        brand = "WardFinch" if en else "玄雀 WardFinch"
        risk = _RISK.get(severity, ("未知", "Unknown"))[en]
        heading = "Sign-in investigation" if en else "登录调查报告"
        meta = f"Risk · {risk} / Evidence revision {revision}" if en else f"风险等级 · {risk} / 证据版本 {revision}"
        lines = [
            f'<article lang="{language}"><header><span>{brand}</span><time>{now}</time></header>',
            f"<h1>{heading}</h1><small>{meta}</small>",
            f'<aside>{_FINDINGS[review["finding"]][en]}</aside>',
            "<p>These records alone do not confirm a compromise.</p>" if en else "<p>现有证据不足以确认入侵。</p>",
            "<h2>Evidence timeline · 30-minute window</h2>" if en else "<h2>证据时间线 · 30 分钟窗口</h2>",
        ]
        if review["timeline"]:
            lines.append("<ol>")
            for step in review["timeline"]:
                at = datetime.fromisoformat(step["occurred_at"]).astimezone(timezone.utc)
                lines.append(
                    f'<li><time>{at:%Y-%m-%d %H:%M:%S} UTC</time> · {_STEPS[step["kind"]][en]}'
                    f'<code>{escape(step["evidence_id"])}</code></li>'
                )
            lines.append("</ol>")
        else:
            lines.append("<p>No reliable event sequence available.</p>" if en else "<p>无法核实事件先后顺序。</p>")
        gaps = int(review["missing_time"])
        if gaps:
            lines.append(f"<p>Failures excluded due to missing timestamps · {gaps}</p>" if en
                         else f"<p>有 {gaps} 条失败记录缺少可信时间，未列入时间线。</p>")
        if related is None:
            lines.append("<p>Cross-host comparison unavailable.</p>" if en else "<p>暂无可核实的跨主机对比结果。</p>")
        else:
            plural = "" if related == 1 else "s"
            lines.append(
                f"<p>Failures from this source appeared on {related} authorized asset{plural} in the original batch. "
                "A shared source does not identify a person.</p>" if en else
                f"<p>原批次中有 {related} 台授权资产记录了同源失败。同一来源无法确认是同一人。</p>"
            )
        lines.extend([
            "<h2>Next steps</h2>" if en else "<h2>复核建议</h2>",
            "<p>Confirm the account owner and compare the sign-in with the change log. "
            "Review any privilege changes. Obtain approval before remediation and verify recovery afterwards.</p>"
            if en else "<p>核实账号归属，对照登录与变更记录，复核权限变化。处置前申请审批，完成后验证恢复情况。</p>",
            "</article>",
        ])
        return "".join(lines)

    languages = ("zh-CN", "en-US") if locale == "both" else (locale,)
    return (
        f'<!doctype html><html lang="{languages[0]}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>WardFinch · SSH · r{revision}</title><style>{_STYLE}</style></head><body>'
        + "".join(section(language) for language in languages) + "</body></html>"
    )

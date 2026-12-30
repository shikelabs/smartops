# 玄雀 WardFinch 主机安全公告更新

## Center 管理员

独立核对发布方 Ed25519 公钥，将其放在 Center 配置目录下的 `trust/security-updates.pem`。安装包验证、许可签发和安全公告分开管理。签名私钥留在发布机。

在安全中心导入已签名的 JSON，或以管理员身份将原始文件 POST 到 `/api/security/updates/import`。自动更新时在部署配置中设置 `SMARTOPS_SECURITY_UPDATE_URL`，指向经批准的 HTTPS 文件地址，重启 Center 后端及调度器。禁止在地址中附带账号、口令、参数和片段。默认不联网同步。配置后启动时及每隔 24 小时检查，手动同步接口仅接受空 POST。请求不携带主机软件清单。

更新后公告页立即按新版本核对。后续软件巡检刷新匹配记录与风险发现。失败保留上一可信版本，过期和未覆盖单列。数据有误时使用已复核的旧内容、较高版本号和新有效期重新签发，`rollback_of` 填写当前版本号。

在[主机巡检指南](host-inspections.md)中查看软件包结论所需的证据。

## 发布方流程

`support_end` 使用 `YYYY-MM-DD` 格式。同一条记录中 CVE 编号不得重复。同一软件包的同一公告可使用一条 `all` 记录，或按架构分别提供互不重叠的记录。

在隔离发布机复核发行版数据。把 [Ubuntu USN](https://documentation.ubuntu.com/security/security-updates/oval/)、[Debian 跟踪记录](https://security-team.debian.org/security_tracker.html)、[Red Hat CSAF/VEX](https://access.redhat.com/security/data) 或衍生版自己的勘误整理为下列格式。保留来源、授权条款、架构与维护分支。禁止直接沿用 RHEL 结论评估衍生版。仓库不附生产公告源和签名密钥。

```json
{
  "schema": "wardfinch-security-v1",
  "version": 42,
  "issued_at": 1798675200,
  "expires_at": 1799280000,
  "rules": [{"rule_id": "log_oom", "severity": "high"}],
  "catalogs": [{
    "distro": "ubuntu", "release": "22.04",
    "notices": [{
      "advisory_id": "DEMO-001", "cves": [], "severity": "medium",
      "package": "example-library", "status": "affected", "fix": "2.0-2"
    }]
  }]
}
```

示例为虚构数据。填写真实复核时间，使用 UTC 秒级时间戳、递增版本号和最长 90 天有效期。每份快照完整替换所有公告，需一次包含所有支持的发行版。可选的 `support_end` 使用 ISO 日期。精确指定发行版和版本，例如 `debian` / `12`、`ubuntu` / `22.04`、`rhel` / `9.4`、`rocky` 或 `almalinux`。没有资料时不推断维护周期。

Debian 与 Ubuntu 使用源包和 [Debian 版本顺序](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version)。RPM 系使用二进制包名和 [RPM EVR 顺序](https://rpm.org/docs/6.0.x/man/rpm-version.7)。有架构限制时填写 `arch`。保留厂商修订号和 epoch。来源或适用性不明确时填写 `review`，厂商明确不受影响时填写 `not_affected`，明确受影响时填写 `affected` 并在有修复版本时填写 `fix`。未匹配的软件包与手工安装组件保留覆盖缺口。包已更新后仍要核实实际运行版本。

```sh
python -m scripts.build_security_updates --manifest reviewed.json \
  --private-key "$PUBLISHER_KEY_FILE" --output wardfinch-security.json
```

私钥文件权限为 0600。输出文件不覆盖已有文件，两种交付路径均限 32 MiB。更新包只能调整固定检查的严重性，不下发可执行规则。发布前在隔离 Center 验证。

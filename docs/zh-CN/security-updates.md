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
  "schema": "wardfinch-security-v2",
  "version": 42,
  "issued_at": 1798675200,
  "expires_at": 1799280000,
  "rules": [{"rule_id": "log_oom", "severity": "high"}],
  "catalogs": [{
    "distro": "ubuntu", "release": "22.04",
    "lifecycle": [{
      "package": "example-library", "start": "1.0", "before": "2.0",
      "support_end": "2026-11-30"
    }],
    "notices": [{
      "advisory_id": "DEMO-001", "cves": [], "severity": "medium",
      "package": "example-library", "status": "affected", "fix": "2.0-2"
    }]
  }]
}
```

示例为虚构数据。填写真实复核时间，使用 UTC 秒级时间戳、递增版本号和最长 90 天有效期。每份快照完整替换所有公告，需一次包含所有支持的发行版。可选的 `support_end` 使用 ISO 日期。精确指定发行版和版本，例如 `debian` / `12`、`ubuntu` / `22.04`、`rhel` / `9.4`、`rocky` 或 `almalinux`。没有资料时不推断维护周期。

Debian 与 Ubuntu 使用源包和 [Debian 版本顺序](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version)。RPM 系使用二进制包名和 [RPM EVR 顺序](https://rpm.org/docs/6.0.x/man/rpm-version.7)。有架构限制时填写 `arch`。保留厂商修订号和 epoch。来源或适用性不明确时填写 `review`，厂商明确不受影响时填写 `not_affected`，明确受影响时填写 `affected` 并在有修复版本时填写 `fix`。未匹配的软件包与手工安装组件保留覆盖缺口。包已更新后仍要核实实际运行版本。

## 准备公告与生命周期数据

仅接受 `wardfinch-security-v2`。`lifecycle` 按包划分互不重叠的版本区间，包含 `start`，不含 `before`。`support_end` 是厂商支持的最后一天。软件包停止支持与存在已知漏洞分别判断。缺失区间或厂商决定时保留未知状态。

可在隔离发布机上使用 [Vunnel 0.69.0](https://pypi.org/project/vunnel/0.69.0/) 导出的 OS 记录和 [CISA KEV](https://github.com/cisagov/kev-data) 的公开 JSON。Vunnel 需要 Python 3.13 至 3.15。下方准备工具直接读取静态文件，无需安装 Vunnel。先按示例准备 `base.json`，将本次由 Vunnel 提供的 `notices` 置为 `[]`，省略 `kev` 和 `vendor_sha256`。签发时间不得早于 KEV 的 `dateReleased`。

```sh
python -m scripts.prepare_security_updates --manifest base.json \
  --kev known_exploited_vulnerabilities.json \
  --vunnel ubuntu:22.04=/frozen/ubuntu/results.db --output for-review.json
```

每个精确命名空间可传一次 `--vunnel`。支持 Debian、Ubuntu 的 OS 1.1.0 和 RHEL 的 OS 1.1.2 封装。使用已关闭且无 WAL 或回滚日志的 `results.db`，也可使用单个 JSON 或只含导出记录的目录。工具按顺序对每条原始记录的 8 字节大端长度和内容计算 SHA-256，另存 KEV 原文件散列。每个目录上限 14 万条公告。超限时重新审核发布范围，禁止静默截断。

核对来源、厂商例外、架构和维护分支。模块、版本范围或冲突修复等无法明确归属时交给人工复核。KEV 仅提升已确认仍受影响条目的处理优先级。缺少 KEV 时状态未知。复核 `for-review.json` 后将批准的完整清单保存为 `reviewed.json`。组件维护成本见[安全组件接入](security-integrations.md)。

## 签发

```sh
python -m scripts.build_security_updates --manifest reviewed.json \
  --private-key "$PUBLISHER_KEY_FILE" --output wardfinch-security.json
```

私钥文件权限为 0600。输出文件不覆盖已有文件，两种交付路径均限 32 MiB。更新包只能调整固定检查的严重性，不下发可执行规则。发布前在隔离 Center 验证。

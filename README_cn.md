# 玄雀 WardFinch

[English](README.md) · **简体中文** · [实施计划](docs/zh-CN/implementation-plan.md) · [V2.1 主机巡检进度](docs/zh-CN/implementation-plan.md#7-v21-主机综合巡检待办)

**许可声明** · Copyright (c) 2026-2030 ShikeLabs。符合 [SLNC-1.0](LICENSE) 条件的用户可免费进行非商业学习、修改及再分发。许可包含 AI 企业排除条款。商业使用须[单独取得书面授权](COMMERCIAL.md)。[中文参考译本](LICENSE.zh-CN.md)

**面向中小企业和系统集成商的 AI 运维与安全管家。** 打开管家简报，查看业务系统是否正常、哪些风险需要处理。玄雀通过只读 SSH 巡检 Linux 主机，检查资源、异常日志、配置变化和软件版本，也提供 Nginx 和 Caddy 专项巡检。

[快速上手](docs/zh-CN/quick-start.md) · [检查范围](#自动巡检与安全检测) · [离线界面预览](docs/wardfinch-preview.html#zh-CN/brief) · [架构与产品设计评审](docs/zh-CN/design-review.md) · [品牌标志](docs/brand/preview.html) · [产品路线图](#产品路线图)

![玄雀管家简报分开展示运维状态和身份安全](docs/images/wardfinch-brief-zh-CN.png)

*截图来自 `wardfinch` 开发分支，使用模拟数据。本地中心和云授权后台可切换简体中文和英文。已有 SmartOps 服务名、安装路径和 `SMARTOPS_*` 变量名保留。旧激活码和许可令牌的迁移见[快速上手](docs/zh-CN/quick-start.md)。*

## 从风险提示到处置决策

示例中有一项巡检未完成，三台资产有近期认证记录。从**查看安全覆盖**进入**安全中心**，按主机筛选并选择**打开调查**，即可查看风险依据。也可以从**事件与调查**查看同一详情。

![登录调查详情显示证据时间线、缺失的时间信息和同一来源涉及的授权资产数](docs/images/wardfinch-review-zh-CN.png)

在 `diagnosis` 或 `active` 阶段，本地规则可以关联同一账号、同一来源的 SSH 认证失败和成功登录，以及之后的管理员组变更。只有采集前 30 分钟内时间可信的记录才能用于判断先后。同一主机上的调查可跨同一任务的成功批次延续。关联主机数只统计首次失败批次中仍在授权范围内的资产。现有证据不足以确认入侵，应先核实账号归属及变更记录。

如果确认需要变更，运维人员可以针对受支持的 Playbook 发起审批，由另一位系统管理员在 30 分钟内到控制台作出一次决定，无需会签。执行后可查看验证结果和审计记录。如果远端执行结果不确定，系统不会自动重试写操作，需先核实远端状态。

## 自动巡检与安全检测

### Linux 主机巡检

管理员按主机选择[巡检档位](docs/zh-CN/host-inspections.md)。四个基础档和三个可选 Web 档共覆盖 **17 项只读检查、43 条去重规则**。主机无需安装代理。

| 频率 | 巡检档位 | 主要检查内容 |
| --- | --- | --- |
| 每 5 分钟 | 健康与日志 | CPU、内存、磁盘、服务状态，以及内存耗尽、I/O 错误和进程崩溃等日志 |
| 每 30 分钟 | 身份与配置 | 认证异常、本地账号与权限、SSH 设置、关键文件、TCP 监听和防火墙摘要 |
| 每 6 小时 | 软件清单 | 发行版、内核、dpkg 或 RPM 软件包变更及 15 类关键组件的版本证据 |
| 每天 | 每日对账 | 重新核对软件清单，检查系统重启标记 |
| 每个选用的服务每 5 分钟 | Web 请求 | Nginx、Caddy、Apache 的 401/403、集中 404、429 和 5xx 计数。请求原文留在主机。 |

在「主机 → 软件」查看 OpenSSH、Nginx、Java 等组件的已安装版本和运行版本证据。仅凭进程名无法判断运行版本。展开「组件暂无证据」查看还需要核实的组件。

在「安全公告」按包名、源包、公告编号或 CVE 检索。Center 未预设生产公告源。请先核实发布方公钥，再[配置 HTTPS 更新或导入离线签名公告](docs/zh-CN/security-updates.md)。**未匹配到适用公告的软件包，安全状态仍然未知。**

用 KEV 筛选已知存在在野利用、厂商确认仍受影响的项目，单独检查软件包支持期限。[安全组件接入](docs/zh-CN/security-integrations.md)说明如何准备签名公告，导入 CycloneDX、ECS 和 SARIF 摘要，以及在本地检查 Agent 或 MCP 配置。外部报告仅用于人工复核。

![示例主机有一个软件包受影响，另有两个软件包未匹配到适用公告](docs/images/wardfinch-advisories-zh-CN.png)

### 独立采集模板

「自动巡检」中的[采集模板](center/backend/app/collector/templates.py)使用 [11 条内置规则](aiops_common/rules.py)，可单独启用。

| 支持的资产 | 内置检测项 | 规则数 |
| --- | --- | ---: |
| Linux 主机 | SSH 密码登录失败、磁盘使用率超出阈值 | 2 |
| Nginx | HTTP 5xx 响应、上游超时、服务未运行、配置校验失败 | 4 |
| Caddy | HTTP 5xx 响应、上游异常、TLS 证书异常、服务未运行、配置校验失败 | 5 |

在「安全中心 → 检测规则」分别查看主机巡检和采集模板的覆盖范围。Linux 支持文本日志和 journald。数据库、容器、网络设备和云账号可以登记到资产目录，专项巡检需要相应的适配器。

### 日常使用

- **复核风险。** 在「主机巡检 → 风险」查看证据、缺口和关联记录。管理员可以设置有期限的维护或例外。整改后重新巡检，用新证据确认恢复。主机巡检报告支持按日或近七天汇总并导出 CSV。

- **主机基线。** 可单独启用 Linux 文件巡检。管理员核对首次结果后，后续巡检会标出关键文件变化。简报可直达复核页。恢复上一版仅更新比对标准。
- **网络监听。** 单独启用 Linux TCP 监听巡检，对比同一任务最近两次的分类数量。全地址监听增加时核对服务变更和防火墙策略。地址和端口清单留在主机上。
- **定时巡检。** 将资产加入已启用的定时计划。简报按计划统计最近一次自动运行的结果，手动运行不会覆盖它。日志源不可用、计划逾期和采集不完整都会提示。
- **主动汇报。** [群通知](docs/zh-CN/quick-start.md#群通知)支持钉钉、企业微信、飞书 / Lark 和 Telegram。群里只发提醒，登录控制台后查看与处理。SMTP 邮件单独配置。本地中心支持用中文或英文查看周报，也可导出双语 HTML。
- **AI 诊断。** 本地规则无需调用模型即可发现异常。启用托管 AI 后，简报只展示与当前证据版本匹配的最终分析。

## 架构与数据边界

客户在自己的 Linux 环境部署 [玄雀本地中心](deploy/docker-compose/docker-compose.center.yaml)，服务方运行 [玄雀云授权后台](deploy/docker-compose/docker-compose.cloud.yaml)，管理许可证、安装实例心跳、额度和模型路由。

```mermaid
flowchart TB
    subgraph Local["客户环境 · 本地中心"]
        Jobs["巡检计划"] --> Collect["观测采集"]
        Collect --> Detect["规则检测"]
        Detect --> Brief["管家简报"]
        Detect --> Review["总控与诊断"]
        Review --> Brief
        Brief -->|发起变更请求| Approve["人工审批"]
        Approve -->|批准| Run["执行剧本与验证"]
        Run --> Audit["结果与审计记录"]
    end
    subgraph Managed["服务方环境 · 云授权后台"]
        Gateway["托管 AI 网关"]
        License["许可证与额度校验"] --> Gateway
    end
    Review <-->|选取的上下文与分析结果| Gateway
```

- **本地与云端。** 原始日志和 SSH 凭据保存在本地中心。托管 AI 根据数据策略将选取的诊断上下文发送至云端网关。供应商 API Key 仅保存在云端。详见 [AI 凭据安全说明](docs/ai_credential_security.md)。
- **受控执行。** 系统使用签名的 R1 Playbook 和独立动作队列。执行中心按版本化风险策略评估请求。变更获批后，Agent 只能通过 MCP 调用本次获准的注册工具。模型没有直接访问服务器 Shell 的权限。Center 由 Python 代码在线校验许可、策略、授权和操作模板。当前 Rust Guard 仅报告进程状态。详见[架构与性能复核](docs/zh-CN/architecture-review.md)。
- **七个 Agent。** 总控、观测、检测、诊断、审批、执行验证和交互各有分工。总控使用确定性状态机安排任务，交互 Agent 按固定模板生成单向提醒。

远程变更默认关闭。`SMARTOPS_REMOTE_WRITES_ENABLED=1` 和有效 `active` 阶段是试点变更的必要条件。旧版升级需由 Cloud 管理员更换激活码并换签令牌。请先按[快速上手](docs/zh-CN/quick-start.md)核对许可公钥和 SSH 主机身份。

首次安装时 Agent 接管模式为 `off`。实际阶段取 `SMARTOPS_AGENT_RUNTIME_MODE` 和 `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE` 中较低的一项，按 `off → shadow → diagnosis → active` 逐级验收。诊断 Agent 要求阶段达到 `diagnosis` 或 `active`，且许可证授予 `ai_analysis`。审批和执行验证 Agent 仅在 `active` 模式下接管。管理员可在「系统设置 → 运行配置 → 多 Agent 运行状态」核对阶段和角色。

## 安装与首次巡检

1. **选择安装包。** 客户使用 `smartops-center-linux-amd64-<version>.run`，服务方在独立主机上使用 `smartops-cloud-linux-amd64-<version>.run`。运行环境需要 Linux amd64、Docker Engine 24 或更高版本和 Docker Compose v2。
2. **先校验，再安装。** 在云授权后台「发布包」生成首次安装命令。先核对整包校验值，运行 `verify --require-signed` 和 `check --cloud-url`，随后按[单文件安装包部署指南](docs/single_package_deployment_guide.md)校验签名、填写配置、安装并检查健康状态。将 `SMARTOPS_CLOUD_URL` 指向专用网络上的云端 API 地址。两端后端 API、PostgreSQL 和 Redis 均不应直接暴露到公网。详见[分离部署说明](docs/split_deployment_guide.md)。
3. **接入第一台资产。** 按[管家简报引导](docs/zh-CN/quick-start.md)确认许可，接入一台授权的 Linux 主机并测试只读连接。
4. **启用主机巡检。** 管理员打开「安全中心 → 主机巡检 → 新建巡检配置」，选择这台主机和需要的档位。点击「预览采集」，核对权限与范围后选择「启用巡检配置」。
5. **核对采集结果。** 在「巡检配置」中逐档选择「立即运行」。打开「主机 → 检查项」查看权限不足或工具缺失等提示。CPU、I/O 等待和日志连续性至少需要两次采集。证据齐全的主机也可能存在高风险。
6. **按需添加模板。** 在「自动巡检」中单独创建 Linux、Nginx 或 Caddy 定时任务。首次定时执行后，到「管家简报」确认自动巡检状态。

完整验收步骤见[部署指南](docs/deployment_guide.md)，后续版本维护见[升级指南](docs/upgrade_guide.md)。

## 产品路线图

[100 台模拟主机的本地验收](docs/zh-CN/implementation-plan.md#det-17-容量实测)覆盖连续 24 个五分钟窗口。复测共核验 12,700 条回执，无漏检、重复或积压。客户网络负载和真实发行版公告覆盖仍需现场验证。详见[架构与性能复核](docs/zh-CN/architecture-review.md)。

| 阶段 | 能力范围 |
| --- | --- |
| 分支已实现 | Linux 和 Web 巡检、签名公告、软件支持期、外部报告摘要、调查证据与反证、风险复核和双语提醒。远程变更默认关闭。 |
| 待验证和扩展 | 各发行版公告覆盖、更多账号的 SSH 授权、条件配置，以及跨主机关联线索的准确性。 |
| 后续规划 | 数据库和容器专项检查、应用依赖逐项评估、证书与备份检查、变更影响评估。 |

[专项检测 Agent 架构设计](docs/agent_architecture.md#专项检测-agent-架构设计)中的九个专项将共享现有运行时，目前仍处于设计阶段。

## 开发与发布

安装 Pandoc 后，在仓库根目录执行 `python scripts/build_design_kit.py` 可生成 `dist/WardFinch-Design-Kit.zip`。解压后打开 `WardFinch/index.html`，即可离线浏览双语界面、标志、设计与架构评审、实施计划、快速上手、主机巡检和安全公告更新指南。阅读时无需安装 Pandoc。

准备 Python 3.11 或更高版本、[本地中心依赖](center/backend/pyproject.toml)、[云端依赖](cloud/backend/pyproject.toml)、pytest、Rust/Cargo、Node.js 和 pnpm。在仓库根目录运行以下检查。

```bash
python .agents/skills/smartops-development/scripts/check_agent_invariants.py
python -m pytest
(cd guard && cargo test)
(cd center/frontend && pnpm install && pnpm run build)
(cd cloud/frontend && pnpm install && pnpm run build)
```

两个前端构建完成后，用本机 Chrome 执行 `tests/ui` 中的双语界面回归。测试只使用合成记录，拦截外部请求。设置 `CHROME_BIN` 指定 Chromium 路径，或设置 `WARDFINCH_SCREENSHOTS` 指向临时目录以保留截图。

```bash
(cd tests/ui && pnpm install --frozen-lockfile --ignore-scripts && pnpm test)
```

登录调查、覆盖率和通知测试默认使用开启外键的 SQLite。可将 `SMARTOPS_TEST_POSTGRES_URL` 指向**已迁移、可丢弃的空白 Center 测试库**，在独立事务中复测 PostgreSQL。不要使用客户数据库。

构建签名安装包时，先按[发布说明](deploy/release/README.md)将 `SMARTOPS_RELEASE_SIGNING_KEY` 指向仓库外的私钥文件。

```bash
deploy/release/build_cloud_bundle.sh dist
deploy/release/build_center_bundle.sh dist
```

提交改动前请阅读[协作指南](AGENTS.md)。产品演示流程见 [Demo 交付指南](docs/demo_delivery_guide.md)。

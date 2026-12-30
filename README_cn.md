# 玄雀 WardFinch

[English](README.md) · **简体中文** · [V2.0 实施计划](docs/zh-CN/implementation-plan.md)

**许可声明** · Copyright (c) 2026-2030 ShikeLabs。符合 [SLNC-1.0](LICENSE) 条件的用户可免费进行非商业学习、修改及再分发。许可包含 AI 企业排除条款。商业使用须[单独取得书面授权](COMMERCIAL.md)。[中文参考译本](LICENSE.zh-CN.md)

**面向中小企业和系统集成商的 AI 运维与安全管家。** 玄雀按计划巡检 Linux 主机、Nginx 和 Caddy。管家简报会告诉你哪些巡检已经完成、哪些资产缺少证据、哪些风险需要你处理。

[离线界面预览](docs/wardfinch-preview.html#zh-CN/brief) · [快速上手](docs/zh-CN/quick-start.md) · [架构与产品设计评审](docs/zh-CN/design-review.md) · [品牌标志](docs/brand/preview.html) · [产品路线图](#产品路线图)

![玄雀管家简报分开展示运维状态和身份安全](docs/images/wardfinch-brief-zh-CN.png)

*截图来自 `wardfinch` 开发分支，使用模拟数据。本地中心和云授权后台可切换简体中文和英文。已有 SmartOps 服务名、安装路径和 `SMARTOPS_*` 变量名保留。旧激活码和许可令牌的迁移见[快速上手](docs/zh-CN/quick-start.md)。*

## 从风险提示到处置决策

示例中有一项巡检未完成，三台资产有近期认证记录。从**查看安全覆盖**进入**安全中心**，按主机筛选并选择**打开调查**，即可查看风险依据。也可以从**事件与调查**查看同一详情。

![登录调查详情显示证据时间线、缺失的时间信息和同一来源涉及的授权资产数](docs/images/wardfinch-review-zh-CN.png)

在 `diagnosis` 或 `active` 阶段，本地规则可以关联同一账号、同一来源的 SSH 认证失败和成功登录，以及之后的管理员组变更。只有采集前 30 分钟内时间可信的记录才能用于判断先后。同一主机上的调查可跨同一任务的成功批次延续。关联主机数只统计首次失败批次中仍在授权范围内的资产。现有证据不足以确认入侵，应先核实账号归属及变更记录。

如果确认需要变更，运维人员可以针对受支持的 Playbook 发起审批，由另一位系统管理员在 30 分钟内到控制台作出一次决定，无需会签。执行后可查看验证结果和审计记录。如果远端执行结果不确定，系统不会自动重试写操作，需先核实远端状态。

## 自动巡检与安全检测

[Linux 主机巡检](docs/zh-CN/host-inspections.md)新增 38 条独立的本地规则，覆盖健康、日志、身份、配置和软件。在「安全中心 → 主机巡检」选择主机，预览后启用。Center 在本地对照[已签名的厂商公告数据](docs/zh-CN/security-updates.md)核对软件包。配置可信来源或导入签名文件后才能查看公告覆盖情况。

原有的采集模板仍可独立使用。

| 支持的资产 | 内置检测项 | 规则数 |
| --- | --- | ---: |
| Linux 主机 | SSH 密码登录失败、磁盘使用率超出阈值 | 2 |
| Nginx | HTTP 5xx 响应、上游超时、服务未运行、配置校验失败 | 4 |
| Caddy | HTTP 5xx 响应、上游异常、TLS 证书异常、服务未运行、配置校验失败 | 5 |

现有[采集模板](center/backend/app/collector/templates.py)为 [11 条内置规则](aiops_common/rules.py)提供数据。在「安全中心 → 检测规则」查看版本、证据来源和定时计划范围。Linux 支持传统文本日志和 journald。数据库、容器、网络设备和云账号等也可以登记到资产目录，自动巡检需要相应的适配器。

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
4. **确认自动采集。** 在**自动巡检**中创建并启用定时计划。运行一次，查看**安全中心**的认证证据。首次定时调度后核对**管家简报**的自动巡检状态。需要在后台以外接收提醒时，配置通知渠道。

完整验收步骤及旧版在线包的兼容部署方式见[部署指南](docs/deployment_guide.md)。已有环境请参考[升级指南](docs/upgrade_guide.md)。

## 产品路线图

[100 台试点](docs/zh-CN/implementation-plan.md)仅安排只读巡检。[第三轮复核](docs/zh-CN/architecture-review.md)列出了本地实测结果，以及客户网络、首次使用、调查准确度和发布签名的待验项。远程变更默认关闭。

| 阶段 | 能力范围 |
| --- | --- |
| 已实现 | 管家简报、定时采集、统一检测 Agent、按许可提供的 AI 诊断、人工审批、受控执行、结果验证和报告。 |
| 分支预览 | 安装预检、首次巡检引导、Linux 身份与文件检查、跨主机登录调查及文件与监听证据复核、双语提醒、投递记录和周报。 |
| 设计提案 | 在现有检测 Agent 下划分九个专项。首批拟验证身份和主机安全，再接入网络和日志分析。后续覆盖容器、补丁管理、数据库、Web 服务和性能分析。 |
| 后续规划 | 跨巡检批次关联多台主机的风险发现，评估变更对业务依赖的影响，整改后复核相关服务。 |

[专项检测 Agent 架构设计](docs/agent_architecture.md#专项检测-agent-架构设计)说明了九个专项如何共享运行时并独立调度。目前这些专项尚未接入生产。

## 开发与发布

安装 Pandoc 后，在仓库根目录执行 `python scripts/build_design_kit.py` 可生成 `dist/WardFinch-Design-Kit.zip`。解压后打开 `WardFinch/index.html`，即可离线查看双语界面、标志、设计与架构评审、实施计划和快速上手指南。阅读时无需安装 Pandoc。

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

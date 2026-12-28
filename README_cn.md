# SmartOps

[English](README.md) · **简体中文**

**你的 AI 运维管家。** SmartOps 按计划巡检 Linux 主机、Nginx 和 Caddy，将相关异常归并为事件，在管家简报中优先展示需要你判断和处理的问题。适用于系统集成商和中小企业运维团队。

[安装本地中心](docs/single_package_deployment_guide.md) · [Agent 架构设计](docs/agent_architecture.md) · [产品路线图](#产品路线图)

![SmartOps 管家简报显示两台入口网关出现 Nginx 上游超时，并列出最近的自动巡检结果](docs/images/center-brief.jpg)

*两张截图均来自当前版本的本地中心。资产、事件和 AI 分析使用演示数据。两个管理后台均使用简体中文。*

## 从风险提示到处置决策

图中的三个巡检计划都采集成功了，为什么首页仍然提示高风险？因为**采集成功只说明拿到了检查结果**。这次结果显示，两台入口网关在同一时段出现了 Nginx 上游超时。

点击**查看事件中心**，找到对应事件并选择**查看详情**。示例中的 AI 分析建议先核对应用响应时间和最近的发布记录。此时没有需要执行的服务器变更，值班人员可以先排查原因。

![同一 Nginx 上游超时事件的详情，展示关联资产、可能原因和处理建议](docs/images/center-incident.jpg)

如果确认需要变更，运维人员可以针对受支持的 Playbook 发起审批，由系统管理员在控制台作出决定。执行后可查看验证结果和审计记录。如果远端执行结果不确定，系统不会自动重试写操作，需先核实远端状态。

## 自动巡检与安全检测

| 支持的资产 | 内置检测项 | 规则数 |
| --- | --- | ---: |
| Linux 主机 | SSH 密码登录失败、磁盘使用率超出阈值 | 2 |
| Nginx | HTTP 5xx 响应、上游超时、服务未运行、配置校验失败 | 4 |
| Caddy | HTTP 5xx 响应、上游异常、TLS 证书异常、服务未运行、配置校验失败 | 5 |

现有[采集模板](center/backend/app/collector/templates.py)为 [11 条内置规则](aiops_common/rules.py)提供数据。Linux 支持传统文本日志和 journald。数据库、容器、网络设备和云账号等也可以登记到资产目录，自动巡检需要相应的适配器。

- **定时巡检。** 将资产加入已启用的定时计划。简报按计划统计最近一次自动运行的结果，手动运行不会覆盖它。日志源不可用、计划逾期和采集不完整都会提示。
- **主动汇报。** 配置消息通道或 SMTP 通知策略后，可以接收事件提醒。本地中心还提供操作历史和中文周报。
- **AI 诊断。** 本地规则无需调用模型即可发现异常。启用托管 AI 后，简报只展示与当前证据版本匹配的最终分析。

## 架构与数据边界

客户在自己的 Linux 环境部署 [SmartOps 本地中心](deploy/docker-compose/docker-compose.center.yaml)，服务方运行 [SmartOps 云授权后台](deploy/docker-compose/docker-compose.cloud.yaml)，管理许可证、安装实例心跳、额度和模型路由。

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
- **受控执行。** 系统使用签名的 R1 Playbook 和独立动作队列。执行中心按版本化风险策略评估请求。变更获批后，Agent 只能通过 MCP 调用本次获准的注册工具。模型没有直接访问服务器 Shell 的权限。Rust Guard 负责许可证、能力、额度和签名校验。
- **七个 Agent。** 总控、观测、检测、诊断、审批、执行验证和交互各有分工。总控使用确定性状态机安排任务，交互 Agent 处理已绑定的单聊消息。

首次安装时 Agent 接管模式为 `off`。实际阶段取 `SMARTOPS_AGENT_RUNTIME_MODE` 和 `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE` 中较低的一项，按 `off → shadow → diagnosis → active` 逐级验收。诊断和交互 Agent 要求阶段达到 `diagnosis` 或 `active`，且许可证授予 `ai_analysis`。审批和执行验证 Agent 仅在 `active` 模式下接管。

## 安装与首次巡检

1. **选择安装包。** 客户使用 `smartops-center-linux-amd64-<version>.run`，服务方在独立主机上使用 `smartops-cloud-linux-amd64-<version>.run`。运行环境需要 Linux amd64、Docker Engine 24 或更高版本和 Docker Compose v2。
2. **先校验，再安装。** 按[单文件安装包部署指南](docs/single_package_deployment_guide.md)校验签名、填写配置、安装并检查健康状态。将 `SMARTOPS_CLOUD_URL` 指向专用网络上的云端 API 地址。两端后端 API、PostgreSQL 和 Redis 均不应直接暴露到公网。详见[分离部署说明](docs/split_deployment_guide.md)。
3. **接入第一台资产。** 从**管家简报**进入**控制台**，激活许可证并确认心跳。添加受支持的资产，绑定 SSH 凭据并测试连接。
4. **确认自动采集。** 在**巡检任务**中创建并启用定时计划。等待首次调度完成，在**巡检记录**中核对结果，再回到管家简报确认覆盖数量。需要在后台以外接收提醒时，配置通知渠道。

完整验收步骤及旧版在线包的兼容部署方式见[部署指南](docs/deployment_guide.md)。已有环境请参考[升级指南](docs/upgrade_guide.md)。

## 产品路线图

| 阶段 | 能力范围 |
| --- | --- |
| 已实现 | 管家简报、定时采集、统一检测 Agent、按许可提供的 AI 诊断、人工审批、受控执行、结果验证和报告。 |
| 设计提案 | 在现有检测 Agent 下划分九个专项。首批拟验证身份安全、网络安全和容器安全，其余方向为主机安全、补丁管理、数据库、Web 服务、性能分析和日志分析。 |
| 后续规划 | 关联多台主机的风险发现，评估变更对业务依赖的影响，整改后复核相关服务。 |

[专项检测 Agent 架构设计](docs/agent_architecture.md#专项检测-agent-架构设计)说明了九个专项如何共享运行时并独立调度。目前这些专项尚未接入生产。

## 开发与发布

准备 Python 3.11 或更高版本、[本地中心依赖](center/backend/pyproject.toml)、[云端依赖](cloud/backend/pyproject.toml)、pytest、Rust/Cargo、Node.js 和 pnpm。在仓库根目录运行以下检查。

```bash
python .agents/skills/smartops-development/scripts/check_agent_invariants.py
python -m pytest
(cd guard && cargo test)
(cd center/frontend && pnpm install && pnpm run build)
(cd cloud/frontend && pnpm install && pnpm run build)
```

构建签名安装包时，先按[发布说明](deploy/release/README.md)将 `SMARTOPS_RELEASE_SIGNING_KEY` 指向仓库外的私钥文件。

```bash
deploy/release/build_cloud_bundle.sh dist
deploy/release/build_center_bundle.sh dist
```

提交改动前请阅读[协作指南](AGENTS.md)。产品演示流程见 [Demo 交付指南](docs/demo_delivery_guide.md)。

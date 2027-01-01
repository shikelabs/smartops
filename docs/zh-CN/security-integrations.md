# 玄雀 WardFinch 安全组件接入

通过[主机巡检](host-inspections.md)在本地检测异常，通过[签名公告](security-updates.md)核对厂商对软件版本的判断。如果已有某台授权主机的补充证据，可以导入外部报告。三种方式都无需给 Center 增加常驻服务、Cloud 模型或入站 Webhook。

## 选择需要维护的组件

| 输入来源 | 上游许可证 | 部署与维护成本 |
| --- | --- | --- |
| [Vunnel](https://github.com/anchore/vunnel) 发行版数据 | Apache-2.0 | 仅发布机使用。冻结厂商输入、复核公告，预留数据库空间。上游更新后重新校验转换器。 |
| [CISA KEV](https://github.com/cisagov/kev-data) | CC0-1.0 | 每次发布准备一份 JSON。签名前核对来源、日期、条数和摘要。 |
| [Syft](https://github.com/anchore/syft) 等 CycloneDX 生成工具 | Syft 为 Apache-2.0 | 在可信构建机生成软件物料清单。每次发布更新清单，并核对实际部署的镜像或制品。 |
| ECS 事件摘要，参考 [SableWarden](https://github.com/SableWarden/sablewarden) | SableWarden 为 Apache-2.0 | 优先复用现有事件平台的脱敏导出。按下方字段映射并验证样本。单独部署反向代理还需承担流量转发、存储和补丁成本。 |
| [Tricut](https://github.com/S3096/tricut) 等 SARIF 生成工具 | Tricut 为 Apache-2.0 | 离线复核静态检查结果。内置配置检查只需仓库的 Python 依赖。 |

玄雀通过文件格式对接，不会在客户主机上安装或启动上述工具。实际使用前，分别核对所选版本、数据源、规则和再分发条款。在生成端固定并校验工具版本。切换提供方前先用脱敏样本验证字段。上游的 AI 和可选联网能力均不在本次接入范围内。

## 为单台主机导入证据

1. 在「安全中心 → 主机巡检」预览并启用相应档位。CycloneDX 需要「软件清单」，ECS 和 SARIF 需要「身份与配置」。文件本身无法证明资产归属，请独立核对实际连接目标和文件来源。
2. 传输前移除凭据、个人信息、原始请求和内部路径。在「主机」选择目标，打开「外部报告」，选择格式并确认导入。禁止上传 Agent 原始配置。
3. 分别核对报告时间和导入时间。报告时间超过七天会标记为过期，时间缺失或在未来会显示未知。处理报告中的 CVE 前先查阅厂商公告。

![在示例主机上复核外部报告摘要](../images/wardfinch-external-zh-CN.png)

仅接收未压缩的 UTF-8 文件，每份上限 4 MiB。Center 按主机、格式保留最新摘要、文件散列、时间和审计信息。停用对应档位会删除摘要。使用当前修订号重复上传相同字节不会刷新时间。导入不能填补巡检缺口，不触发风险发现、通知、模型调用、审批或执行。

| 格式 | 支持范围与解读 |
| --- | --- |
| `cyclonedx` | [CycloneDX JSON](https://cyclonedx.org/specification/overview/) 1.4 至 1.7。含子项最多 5,000 个组件，另允许 5,000 条漏洞记录。统计版本声明、已识别的包 URL 类型和通过组件引用关联的 CVE。最多展示 50 个不同编号。排除项和未关联项单独计数。 仅对明确版本作判断，版本范围和冲突状态计入未关联项。 |
| `ecs` | [ECS](https://www.elastic.co/docs/reference/ecs/ecs-event) JSONL。最多 5,000 行，每行 64 KiB，跨度不超过七天。提供 `@timestamp` 和 `event.kind`（`alert` 或 `event`），可附分类数组及 0 至 100 的 `event.risk_score_norm`。嵌套和点分字段选一种。不同厂商的严重度不直接换算。 |
| `sarif` | [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) 2.1.0 JSON。最多 100 次运行、5,000 条结果。复核各级别数量、抑制项和已识别的玄雀规则。工具明确报告执行失败时整份拒收。 待定或已拒绝的抑制申请仍计入结果。 |

具备采集许可的管理员可通过 `GET /api/assets/{asset_id}/inspection/reports` 取得各格式的修订号。`revision` 为空表示档位不可用。向同一路径追加 `/{kind}`，POST 原始内容，设置 `Content-Type: application/json` 和 `If-Match: "<revision>"`。遇到 HTTP 409 先重新打开主机，核对授权范围、修订号和报告时间。

## 本地检查 Agent 或 MCP 配置

在保存配置的机器上进入仓库根目录执行以下命令。限制输出目录的访问权限。

```sh
python -m scripts.audit_agent_config ./settings.json > ./review.sarif
```

提供含 `mcpServers` 或 `servers` 的单个 JSON 对象，上限 500 项、1 MiB。检查范围包括明文传输、疑似硬编码凭据、本地命令、全量工具授权和无法识别的连接配置。检查期间不启动服务、不展开变量、不连接任何端点。请在本机复核原配置。零条结果不能证明配置安全。

## 验证检测与调查质量

运行 `python -m tests.verify_web_detection` 检验合成日志窗口。将证据缺口与漏报分开核算。使用 `python -m scripts.compare_investigations paired.json` 比较同一批匿名案例的人工、单次模型和有限轮次调查。每个案例共享参考结论，各组独立判读。填写实测耗时和以微美元计的模型费用，不输入证据正文，也不根据模型名称推算成本。控制台只在有用量数据时展示实际 Token。

# SmartOps 界面与 AI 安全设计审查

审查日期为 2026-12-27，代码基线为 `1e1c35e`。本次只更新文档。建议在扩大 Agent 写操作范围前，先处理旧审批缺少执行快照的问题。其次，让审批人看清操作目标，并让值班人员能区分“执行失败”和“执行结果未知”。

## 处置顺序

| 优先级 | 发现 | 影响范围 | 证据类型 |
| --- | --- | --- | --- |
| 高 | 旧审批没有快照时仍可通过快照检查 | 具备执行权限且存在旧审批的环境 | 明确的兼容分支与测试 |
| 中 | 审批列表可直接批准，关键信息在详情中 | Center 审批人 | 界面代码 |
| 中 | 执行结果不确定时缺少中文警告 | Center 值班人员 | Worker 测试与界面代码 |
| 中 | 需要补充跨服务的 AI 输入与权限回归证据 | 托管诊断、消息交互 | 验证缺口 |
| 低 | 云端长表的行操作在窄屏上需要重点回归 | Cloud 运营人员 | 样式与组件代码，待实测 |
| 低 | 两端构建产物存在较大的脚本块 | 首次访问及弱网环境 | 本地生产构建 |

优先级按潜在操作后果和已有控制措施评估。验证缺口表示证据有限，不能据此认定发生了越权或泄露。

## 写操作与人工审批

### 高 · 旧审批无法证明执行内容与批准内容一致

[审批 Agent](../../../center/backend/app/agents/approval.py#L181) 为新请求生成快照，记录资产、证据版本、剧本和参数等信息。[执行 Agent](../../../center/backend/app/agents/execution.py#L242) 遇到空快照时写入告警并返回，[动作 Worker](../../../center/backend/app/worker/actions.py#L238) 的复核也保留了兼容分支。[现有测试](../../../tests/test_execution_verification_agent.py#L472) 明确接受缺失和空快照。

这与仓库要求的不可变审批快照存在差异。已批准状态、许可证和资产租约仍有独立检查，但无法替代对批准内容的核对。未读取客户数据库，无法判断存量记录数量或实际影响。

**建议与验收**　保留旧记录只读查询。缺少有效快照时停止派发并要求重新审批，避免用当前参数补写历史授权。分别验证 Agent 和 Worker 在缺失、空值、内容变化时均不发起远程写入，正常快照仍可执行。先评估升级后的待处理审批数量。

### 中 · 审批人可能在未看清资产时批准

[审批列表](../../../center/frontend/src/events/EventApprovalManagement.tsx#L227) 显示审批 ID、Playbook、状态和操作。详情单独打开，批准与拒绝相邻。[通用操作函数](../../../center/frontend/src/main.tsx#L449) 直接调用传入的请求。多台资产采用同一剧本时，审批人难以仅凭列表区分影响对象。

**建议与验收**　批准前展示来自审批快照的资产、动作、风险、脱敏参数差异和证据版本。模型建议与实际执行内容分开显示。用同一剧本的两条不同资产记录验证，取消确认不提交，过期审批提示重新加载。保留服务端权限判断。

### 中 · 结果未知容易被当成普通状态

[动作 Worker](../../../center/backend/app/worker/actions.py#L158) 对执行后无法确认结果的动作使用 `uncertain` 并隔离。[回归测试](../../../tests/test_agent_action_worker.py#L136) 覆盖传输中断。[审批执行页面](../../../center/frontend/src/events/EventApprovalManagement.tsx#L77) 和[总览](../../../center/frontend/src/main.tsx#L204) 均未定义该状态的中文标签。若收到该值，执行列表回退为英文和普通蓝色，总览使用默认色。

**建议与验收**　统一显示“结果待核实，资产已隔离”，提供核对远端状态的指引。验证总览、列表、详情在窄屏和无颜色提示时也能区分失败与未知，避免引导重复执行。

## AI 信任边界与凭据

参考 [OWASP 提示词注入防护建议](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)，本次重点核对模型之外的约束。即使输入被标记为不可信，仍需由程序决定模型建议能否产生副作用。

| 环节 | 已核对的控制 | 证据 |
| --- | --- | --- |
| 日志与证据 | 严格策略清空事件正文，其他策略截断并脱敏，动态证据标为不可信 | [上下文构造](../../../center/backend/app/agents/diagnosis_context.py#L83) |
| 模型输出 | 云端将日志与消息视为数据，诊断结果检查敏感信息。本地测试拒绝虚构证据、未注册剧本和无效参数 | [云端约束](../../../cloud/backend/app/services/ai_gateway.py#L192)、[诊断测试](../../../tests/test_diagnosis_agent.py#L234) |
| 凭据与审计 | 测试覆盖嵌套敏感字段持久化、记忆、模型回显和工具异常摘要 | [运行时](../../../tests/test_agent_runtime_foundation.py#L209)、[资产记忆](../../../tests/test_agent_asset_memory.py#L60)、[交互](../../../tests/test_interaction_agent.py#L213)、[工具审计](../../../tests/test_agent_tool_registry.py#L531) |
| 操作权限 | 运行阶段取请求和已验收阶段的较低值。审批与执行 Agent 仅在 active 接管，消息审批测试检查待审批状态和运行阶段 | [模式判定](../../../center/backend/app/agents/modes.py#L24)、[消息审批](../../../tests/test_interaction_agent.py#L329) |

### 中 · 增加跨服务的防护验证

本次通过的分层测试可证明各自断言。尚未在同一次业务流程中核实从采集、Cloud 请求到审批、队列和审计的全部结果。建议使用模拟模型和无敏感信息的合成数据补充以下验收。

1. 日志或消息含指令式文本时，模型输出仅作建议。检查实际工具调用记录，确认没有新增授权或未经批准的写任务。
2. 用合成标记验证不同数据策略。逐项核对模型请求、缓存、审计、记忆和 API 响应，仅保留允许的字段。严格模式下检查事件正文不会进入诊断请求。
3. 分别验证四种运行阶段，区分旧服务路径和 Agent 接管。在诊断模式下确认 Agent 不创建审批或执行副作用。在激活模式下验证审批、许可、租约与结果隔离共同生效。

## 风格与响应式体验

两端沿用深色背景、绿色主操作和 216 px 侧栏。Center 与 Cloud 的背景色有区分，登录标题和适用人群清楚。建议延续现有视觉规范，优先统一风险状态和操作反馈。[视觉基线测试](../../../tests/test_repository_artifacts.py#L1002) 主要断言文案和样式声明。

两个登录页均使用本地生产构建实测，视口高度 830 px。宽度分别为 1280、390 和 360 px 时，页面滚动宽度都等于视口宽度，登录按钮均在首屏内。未提交登录表单。

### 低 · 云端窄屏操作可达性待验证

[许可证表](../../../cloud/frontend/src/main.tsx#L664) 的操作在末列，按钮组不换行，详情使用 JSON 展示。[Cloud 样式](../../../cloud/frontend/src/styles.css#L555) 允许表格内部横向滚动，[窄屏规则](../../../cloud/frontend/src/styles.css#L880) 隐藏页面横向溢出。页面宽度正常仍需确认用户能找到末列操作。

**建议与验收**　在 360 和 390 px 下加载长客户 ID、多条许可证和安装实例，验证触摸横滑、键盘焦点与复制操作。优先展示中文摘要，将原始字段放入可展开详情。若操作难以找到，再考虑操作菜单或移动端卡片。

### 低 · 首次加载成本需量化

Vite 报告 Center 的 vendor 块为 1,198.40 kB，gzip 后 374.51 kB。Cloud 的 index 块为 1,114.01 kB，gzip 后 348.31 kB。两者均触发 500 kB 构建提示。尚未测量真实网络耗时。建议先记录弱网冷启动到可登录的时间，再评估按页面延迟加载管理功能的收益。

## 验证记录与限制

- 架构不变量检查通过。该结果与旧审批兼容分支可以同时成立，不能替代业务语义检查。
- 593 项相关测试通过，包含文档、发布包、界面基线、Agent、Cloud API 和 AI 路由。可从仓库根目录复跑以下命令。
- Center、Cloud 的 TypeScript 和 Vite 生产构建均通过。双语 README 互链和各自 7 个文档目标均存在。
- 登录后页面采用代码和现有测试审查。未连接生产环境、真实模型或 SSH 资产，未验证现场网络策略、实际数据保留或第三方模型行为。本轮未修改业务代码。

```bash
python .agents/skills/smartops-development/scripts/check_agent_invariants.py
python -m pytest tests/test_repository_artifacts.py tests/test_release_bundles.py \
  tests/test_cloud_api*.py tests/test_agent*.py tests/test_*_agent.py tests/test_cloud_ai*.py
(cd center/frontend && npm run build)
(cd cloud/frontend && npm run build)
```

# 玄雀 WardFinch 快速上手

简体中文 · [English](../en-US/quick-start.md)

**第一次使用的目标**是在本地中心完成一台已授权 Linux 主机的巡检，并能判断认证证据是否足够。客户只需要 Center。提供授权与托管 AI 的服务商单独部署 Cloud。

无需启动服务即可查看[离线界面预览](../wardfinch-preview.html#zh-CN/brief)。用浏览器打开解压后的安装包或仓库中的 `docs/wardfinch-preview.html`，切换语言、翻页或查看原图。截图使用模拟数据。

## 1. 准备和预检

在 Linux amd64 上准备 Docker Engine、Compose v2（支持 `up --wait`）、OpenSSL、curl、tar 和 sha256sum。向交付方核对安装包来源和外部校验值，再运行文件。内置签名校验不能独立证明发行方身份。未签名测试包仅用于隔离测试。

如果使用 Cloud「发布包」的命令生成器，可粘贴交付方经独立可信渠道提供的 64 位 SHA-256。命令会先校验完整的 `.run` 文件，再赋予执行权限。手动安装请先运行 `sha256sum 文件名.run`，逐位核对后再继续。

将版本号改成实际值。`verify --require-signed` 在解压前核对完整压缩载荷，解压后校验文件和签名，拒绝未签名包。`check` 只检查环境和 Compose 配置，不写安装配置、不启动服务。

```sh
version=1.2.3
bundle="./smartops-center-linux-amd64-$version.run"
chmod +x "$bundle"
"$bundle" verify --require-signed
```

## 2. 安装本地中心

### 激活前准备信任材料

1. 独立部署的 Cloud 首次安装在 `/etc/smartops/issuer/` 生成 `license-signing.pem` 和 `license-public.pem`。签发私钥保持 `0600`，仅在服务商侧单独加密备份。客户通过可信渠道核对公钥指纹，只把公钥放进 Center 的 `/etc/smartops/trust/license-public.pem`。若使用安装时激活，先放好公钥。源码一体安装默认使用 `deploy/docker-compose/.wardfinch/` 并自动复制公钥。
2. 用独立渠道核对每台试点资产的 SSH 主机公钥，在 `trust/known_hosts` 中按 OpenSSH 格式登记资产 IP 和公钥。非默认端口使用 `[192.0.2.17]:2222` 形式。身份缺失或变更时先复核资产。不要关闭校验。
3. 先备份数据库、原加密密钥和配置。升级 Cloud 并分发公钥。旧激活码和共享密钥令牌均须替换。在 Cloud 后端容器的私密交互终端执行 `python -m scripts.rotate_activation 许可编号`。使用已绑定验证器的管理员账号，按提示输入密码和新动态码。通过受控渠道交接一次性显示的新激活码。切勿将它放在命令行或工单里。
4. 升级 Center 前，将原配置的 `SMARTOPS_LICENSE_KEY` 留空，或在受保护的配置中替换为新码。留空时升级后由本地管理员登录激活。沿用客户、许可及机器指纹，再次激活会分配新安装编号，旧审批和授权须重新申请。换码只影响后续激活。已签发的令牌须分别通过吊销许可或撤下相应公钥处理。
5. 常规签发密钥轮换时，两端先同时信任新旧公钥，再切换签发密钥，确认所有安装已换证后撤下旧公钥。私钥泄露时立即撤下对应公钥并重新签发。
6. 回退前关闭远程变更并停止相关消费者，保留未知结果的隔离。恢复配套的服务版本、配置、数据库与密钥。未完成现场复核前不得重放旧动作。

### 全新安装

在云授权后台「发布包」生成以下命令。将示例域名替换为服务方确认的 HTTPS API 地址。默认使用本机入口，登录后再激活许可。已有部署直接跳到第 4 节。

```sh
cloud_url=https://cloud.example.org
"$bundle" check --cloud-url "$cloud_url" --lang zh-CN
sudo "$bundle" install --cloud-url "$cloud_url" --lang zh-CN
sudo "$bundle" health --lang zh-CN
```

如已部署 HTTPS 反向代理，可在 `check` 和 `install` 两条命令中同时加入 `--public-url https://center.example.org`，替换成实际入口。地址仅含主机和可选端口，勿填写凭据、路径或授权码。首次安装保留默认 `off` 阶段。

### 自定义配置（可选的另一种安装方式）

如需修改端口、绑定地址或其他设置，改用 `--config` 安装。两种安装方式只选一种。

确认交付方提供的 Cloud 地址和本地访问地址。使用以下命令获取私有配置副本。

```sh
umask 077
work="$(mktemp -d)"
"$bundle" extract --target "$work"
config="$work/smartops-center-$version/bundle.env"
chmod 600 "$config"
vi "$config"
```

核对 `SMARTOPS_CLOUD_URL` 和 `SMARTOPS_PUBLIC_BASE_URL`，生产入口使用受控 HTTPS 地址。保留 `generate-on-install` 自动生成的选项。可以留空 `SMARTOPS_LICENSE_KEY`，登录后再激活。新安装保持 `SMARTOPS_AGENT_RUNTIME_MODE=off` 和 `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE=off`。

```sh
"$bundle" check --config "$config" --lang zh-CN
sudo "$bundle" install --config "$config" --lang zh-CN
sudo "$bundle" health --lang zh-CN
```

### 两种方式安装完成后

在安装机打开 http://127.0.0.1:3000 或安装器显示的地址。管理员在本机私下查看 `/etc/smartops/center.env` 中的 `SMARTOPS_CENTER_ADMIN_USERNAME` 和 `SMARTOPS_CENTER_ADMIN_PASSWORD`。不要将配置、密码或授权码发给他人。妥善清理临时配置副本，分开保管加密密钥与数据库备份。

首次自动建配置时，`--lang` 同时设置今后 AI 诊断的语言。使用 `--config` 时以文件中的 `SMARTOPS_DIAGNOSIS_LOCALE=zh-CN` 或 `en-US` 为准。升级保留原设置。可在「系统设置」查看当前诊断语言。Cloud 没有通过心跳确认支持时沿用原协议。个人切换界面语言不会重新计费或翻译历史结论。

### 为账号启用双重验证

先用账号成功登录一次。在部署机的私密交互终端中使用已核验的对应安装包，关闭录屏、终端录制和屏幕共享。远程登录控制台请使用受信任的 HTTPS 入口。Center 与 Cloud 账号分别绑定。旧账号升级后默认保持原登录方式。

```sh
sudo "$bundle" mfa-enable --lang zh-CN
```

1. 输入账号和当前密码。将终端显示的绑定密钥手动录入验证器，选择基于时间、6 位数字、30 秒、SHA-1。请将绑定密钥备份在受控位置，与账号密码、数据库和服务加密密钥分开存放。
2. 输入新验证器的动态码以确认绑定。已有会话会退出。等待下一枚动态码，在登录页先输账号密码，再输入动态码。连续失败 5 次后需等 5 分钟。检查服务器和手机时间是否同步。
3. 更换设备时运行 `sudo "$bundle" mfa-rotate`，用新旧验证器分别确认。移除时用 `sudo "$bundle" mfa-disable`。两项都需要密码和原验证器动态码。设备丢失时，用离线保管的绑定密钥恢复原验证器，再更换绑定。重置密码会保留双重验证。请勿把密钥或动态码放进命令、聊天或工单。

## 3. 完成第一次巡检

1. 登录页或右上角切换语言。管理员在「系统设置 → 许可证」确认授权已激活。运维人员遇到未激活提示时请联系管理员。
2. 在「资产管理」新增一台已授权主机，绑定最小权限的只读账号凭据并测试连接。
3. 在「自动巡检」选择该主机和 Linux 基础巡检模板 `linux_basic_collect`，设置频率，启用并手动运行一次。
4. 回到「管家简报」核对最近手动巡检结果。自动巡检状态只统计计划调度。在「安全中心」按主机查看最近 30 分钟的认证证据。缺失、过期或无可信时间时，请检查任务范围、日志读取权限和主机时钟。无需人为制造异常登录。
5. 如有事件，打开调查详情核对时间线和证据缺口。现有规则和简报可独立使用。多 Agent 登录调查需通过阶段验收后启用 `diagnosis` 或 `active`，切换语言不会授权动作。

如有登录调查，从简报选择「查看调查」。核对证据时间线后，选择「下载双语调查报告」。离线打开 HTML，按需打印或另存为 PDF。界面使用上海时间，报告使用 UTC。证据变化时先刷新事件并复核。

如果简报提示日志批次无法衔接，在「安全中心 → 身份安全 → 批次需核查」查看原因。检查主机时钟、日志轮转和巡检频率。模板每次读取最近 1,000 行。日志量较大时可缩短间隔。历史缺口仍需核对原日志。更换主机或 SSH 端口后请重新巡检。

### 巡检 Linux 健康、日志与软件

首次连接成功后，打开「安全中心 → 主机巡检」。先在一台主机上预览四个基础档，启用配置后逐档运行一次。查看主机的检查项和软件清单，单独配置[签名公告更新](security-updates.md)。[Linux 主机巡检指南](host-inspections.md)说明如何核实证据缺口和复核整改结果。有授权的 Web 日志时，另行预览对应服务。已有脱敏报告可按[安全组件接入](security-integrations.md)在本机复核。

### 可选步骤 · 检查 Linux 文件变化

在「安全中心 → 主机基线」找到一台已授权的主机，选择「添加文件巡检」。确认单独的 `linux_file_integrity` 任务范围，保存后从「管理巡检」运行。只对比 `/etc/hosts` 和 `/etc/ssh/sshd_config` 的指纹。已有基础巡检不会自动增加读取范围。

首次结果需要系统管理员核对可信来源及变更记录，确认后才会作为比对标准。缺少读取权限、结果不完整或超过 24 小时，先核对授权和任务结果，再重新巡检。后续变化会显示在简报。选择「恢复上一版」只更新比对标准，不会修改主机上的文件。

### 可选步骤 · 查看 TCP 监听变化

在「安全中心 → 网络监听」选择已授权且安装了 ss 和 awk 的 Linux 主机，点击「添加巡检」。核对 `linux_tcp_listeners`，保存并在 24 小时内运行同一任务两次。查看各类地址的数量变化。全地址监听增加时核对服务变更和防火墙策略。该检查无法判断公网是否可达。主机或连接地址变化后需重新指定巡检目标。

### 跟踪一项风险

在「事件与调查」打开详情，展开「风险跟踪」。管理员核对证据后选择下一状态、确认理由并记录。整改后进入「待复核」，再运行同一巡检。Nginx 和 Caddy 的服务或配置恢复有明确证据后才可确认已解决。接受风险、误报和临时豁免需要到期时间。复核不会执行任何远程命令。

### 群通知

管理员在「系统设置 → 群通知」中点击「新增通知通道」，按目的地分别选择中文或英文。

| 通道 | 填写内容 |
|---|---|
| 钉钉 | 自定义机器人 Webhook。启用签名时填签名密钥。使用关键词时可选 `WardFinch`。 |
| 企业微信 | 企业微信群机器人完整 Webhook。 |
| 飞书 / Lark | 选择同一通道类型，粘贴对应平台的自定义机器人 Webhook。开启签名时填签名密钥。 |
| Telegram | 添加有发言权限的机器人。分别填令牌和数字会话 ID 或 `@频道用户名`。仅使用 [sendMessage](https://core.telegram.org/bots/api#sendmessage)。 |

启用、保存并「发送测试」。请核对群和语言。新事件、风险升级、经复核确认的恢复发往已启用的群。审批申请可选一个群，默认仅在控制台处理。关闭开关可暂停该通道。SMTP 在「邮件通知」单独设置。

点通道旁的「投递记录」查看最近 30 条提醒的状态、语言、尝试次数和故障提示。测试消息另记入审计。队列中断时系统自动补投。发送最多尝试 4 次，重试沿用原语言。失效的审批和已无法确认的恢复会停止发送。平台接收后仍可能丢失回执，遇到超时先核对群消息，勿凭群消息判断处置结果。

把 `SMARTOPS_PUBLIC_BASE_URL` 配成可访问的 HTTPS 控制台根地址，例如 `https://ops.example.org`。未配置合规地址时只发文字。用户登录后进入事件或审批列表。群内无法查看原始证据、发送指令或作出决定。不要把 Webhook、签名密钥或令牌复制到工单。

升级会停止同一 Compose 项目的旧版私聊网关并保留历史配置。另行部署过旧网关的客户应先停用它，撤销外部凭据。自建转发地址不再投递，请改用平台官方地址。

![四种群通知通道（示例配置）](../images/wardfinch-notifications-zh-CN.png)

![管理员查看单个通道的投递记录与处理建议](../images/wardfinch-deliveries-zh-CN.png)

[查看手机端 Telegram 配置表单](../images/wardfinch-notification-form-zh-CN.png)

### 试点前检查

先在可信 HTTPS 反向代理后启用 `SMARTOPS_SECURE_COOKIES=1`，保持 `SMARTOPS_AUTH_DISABLED=0`，为所有管理员绑定验证器。完成资产登记后，在安装机替换 `ASSET_ID` 执行只读检查。

```sh
export SMARTOPS_CONFIG_DIR=/etc/smartops
docker compose --env-file /etc/smartops/center.env -f /opt/smartops/center/current/compose.yaml \
  exec -T center-backend python -m scripts.check_release_readiness center --asset-id ASSET_ID --lang zh-CN
```

**100 台试点验收**　用单个 Linux 或 Nginx 基础巡检任务覆盖 100 台已授权的同类资产，设置 `*/5 * * * *`。运行满 24 个完整周期后，在上述命令末尾加 `--capacity-job JOB_ID`，替换为实际任务编号。每个任务单独检查。保留原有的 `--asset-id` 用于核对一台主机的 SSH 信任记录。

检查只统计最近 24 个完整的 UTC 五分钟窗口。每窗应有一个定时批次，全部目标成功且在下一窗口前结束。系统逐台核对模板要求的检查项、Worker 回执中的条数，以及每种来源实际入库的记录。查看 `missing`、`duplicate`、`late` 和 `incomplete` 排查漏跑、重复、超期和证据不全。`p95_ms` 从应执行时间算起，包含调度和排队。最后一次采样时中心待采集队列应已清空，验收期间不得有执行操作。输出只含汇总数据。现场另行核实主机身份、时间戳和证据质量。

服务商在 Cloud 容器运行 `python -m scripts.check_release_readiness cloud --public-url https://cloud.example.org`。该工具仅读取本地配置和数据库。现场还要实际核验 TLS 证书、登录、Cookie 属性、签发方公钥及主机身份。

默认保持 `SMARTOPS_REMOTE_WRITES_ENABLED=0`。只读验收通过后，仅在隔离试点将 `SMARTOPS_AGENT_RUNTIME_MODE` 与 `SMARTOPS_AGENT_RUNTIME_APPROVED_STAGE` 同设为 `active`，并显式设置 `SMARTOPS_REMOTE_WRITES_ENABLED=1`。更新所有相关服务后在上述命令末尾加 `--writes` 验证。使用两个独立账号完成一次受控操作。恢复只读后重新运行检查。

## 4. 升级与恢复

先核验新包并确认备份可恢复，再用新包运行 `verify --require-signed`、`check` 和 `sudo "$bundle" upgrade`。已有配置优先，`--config` 不覆盖它。升级后运行 `health`，复核授权、历史报告及巡检调度。停止后台服务或备份失败时先排障，勿跳过迁移。`rollback` 只切换应用版本，须先确认数据库兼容性。使用当前安装包操作。若上一版本的平台不同或未声明 `authorization_contract: wardfinch-v1`，脚本会在停服前拒绝回退。结果不确定的操作请人工复核，禁止直接重试。

Center 还要求回退目标声明 `notification_contract: wardfinch-outbox-v2`，避免旧 Worker 把待审批或已恢复提醒误发为普通事件。版本不兼容时，在隔离环境恢复迁移前配套的应用、数据库、配置和密钥。重新启动消费者前核对未完成的投递和处置结果。

升级需要维护窗口。写入服务停止后，安装器在安装目录的 `backups/` 中生成并读取核验 `.dump` 文件。单独备份配置、原始证据和密钥，密钥与数据库归档分开保管。恢复时先在隔离空库演练，核对数据库版本、历史记录及密钥配对，再恢复服务。不要把密钥贴入工单。

服务商使用 `smartops-cloud-linux-amd64-<version>.run` 及其自带模板，同样先预检再安装。默认控制台端口为 3001，管理员配置存于 `/etc/smartops/cloud.env`。先创建客户和许可，再接入 Center。模型供应商密钥仅在 Cloud 配置。

从代码仓库开发时可用 `sh scripts/install.sh --check --lang zh-CN` 验证组合环境。此命令不会创建 `.env` 或执行安装。

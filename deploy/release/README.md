# 玄雀 WardFinch 发布包构建

正式发布只生成两个 Linux amd64 单文件安装包：

```text
smartops-cloud-linux-amd64-<version>.run
smartops-center-linux-amd64-<version>.run
```

[English release guide](../../docs/en-US/release.md)

## 发布方签名

在根目录使用 Python 3.11+、PyYAML 和 cryptography，运行 `python3 -m scripts.sign_catalog` 核对六个操作模板和三份静态规则。当前仓库公钥对应一次性开发签名。正式构建前，在独立发布环境中使用仓库外、仅所有者可读的 Ed25519 PKCS8 私钥替换发布方公钥并重签。

```sh
python3 -m scripts.sign_catalog --sign-with /secure/catalog.pem --replace-publisher
python3 -m scripts.sign_catalog
```

复核公钥与签名后记录交付版本。后续内容更新只用 `--sign-with`。发布方、安装包和 Cloud 许可签发分别管理密钥。校验通过仅证明内容与当前公钥匹配，发布时还要核对公钥归属。

Center 用 Python 实现 11 条采集模板规则与 38 条主机巡检规则。下文的 OSV 快照用于检查发布包自身依赖。核对客户主机上的软件包时，请按[主机安全公告更新指南](../../docs/zh-CN/security-updates.md)在 Center 单独配置信任的发布方公钥和已签名的发行版公告库。禁止向客户分发本地测试公告库。

## 固定构建输入

仅在受控构建机上更新依赖时，用 uv 运行 `sh deploy/release/lock_backends.sh`，审核两份锁文件和基础镜像摘要。Python 3.11 的 Linux amd64 镜像只接受哈希匹配的二进制包。构建工具使用 Syft 1.58、OSV-Scanner 2.8、Cosign 3.1 或另行验证的兼容版本。运行中的 Agent 不下载这些工具。

按[离线公告库说明](https://google.github.io/osv-scanner/usage/offline-mode/)准备全新缓存。本轮镜像涉及 Debian、Alpine、PyPI、Go 和 npm。按大小写分别放在 `osv-scalibr/<生态名>/all.zip`。即使其他库已有命中，任一公告库加载错误仍会阻止打包。设定快照版本和以 Unix 秒表示的采集、到期时间，执行一次以下命令。

```sh
export SMARTOPS_ADVISORY_CACHE=/secure/approved-osv
python -m scripts.release_inventory freeze "$SMARTOPS_ADVISORY_CACHE" "$SNAPSHOT_VERSION" "$AS_OF_EPOCH" "$EXPIRES_EPOCH"
```

从独立渠道核准输出的摘要，在构建机设置 `SMARTOPS_ADVISORY_SHA256`。构建时禁止重新生成预期摘要。缺失、过期、撤回、额外或被修改的文件都会阻止打包。撤销时先移除发布配置中批准的旧摘要。

## 正式构建

发布签名私钥必须保存在仓库外，并通过环境变量传入：

```bash
export SMARTOPS_BUNDLE_VERSION=0.2.0
export SMARTOPS_BUNDLE_GIT_COMMIT=$(git rev-parse HEAD)
export SMARTOPS_RELEASE_SIGNING_KEY=/secure/path/smartops-release-key.pem
deploy/release/build_cloud_bundle.sh dist
deploy/release/build_center_bundle.sh dist
```

构建器会：

1. 构建或拉取 `linux/amd64` 镜像并检查架构。
2. 按平台打入独立 Compose、配置模板、预检脚本、管理运行器及中英双语快速上手指南。
3. 生成 `manifest.yaml`、`SHA256SUMS`、SPDX 镜像清单及 `inventory/` 下每个镜像的 CycloneDX 清单和公告核对报告。复核匹配项和缺少 PURL 等未覆盖内容。
4. 使用 `SMARTOPS_RELEASE_SIGNING_KEY` 签名哈希清单，并把公钥放入包内。
5. 生成自解压 `.run` 文件，并立即执行一次 `verify`。标准输出保留产物路径，标准错误输出整包 SHA-256 和文件名。通过独立可信渠道交付校验值，供客户在执行文件前核对。

正式发布不允许无签名构建。自动化测试可以显式设置
`SMARTOPS_ALLOW_UNSIGNED_BUNDLE=1`，并通过
`SMARTOPS_BUNDLE_IMAGES_ARCHIVE` 注入测试镜像归档。只有无签名自动化测试还可设置
`SMARTOPS_SKIP_IMAGE_ARCH_CHECK=1` 跳过假归档检查；这些选项不得用于客户交付。正式构建如果注入预构建镜像归档，构建器仍会加载归档并逐个核对镜像架构。

## 采集容量

Center 的 `center-worker`、`center-agent-runtime`、`center-agent-actions` 每个容器各启动一个 Dramatiq 工作进程，配两个任务线程，只消费各自队列。升级后也使用此配置。采集和通知共用 `default`，需同时观察两类任务的排队情况。

100 台试点先用 `SMARTOPS_COLLECTION_CONCURRENCY=1`。并发按单次巡检计算，两个重叠任务最多同时读取两倍的主机。每个进程最多同时进行 8 次 SSH 握手。提高并发或增加副本前，核对数据库连接、内存与[连续 24 轮验收结果](../../docs/zh-CN/quick-start.md)。

## 发布前检查

整包签名前核对 `inventory/index.json`。比较扫描器列出的 `packages_reported` 和可核对的 `packages_checked`。缺少名称、版本或对应公告库的条目列入 `uncovered`。`review` 表示有公告命中，`partial` 表示无命中但有覆盖缺口。逐镜像复核命中和缺口，记录处置依据并重新构建。多个标签可能重复引用同一个镜像。缺少软件包标识的文件需单独评估。完整性校验通过后仍须完成发布风险复核。

由发布方通过独立 Cosign 密钥为最终的完整安装包签名，并提供相应的 Sigstore 签名文件。通过独立渠道取得可信脚本和公钥，单独分发可信的 Sigstore 根文件。先验证再运行安装包。安装包内置公钥只用于内部一致性校验。已签名部署在升级和回退时要求同一发布方签名。更换签名密钥前须单独规划信任迁移。

```bash
for platform in cloud center; do
  installer="./dist/smartops-$platform-linux-amd64-$SMARTOPS_BUNDLE_VERSION.run"
  sh deploy/release/verify_release.sh "$installer" /secure/cosign.pub "$installer.sigstore.json" /secure/trusted-root.json || exit 1
done
pytest -q tests/test_release_bundles.py tests/test_release_supply_chain.py tests/test_repository_artifacts.py
python .agents/skills/smartops-development/scripts/check_agent_invariants.py
```

## 首次巡检演练

在已载入构建镜像的专用本地 Docker 环境运行，使用本次构建的代码和包含 AsyncSSH 的 Python 依赖。先按上节验证两个完整安装包。脚本将包内模板与当前代码比较，并从清单核对本地镜像 ID。发布方身份仍需独立验证。

```sh
lab="$(mktemp -d)" || exit 1
for service in cloud center; do
  "./dist/smartops-$service-linux-amd64-$SMARTOPS_BUNDLE_VERSION.run" extract --target "$lab" || exit 1
done
python tests/verify_first_inspection.py \
  --cloud "$lab/smartops-cloud-$SMARTOPS_BUNDLE_VERSION" \
  --center "$lab/smartops-center-$SMARTOPS_BUNDLE_VERSION"
```

脚本在内部网络创建两个临时 Compose 项目，不发布主机端口。演练覆盖 100 台临时许可的签发、激活与心跳，一台合成 Linux 主机的 SSH 身份核对、首次巡检、首页证据，以及两个后端重启后的复查。退出时清理本次项目和卷，复核后可移除解包副本。计时不含验包、安装、TLS 配置和用户操作。另按[试点复核](../../docs/zh-CN/architecture-review.md)安排首次使用者计时。

客户安装和运维命令见
[`docs/single_package_deployment_guide.md`](../../docs/single_package_deployment_guide.md)。

`build_online_release.sh` 和旧 tar 包仅保留给开发环境兼容，不再作为最终交付格式。

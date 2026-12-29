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
3. 生成 `manifest.yaml`、`SHA256SUMS` 和基础 SPDX SBOM。
4. 使用 `SMARTOPS_RELEASE_SIGNING_KEY` 签名哈希清单，并把公钥放入包内。
5. 生成自解压 `.run` 文件，并立即执行一次 `verify`。标准输出保留产物路径，标准错误输出整包 SHA-256 和文件名。通过独立可信渠道交付校验值，供客户在执行文件前核对。

正式发布不允许无签名构建。自动化测试可以显式设置
`SMARTOPS_ALLOW_UNSIGNED_BUNDLE=1`，并通过
`SMARTOPS_BUNDLE_IMAGES_ARCHIVE` 注入测试镜像归档。只有无签名自动化测试还可设置
`SMARTOPS_SKIP_IMAGE_ARCH_CHECK=1` 跳过假归档检查；这些选项不得用于客户交付。正式构建如果注入预构建镜像归档，构建器仍会加载归档并逐个核对镜像架构。

## 发布前检查

```bash
./dist/smartops-cloud-linux-amd64-<version>.run verify --require-signed
./dist/smartops-center-linux-amd64-<version>.run verify --require-signed
pytest -q tests/test_release_bundles.py tests/test_repository_artifacts.py
python .agents/skills/smartops-development/scripts/check_agent_invariants.py
```

客户安装和运维命令见
[`docs/single_package_deployment_guide.md`](../../docs/single_package_deployment_guide.md)。

`build_online_release.sh` 和旧 tar 包仅保留给开发环境兼容，不再作为最终交付格式。

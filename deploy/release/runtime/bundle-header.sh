#!/bin/sh
set -eu

MARKER="__SMARTOPS_PAYLOAD_BELOW__"
SELF="$0"
PAYLOAD_SHA256="__PAYLOAD_SHA256__"

usage() {
  cat <<'EOF'
玄雀 WardFinch · 用法 / Usage
  ./smartops-*.run check [--config <file>] [--lang zh-CN|en-US]
  ./smartops-*.run verify [--require-signed|--require-release]
  ./smartops-*.run extract --target <directory>
  sudo ./smartops-*.run install [--config <file>] [--install-root <directory>] [--lang zh-CN|en-US]
  sudo ./smartops-*.run upgrade [--config <file>] [--install-root <directory>]
  sudo ./smartops-*.run health [--install-root <directory>]
  sudo ./smartops-*.run mfa-enable|mfa-rotate|mfa-disable [--lang zh-CN|en-US]
  sudo ./smartops-*.run rollback [--install-root <directory>]
  sudo ./smartops-*.run uninstall [--install-root <directory>] [--purge-data]

首次安装本地中心 / First Center installation
  ./smartops-center-*.run check --cloud-url https://cloud.example.org [--public-url https://center.example.org]
  sudo ./smartops-center-*.run install --cloud-url https://cloud.example.org [--public-url https://center.example.org]
安装与管理命令支持 --lang zh-CN|en-US / Installation and management accept --lang zh-CN|en-US.
离线指南 / Offline guides: docs/zh-CN/quick-start.md · docs/en-US/quick-start.md
界面预览 / Offline UI tour: docs/wardfinch-preview.html
EOF
}

payload_line() {
  line="$(awk -v marker="$MARKER" '$0 == marker {print NR + 1; exit}' "$SELF")"
  if [ -z "$line" ]; then
    echo "安装包损坏：找不到载荷边界。" >&2
    exit 1
  fi
  printf '%s\n' "$line"
}

safe_archive() {
  archive="$1"
  tar -tzf "$archive" > "$temp_dir/paths"
  if ! awk '
    /^\// {bad=1}
    /(^|\/)\.\.($|\/)/ {bad=1}
    END {exit bad ? 1 : 0}
  ' "$temp_dir/paths"; then
    echo "安装包损坏：载荷包含不安全路径。" >&2
    exit 1
  fi
  tar -tvzf "$archive" > "$temp_dir/entries"
  if awk '
    substr($1, 1, 1) == "l" || substr($1, 1, 1) == "h" {found=1}
    END {exit found ? 0 : 1}
  ' "$temp_dir/entries"; then
    echo "安装包损坏：载荷不允许包含符号链接或硬链接。" >&2
    exit 1
  fi
}

extract_payload() {
  destination="$1"
  archive="$destination/payload.tar.gz"
  mkdir -p "$destination"
  tail -n "+$(payload_line)" "$SELF" > "$archive"
  # Check all compressed bytes, including metadata and padding, before tar sees them.
  actual="$(sha256sum < "$archive")"
  if [ "${actual%% *}" != "$PAYLOAD_SHA256" ]; then
    echo "安装包载荷校验失败。 / Payload checksum mismatch." >&2
    exit 1
  fi
  safe_archive "$archive"
  tar -xzf "$archive" -C "$destination"
  rm -f "$archive"
}

find_payload_root() {
  find "$1" -mindepth 1 -maxdepth 1 -type d -name 'smartops-*' | head -1
}

verify_payload() {
  root="$1"
  (cd "$root" && sha256sum -c SHA256SUMS >/dev/null)
  if [ -f "$root/SHA256SUMS.sig" ]; then
    command -v openssl >/dev/null 2>&1 || {
      echo "安装包已签名，但系统没有 openssl，无法验证。" >&2
      exit 1
    }
    openssl dgst -sha256 -verify "$root/release-public-key.pem" \
      -signature "$root/SHA256SUMS.sig" "$root/SHA256SUMS" >/dev/null
  elif ! grep -q '^signed: false$' "$root/manifest.yaml"; then
    echo "安装包签名状态不一致。" >&2
    exit 1
  fi
}

command_name="${1:-}"
case "$command_name" in
  verify|extract|check|install|upgrade|health|mfa-enable|mfa-rotate|mfa-disable|rollback|uninstall) shift ;;
  -h|--help|help|"") usage; exit 0 ;;
  *) echo "未知命令：$command_name" >&2; usage >&2; exit 2 ;;
esac

temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/smartops-bundle.XXXXXX")"
trap 'rm -rf "$temp_dir"' EXIT HUP INT TERM
extract_payload "$temp_dir"
payload_root="$(find_payload_root "$temp_dir")"
if [ -z "$payload_root" ]; then
  echo "安装包损坏：载荷根目录不存在。" >&2
  exit 1
fi
verify_payload "$payload_root"

case "$command_name" in
  verify)
    [ "$#" -le 1 ] || { usage >&2; exit 2; }
    case "${1:-}" in
      --require-release)
        if ! grep -qx 'image_inventory: verified' "$payload_root/manifest.yaml" ||
           [ ! -s "$payload_root/inventory/index.json" ] || [ ! -s "$payload_root/images/identities" ]; then
          echo "缺少发布清单。 / Production inventory required." >&2
          exit 1
        fi ;;
      --require-signed|"") ;;
      *) usage >&2; exit 2 ;;
    esac
    if [ ! -f "$payload_root/SHA256SUMS.sig" ]; then
      if [ "$#" -gt 0 ]; then
        echo "拒绝未签名的安装包。 / Unsigned package rejected." >&2
        exit 1
      fi
      echo "未签名测试包，仅供测试。 / Unsigned test package."
    fi
    echo "玄雀 WardFinch 安装包校验通过。 / Package verified."
    ;;
  extract)
    target=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --target) target="${2:-}"; shift 2 ;;
        *) echo "extract 不支持参数：$1" >&2; exit 2 ;;
      esac
    done
    [ -n "$target" ] || { echo "extract 需要 --target。" >&2; exit 2; }
    mkdir -p "$target"
    cp -R "$payload_root" "$target/"
    echo "已解压到：$target/$(basename "$payload_root")"
    ;;
  *)
    sh "$payload_root/runtime/platformctl.sh" "$command_name" --payload "$payload_root" "$@"
    ;;
esac
exit 0

__SMARTOPS_PAYLOAD_BELOW__

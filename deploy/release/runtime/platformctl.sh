#!/bin/sh
set -eu
umask 077
. "$(dirname "$0")/preflight.sh"
SMARTOPS_LANG="${SMARTOPS_LANG:-zh-CN}"

command_name="${1:-}"
[ -n "$command_name" ] || { wardfinch_message "缺少平台管理命令。" "A platform command is required." >&2; exit 2; }
shift

payload=""
config_source=""
cloud_url=""
public_url=""
install_root=""
purge_data=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --lang) SMARTOPS_LANG="${2:-}"; shift 2 ;;
    --payload)
      if [ -n "$payload" ]; then
        wardfinch_message "安装包载荷已指定。" "A package payload is already selected." >&2
        exit 2
      fi
      payload="${2:-}"; shift 2 ;;
    --config) config_source="${2:-}"; shift 2 ;;
    --cloud-url|--public-url)
      case "$1" in
        --cloud-url) existing="$cloud_url" ;;
        --public-url) existing="$public_url" ;;
      esac
      if [ -n "$existing" ] || [ -z "${2:-}" ]; then
        wardfinch_message "每个地址只能指定一次，且不能为空。" "Specify each address once with a nonempty value." >&2
        exit 2
      fi
      case "$1" in
        --cloud-url) cloud_url="$2" ;;
        --public-url) public_url="$2" ;;
      esac
      shift 2 ;;
    --install-root) install_root="${2:-}"; shift 2 ;;
    --purge-data) purge_data=1; shift ;;
    *) wardfinch_message "参数无效，请查看 --help。" "Invalid option. See --help." >&2; exit 2 ;;
  esac
done

case "$SMARTOPS_LANG" in
  zh-CN|en-US) ;;
  *) echo "语言 / Language: zh-CN | en-US" >&2; exit 2 ;;
esac

manifest_value() {
  awk -v key="$1" '$1 == key ":" {print $2; exit}' "$payload/manifest.yaml"
}

manifest_value_from() {
  awk -v key="$2" '$1 == key ":" {print $2; exit}' "$1"
}

if [ -n "$payload" ]; then
  platform="$(manifest_value platform)"
  version="$(manifest_value version)"
else
  platform="${SMARTOPS_PLATFORM:-}"
  version=""
fi
case "$platform" in
  center|cloud) ;;
  *) wardfinch_message "无法识别玄雀平台。" "Unknown WardFinch platform." >&2; exit 1 ;;
esac

install_root="${install_root:-/opt/smartops/$platform}"
case "$install_root" in /*) ;; *) install_root="$PWD/$install_root" ;; esac
config_dir="${SMARTOPS_CONFIG_DIR:-/etc/smartops}"
export SMARTOPS_CONFIG_DIR="$config_dir"
env_file="$config_dir/$platform.env"
current="$install_root/current"
releases="$install_root/releases"
backups="$install_root/backups"

# Shortcuts accept public HTTPS origins only. Never accept credentials, paths or query strings.
https_origin() {
  case "$1" in https://*) ;; *) return 1 ;; esac
  address="${1#https://}"
  address="${address%/}"
  case "$address" in ""|*[!a-zA-Z0-9.:-]*) return 1 ;; esac
  printf '%s\n' "$address" | LC_ALL=C awk -F: '
    NF > 2 || (NF == 2 && ($2 !~ /^[0-9]+$/ || length($2) > 5 || $2 < 1 || $2 > 65535)) {exit 1}
    !length($1) || length($1) > 253 {exit 1}
    {
      n = split($1, labels, /[.]/)
      for (i = 1; i <= n; i++)
        if (!length(labels[i]) || length(labels[i]) > 63 || labels[i] ~ /^-|-$/) exit 1
    }'
}

if [ -n "$cloud_url$public_url" ]; then
  if [ "$platform" != center ] || [ -n "$config_source" ] || [ -e "$env_file" ] || [ -L "$current" ] ||
      { [ "$command_name" != check ] && [ "$command_name" != install ]; }; then
    wardfinch_message "--cloud-url 仅用于全新安装本地中心，不能与 --config 同用。已有部署请直接升级。" \
      "--cloud-url is for new Center installations only. Omit --config. Use upgrade for an existing installation." >&2
    exit 2
  fi
  if ! https_origin "$cloud_url" || { [ -n "$public_url" ] && ! https_origin "$public_url"; }; then
    wardfinch_message "请指定 --cloud-url 和可选的 --public-url，只允许 HTTPS 主机名和端口。" \
      "Use --cloud-url and optional --public-url with an HTTPS host and optional port only." >&2
    exit 2
  fi
  # Compose uses exported values for read-only preflight. Persist only on a fresh install.
  SMARTOPS_CLOUD_URL="${cloud_url%/}"
  export SMARTOPS_CLOUD_URL
  if [ -n "$public_url" ]; then
    SMARTOPS_PUBLIC_BASE_URL="${public_url%/}"
    export SMARTOPS_PUBLIC_BASE_URL
  fi
fi

require_root() {
  if [ "$(id -u)" -ne 0 ] && [ "${SMARTOPS_ALLOW_NON_ROOT:-0}" != "1" ]; then
    wardfinch_message "该操作需要 root 权限，请使用 sudo。" "Use sudo for this operation." >&2
    exit 1
  fi
}

require_runtime() {
  wardfinch_check_runtime "$platform"
}

check_package() {
  check_config="${config_source:-$payload/bundle.env}"
  if [ -f "$env_file" ]; then check_config="$env_file"; fi
  if [ -L "$current" ] && ! verify_local_release "$payload"; then
    wardfinch_message "安装包与已安装版本的发布方不匹配，当前服务未停止。" \
      "Release verification against the installed publisher failed. Services are still running." >&2
    exit 1
  fi
  if [ "$(manifest_value signed)" = false ]; then
    wardfinch_message "这是未签名的测试包，请勿用于生产环境。" "This unsigned test build is for testing only."
  fi
  wardfinch_preflight "$platform" "$payload/compose.yaml" "$check_config"
}

replace_setting() {
  wardfinch_replace_setting "$env_file" "$1" "$2"
}

prepare_config() {
  mkdir -p "$config_dir"
  if [ ! -f "$env_file" ]; then
    if [ -n "$config_source" ]; then
      cp "$config_source" "$env_file"
    else
      cp "$payload/bundle.env" "$env_file"
      if [ "$platform" = center ]; then replace_setting SMARTOPS_DIAGNOSIS_LOCALE "$SMARTOPS_LANG"; fi
      if [ -n "$cloud_url" ]; then replace_setting SMARTOPS_CLOUD_URL "$SMARTOPS_CLOUD_URL"; fi
      if [ -n "$public_url" ]; then replace_setting SMARTOPS_PUBLIC_BASE_URL "$SMARTOPS_PUBLIC_BASE_URL"; fi
    fi
  elif [ -n "$cloud_url" ]; then
    wardfinch_message "已检测到现有配置，停止首次安装。" "An existing configuration was detected. First installation stopped." >&2
    exit 1
  elif [ -n "$config_source" ]; then
    wardfinch_message "保留已有配置 ${env_file}，已忽略 --config。" "Keeping $env_file and ignoring --config." >&2
  fi
  chmod 600 "$env_file"
  for key in POSTGRES_PASSWORD SMARTOPS_CLOUD_ENCRYPTION_KEY SMARTOPS_CENTER_ENCRYPTION_KEY SMARTOPS_CLOUD_ADMIN_PASSWORD SMARTOPS_CENTER_ADMIN_PASSWORD SMARTOPS_CENTER_OPERATOR_PASSWORD; do
    if [ "$(wardfinch_config_value "$env_file" "$key" || true)" = "generate-on-install" ]; then
      generated="$(wardfinch_random_value)" || exit 1
      replace_setting "$key" "$generated"
    fi
  done
  if [ "$(wardfinch_config_value "$env_file" SMARTOPS_MACHINE_FINGERPRINT_HASH || true)" = "generate-on-install" ]; then
    fingerprint="$(hostname 2>/dev/null):$(cat /etc/machine-id 2>/dev/null || uname -n)"
    replace_setting SMARTOPS_MACHINE_FINGERPRINT_HASH "$(printf '%s' "$fingerprint" | sha256sum | awk '{print $1}')"
  fi
  replace_setting SMARTOPS_IMAGE_TAG "$version"
  if [ "$platform" = center ]; then
    replace_setting SMARTOPS_CENTER_VERSION "$version"
  fi
}

compose() {
  docker compose --env-file "$env_file" -f "$current/compose.yaml" "$@"
}

stop_writers() {
  if [ "$platform" = center ]; then
    wardfinch_stop_legacy_gateway "$env_file" "$current/compose.yaml" || return 1
    set -- center-worker center-scheduler center-agent-runtime center-codex-runtime center-agent-actions center-backend
  else
    set -- cloud-backend
  fi
  if ! compose stop "$@" >/dev/null 2>&1; then
    wardfinch_message "无法停止写入服务。请检查 Docker 状态后再重试。" "Cannot stop services that write data. Check Docker before retrying." >&2
    return 1
  fi
}

backup_database() {
  wardfinch_pg_dump "$backups" "$platform"
}

migrate_database() {
  if [ "$platform" = cloud ]; then
    compose run --rm --no-deps cloud-backend python -m scripts.migrate_database cloud
  else
    compose run --rm --no-deps center-backend python -m scripts.migrate_database center
    compose run --rm --no-deps center-backend python -c "from scripts.migrate_secrets import migrate_legacy_secrets; print(migrate_legacy_secrets())"
  fi
}

wait_for_health() {
  if [ "$platform" = cloud ]; then
    service=cloud-backend
    port="$(wardfinch_config_value "$env_file" CLOUD_BACKEND_PORT || true)"
    port="${port:-8001}"
  else
    service=center-backend
    port="$(wardfinch_config_value "$env_file" CENTER_BACKEND_PORT || true)"
    port="${port:-8000}"
  fi
  attempt=1
  while [ "$attempt" -le 30 ]; do
    if curl -fsS "http://127.0.0.1:$port/health" >/dev/null 2>&1; then
      wardfinch_message "玄雀 WardFinch $platform 健康检查通过。" "WardFinch $platform is healthy."
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 2
  done
  compose ps >&2 || true
  wardfinch_message "请在本机查看 $service 日志并隐去敏感信息。" "Inspect $service logs locally and redact sensitive information." >&2
  wardfinch_message "服务健康检查超时。" "Service health check timed out." >&2
  return 1
}

activate_license() {
  [ "$platform" = center ] || return 0
  license_key="$(wardfinch_config_value "$env_file" SMARTOPS_LICENSE_KEY || true)"
  fingerprint="$(wardfinch_config_value "$env_file" SMARTOPS_MACHINE_FINGERPRINT_HASH || true)"
  center_version="$(wardfinch_config_value "$env_file" SMARTOPS_CENTER_VERSION || true)"
  case "$license_key" in ""|replace-with-license-key) return 0 ;; esac
  wardfinch_activation_payload "$license_key" "$fingerprint" "$center_version" |
    compose exec -T center-backend python -m scripts.activate_center
  wardfinch_message "许可证激活完成。" "License activation complete."
}

verify_local_release() (
  set -eu
  directory="$1"
  [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
  cd "$directory" || exit 1
  for entry in manifest.yaml compose.yaml images/images.tar; do
    [ -f "$entry" ] && [ ! -L "$entry" ] || exit 1
    awk -v expected="./$entry" '$2 == expected { found++ } END { exit found != 1 }' SHA256SUMS || exit 1
  done
  sha256sum -c SHA256SUMS >/dev/null 2>&1 || exit 1
  [ -L "$current" ] || exit 0
  installed_signed="$(manifest_value_from "$current/manifest.yaml" signed)" || exit 1
  if [ "$installed_signed" = true ]; then
    [ "$(manifest_value_from "$directory/manifest.yaml" signed)" = true ] || exit 1
    openssl dgst -sha256 -verify "$current/release-public-key.pem" -signature SHA256SUMS.sig SHA256SUMS >/dev/null 2>&1 || exit 1
  elif [ "$installed_signed" != false ]; then
    exit 1
  fi
)

verify_loaded_images() (
  directory="$1"
  [ "$(manifest_value_from "$directory/manifest.yaml" image_inventory)" = verified ] || exit 0
  [ -s "$directory/images/identities" ] || exit 1
  while read -r expected image; do
    actual="$(docker image inspect --format '{{.Id}}' "$image")" || exit 1
    case ",$expected," in
      *",$actual,"*) ;;
      *) wardfinch_message "镜像与发布清单不匹配。" "Loaded image differs from the release inventory." >&2
         exit 1 ;;
    esac
  done < "$directory/images/identities"
)

install_release() {
  [ -n "$payload" ] || { wardfinch_message "缺少安装包载荷。" "Missing package payload." >&2; exit 1; }
  release_dir="$releases/$version"
  if [ ! -d "$release_dir" ]; then
    mkdir -p "$release_dir"
    cp -R "$payload/." "$release_dir/"
  fi
  previous=""
  if [ -L "$current" ]; then
    previous="$(readlink "$current")"
    stop_writers
  fi
  if [ "$previous" != "$release_dir" ]; then
    printf '%s\n' "$previous" > "$install_root/previous-release"
  fi
  ln -sfn "$release_dir" "$current"
  prepare_config
  wardfinch_prepare_trust "$platform" "$config_dir"
  docker load -i "$current/images/images.tar" >/dev/null
  verify_loaded_images "$current"
  if [ "$platform" = center ]; then
    compose up -d --wait postgres redis
  else
    compose up -d --wait postgres
  fi
  backup_database
  migrate_database
  compose up -d --no-build
  wait_for_health
  activate_license
}

fail_closed() {
  status=$?
  trap - EXIT
  if [ "$status" -ne 0 ] && [ -f "$env_file" ] && [ -L "$current" ]; then
    stop_writers || true
    wardfinch_message "安装或升级失败，请根据上方错误修复后重试。" "Installation failed. Resolve the error before retrying." >&2
  fi
  exit "$status"
}

case "$command_name" in
  check)
    check_package
    ;;
  install|upgrade)
    require_root
    check_package
    mkdir -p "$releases" "$backups"
    if [ -e "$releases/$version" ] || [ -L "$releases/$version" ]; then
      if ! cmp -s "$payload/SHA256SUMS" "$releases/$version/SHA256SUMS" ||
         ! verify_local_release "$releases/$version"; then
        wardfinch_message "安装目录内容不一致，当前服务未停止。" "Release integrity check failed. Services are still running." >&2
        exit 1
      fi
    fi
    trap fail_closed EXIT
    trap 'exit 1' HUP INT TERM
    install_release
    trap - EXIT HUP INT TERM
    wardfinch_message "玄雀 WardFinch $platform $version 已就绪。" "WardFinch $platform $version is ready."
    wardfinch_next_steps "$platform" "$env_file"
    ;;
  health)
    require_runtime
    [ -L "$current" ] && [ -f "$env_file" ] || { wardfinch_message "玄雀 $platform 尚未安装。" "WardFinch $platform is not installed." >&2; exit 1; }
    wait_for_health
    compose ps
    ;;
  mfa-enable|mfa-rotate|mfa-disable)
    require_root
    require_runtime
    [ -L "$current" ] && [ -f "$env_file" ] || { wardfinch_message "玄雀 $platform 尚未安装。" "WardFinch $platform is not installed." >&2; exit 1; }
    compose exec "$platform-backend" python -m scripts.manage_mfa "$platform" "${command_name#mfa-}" --lang "$SMARTOPS_LANG"
    ;;
  rollback)
    require_root
    require_runtime
    previous="$(cat "$install_root/previous-release" 2>/dev/null || true)"
    [ -n "$previous" ] && [ -d "$previous" ] || { wardfinch_message "没有可回滚的上一版本。" "No previous release is available." >&2; exit 1; }
    rollback_version="$(manifest_value_from "$previous/manifest.yaml" version)"
    [ -n "$rollback_version" ] || { wardfinch_message "上一版本清单损坏，拒绝回滚。" "The previous manifest is invalid. Rollback stopped." >&2; exit 1; }
    if [ "$(manifest_value_from "$previous/manifest.yaml" platform)" != "$platform" ] ||
       [ "$(manifest_value_from "$previous/manifest.yaml" authorization_contract)" != "wardfinch-v1" ]; then
      wardfinch_message "上一版本与当前平台、登录或审批保护不兼容。服务未停止。" \
        "The previous release is incompatible with this platform or its sign-in and approval checks. Services are still running." >&2
      exit 1
    fi
    if [ "$platform" = center ] &&
       [ "$(manifest_value_from "$previous/manifest.yaml" notification_contract)" != "wardfinch-outbox-v2" ]; then
      wardfinch_message "上一版本无法识别审批和恢复通知。服务未停止，请按迁移前的备份方案恢复。" \
        "The previous Center release is incompatible with approval and recovery notifications. Services are still running. Use the pre-migration recovery plan." >&2
      exit 1
    fi
    if [ "$(dirname "$previous")" != "$releases" ] || ! verify_local_release "$previous"; then
      wardfinch_message "上一版本完整性校验失败，当前服务未停止。" "Previous release integrity check failed. Services are still running." >&2
      exit 1
    fi
    stop_writers
    docker load -i "$previous/images/images.tar" >/dev/null
    verify_loaded_images "$previous"
    replace_setting SMARTOPS_IMAGE_TAG "$rollback_version"
    if [ "$platform" = center ]; then replace_setting SMARTOPS_CENTER_VERSION "$rollback_version"; fi
    ln -sfn "$previous" "$current"
    compose up -d --no-build
    wait_for_health
    wardfinch_message "已回滚应用版本。数据库保持当前版本。" "Application rolled back. Database schema unchanged."
    ;;
  uninstall)
    require_root
    require_runtime
    if [ -L "$current" ] && [ -f "$env_file" ]; then
      if [ "$purge_data" -eq 1 ]; then compose down --volumes; else compose down; fi
    fi
    if [ "$purge_data" -eq 1 ]; then
      rm -rf "$install_root"
      rm -f "$env_file"
      wardfinch_message "程序、配置和数据卷已删除。" "Application, configuration and volumes removed."
    else
      wardfinch_message "已停止服务。已保留配置、版本、备份和数据卷。" "Services stopped. Configuration, releases, backups and volumes are retained."
    fi
    ;;
  *) wardfinch_message "未知平台管理命令。" "Unknown platform command." >&2; exit 2 ;;
esac

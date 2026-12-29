#!/bin/sh
# Shared by source installations and the two self-contained release packages.
# Never evaluate the customer's .env as a shell program.
wardfinch_message() {
  if [ "$SMARTOPS_LANG" = en-US ]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi
}

wardfinch_config_value() {
  awk -v key="$2" '
    {
      sub(/\r$/, "")
      sub(/^[[:space:]]*/, "")
      if (index($0, key "=") != 1) next
      value = substr($0, length(key) + 2)
      if (value ~ /^".*"$/ || value ~ /^\047.*\047$/) value = substr(value, 2, length(value) - 2)
      found = 1
    }
    END {if (found) print value; else exit 1}
  ' "$1"
}

wardfinch_random_value() {
  # The last command in a POSIX pipeline cannot report a preceding OpenSSL failure.
  if ! generated="$(openssl rand -base64 32)" || [ "${#generated}" != 44 ]; then
    wardfinch_message "OpenSSL 未能生成安全凭据，已停止安装。" \
      "OpenSSL could not generate credentials. Installation stopped." >&2
    return 1
  fi
  printf '%s' "$generated" | tr '+/' '-_' | tr -d '=\n'
}

wardfinch_replace_setting() (
  # Pass the value on standard input, never in the external command's arguments.
  temp="$(mktemp "$1.XXXXXX")" || exit 1
  trap 'rm -f "$temp"' EXIT
  printf '%s\n' "$3" | awk -v key="$2" '
    NR == 1 {value=$0; next}
    index($0, key "=") == 1 {if (!done) print key "=" value; done=1; next}
    {print}
    END {if (!done) print key "=" value}
  ' - "$1" > "$temp" || exit 1
  chmod 600 "$temp" && mv "$temp" "$1"
)

# Run inside a subshell so the caller retains its own failure/cleanup traps.
# Read every data block through pg_restore without connecting to a database.
wardfinch_pg_dump() (
  umask 077
  mkdir -p "$1" || exit 1
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)" || exit 1
  temporary="$(mktemp "$1/.$2-$timestamp.XXXXXXXX")" || exit 1
  trap 'rm -f "$temporary"' EXIT
  trap 'exit 1' HUP INT TERM
  if ! compose exec -T postgres sh -c 'exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom' >"$temporary" 2>/dev/null ||
      [ ! -s "$temporary" ] ||
      ! compose exec -T postgres pg_restore --exit-on-error --file=/dev/null <"$temporary" 2>/dev/null; then
    wardfinch_message "数据库备份失败、为空或无法读取，已停止迁移。" \
      "Database backup failed, was empty or could not be read. Migration stopped." >&2
    exit 1
  fi
  backup="$1/$2-$timestamp-${temporary##*.}.dump"
  # A hard link publishes only a complete archive and cannot replace a prior backup.
  if ! ln "$temporary" "$backup"; then
    wardfinch_message "无法保留备份，已停止迁移。" "Could not save the backup. Migration stopped." >&2
    exit 1
  fi
  wardfinch_message "已创建并读取核验数据库备份 $backup" "Database backup created and read back in $backup"
)

wardfinch_check_runtime() {
  if [ "$1" != combined ]; then
    case "$(uname -s)/$(uname -m)" in
      Linux/x86_64|Linux/amd64) ;;
      *) wardfinch_message "安装包仅支持 Linux amd64。" "The package requires Linux amd64." >&2; return 1 ;;
    esac
  fi
  for dependency in docker curl openssl; do
    if ! command -v "$dependency" >/dev/null 2>&1; then
      wardfinch_message "缺少依赖，请安装 ${dependency}。" "Install $dependency before continuing." >&2
      return 1
    fi
  done
  if ! docker compose version >/dev/null 2>&1; then
    wardfinch_message "请先安装 Docker Compose v2。" "Install Docker Compose v2." >&2
    return 1
  fi
  if ! docker compose up --help 2>/dev/null | grep -Eq '(^|[[:space:]])--wait([[:space:]]|$)'; then
    wardfinch_message "请升级至支持 up --wait 的 Docker Compose v2。" \
      "Upgrade Docker Compose v2 to a version supporting up --wait." >&2
    return 1
  fi
  if ! docker info >/dev/null 2>&1; then
    wardfinch_message "Docker 服务不可用，请检查服务状态和当前用户权限。" \
      "Docker is unavailable. Check the daemon and your access." >&2
    return 1
  fi
}

wardfinch_preflight() {
  wardfinch_check_runtime "$1" || return 1
  if [ ! -f "$3" ] || [ ! -r "$3" ]; then
    wardfinch_message "请检查配置文件路径和读取权限。" "Check the configuration path and read permissions." >&2
    return 1
  fi
  # Compose errors can contain interpolated credentials. Print only the remedy.
  if ! docker compose --env-file "$3" -f "$2" config --quiet >/dev/null 2>&1; then
    wardfinch_message "Compose 配置无效，请在本机核对配置文件和端口。" \
      "Invalid Compose configuration. Review the configuration and ports locally." >&2
    return 1
  fi
  wardfinch_message "玄雀 WardFinch 预检通过（$1）。" "WardFinch · $1 · Preflight passed."
}

wardfinch_next_steps() {
  case "$1" in
    center)
      port_key=CENTER_FRONTEND_PORT
      fallback_port=3000
      account=SMARTOPS_CENTER_ADMIN_USERNAME
      credential=SMARTOPS_CENTER_ADMIN_PASSWORD
      ;;
    cloud)
      port_key=CLOUD_FRONTEND_PORT
      fallback_port=3001
      account=SMARTOPS_CLOUD_ADMIN_USERNAME
      credential=SMARTOPS_CLOUD_ADMIN_PASSWORD
      ;;
  esac
  ui_port="$(wardfinch_config_value "$2" "$port_key" || true)"
  case "$ui_port" in ""|*[!0-9]*) ui_port="$fallback_port" ;; esac
  wardfinch_message "玄雀 WardFinch · $1 本机访问 http://127.0.0.1:$ui_port" \
    "WardFinch · $1 · Open http://127.0.0.1:$ui_port on the installation host."
  wardfinch_message "管理员请在本机安全查看 $2 中的 $account 和 ${credential}，请勿分享配置文件。" \
    "Read $account and $credential privately in $2 on this host. Keep this file private."
  if [ "$1" = center ]; then
    wardfinch_message "首次巡检请先确认许可，添加一台授权主机，运行 Linux 巡检并查看安全中心。" \
      "For your first inspection, confirm the license, add an authorized Linux host, run an inspection, then open Security Center."
  else
    wardfinch_message "请先创建客户和授权，再在客户环境安装本地中心。" \
      "Create the customer and license before installing Center in the customer environment."
  fi
}

wardfinch_activate() {
  # Keep the activation key out of process arguments, logs, and error output.
  case "$1$2$3" in
    *[!A-Za-z0-9._:+/=-]*) wardfinch_message "请检查授权配置格式。" "Check the activation settings." >&2; return 1 ;;
  esac
  printf '{"license_key":"%s","machine_fingerprint_hash":"%s","center_version":"%s","asset_count":0}' "$1" "$2" "$3" |
    curl -fsS -H 'Content-Type: application/json' --data-binary @- "$4" >/dev/null
}

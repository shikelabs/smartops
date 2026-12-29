#!/usr/bin/env sh
set -eu
umask 077

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
COMPOSE_DIR="$ROOT_DIR/deploy/docker-compose"
ENV_FILE="$COMPOSE_DIR/.env"

# shellcheck source=preflight.sh
. "$ROOT_DIR/scripts/preflight.sh"
SMARTOPS_LANG="${SMARTOPS_LANG:-zh-CN}"
check_only=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --check) check_only=1; shift ;;
    --lang) SMARTOPS_LANG="${2:-}"; shift 2 ;;
    --help|-h)
      echo "玄雀 WardFinch · scripts/install.sh [--check] [--lang zh-CN|en-US]"
      echo "只检查环境，不写入配置 / Check the environment without making changes: --check"
      exit 0 ;;
    *) echo "参数无效，请查看 --help / Invalid option. See --help." >&2; exit 2 ;;
  esac
done
case "$SMARTOPS_LANG" in zh-CN|en-US) ;; *) echo "语言 / Language: zh-CN | en-US" >&2; exit 2 ;; esac

export SMARTOPS_LANG
check_file="$ENV_FILE"
if [ ! -f "$check_file" ]; then check_file="$COMPOSE_DIR/.env.example"; fi
wardfinch_preflight combined "$COMPOSE_DIR/docker-compose.yaml" "$check_file"
if [ "$check_only" = 1 ]; then exit 0; fi
if [ ! -f "$ENV_FILE" ]; then
  cp "$check_file" "$ENV_FILE"
  wardfinch_replace_setting "$ENV_FILE" SMARTOPS_DIAGNOSIS_LOCALE "$SMARTOPS_LANG"
  wardfinch_message "已创建 $ENV_FILE" "Created $ENV_FILE"
fi
chmod 600 "$ENV_FILE"

# Only read keys needed by the installer. Compose parses other settings itself.
for setting in SMARTOPS_CENTER_ENCRYPTION_KEY SMARTOPS_CLOUD_ENCRYPTION_KEY \
    SMARTOPS_CENTER_ADMIN_PASSWORD SMARTOPS_CENTER_AUDITOR_USERNAME SMARTOPS_CENTER_AUDITOR_PASSWORD \
    SMARTOPS_CENTER_OPERATOR_USERNAME SMARTOPS_CENTER_OPERATOR_PASSWORD SMARTOPS_CLOUD_ADMIN_PASSWORD \
    SMARTOPS_LICENSE_KEY SMARTOPS_CENTER_VERSION SMARTOPS_MACHINE_FINGERPRINT_HASH SMARTOPS_INSTALL_MODE \
    SMARTOPS_CLOUD_URL CENTER_FRONTEND_PORT CLOUD_FRONTEND_PORT CENTER_BACKEND_PORT; do
  if configured="$(wardfinch_config_value "$ENV_FILE" "$setting")"; then
    export "$setting=$configured"
  fi
done

ensure_generated() {
  case "$2" in
    ""|generate-on-install)
      value="$(wardfinch_random_value)" || exit 1
      wardfinch_replace_setting "$ENV_FILE" "$1" "$value"
      export "$1=$value"
      ;;
  esac
}

ensure_generated SMARTOPS_CENTER_ENCRYPTION_KEY "${SMARTOPS_CENTER_ENCRYPTION_KEY:-}"
ensure_generated SMARTOPS_CLOUD_ENCRYPTION_KEY "${SMARTOPS_CLOUD_ENCRYPTION_KEY:-}"
ensure_generated SMARTOPS_CENTER_ADMIN_PASSWORD "${SMARTOPS_CENTER_ADMIN_PASSWORD:-}"
ensure_generated SMARTOPS_CLOUD_ADMIN_PASSWORD "${SMARTOPS_CLOUD_ADMIN_PASSWORD:-}"

export SMARTOPS_CONFIG_DIR="${SMARTOPS_CONFIG_DIR:-$COMPOSE_DIR/.wardfinch}"
wardfinch_prepare_trust combined "$SMARTOPS_CONFIG_DIR"

case "${SMARTOPS_CENTER_OPERATOR_PASSWORD:-}" in
  ""|generate-on-install)
    case "${SMARTOPS_CENTER_AUDITOR_PASSWORD:-}" in
      ""|generate-on-install)
        SMARTOPS_CENTER_OPERATOR_USERNAME="${SMARTOPS_CENTER_OPERATOR_USERNAME:-operator}"
        ensure_generated SMARTOPS_CENTER_OPERATOR_PASSWORD ""
        ;;
      *)
        SMARTOPS_CENTER_OPERATOR_USERNAME="${SMARTOPS_CENTER_AUDITOR_USERNAME:-audit}"
        SMARTOPS_CENTER_OPERATOR_PASSWORD="$SMARTOPS_CENTER_AUDITOR_PASSWORD"
        wardfinch_replace_setting "$ENV_FILE" SMARTOPS_CENTER_OPERATOR_PASSWORD "$SMARTOPS_CENTER_OPERATOR_PASSWORD"
        wardfinch_message "已保留原审计账号并迁移为运维账号。" \
          "The legacy audit account was migrated to an operations account."
        ;;
    esac
    wardfinch_replace_setting "$ENV_FILE" SMARTOPS_CENTER_OPERATOR_USERNAME "$SMARTOPS_CENTER_OPERATOR_USERNAME"
    export SMARTOPS_CENTER_OPERATOR_USERNAME SMARTOPS_CENTER_OPERATOR_PASSWORD
    ;;
esac

wardfinch_message "正在安装玄雀 WardFinch。" "Starting WardFinch installation with license key activation."
cd "$COMPOSE_DIR"
wardfinch_stop_legacy_gateway "$ENV_FILE" "$COMPOSE_DIR/docker-compose.yaml"

fail_closed() {
  status=$?
  trap - EXIT
  if [ "$status" -ne 0 ]; then
    if docker compose --env-file "$ENV_FILE" stop center-worker center-scheduler center-agent-runtime center-codex-runtime center-agent-actions center-backend cloud-backend >/dev/null 2>&1; then
      wardfinch_message "安装或升级失败。Runtime、Worker、Action Worker 和 Scheduler 保持停止。" \
        "Installation failed. Background services remain stopped." >&2
    else
      wardfinch_message "安装失败，无法确认后台服务已停止，请立即检查服务状态。" \
        "Installation failed. Verify background services stopped before retrying." >&2
    fi
  fi
  exit "$status"
}

trap fail_closed EXIT
trap 'exit 1' HUP INT TERM

docker compose --env-file "$ENV_FILE" stop center-worker center-scheduler center-agent-runtime center-codex-runtime center-agent-actions center-backend cloud-backend
if [ "${SMARTOPS_INSTALL_MODE:-images}" = "source" ]; then
  docker compose --env-file "$ENV_FILE" build center-backend cloud-backend
fi
docker compose --env-file "$ENV_FILE" up -d --wait postgres redis
"$ROOT_DIR/scripts/migrate.sh" --no-restart

if [ "${SMARTOPS_INSTALL_MODE:-images}" = "source" ]; then
  docker compose --env-file "$ENV_FILE" up -d --build
else
  docker compose --env-file "$ENV_FILE" up -d --no-build
fi

CENTER_API_URL="http://localhost:${CENTER_BACKEND_PORT:-8000}"
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS "$CENTER_API_URL/health" >/dev/null 2>&1; then
    break
  fi
  if [ "$attempt" = "10" ]; then
    wardfinch_message "本地中心健康检查超时，请检查服务状态。" "Center health check timed out." >&2
    exit 1
  fi
  sleep 2
done

if [ "${SMARTOPS_LICENSE_KEY:-}" != "" ] && [ "$SMARTOPS_LICENSE_KEY" != "replace-with-license-key" ]; then
  wardfinch_activation_payload "$SMARTOPS_LICENSE_KEY" "${SMARTOPS_MACHINE_FINGERPRINT_HASH:-local-compose}" \
    "${SMARTOPS_CENTER_VERSION:-0.1.0}" |
    docker compose --env-file "$ENV_FILE" exec -T center-backend python -m scripts.activate_center
  wardfinch_message "许可证激活完成。" "License key activated."
else
  wardfinch_message "未配置授权码，可稍后在本地中心激活。" "Activate the license in Center when ready."
fi
wardfinch_next_steps center "$ENV_FILE"
wardfinch_next_steps cloud "$ENV_FILE"

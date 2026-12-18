#!/usr/bin/env bash
set -euo pipefail

DEFAULT_REPO="CS-5/brocadectl"
BIN_PATH="/usr/local/bin/brocadectl"
UNIT_PATH="/etc/systemd/system/brocadectl.service"
CONFIG_DIR="/etc/brocadectl"
CONFIG_PATH="${CONFIG_DIR}/brocadectl.env"
SERVICE_NAME="brocadectl"

TMP_DIR=""
ENV_TMP=""

info() {
  printf '==> %s\n' "$*"
}

warn() {
  printf 'warning: %s\n' "$*" >&2
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [[ -n "${ENV_TMP}" && -e "${ENV_TMP}" ]]; then
    rm -f "${ENV_TMP}"
  fi
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}

trap cleanup EXIT

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    die "Required command not found: $1"
  fi
}

preflight_checks() {
  if [[ "$(uname -s)" != "Linux" ]]; then
    die "This installer only supports Linux (detected: $(uname -s))."
  fi

  if [[ "${EUID}" -ne 0 ]]; then
    die "Please run as root (for example, re-run with sudo: 'sudo ./install.sh' or 'curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | sudo bash')."
  fi

  require_cmd systemctl
  require_cmd curl
  require_cmd sha256sum
  require_cmd install
  require_cmd mktemp
  require_cmd awk
}

detect_arch() {
  local machine
  machine="$(uname -m)"
  case "${machine}" in
    x86_64|amd64)
      printf 'amd64'
      ;;
    aarch64|arm64)
      printf 'arm64'
      ;;
    armv7l|armv7*)
      printf 'armv7'
      ;;
    *)
      die "Unsupported CPU architecture: ${machine}. Supported architectures: x86_64/amd64, aarch64/arm64, armv7l/armv7*."
      ;;
  esac
}

extract_checksum() {
  local filename="$1"
  local checksums_file="$2"
  local matches count

  matches="$(awk -v f="${filename}" '($2 == f || $2 == "*" f) { print }' "${checksums_file}")"
  if [[ -z "${matches}" ]]; then
    die "Checksum entry for ${filename} not found in checksums.txt"
  fi

  count="$(printf '%s\n' "${matches}" | wc -l | tr -d ' ')"
  if [[ "${count}" -ne 1 ]]; then
    die "Expected 1 checksum entry for ${filename} in checksums.txt, found ${count}"
  fi

  printf '%s\n' "${matches}"
}

download_and_verify() {
  local binary_name="brocadectl-linux-${ARCH}"
  local base_url

  if [[ -n "${VERSION}" ]]; then
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  else
    base_url="https://github.com/${REPO}/releases/latest/download"
  fi

  TMP_DIR="$(mktemp -d)"

  info "Downloading ${binary_name}, brocadectl.service, and checksums.txt from ${base_url}"
  local file
  for file in "${binary_name}" "brocadectl.service" "checksums.txt"; do
    if ! curl -fsSL -o "${TMP_DIR}/${file}" "${base_url}/${file}"; then
      die "Failed to download ${base_url}/${file}"
    fi
  done

  info "Verifying SHA-256 checksums"
  {
    extract_checksum "${binary_name}" "${TMP_DIR}/checksums.txt"
    extract_checksum "brocadectl.service" "${TMP_DIR}/checksums.txt"
  } > "${TMP_DIR}/verify.sha256"

  if ! (cd "${TMP_DIR}" && sha256sum -c verify.sha256); then
    die "Checksum verification failed; aborting installation."
  fi
}

require_tty() {
  if ! { : </dev/tty; } 2>/dev/null; then
    die "Cannot read from /dev/tty for interactive prompts. Download the script and run it interactively: curl -fsSLO https://raw.githubusercontent.com/${REPO}/main/install.sh && sudo bash install.sh"
  fi
}

prompt_default() {
  local __var_name="$1"
  local label="$2"
  local default_val="$3"
  local input

  printf '%s [%s]: ' "${label}" "${default_val}" >/dev/tty
  IFS= read -r input </dev/tty || die "Input aborted."
  if [[ -z "${input}" ]]; then
    input="${default_val}"
  fi
  printf -v "${__var_name}" '%s' "${input}"
}

prompt_required() {
  local __var_name="$1"
  local label="$2"
  local input=""

  while [[ -z "${input}" ]]; do
    printf '%s: ' "${label}" >/dev/tty
    IFS= read -r input </dev/tty || die "Input aborted."
    if [[ -z "${input}" ]]; then
      printf '  Value is required.\n' >/dev/tty
    fi
  done
  printf -v "${__var_name}" '%s' "${input}"
}

prompt_secret() {
  local __var_name="$1"
  local label="$2"
  local mode="$3"
  local input=""

  while true; do
    printf '%s: ' "${label}" >/dev/tty
    IFS= read -r -s input </dev/tty || die "Input aborted."
    printf '\n' >/dev/tty
    if [[ "${mode}" == "required" && -z "${input}" ]]; then
      printf '  Value is required.\n' >/dev/tty
      continue
    fi
    break
  done
  printf -v "${__var_name}" '%s' "${input}"
}

prompt_yes_no() {
  local label="$1"
  local default_ans="$2"
  local hint answer

  if [[ "${default_ans}" == "Y" ]]; then
    hint="Y/n"
  else
    hint="y/N"
  fi

  while true; do
    printf '%s [%s]: ' "${label}" "${hint}" >/dev/tty
    IFS= read -r answer </dev/tty || die "Input aborted."
    if [[ -z "${answer}" ]]; then
      answer="${default_ans}"
    fi
    case "${answer}" in
      y|Y|yes|YES|Yes)
        return 0
        ;;
      n|N|no|NO|No)
        return 1
        ;;
      *)
        printf '  Please answer y or n.\n' >/dev/tty
        ;;
    esac
  done
}

quote_env() {
  local val="$1"
  if [[ "${val}" =~ ^[A-Za-z0-9._:/@+-]+$ ]]; then
    printf '%s' "${val}"
    return
  fi
  val="${val//\\/\\\\}"
  val="${val//\"/\\\"}"
  printf '"%s"' "${val}"
}

read_listen_addr_from_env() {
  local line val
  line="$(awk -F= '$1 == "LISTEN_ADDR" { sub(/^[^=]*=/, ""); print; exit }' "${CONFIG_PATH}" 2>/dev/null || true)"
  if [[ -z "${line}" ]]; then
    printf ':8080'
    return
  fi
  val="${line}"
  if [[ "${val}" == \"*\" && "${val}" == *\" && "${#val}" -ge 2 ]]; then
    val="${val#\"}"
    val="${val%\"}"
    val="${val//\\\"/\"}"
    val="${val//\\\\/\\}"
  elif [[ "${val}" == \'*\' && "${val}" == *\' && "${#val}" -ge 2 ]]; then
    val="${val#\'}"
    val="${val%\'}"
  fi
  printf '%s' "${val}"
}

format_url() {
  local addr="$1"
  case "${addr}" in
    :*)
      printf 'http://<host>%s' "${addr}"
      ;;
    0.0.0.0:*)
      printf 'http://<host>:%s' "${addr#0.0.0.0:}"
      ;;
    \[::\]:*)
      printf 'http://<host>:%s' "${addr#\[::\]:}"
      ;;
    *)
      printf 'http://%s' "${addr}"
      ;;
  esac
}

configure_env() {
  require_tty

  if [[ -f "${CONFIG_PATH}" ]]; then
    if prompt_yes_no "Existing config found at ${CONFIG_PATH}. Keep it?" "Y"; then
      info "Keeping existing configuration at ${CONFIG_PATH}"
      LISTEN_ADDR="$(read_listen_addr_from_env)"
      return
    fi
  fi

  local auth_user="" auth_password="" brocade_host=""
  local snmp_community="" ssh_user="" ssh_password="" enable_password=""
  local inform_enabled="false" inform_url="" inform_uplink_port=""

  info "Configuring ${CONFIG_PATH}"
  prompt_default LISTEN_ADDR "Listen address (LISTEN_ADDR)" ":8080"
  prompt_default auth_user "Web UI username (AUTH_USER)" "admin"
  prompt_secret auth_password "Web UI password (AUTH_PASSWORD)" "required"
  prompt_required brocade_host "Brocade switch IP or hostname (BROCADE_HOST, e.g. 192.168.1.2)"

  printf 'Note: Leave SNMP v2c community blank if you plan to configure SNMPv3 later in %s.\n' "${CONFIG_PATH}" >/dev/tty
  prompt_secret snmp_community "SNMP v2c read community (BROCADE_SNMP_COMMUNITY, Enter to skip)" "optional"

  prompt_required ssh_user "Brocade SSH username (BROCADE_SSH_USER, e.g. admin)"
  prompt_secret ssh_password "Brocade SSH password (BROCADE_SSH_PASSWORD)" "required"
  prompt_secret enable_password "Brocade enable password (BROCADE_ENABLE_PASSWORD, Enter to skip)" "optional"

  if prompt_yes_no "Enable UniFi Network inform reporting?" "N"; then
    inform_enabled="true"
    while true; do
      prompt_required inform_url "UniFi inform URL (INFORM_URL, e.g. http://192.168.1.1:8080/inform)"
      if [[ "${inform_url}" =~ ^https?://[^[:space:]/]+ ]]; then
        break
      fi
      printf '  Please enter a valid http:// or https:// URL.\n' >/dev/tty
    done
    printf 'Uplink port facing the gateway (INFORM_UPLINK_PORT, e.g. 1/1/1, Enter to skip): ' >/dev/tty
    IFS= read -r inform_uplink_port </dev/tty || die "Input aborted."
  fi

  install -d -m 0755 "${CONFIG_DIR}"
  ENV_TMP="$(mktemp "${CONFIG_DIR}/.brocadectl.env.XXXXXX")"
  chmod 0600 "${ENV_TMP}"

  (
    umask 077
    {
      printf '# Generated by brocadectl install.sh\n'
      printf 'LISTEN_ADDR=%s\n' "$(quote_env "${LISTEN_ADDR}")"
      printf 'AUTH_USER=%s\n' "$(quote_env "${auth_user}")"
      printf 'AUTH_PASSWORD=%s\n' "$(quote_env "${auth_password}")"
      printf 'BROCADE_HOST=%s\n' "$(quote_env "${brocade_host}")"
      if [[ -n "${snmp_community}" ]]; then
        printf 'BROCADE_SNMP_COMMUNITY=%s\n' "$(quote_env "${snmp_community}")"
      else
        printf '# BROCADE_SNMP_COMMUNITY=\n'
        printf '# To use SNMPv3 instead, uncomment and fill in:\n'
        printf '# BROCADE_SNMPV3_USER=\n'
        printf '# BROCADE_SNMPV3_AUTH=SHA\n'
        printf '# BROCADE_SNMPV3_AUTH_KEY=\n'
        printf '# BROCADE_SNMPV3_PRIV=AES\n'
        printf '# BROCADE_SNMPV3_PRIV_KEY=\n'
      fi
      printf 'BROCADE_SSH_USER=%s\n' "$(quote_env "${ssh_user}")"
      printf 'BROCADE_SSH_PASSWORD=%s\n' "$(quote_env "${ssh_password}")"
      if [[ -n "${enable_password}" ]]; then
        printf 'BROCADE_ENABLE_PASSWORD=%s\n' "$(quote_env "${enable_password}")"
      fi
      if [[ "${inform_enabled}" == "true" ]]; then
        printf 'INFORM_ENABLED=true\n'
        printf 'INFORM_URL=%s\n' "$(quote_env "${inform_url}")"
        if [[ -n "${inform_uplink_port}" ]]; then
          printf 'INFORM_UPLINK_PORT=%s\n' "$(quote_env "${inform_uplink_port}")"
        fi
      fi
    } > "${ENV_TMP}"
  )

  chmod 0600 "${ENV_TMP}"
  mv -f "${ENV_TMP}" "${CONFIG_PATH}"
  ENV_TMP=""

  if [[ -z "${snmp_community}" ]]; then
    SKIP_START="true"
    warn "BROCADE_SNMP_COMMUNITY was left blank. Configure SNMPv2c or SNMPv3 in ${CONFIG_PATH} before starting ${SERVICE_NAME}."
  fi
}

main() {
  REPO="${BROCADECTL_REPO:-${DEFAULT_REPO}}"
  VERSION="${BROCADECTL_VERSION:-}"
  LISTEN_ADDR=":8080"
  SKIP_START="false"

  preflight_checks
  ARCH="$(detect_arch)"
  info "Detected architecture: ${ARCH}"

  download_and_verify

  info "Installing binary to ${BIN_PATH}"
  install -m 0755 "${TMP_DIR}/brocadectl-linux-${ARCH}" "${BIN_PATH}"

  info "Installing systemd unit to ${UNIT_PATH}"
  install -m 0644 "${TMP_DIR}/brocadectl.service" "${UNIT_PATH}"

  configure_env

  info "Enabling ${SERVICE_NAME}"
  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}"
  if [[ "${SKIP_START}" == "true" ]]; then
    printf '\n'
    printf 'brocadectl is installed and enabled, but not started yet (SNMP is not configured).\n'
    printf '  Config: %s\n' "${CONFIG_PATH}"
    printf '  Start:  sudo systemctl start %s\n' "${SERVICE_NAME}"
    printf '  Logs:   journalctl -u %s -f\n' "${SERVICE_NAME}"
    return
  fi

  info "Starting ${SERVICE_NAME}"
  systemctl restart "${SERVICE_NAME}"

  printf '\n'
  printf 'brocadectl is installed and running.\n'
  printf '  Web UI: %s\n' "$(format_url "${LISTEN_ADDR}")"
  printf '  Config: %s\n' "${CONFIG_PATH}"
  printf '  Status: systemctl status %s\n' "${SERVICE_NAME}"
  printf '  Logs:   journalctl -u %s -f\n' "${SERVICE_NAME}"
}

main "$@"

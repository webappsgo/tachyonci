#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612040238-git
# @@Author           :  Jason Hempstead, Casjays Developments
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  README.md
# @@Copyright        :  Copyright (c) 2026 webappsgo
# @@Created          :  Friday, December 04, 2026 02:38 EST
# @@File             :  incus.sh
# @@Description      :  Test service lifecycle in Debian systemd and Alpine OpenRC containers
# @@Changelog        :  Add bounded sequential tests for both supported init systems
# @@TODO             :  None
# @@Other            :  Incus containers only; never launches VMs
# @@Resource         :  AI.md PART 29
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612040238-git"
set -eo pipefail
PROJECT_ROOT="$PWD"
PROJECT_NAME=""
PROJECT_ORG=""
PROJECT_PARENT=""
INTERNAL_NAME=""
INTERNAL_ORG=""
PROJECT_TMP_DIR=""
BINARY_DIR=""
CLIENT_BINARY=""
AGENT_BINARY=""
INCUS_IMAGE_SYSTEMD="images:debian/trixie"
ALPINE_STABLE="${ALPINE_STABLE:-3.25}"
INCUS_IMAGE_OPENRC="images:alpine/${ALPINE_STABLE}"
INCUS_CPUS="${INCUS_CPUS:-2}"
INCUS_MEM="${INCUS_MEM:-6GiB}"
INCUS_CPU_PRIORITY="${INCUS_CPU_PRIORITY:-2}"
INCUS_OP_TIMEOUT="${INCUS_OP_TIMEOUT:-60}"
INCUS_INSTALL_TIMEOUT="${INCUS_INSTALL_TIMEOUT:-900}"
INCUS_RUN_TIMEOUT="${INCUS_RUN_TIMEOUT:-3600}"
TACHYONCI_INCUS_BOOT_WAIT="${TACHYONCI_INCUS_BOOT_WAIT:-${CASCI_INCUS_BOOT_WAIT:-120}}"
TOR_WAIT="${TOR_WAIT:-300}"
I2P_WAIT="${I2P_WAIT:-600}"
REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}"
MODE="${1:-all}"
ACTIVE_INSTANCE=""
RUN_DIR=""
LOG_FILE=""
ROUTES_FILE=""
HAS_CLIENT=false
HAS_AGENT=false

__incus_usage() {
  cat <<EOF
Usage: ${APPNAME} [systemd|openrc|all|--help|--version]

Run sequential Incus container checks for service lifecycle and health:
  systemd  Debian trixie with systemd
  openrc   Alpine ${ALPINE_STABLE} with OpenRC
  all      Run systemd, then OpenRC (default)

Builds host-platform debug binaries in Docker, then runs the container checks.
Set ALPINE_STABLE, INCUS_CPUS, INCUS_MEM, INCUS_CPU_PRIORITY,
INCUS_OP_TIMEOUT, INCUS_INSTALL_TIMEOUT, INCUS_RUN_TIMEOUT,
TACHYONCI_INCUS_BOOT_WAIT, TOR_WAIT, I2P_WAIT, and REQUIRE_OVERLAY to override the
Alpine image, resource caps, overlay wait limits, and timeouts.

Options:
  systemd       Run the Debian trixie systemd checks.
  openrc        Run the Alpine OpenRC checks.
  all           Run both supported init systems sequentially (default).
  --help, -h    Show this help.
  --version, -V Show the script version.
EOF
}

__incus_cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [ -n "${ACTIVE_INSTANCE}" ]; then
    __incus_delete_instance "${ACTIVE_INSTANCE}" || status=1
    ACTIVE_INSTANCE=""
  fi
  if [ "$status" -eq 0 ]; then
    printf 'Incus test log: %s\n' "${LOG_FILE}"
  else
    printf 'Incus test failed; log retained at %s\n' "${LOG_FILE}" >&2
  fi
  exit "$status"
}

__incus() {
  timeout -k 5 "${INCUS_OP_TIMEOUT}s" incus "$@"
}

__incus_exec() {
  timeout -k 5 "${INCUS_OP_TIMEOUT}s" incus exec "$@"
}

__incus_install() {
  timeout -k 5 "${INCUS_INSTALL_TIMEOUT}s" incus exec "$@"
}

__incus_delete_instance() {
  local instance="$1"
  local attempt
  for attempt in 1 2 3; do
    if timeout -k 5 "${INCUS_OP_TIMEOUT}s" incus delete --force "${instance}"; then
      return 0
    fi
    if [ "${attempt}" -lt 3 ]; then sleep 2; fi
  done
  printf 'ERROR: could not remove Incus instance %s after bounded retries\n' "${instance}" >&2
  return 1
}

__read_project_identity() {
  if [ -e "${PROJECT_ROOT}/.git" ]; then
    PROJECT_ROOT="$(git -C "${PROJECT_ROOT}" rev-parse --show-toplevel)"
  fi
  cd -- "${PROJECT_ROOT}"
  PROJECT_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')"
  PROJECT_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')"
  INTERNAL_NAME="$(sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')"
  INTERNAL_ORG="$(sed -n 's/^internal_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')"
  [ -n "${PROJECT_NAME}" ] || PROJECT_NAME="${PROJECT_ROOT##*/}"
  PROJECT_PARENT="${PROJECT_ROOT%/*}"
  [ -n "${PROJECT_ORG}" ] || PROJECT_ORG="${PROJECT_PARENT##*/}"
  [ -n "${PROJECT_ORG}" ] || PROJECT_ORG="${PROJECT_NAME}"
  [ -n "${INTERNAL_NAME}" ] || INTERNAL_NAME="${PROJECT_NAME}"
  [ -n "${INTERNAL_ORG}" ] || INTERNAL_ORG="${PROJECT_ORG}"
  if [ -z "${PROJECT_NAME}" ] || [ -z "${PROJECT_ORG}" ] || [ -z "${INTERNAL_NAME}" ] || [ -z "${INTERNAL_ORG}" ]; then
    printf 'ERROR: project identity is incomplete in IDEA.md\n' >&2
    return 1
  fi
  case "${PROJECT_NAME}:${PROJECT_ORG}:${INTERNAL_NAME}:${INTERNAL_ORG}" in
    *[!a-zA-Z0-9_.:-]* | :* | *::*)
      printf 'ERROR: invalid project identity in IDEA.md\n' >&2
      return 1
      ;;
  esac
  PROJECT_TMP_DIR="${TMPDIR:-${HOME}/.local/tmp}/${PROJECT_ORG}/${INTERNAL_NAME}"
  BINARY_DIR="${BINDIR:-${PROJECT_TMP_DIR}/go/bin}"
  GO_CACHE="${GO_CACHE:-${TMPDIR:-${HOME}/.local/tmp}/${PROJECT_ORG}/${INTERNAL_NAME}/go/mod}"
  GO_BUILD="${GO_BUILD:-${TMPDIR:-${HOME}/.local/tmp}/${PROJECT_ORG}/${INTERNAL_NAME}/go/build}"
  CLIENT_BINARY="${BINARY_DIR}/${PROJECT_NAME}-cli"
  AGENT_BINARY="${BINARY_DIR}/${PROJECT_NAME}-agent"
}

__check_inputs() {
  if [ "$#" -gt 1 ]; then
    printf 'ERROR: expected at most one mode argument\n' >&2
    __incus_usage >&2
    return 64
  fi
  case "${MODE}" in
    systemd | openrc | all) ;;
    --help | -h)
      __incus_usage
      exit 0
      ;;
    --version | -V)
      printf '%s %s\n' "${APPNAME}" "${VERSION}"
      exit 0
      ;;
    *)
      printf 'ERROR: unsupported mode: %s\n' "${MODE}" >&2
      __incus_usage >&2
      return 64
      ;;
  esac
  local value
  for value in "${INCUS_CPUS}" "${INCUS_OP_TIMEOUT}" "${INCUS_INSTALL_TIMEOUT}" "${INCUS_RUN_TIMEOUT}" "${TACHYONCI_INCUS_BOOT_WAIT}"; do
    if [[ ! "${value}" =~ ^[1-9][0-9]*$ ]]; then
      printf 'ERROR: timeout and CPU values must be positive integers\n' >&2
      return 64
    fi
  done
  if [[ ! "${INCUS_CPU_PRIORITY}" =~ ^[0-9]+$ ]]; then
    printf 'ERROR: INCUS_CPU_PRIORITY must be a non-negative integer\n' >&2
    return 64
  fi
  if ! command -v incus >/dev/null 2>&1 || ! command -v timeout >/dev/null 2>&1 || ! command -v flock >/dev/null 2>&1 || ! command -v docker >/dev/null 2>&1; then
    printf 'ERROR: incus, Docker, timeout, and flock are required\n' >&2
    return 69
  fi
}

__build_binaries() {
  local container_name
  mkdir -p "${BINARY_DIR}" "${GO_CACHE}" "${GO_BUILD}"
  chmod 700 "${PROJECT_TMP_DIR}" "${PROJECT_TMP_DIR}/go" "${BINARY_DIR}" "${GO_CACHE}" "${GO_BUILD}"
  container_name="${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | tr -d '[:space:]')"
  printf 'Building host-platform debug binaries with Docker\n'
  timeout -k 30 "${INCUS_RUN_TIMEOUT}s" docker run --rm --no-healthcheck \
    --name "${container_name}" \
    -v "${PROJECT_ROOT}:/app" \
    -v "${BINARY_DIR}:/project-tmp/go/bin" \
    -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
    -v "${GO_BUILD}:/usr/local/share/go/cache" \
    -w /app \
    -e CGO_ENABLED=0 \
    -e GOFLAGS=-buildvcs=false \
    casjaysdev/go:latest sh -ec \
    "go build -buildvcs=false -gcflags 'all=-N -l' -o /project-tmp/go/bin/${PROJECT_NAME} ./src; \
    if [ -d src/client ]; then go build -buildvcs=false -gcflags 'all=-N -l' -o /project-tmp/go/bin/${PROJECT_NAME}-cli ./src/client; fi; \
    if [ -d src/agent ]; then go build -buildvcs=false -gcflags 'all=-N -l' -o /project-tmp/go/bin/${PROJECT_NAME}-agent ./src/agent; fi"
  if [ -x "${CLIENT_BINARY}" ]; then HAS_CLIENT=true; fi
  if [ -x "${AGENT_BINARY}" ]; then HAS_AGENT=true; fi
}

__generate_route_inventory() {
  ROUTES_FILE="${RUN_DIR}/idea-routes.tsv"
  awk '
    /^### API routes/ { section = "api"; next }
    /^### Page routes/ { section = "page"; next }
    /^### / { section = ""; next }
    section != "" && /^\|/ && $0 !~ /^\|[[:space:]]*-+/ {
      count = split($0, columns, "|")
      if (section == "api") {
        methods = columns[2]
        path = columns[3]
      } else {
        path = columns[2]
        methods = columns[3]
      }
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", methods)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", path)
      gsub(/`/, "", path)
      if (count > 3 && methods ~ /^[A-Z]+([, ][A-Z]+)*$/ && path ~ /^\//) {
        print section "\t" methods "\t" path
      }
    }
  ' IDEA.md >"${ROUTES_FILE}"
  if [ ! -s "${ROUTES_FILE}" ]; then
    printf 'ERROR: IDEA.md contains no parseable API or page route inventory\n' >&2
    return 1
  fi
}

__wait_for_instance() {
  local mode="$1"
  local attempt
  for ((attempt = 0; attempt < TACHYONCI_INCUS_BOOT_WAIT; attempt++)); do
    if timeout -k 2 3s incus exec "${ACTIVE_INSTANCE}" -- true >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  if [ "${attempt}" -ge "${TACHYONCI_INCUS_BOOT_WAIT}" ]; then
    printf 'ERROR: Incus instance did not become ready: %s\n' "${ACTIVE_INSTANCE}" >&2
    return 1
  fi
  if [ "${mode}" = systemd ]; then
    for ((attempt = 0; attempt < TACHYONCI_INCUS_BOOT_WAIT; attempt++)); do
      local state
      state="$(timeout -k 2 5s incus exec "${ACTIVE_INSTANCE}" -- systemctl is-system-running 2>/dev/null || true)"
      if [ -n "${state}" ] && [ "${state}" != starting ]; then return 0; fi
      sleep 1
    done
    printf 'ERROR: systemd did not finish booting in %s\n' "${ACTIVE_INSTANCE}" >&2
    return 1
  fi
  for ((attempt = 0; attempt < TACHYONCI_INCUS_BOOT_WAIT; attempt++)); do
    if timeout -k 2 5s incus exec "${ACTIVE_INSTANCE}" -- test -d /run/openrc; then return 0; fi
    sleep 1
  done
  printf 'ERROR: OpenRC did not finish booting in %s\n' "${ACTIVE_INSTANCE}" >&2
  return 1
}

__push_binaries() {
  local instance="$1"
  __incus file push "${BINARY_DIR}/${PROJECT_NAME}" "${instance}/usr/local/bin/${PROJECT_NAME}"
  if [ "${HAS_CLIENT}" = true ]; then
    __incus file push "${CLIENT_BINARY}" "${instance}/usr/local/bin/${PROJECT_NAME}-cli"
  fi
  if [ "${HAS_AGENT}" = true ]; then
    __incus file push "${AGENT_BINARY}" "${instance}/usr/local/bin/${PROJECT_NAME}-agent"
  fi
}

__install_dependencies() {
  local instance="$1"
  local mode="$2"
  if [ "${mode}" = systemd ]; then
    __incus_install "${instance}" -- sh -ec 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y curl jq file tor i2pd'
    __incus_exec "${instance}" -- systemctl disable --now tor.service tor@default.service i2pd.service || true
  else
    __incus_install "${instance}" -- sh -ec 'for attempt in 1 2 3; do if apk update && apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates; then exit 0; fi; sleep "$attempt"; done; exit 1'
    __incus_exec "${instance}" -- sh -c 'rc-service tor stop; rc-service i2pd stop; rc-update del tor; rc-update del i2pd' || true
  fi
}

__run_remote_checks() {
  local instance="$1"
  local mode="$2"
  local phase="$3"
  timeout -k 10 "${INCUS_RUN_TIMEOUT}s" incus exec "${instance}" -- bash -s -- \
    "${mode}" "${PROJECT_NAME}" "${INTERNAL_NAME}" "${INTERNAL_ORG}" "${phase}" "${HAS_CLIENT}" "${HAS_AGENT}" \
    /run/tachyonci-incus-routes.tsv "${TOR_WAIT}" "${I2P_WAIT}" "${REQUIRE_OVERLAY}" <<'REMOTE_CHECKS'
set -eu
mode="$1"
project="$2"
internal="$3"
internal_org="$4"
phase="$5"
has_client="$6"
has_agent="$7"
route_file="$8"
tor_wait="$9"
i2p_wait="${10}"
require_overlay="${11}"
trap 'status=$?; printf "ERROR: remote %s check failed at line %s (exit %s)\n" "$phase" "$LINENO" "$status" >&2' ERR
binary="/usr/local/bin/$project"

__service_active() {
  if [ "$mode" = systemd ]; then
    systemctl is-active --quiet "$internal"
  else
    rc-service "$internal" status >/dev/null 2>&1
  fi
}

__service_enabled() {
  if [ "$mode" = systemd ]; then
    systemctl is-enabled --quiet "$internal"
  else
    rc-update show default | grep -w "$internal" >/dev/null
  fi
}

__service_pid() {
  if [ "$mode" = systemd ]; then
    systemctl show -p MainPID --value "$internal"
  else
    cat "/var/run/$internal_org-$internal.pid"
  fi
}

__service_file() {
  if [ "$mode" = systemd ]; then
    printf '/etc/systemd/system/%s.service' "$internal"
  else
    printf '/etc/init.d/%s' "$internal"
  fi
}

__service_diagnostics() {
  if [ "$mode" = systemd ]; then
    systemctl show "$internal" --no-pager \
      --property=LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus
    systemctl status "$internal" --no-pager --lines=0 || true
    journalctl -u "$internal" -n 30 --no-pager || true
  else
    rc-service "$internal" status || true
    rc-update show default || true
    if [ -f "/var/run/$internal_org-$internal.pid" ]; then cat "/var/run/$internal_org-$internal.pid"; fi
    pgrep -a -x "$project" || true
  fi
}

__wait_service_active() {
  attempt=0
  while [ "$attempt" -lt 30 ]; do
    __service_active && return 0
    attempt=$((attempt + 1))
    sleep 1
  done
  __service_diagnostics >&2
  return 1
}

__wait_health() {
  attempt=0
  while [ "$attempt" -lt 30 ]; do
    if health="$(curl -q -LSsf --max-time 10 -H 'Accept: application/json' "http://localhost:$(port)/api/v1/server/healthz" 2>/dev/null)"; then
      printf '%s\n' "$health"
      printf '%s\n' "$health" | jq -e '.status' >/dev/null
      printf '%s\n' "$health" | jq -e '.features.tor' >/dev/null
      printf '%s\n' "$health" | jq -e '.features.i2p' >/dev/null
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 2
  done
  echo 'ERROR: health endpoint did not become ready' >&2
  __service_diagnostics >&2
  return 1
}

__restart_service() {
  local old_pid="$(__service_pid)"
  local attempt=0
  local new_pid
  "$binary" --service restart
  __wait_service_active
  while [ "$attempt" -lt 30 ]; do
    new_pid="$(__service_pid)"
    if [ -n "$new_pid" ] && [ "$new_pid" != 0 ] && [ "$new_pid" != "$old_pid" ]; then
      __wait_health
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 1
  done
  printf 'ERROR: service restart kept process %s\n' "$old_pid" >&2
  __service_diagnostics >&2
  return 1
}

port() {
  awk '/^server:/ {s=1; next} /^[^[:space:]#]/ {s=0} s && /^[[:space:]]+port:/ {v=$2; gsub(/[^0-9,]/, "", v); sub(/,.*/, "", v); print v; exit}' "/etc/$internal_org/$internal/server.yml" 2>/dev/null
}

__api_url() {
  printf 'http://localhost:%s/api/v1/server/healthz' "$(port)"
}

__healthz() {
  curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$(__api_url)"
}

__overlay() {
  __healthz | jq -r ".features.$1.$2"
}

__wait_overlay() {
  name="$1"
  limit="$2"
  attempt=0
  while [ "$attempt" -lt "$limit" ]; do
    [ "$(__overlay "$name" status)" = healthy ] && return 0
    attempt=$((attempt + 1))
    sleep 1
  done
  return 1
}

__route_contracts() {
  failures=0
  while IFS="$(printf '\t')" read -r route_type methods path; do
    path="$(printf '%s' "$path" | sed -E 's/\{api_version\}/v1/g; s/\{admin_path\}/administration/g; s/\{username\}/tachyonci-incus-check/g; s/\{[^}]+\}/test-id/g')"
    for method in $(printf '%s' "$methods" | tr ',' ' '); do
      response="/run/tachyonci-incus-response.$$"
      url="http://localhost:$(port)${path}"
      if [ "$method" = GET ] || [ "$method" = HEAD ]; then
        status="$(curl -q -sS --max-time 10 -o "$response" -w '%{http_code}' -H 'Accept: application/json' -X "$method" "$url" || true)"
      else
        status="$(curl -q -sS --max-time 10 -o "$response" -w '%{http_code}' -H 'Accept: application/json' -H 'Content-Type: application/json' -X "$method" --data '{}' "$url" || true)"
      fi
      case "$status" in
        000 | 405 | 5[0-9][0-9])
          printf 'ERROR: IDEA %s route %s %s returned HTTP %s\n' "$route_type" "$method" "$path" "$status" >&2
          failures=$((failures + 1))
          ;;
        404)
          if [ "$route_type" = api ] && ! grep -Eq '"(error|code)"' "$response"; then
            printf 'ERROR: IDEA %s route %s %s was not registered\n' "$route_type" "$method" "$path" >&2
            failures=$((failures + 1))
          elif [ "$route_type" = page ] && grep -Fxq '404 page not found' "$response"; then
            printf 'ERROR: IDEA page route %s was not registered\n' "$path" >&2
            failures=$((failures + 1))
          fi
          ;;
      esac
      rm -f "$response"
    done
  done <"$route_file"
  if [ "$failures" -ne 0 ]; then
    printf 'ERROR: %s IDEA route checks failed\n' "$failures" >&2
    return 1
  fi
}

case "$phase" in
  initial)
    if [ "$mode" = systemd ]; then
      [ "$(cat /proc/1/comm)" = systemd ]
      unit_file="$(printf '/etc/systemd/system/%s.service' "$internal")"
    else
      [ -d /run/openrc ]
      [ ! -d /run/systemd/system ]
      unit_file="$(printf '/etc/init.d/%s' "$internal")"
    fi
    "$binary" --version
    "$binary" --help >/dev/null
    ls -lh "$binary"
    file "$binary"
    if [ "$has_client" = true ]; then
      "/usr/local/bin/$project-cli" --version
      "/usr/local/bin/$project-cli" --help >/dev/null
    fi
    if [ "$has_agent" = true ]; then
      "/usr/local/bin/$project-agent" --version
      "/usr/local/bin/$project-agent" --help >/dev/null
    fi
    "$binary" --service --install
    [ -f "$unit_file" ]
    if [ "$mode" = openrc ]; then
      head -1 "$unit_file" | grep -Fx '#!/sbin/openrc-run' >/dev/null
      [ -x "$unit_file" ]
      ! grep -q 'BEGIN INIT INFO' "$unit_file"
    fi
    __service_enabled
    __wait_service_active || { echo 'ERROR: installed service is not active' >&2; exit 1; }
    __wait_health
    getent passwd "$internal" >/dev/null
    [ "$(stat -c %U "/proc/$(__service_pid)")" = "$internal" ]
    if [ "$has_client" = true ]; then
      client="/usr/local/bin/$project-cli"
      cli_url="http://localhost:$(port)"
      "$client" --server "$cli_url" status >/dev/null
      cp "$client" /tmp/renamed-cli
      chmod +x /tmp/renamed-cli
      /tmp/renamed-cli --help 2>&1 | grep -q renamed-cli
    fi
    cp "$binary" /tmp/renamed-server
    chmod +x /tmp/renamed-server
    /tmp/renamed-server --help 2>&1 | grep -q renamed-server
    api_url="$(__api_url)"
    curl -q -LSsf --max-time 10 "$api_url" | jq -e '.status' >/dev/null
    curl -q -LSsf --max-time 10 "${api_url}.txt" | grep -qi status
    curl -q -LSsf --max-time 10 -H 'Accept: application/json' "http://localhost:$(port)/server/healthz" | jq -e '.status' >/dev/null
    curl -q -LSsf --max-time 10 -H 'Accept: text/plain' "http://localhost:$(port)/server/healthz" | grep -qi status
    __route_contracts "$route_file"
    old_pid="$(__service_pid)"
    __restart_service
    [ "$(__service_pid)" != "$old_pid" ]
    "$binary" --service stop
    attempt=0
    while __service_active && [ "$attempt" -lt 30 ]; do attempt=$((attempt + 1)); sleep 1; done
    ! __service_active
    if curl -q -LSsf --max-time 3 "$api_url" >/dev/null 2>&1; then
      echo 'ERROR: health endpoint remained available after service stop' >&2
      exit 1
    fi
    "$binary" --service start
    __wait_service_active
    __wait_health
    conf_root="/etc/$internal_org/$internal"
    data_root="/var/lib/$internal_org/$internal"
    mkdir -p "$conf_root/server.d"
    printf 'server:\n  tor:\n    expose: true\n  i2p:\n    expose: true\n' >"$conf_root/server.d/50-incus-overlay.yml"
    chown -R "$internal:$internal" "$conf_root/server.d"
    chmod 0700 "$conf_root/server.d"
    chmod 0600 "$conf_root/server.d/50-incus-overlay.yml"
    __restart_service
    [ "$(stat -c %a "$conf_root/server.yml")" = 600 ]
    command -v tor >/dev/null
    [ "$(__overlay tor enabled)" = true ]
    case "$(__overlay tor status)" in starting|healthy|unavailable) ;; *) echo 'ERROR: Tor status is outside the health contract' >&2; exit 1 ;; esac
    if __wait_overlay tor "$tor_wait"; then
      printf 'Tor health: %s\n' "$(__healthz | jq -r '.features.tor.status')"
      printf '%s\n' "$(__overlay tor hostname)" | grep -Eq '^[a-z2-7]{56}\.onion$'
      [ "$(__overlay tor running)" = true ]
      [ "$(__healthz | jq -r '.checks.tor')" = ok ]
      [ -s "$data_root/tor/site/hostname" ]
      for directory in "$conf_root/tor" "$data_root/tor" "$data_root/tor/site"; do [ "$(stat -c %a "$directory")" = 700 ]; done
    elif [ "$require_overlay" = 1 ]; then
      echo "ERROR: Tor did not become healthy within ${tor_wait}s" >&2
      exit 1
    else
      echo "SKIP: Tor bootstrap did not finish within ${tor_wait}s" >&2
      case "$(__overlay tor status)" in
        starting) [ "$(printf '%s\n' "$(__healthz)" | jq -r '.checks.tor')" = ok ] ;;
        unavailable) [ "$(printf '%s\n' "$(__healthz)" | jq -r '.checks.tor')" = degraded ] ;;
        *) echo 'ERROR: Tor is neither starting nor unavailable' >&2; exit 1 ;;
      esac
    fi
    if printf '%s\n' "$(__healthz)" | grep -Eq '/(etc|var|home|config|data)/'; then
      echo 'ERROR: health response leaked a filesystem path' >&2
      exit 1
    fi
    tor_binary="$(command -v tor)"
    : >/run/tachyonci-tor-binaries
    for candidate in "$tor_binary" /usr/bin/tor /usr/sbin/tor /usr/local/bin/tor; do
      if [ -e "$candidate" ] && ! grep -Fxq "$candidate" /run/tachyonci-tor-binaries; then
        printf '%s\n' "$candidate" >>/run/tachyonci-tor-binaries
        mv "$candidate" "${candidate}.incus-hidden"
      fi
    done
    __restart_service
    [ "$(__overlay tor enabled)" = false ]
    [ "$(__overlay tor running)" = false ]
    [ "$(__overlay tor status)" = disabled ]
    [ -z "$(__overlay tor hostname)" ]
    [ "$(__healthz | jq '(.checks | has("tor"))')" = false ]
    while IFS= read -r candidate; do mv "${candidate}.incus-hidden" "$candidate"; done </run/tachyonci-tor-binaries
    __restart_service
    command -v i2pd >/dev/null
    [ "$(stat -c %a "$conf_root/server.yml")" = 600 ]
    [ "$(__overlay i2p enabled)" = false ]
    [ "$(__overlay i2p status)" = disabled ]
    [ "$(__healthz | jq '(.checks | has("i2p"))')" = false ]
    printf 'server:\n  i2p:\n    enabled: true\n    expose: true\n' >"$conf_root/server.d/50-incus-overlay.yml"
    chown "$internal:$internal" "$conf_root/server.d/50-incus-overlay.yml"
    chmod 0600 "$conf_root/server.d/50-incus-overlay.yml"
    __restart_service
    [ "$(__overlay i2p enabled)" = true ]
    attempt=0
    while [ "$(__overlay i2p provider)" != i2pd ] && [ "$attempt" -lt 60 ]; do attempt=$((attempt + 1)); sleep 1; done
    [ "$(__overlay i2p provider)" = i2pd ]
    case "$(__overlay i2p status)" in starting|healthy|unavailable) ;; *) echo 'ERROR: I2P status is outside the health contract' >&2; exit 1 ;; esac
    if __wait_overlay i2p "$i2p_wait"; then
      printf '%s\n' "$(__overlay i2p hostname)" | grep -Eq '^[a-z2-7]{52}\.b32\.i2p$'
      [ "$(__overlay i2p running)" = true ]
      [ "$(__healthz | jq -r '.checks.i2p')" = ok ]
      find "$data_root/i2p/site" -type f -size +0 | grep -q .
    elif [ "$require_overlay" = 1 ]; then
      echo "ERROR: I2P did not become healthy within ${i2p_wait}s" >&2
      exit 1
    else
      echo "SKIP: I2P bootstrap did not finish within ${i2p_wait}s" >&2
    fi
    if printf '%s\n' "$(__healthz)" | grep -Eq '/(etc|var|home|config|data)/'; then
      echo 'ERROR: health response leaked a filesystem path' >&2
      exit 1
    fi
    i2pd_binary="$(command -v i2pd)"
    mv "$i2pd_binary" "${i2pd_binary}.incus-hidden"
    __restart_service
    [ "$(__overlay i2p enabled)" = false ]
    [ "$(__overlay i2p status)" = disabled ]
    [ "$(__overlay i2p provider)" = none ]
    [ "$(__healthz | jq '(.checks | has("i2p"))')" = false ]
    mv "${i2pd_binary}.incus-hidden" "$i2pd_binary"
    rm "$conf_root/server.d/50-incus-overlay.yml"
    __restart_service
    ;;
  after_restart)
    __service_enabled
    __wait_service_active || { echo 'ERROR: service did not start after container restart' >&2; exit 1; }
    __wait_health
    __restart_service
    "$binary" --service --disable
    ! __service_enabled
    attempt=0
    while __service_active && [ "$attempt" -lt 30 ]; do attempt=$((attempt + 1)); sleep 1; done
    ! __service_active
    [ -f "$(__service_file)" ]
    "$binary" --service --install
    __service_enabled
    __wait_service_active
    __wait_health
    printf 'y\n' | "$binary" --service --uninstall
    [ ! -e "$(__service_file)" ]
    ! __service_enabled
    ! __service_active
    [ ! -d "/var/lib/$internal_org/$internal" ]
    ;;
  *)
    echo 'ERROR: invalid remote test phase' >&2
    exit 64
    ;;
esac
REMOTE_CHECKS
}

__run_init_test() {
  local mode="$1"
  local image
  local suffix
  if [ "${mode}" = systemd ]; then
    image="${INCUS_IMAGE_SYSTEMD}"
  else
    image="${INCUS_IMAGE_OPENRC}"
  fi
  suffix="$(od -An -N4 -tx4 /dev/urandom | tr -d '[:space:]')"
  ACTIVE_INSTANCE="${PROJECT_NAME}-${suffix}-${mode}"
  printf 'Launching %s Incus container from %s\n' "${mode}" "${image}"
  if ! __incus launch "${image}" "${ACTIVE_INSTANCE}" \
    -c "limits.cpu=${INCUS_CPUS}" \
    -c "limits.memory=${INCUS_MEM}" \
    -c "limits.cpu.priority=${INCUS_CPU_PRIORITY}"; then
    ACTIVE_INSTANCE=""
    return 1
  fi
  __wait_for_instance "${mode}"
  __install_dependencies "${ACTIVE_INSTANCE}" "${mode}"
  __push_binaries "${ACTIVE_INSTANCE}"
  __incus file push "${ROUTES_FILE}" "${ACTIVE_INSTANCE}/run/tachyonci-incus-routes.tsv"
  __run_remote_checks "${ACTIVE_INSTANCE}" "${mode}" initial
  printf 'Rebooting %s container to verify service recovery\n' "${mode}"
  __incus restart "${ACTIVE_INSTANCE}"
  __wait_for_instance "${mode}"
  __run_remote_checks "${ACTIVE_INSTANCE}" "${mode}" after_restart
  __incus_delete_instance "${ACTIVE_INSTANCE}"
  ACTIVE_INSTANCE=""
  printf '%s Incus service lifecycle checks passed\n' "${mode}"
}

__run_selected_tests() {
  mkdir -p "${PROJECT_TMP_DIR}/runs"
  chmod 700 "${PROJECT_TMP_DIR}" "${PROJECT_TMP_DIR}/runs"
  exec 9>"${PROJECT_TMP_DIR}/runs/incus.lock"
  if ! flock -n 9; then
    printf 'ERROR: another Incus test run is active for %s\n' "${PROJECT_NAME}" >&2
    return 75
  fi
  RUN_DIR="$(mktemp -d "${PROJECT_TMP_DIR}/runs/${INTERNAL_NAME}-XXXXXX")"
  chmod 700 "${RUN_DIR}"
  LOG_FILE="${RUN_DIR}/incus.log"
  umask 077
  exec > >(tee -a "${LOG_FILE}") 2>&1
  printf 'Incus tests for %s; mode=%s; started=%s\n' "${PROJECT_NAME}" "${MODE}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  trap __incus_cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  __build_binaries
  __generate_route_inventory
  case "${MODE}" in
    systemd) __run_init_test systemd ;;
    openrc) __run_init_test openrc ;;
    all)
      __run_init_test systemd
      __run_init_test openrc
      ;;
  esac
  printf 'All requested Incus checks passed\n'
}

# begin main app
if [ "$#" -gt 1 ]; then
  printf 'ERROR: expected at most one mode argument\n' >&2
  __incus_usage >&2
  exit 64
fi
if [ "${MODE}" = --help ] || [ "${MODE}" = -h ]; then
  __incus_usage
  exit 0
fi
if [ "${MODE}" = --version ] || [ "${MODE}" = -V ]; then
  printf '%s %s\n' "${APPNAME}" "${VERSION}"
  exit 0
fi
__read_project_identity || exit $?
__check_inputs "$@" || exit $?
__run_selected_tests
EXIT_STATUS=0
exit "${EXIT_STATUS}"

# - - - - - - - - - - - - - - - - - - - - - - - - -
# ex: ts=2 sw=2 et filetype=sh

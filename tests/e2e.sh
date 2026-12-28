#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SCRIPT_PATH="${BASH_SOURCE[0]}"
SCRIPT_DIR="${SCRIPT_PATH%/*}"
if [ "$SCRIPT_DIR" = "$SCRIPT_PATH" ]; then
  SCRIPT_DIR=.
fi
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"

__read_idea_value() {
  sed -n "s/^$1:[[:space:]]*//p" "$PROJECT_ROOT/IDEA.md" 2>/dev/null | head -n1 | tr -d '[:space:]'
}

PROJECT_NAME="$(__read_idea_value project_name)"
PROJECT_ORG="$(__read_idea_value project_org)"
INTERNAL_NAME="$(__read_idea_value internal_name)"
REMOTE_PATH=""
if [[ -e "$PROJECT_ROOT/.git" ]]; then
  REMOTE_URL="$(git -C "$PROJECT_ROOT" remote get-url origin 2>/dev/null || true)"
  if [[ "$REMOTE_URL" == *://* ]]; then
    REMOTE_PATH="${REMOTE_URL#*://}"
    REMOTE_PATH="${REMOTE_PATH#*/}"
  elif [[ "$REMOTE_URL" == *:* ]]; then
    REMOTE_PATH="${REMOTE_URL#*:}"
  else
    REMOTE_PATH="$REMOTE_URL"
  fi
  REMOTE_PATH="${REMOTE_PATH%.git}"
fi
REMOTE_NAME="${REMOTE_PATH##*/}"
REMOTE_ORG=""
if [[ "$REMOTE_PATH" == */* ]]; then
  REMOTE_ORG="${REMOTE_PATH%/*}"
  REMOTE_ORG="${REMOTE_ORG##*/}"
fi
PROJECT_NAME="${PROJECT_NAME:-$REMOTE_NAME}"
PROJECT_ORG="${PROJECT_ORG:-$REMOTE_ORG}"
if [[ -z "$PROJECT_NAME" ]]; then
  PROJECT_NAME="${PROJECT_ROOT##*/}"
fi
if [[ -z "$PROJECT_ORG" ]]; then
  PROJECT_ORG="${PROJECT_ROOT%/*}"
  PROJECT_ORG="${PROJECT_ORG##*/}"
fi
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/${PROJECT_ORG}/${INTERNAL_NAME}"
RUNS_DIR="$PROJECT_TMP_DIR/runs"
mkdir -p "$RUNS_DIR"
RUN_DIR="$(mktemp -d "$RUNS_DIR/${INTERNAL_NAME}-XXXXXX")"
chmod 700 "$RUN_DIR"
WORK_DIR="$RUN_DIR/work"
ARTIFACT_DIR="$RUN_DIR/artifacts"
mkdir -m 700 "$WORK_DIR" "$ARTIFACT_DIR"
GO_MOD_CACHE="$PROJECT_TMP_DIR/go/mod"
GO_BUILD_CACHE="$PROJECT_TMP_DIR/go/build"
mkdir -p "$GO_MOD_CACHE" "$GO_BUILD_CACHE"
SUFFIX="$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
NETWORK_NAME="${PROJECT_NAME}-${SUFFIX}"
APP_NAME="${PROJECT_NAME}-app-${SUFFIX}"
BROWSER_NAME="${PROJECT_NAME}-browser-${SUFFIX}"
TEST_NAME="${PROJECT_NAME}-test-${SUFFIX}"
IMAGE_TAG="${PROJECT_NAME}:e2e-${SUFFIX}"
CONFIG_VOLUME="${PROJECT_NAME}-config-${SUFFIX}"
DATA_VOLUME="${PROJECT_NAME}-data-${SUFFIX}"
CONTAINER_LIMITS=(--memory=4g --cpus=2 --cpu-shares=256)
RUN_TIMEOUT=900
BUILD_TIMEOUT=1800
NETWORK_CREATED=0
CONFIG_VOLUME_CREATED=0
DATA_VOLUME_CREATED=0
IMAGE_BUILT=0
RUN_SUCCEEDED=0

__print_app_logs_safely() {
  docker exec "$APP_NAME" sh -c 'id; stat -c "%U:%G %a %n" "/config/$1" "/config/$1/server.yml" 2>&1' sh "$INTERNAL_NAME" 2>&1 |
    tee "$ARTIFACT_DIR/config-permissions.log" >&2 || true
  docker exec "$APP_NAME" sh -c 'grep -nE -- "^(ssl:|server:|  ssl:|    (enabled|cert|key):)" "/config/$1/server.yml"' sh "$INTERNAL_NAME" 2>&1 |
    tee "$ARTIFACT_DIR/tls-config.log" >&2 || true
  docker exec "$APP_NAME" sh -c 'for file in "/config/$1/secrets.yml" "/config/$1/server.d/"*.yml "/config/$1/server.d/"*.yaml; do [ -f "$file" ] || continue; printf "%s\\n" "$file"; grep -nE -- "^(ssl:|server:|  ssl:|    (enabled|cert|key):)" "$file" || true; done' sh "$INTERNAL_NAME" 2>&1 |
    tee "$ARTIFACT_DIR/tls-overrides.log" >&2 || true
  docker logs "$APP_NAME" 2>&1 | sed -E \
    -e 's/(SETUP REQUIRED: token )[0-9a-f]{32}/\1[REDACTED]/g' \
    -e 's/(Setup Token: )[[:xdigit:]]{32}/\1[REDACTED]/Ig' \
    -e 's/(Admin token \(shown once\): )[[:alnum:]_-]+/\1[REDACTED]/Ig' \
    -e 's/(Operator token \(save it now; it will not be shown again\): )[[:alnum:]_=-]+/\1[REDACTED]/g' |
    tee "$ARTIFACT_DIR/server.log" >&2
}

__cleanup() {
  local container_name
  local volume_name
  local attempt
  local cleanup_failed=0

  if [ "$RUN_SUCCEEDED" -eq 0 ]; then
    __print_app_logs_safely || true
    chmod -R go-rwx "$ARTIFACT_DIR" 2>/dev/null || true
    echo "E2E failure artifacts saved under $ARTIFACT_DIR" >&2
  else
    rm -r -- "$ARTIFACT_DIR"
  fi
  for container_name in "$TEST_NAME" "$BROWSER_NAME" "$APP_NAME"; do
    docker stop "$container_name" >/dev/null 2>&1 || true
    docker rm -v "$container_name" >/dev/null 2>&1 || true
  done
  for volume_name in "$CONFIG_VOLUME" "$DATA_VOLUME"; do
    case "$volume_name" in
      "$CONFIG_VOLUME") [ "$CONFIG_VOLUME_CREATED" -eq 1 ] || continue ;;
      "$DATA_VOLUME") [ "$DATA_VOLUME_CREATED" -eq 1 ] || continue ;;
    esac
    for attempt in {1..30}; do
      if docker volume rm "$volume_name" >/dev/null 2>&1; then
        break
      fi
      if ! docker volume inspect "$volume_name" >/dev/null 2>&1; then
        break
      fi
      if [ "$attempt" -eq 30 ]; then
        echo "ERROR: could not remove task volume $volume_name after waiting for container cleanup" >&2
        cleanup_failed=1
        break
      fi
      sleep 1
    done
  done
  if [ "$NETWORK_CREATED" -eq 1 ]; then
    docker network rm "$NETWORK_NAME" >/dev/null 2>&1 || true
  fi
  if [ "$IMAGE_BUILT" -eq 1 ]; then
    docker image rm "$IMAGE_TAG" >/dev/null 2>&1 || true
  fi
  rm -r -- "$WORK_DIR"
  if [ "$RUN_SUCCEEDED" -eq 1 ]; then
    rm -r -- "$RUN_DIR"
  fi
  return "$cleanup_failed"
}
trap __cleanup EXIT INT TERM

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker is required for browser E2E tests" >&2
  exit 69
fi
if ! command -v script >/dev/null 2>&1; then
  echo "ERROR: util-linux script is required to provide the operator TTY" >&2
  exit 69
fi

mkdir -p "$WORK_DIR/config" "$WORK_DIR/data" "$WORK_DIR/tmp"
chmod 711 "$WORK_DIR/config" "$WORK_DIR/data" "$WORK_DIR/tmp"
timeout -k 30 "$RUN_TIMEOUT" docker network create "$NETWORK_NAME" >/dev/null
NETWORK_CREATED=1
NETWORK_GATEWAY="$(docker network inspect --format '{{(index .IPAM.Config 0).Gateway}}' "$NETWORK_NAME")"
APP_IP="${NETWORK_GATEWAY%.*}.2"
mkdir -p "$WORK_DIR/config/${INTERNAL_NAME}"
chmod 700 "$WORK_DIR/config/${INTERNAL_NAME}"
command -v openssl >/dev/null 2>&1 || {
  echo "ERROR: OpenSSL is required for browser E2E TLS" >&2
  exit 69
}
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -sha256 \
  -keyout "$WORK_DIR/config/ca.key" -out "$WORK_DIR/config/ca.crt" \
  -subj "/CN=TachyonCI E2E Test CA" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$WORK_DIR/config/${INTERNAL_NAME}/server.key" -out "$WORK_DIR/config/server.csr" \
  -subj "/CN=$APP_IP" >/dev/null 2>&1
cat >"$WORK_DIR/config/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:$APP_IP
EOF
openssl x509 -req -in "$WORK_DIR/config/server.csr" \
  -CA "$WORK_DIR/config/ca.crt" -CAkey "$WORK_DIR/config/ca.key" -CAcreateserial \
  -out "$WORK_DIR/config/${INTERNAL_NAME}/server.crt" -days 1 -sha256 \
  -extfile "$WORK_DIR/config/server.ext" >/dev/null 2>&1
chmod 600 "$WORK_DIR/config/ca.key" "$WORK_DIR/config/${INTERNAL_NAME}/server.key"
cat >"$WORK_DIR/config/${INTERNAL_NAME}/server.yml" <<EOF
ssl:
  enabled: true
  cert: /config/${INTERNAL_NAME}/server.crt
  key: /config/${INTERNAL_NAME}/server.key
server:
  port: 64580
  address: 0.0.0.0
user:
  registration:
    mode: open
    require_email_verification: false
limit:
  read:
    requests: 1000
    window: 60
EOF

docker volume create "$CONFIG_VOLUME" >/dev/null
CONFIG_VOLUME_CREATED=1
docker volume create "$DATA_VOLUME" >/dev/null
DATA_VOLUME_CREATED=1
# The inner Alpine shell expands the positional parameter passed after the script.
# shellcheck disable=SC2016
timeout -k 30 "$RUN_TIMEOUT" docker run --rm --no-healthcheck --name "${PROJECT_NAME}-init-${SUFFIX}" "${CONTAINER_LIMITS[@]}" \
  --volume "$CONFIG_VOLUME:/config" \
  --volume "$WORK_DIR/config/${INTERNAL_NAME}:/source:ro" \
  alpine:latest sh -c '
    mkdir -p "/config/$1"
    cp /source/server.yml /source/server.crt /source/server.key "/config/$1/"
    chmod 600 "/config/$1/server.yml" "/config/$1/server.key"
  ' sh "$INTERNAL_NAME"

echo "Building the application image..."
timeout -k 30 "$BUILD_TIMEOUT" docker build --tag "$IMAGE_TAG" --file "$PROJECT_ROOT/docker/Dockerfile" "$PROJECT_ROOT"
IMAGE_BUILT=1

setup_token=""
for _ in $(seq 1 30); do
  setup_output="$(
    script -qefc \
      "timeout -k 30 ${RUN_TIMEOUT} docker run --rm --no-healthcheck --interactive --tty --name ${PROJECT_NAME}-setup-${SUFFIX} --memory=4g --cpus=2 --cpu-shares=256 \
      --volume ${CONFIG_VOLUME}:/config --volume ${DATA_VOLUME}:/data \
      --volume ${WORK_DIR}/tmp:/tmp/project-temp \
      --env CONFIG_DIR=/config/${INTERNAL_NAME} --env DATA_DIR=/data/${INTERNAL_NAME} \
      --env CACHE_DIR=/data/cache --env LOG_DIR=/data/log \
      --env BACKUP_DIR=/data/backups --env DATABASE_DIR=/data/db/sqlite \
      --env TMPDIR=/tmp/project-temp --entrypoint /usr/local/bin/${PROJECT_NAME} \
      ${IMAGE_TAG} --maintenance setup-token" \
      /dev/null 2>&1 || true
  )"
  setup_token="$(printf '%s\n' "$setup_output" | tr -d '\r' | sed -nE 's/.*Setup token \(shown once\): ([0-9a-f]{32}).*/\1/p' | head -n 1)"
  [ -n "$setup_token" ] && break
  sleep 1
done
if [ -z "$setup_token" ]; then
  printf '%s\n' "$setup_output" | sed -E 's/[[:xdigit:]]{32}/[REDACTED]/g; s/adm_[[:alnum:]_-]+/[REDACTED]/g' >&2
  echo "ERROR: could not rotate the pending setup token through the operator TTY" >&2
  exit 1
fi
timeout -k 30 "$RUN_TIMEOUT" docker run --rm --no-healthcheck --name "${PROJECT_NAME}-token-copy-${SUFFIX}" "${CONTAINER_LIMITS[@]}" \
  --volume "$CONFIG_VOLUME:/config:ro" alpine:latest \
  cat "/config/${INTERNAL_NAME}/setup_token.txt" >"$WORK_DIR/config/${INTERNAL_NAME}/setup_token.txt"
chmod 600 "$WORK_DIR/config/${INTERNAL_NAME}/setup_token.txt"
setup_token_hash="$(printf '%s' "$setup_token" | sha256sum | awk '{print $1}')"
stored_setup_token_hash="$(tr -d '\r\n' <"$WORK_DIR/config/${INTERNAL_NAME}/setup_token.txt")"
if [ "$setup_token_hash" != "$stored_setup_token_hash" ]; then
  echo "ERROR: rotated setup token does not match the stored token hash" >&2
  exit 1
fi

echo "Starting the isolated application and headless browser..."
timeout -k 30 "$RUN_TIMEOUT" docker run --detach --rm --no-healthcheck --name "$APP_NAME" "${CONTAINER_LIMITS[@]}" --network "$NETWORK_NAME" --ip "$APP_IP" \
  --volume "$CONFIG_VOLUME:/config" --volume "$DATA_VOLUME:/data" \
  --volume "$WORK_DIR/tmp:/tmp/project-temp" \
  --env "CONFIG_DIR=/config/${INTERNAL_NAME}" --env "DATA_DIR=/data/${INTERNAL_NAME}" \
  --env CACHE_DIR=/data/cache --env LOG_DIR=/data/log \
  --env BACKUP_DIR=/data/backups --env DATABASE_DIR=/data/db/sqlite \
  --env TMPDIR=/tmp/project-temp \
  --env LISTEN=0.0.0.0 --env PORT=64580 \
  "$IMAGE_TAG" --debug >/dev/null

ready=0
for _ in $(seq 1 60); do
  if docker exec "$APP_NAME" curl --insecure --fail --silent https://127.0.0.1:64580/livez >/dev/null; then
    ready=1
    break
  fi
  if ! docker inspect --format '{{.State.Running}}' "$APP_NAME" 2>/dev/null | grep -q -- true; then
    __print_app_logs_safely || true
    echo "ERROR: application container exited before becoming ready" >&2
    exit 1
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  docker exec "$APP_NAME" curl --insecure --show-error --max-time 3 \
    https://127.0.0.1:64580/livez || true
  __print_app_logs_safely || true
  echo "ERROR: application did not become ready" >&2
  exit 1
fi

SERVICE_UID="$(docker exec "$APP_NAME" id -u "$INTERNAL_NAME")"
SERVICE_GID="$(docker exec "$APP_NAME" id -g "$INTERNAL_NAME")"
docker exec --user 0 "$APP_NAME" chown "$SERVICE_UID:$SERVICE_GID" /tmp/project-temp
docker exec --user 0 "$APP_NAME" chmod 700 /tmp/project-temp
secrets_owner="$(docker exec "$APP_NAME" stat -c '%U:%G:%a' "/config/${INTERNAL_NAME}/secrets.yml" 2>/dev/null || true)"
if [ "$secrets_owner" != "${INTERNAL_NAME}:${INTERNAL_NAME}:600" ]; then
  echo "ERROR: setup-token rotation changed secrets.yml ownership or permissions" >&2
  exit 1
fi

timeout -k 30 "$RUN_TIMEOUT" docker run --detach --rm --no-healthcheck --name "$BROWSER_NAME" "${CONTAINER_LIMITS[@]}" --network "$NETWORK_NAME" \
  --volume "$WORK_DIR/tmp:/tmp/project-temp" --env TMPDIR=/tmp/project-temp \
  --shm-size=1g chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9 \
  --ignore-certificate-errors >/dev/null
BROWSER_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BROWSER_NAME")"
RUNTIME_IDENTITY="$(docker exec "$APP_NAME" sh -c '
  for status in /proc/[0-9]*/status; do
	    if grep -Fxq -- "$(printf "Name:\t%s" "$1")" "$status"; then
      uid_line=$(grep -- "^Uid:" "$status")
      set -- $uid_line
      pid=${status#/proc/}
      pid=${pid%/status}
      printf "%s %s %s %s %s\n" "$pid" "$2" "$3" "$4" "$5"
    fi
  done
' sh "$INTERNAL_NAME" | sort -u)"
RUNTIME_PIDS="$(printf '%s\n' "$RUNTIME_IDENTITY" | awk '{print $1}' | sort -u)"
RUNTIME_UIDS="$(printf '%s\n' "$RUNTIME_IDENTITY" | awk '{print $2}' | sort -u)"
if [ -z "$RUNTIME_PIDS" ] || [ "$RUNTIME_UIDS" != "$SERVICE_UID" ]; then
  echo "ERROR: server runtime UIDs are '$RUNTIME_UIDS', expected only the service UID '$SERVICE_UID'" >&2
  printf 'Matching process identities (PID and real/effective/saved/fs UIDs):\n%s\n' "$RUNTIME_IDENTITY" >&2
  exit 1
fi
for runtime_pid in $RUNTIME_PIDS; do
  runtime_thread_uids="$(docker exec "$APP_NAME" sh -c '
    for status in /proc/'"$runtime_pid"'/task/*/status; do
      uid_line=$(grep -- "^Uid:" "$status")
      set -- $uid_line
      printf "%s\n" "$2"
    done
  ' | sort -u)"
  if [ "$runtime_thread_uids" != "$SERVICE_UID" ]; then
    echo "ERROR: runtime threads for PID $runtime_pid use UIDs '$runtime_thread_uids', expected only '$SERVICE_UID'" >&2
    exit 1
  fi
done
chown -R "$SERVICE_UID:$SERVICE_GID" "$GO_MOD_CACHE" "$GO_BUILD_CACHE" "$WORK_DIR/tmp"

echo "Running SSR, no-JavaScript, and full-browser suites..."
secrets_owner="$(docker exec "$APP_NAME" stat -c '%U:%G:%a' "/config/${INTERNAL_NAME}/secrets.yml" 2>/dev/null || true)"
if [ "$secrets_owner" != "${INTERNAL_NAME}:${INTERNAL_NAME}:600" ]; then
  echo "ERROR: E2E app config ownership changed before test startup ($secrets_owner)" >&2
  exit 1
fi
config_dir_owner="$(docker exec "$APP_NAME" stat -c '%U:%G:%a' "/config/${INTERNAL_NAME}")"
if [ "$config_dir_owner" != "${INTERNAL_NAME}:${INTERNAL_NAME}:700" ]; then
  echo "ERROR: E2E config directory permissions changed before test startup ($config_dir_owner)" >&2
  exit 1
fi
server_config_owner="$(docker exec "$APP_NAME" stat -c '%U:%G:%a' "/config/${INTERNAL_NAME}/server.yml")"
if [ "$server_config_owner" != "${INTERNAL_NAME}:${INTERNAL_NAME}:600" ]; then
  echo "ERROR: E2E server config ownership changed before test startup ($server_config_owner)" >&2
  exit 1
fi
docker exec "$APP_NAME" stat -c '%U:%G %a %n' \
  "/config/${INTERNAL_NAME}" \
  "/config/${INTERNAL_NAME}/server.yml" \
  "/config/${INTERNAL_NAME}/secrets.yml" |
  tee "$ARTIFACT_DIR/config-permissions-before-tests.log"
export TACHYONCI_E2E_SETUP_TOKEN="$setup_token"
if ! timeout -k 30 "$RUN_TIMEOUT" docker run --rm --no-healthcheck --name "$TEST_NAME" "${CONTAINER_LIMITS[@]}" --network "$NETWORK_NAME" \
  --volume "$PROJECT_ROOT:/app:ro" \
  --volume "$CONFIG_VOLUME:/e2e/config:ro" \
  --volume "$WORK_DIR/config/ca.crt:/e2e/ca.crt:ro" \
  --volume "$WORK_DIR/config/${INTERNAL_NAME}/setup_token.txt:/e2e/config/${INTERNAL_NAME}/setup_token.txt:ro" \
  --volume "$ARTIFACT_DIR:/e2e/artifacts" \
  --volume "$WORK_DIR/tmp:/e2e/tmp" \
  --volume "$GO_MOD_CACHE:/usr/local/share/go/pkg/mod" --volume "$GO_BUILD_CACHE:/usr/local/share/go/cache" \
  --workdir /app --env CGO_ENABLED=0 --env GOFLAGS=-buildvcs=false \
  --env GOMODCACHE=/usr/local/share/go/pkg/mod --env GOCACHE=/usr/local/share/go/cache \
  --env E2E_ARTIFACT_DIR=/e2e/artifacts \
  --env E2E_CA_CERT=/e2e/ca.crt \
  --env TMPDIR=/e2e/tmp \
  --env E2E_BASE_URL="https://${APP_IP}:64580" \
  --env E2E_BROWSER_URL="ws://${BROWSER_IP}:9222" \
  --env E2E_SECRETS_FILE="/e2e/config/${INTERNAL_NAME}/secrets.yml" \
  --env TACHYONCI_E2E_SETUP_TOKEN \
  casjaysdev/go:latest go test -tags e2e -count=1 -v "$@" ./tests/e2e/... >"$ARTIFACT_DIR/e2e-test.log" 2>&1; then
  cat "$ARTIFACT_DIR/e2e-test.log" >&2
  __print_app_logs_safely || true
  exit 1
fi

echo "Browser E2E suite passed"
RUN_SUCCEEDED=1

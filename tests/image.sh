#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

PROJECT_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')"
PROJECT_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')"
INTERNAL_NAME="$(sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')"
PROJECT_NAME="${PROJECT_NAME:-${PWD##*/}}"
PROJECT_ORG="${PROJECT_ORG:-${PWD%/*}}"
PROJECT_ORG="${PROJECT_ORG##*/}"
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
IMAGE="${1:-}"
IMAGE_API_VERSION="${IMAGE_API_VERSION:-v1}"
IMAGE_STARTUP_WAIT="${IMAGE_STARTUP_WAIT:-90}"
IMAGE_TOR_WAIT="${IMAGE_TOR_WAIT:-180}"
RUN_TIMEOUT="${DOCKER_TIMEOUT:-3600}"

if [ -z "$IMAGE" ]; then
  echo "Usage: tests/image.sh IMAGE" >&2
  exit 2
fi
for command_name in docker curl jq; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "ERROR: $command_name is required for the image check" >&2
    exit 69
  fi
done

SUFFIX="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
CONTAINER_NAME="${PROJECT_NAME}-image-check-${SUFFIX}"
PACKAGE_CONTAINER_NAME="${PROJECT_NAME}-packages-${SUFFIX}"

# shellcheck disable=SC2329
__cleanup() {
  docker stop "$CONTAINER_NAME" >/dev/null 2>&1 || true
  docker rm -v "$CONTAINER_NAME" >/dev/null 2>&1 || true
}
trap __cleanup EXIT INT TERM

# The image probe is a script passed literally into the container.
# shellcheck disable=SC2016
timeout -k 30 "$RUN_TIMEOUT" docker run --rm --no-healthcheck --name "$PACKAGE_CONTAINER_NAME" --memory=4g --cpus=2 --cpu-shares=256 --entrypoint sh "$IMAGE" -ec '
  for command_name in bash curl tor i2pd tini; do
    command -v "$command_name" >/dev/null || {
      echo "ERROR: image is missing $command_name" >&2
      exit 1
    }
  done
'

timeout -k 30 "$RUN_TIMEOUT" docker run --detach --rm --no-healthcheck --name "$CONTAINER_NAME" --memory=4g --cpus=2 --cpu-shares=256 \
  --publish 127.0.0.1::80 \
  --tmpfs /state:rw,nosuid,nodev,size=512m,mode=0777 \
  --env CONFIG_DIR=/state/config \
  --env DATA_DIR=/state/data \
  --env CACHE_DIR=/state/cache \
  --env LOG_DIR=/state/log \
  --env BACKUP_DIR=/state/backup \
  --env DATABASE_DIR=/state/database \
  --env TMPDIR=/state/tmp \
  --env LISTEN=0.0.0.0 \
  --env PORT=80 \
  --env PROJECT_NAME="$PROJECT_NAME" \
  "$IMAGE" >/dev/null

HOST_PORT="$(docker port "$CONTAINER_NAME" 80/tcp | sed -n 's/.*://p' | head -n1)"
if [ -z "$HOST_PORT" ]; then
  echo "ERROR: could not determine the image's published HTTP port" >&2
  exit 1
fi
HEALTH_URL="http://127.0.0.1/api/$IMAGE_API_VERSION/server/healthz"
HEALTH_BODY=""
HEALTH_STATUS=""
TOR_STATUS=""
HEALTH_RESPONSE=""

fetch_health() {
  HEALTH_RESPONSE="$(docker exec "$CONTAINER_NAME" curl -q -LSs --max-time 2 \
    --write-out '\n%{http_code}' -H 'Accept: application/json' \
    "$HEALTH_URL" 2>/dev/null || true)"
  HEALTH_STATUS="${HEALTH_RESPONSE##*$'\n'}"
  HEALTH_BODY="${HEALTH_RESPONSE%$'\n'*}"
}

print_diagnostics() {
  docker logs --tail 80 "$CONTAINER_NAME" >&2 || true
  docker exec "$CONTAINER_NAME" sh -c '
    for file in /state/log/* /data/log/app.log; do
      [ -f "$file" ] || continue
      sed -E \
        -e "s/(Setup Token: )[[:xdigit:]]{32}/\\1[REDACTED]/Ig" \
        -e "s/(SETUP REQUIRED: token )[[:xdigit:]]{32}/\\1[REDACTED]/Ig" \
        -e "s/(Admin token \\(shown once\\): )[[:alnum:]_-]+/\\1[REDACTED]/Ig" \
        "$file" | tail -n 80
    done
  ' >&2 || true
}

for ((attempt = 0; attempt < IMAGE_STARTUP_WAIT; attempt++)); do
  fetch_health
  if [ "$HEALTH_STATUS" = 200 ] && [ -n "$HEALTH_BODY" ]; then
    break
  fi
  if [ "$(docker inspect --format '{{.State.Running}}' "$CONTAINER_NAME" 2>/dev/null || true)" != true ]; then
    echo "ERROR: container image exited before the health endpoint became ready" >&2
    print_diagnostics
    exit 1
  fi
  sleep 1
done

if [ "$HEALTH_STATUS" != 200 ] || [ -z "$HEALTH_BODY" ]; then
  echo "ERROR: image health endpoint returned HTTP ${HEALTH_STATUS:-000} or no body within ${IMAGE_STARTUP_WAIT}s" >&2
  print_diagnostics
  exit 1
fi

for ((attempt = 0; attempt < IMAGE_TOR_WAIT; attempt++)); do
  TOR_STATUS="$(printf '%s' "$HEALTH_BODY" | jq -r '.features.tor.status // empty' 2>/dev/null || true)"
  if [ "$(printf '%s' "$HEALTH_BODY" | jq -r '.features.tor.enabled // false' 2>/dev/null || true)" != true ]; then
    echo "ERROR: Tor is not enabled in the container image" >&2
    print_diagnostics
    exit 1
  fi
  case "$TOR_STATUS" in
    healthy)
      echo "Image check passed: required commands and Tor are healthy"
      exit 0
      ;;
    starting | unavailable) ;;
    *)
      echo "ERROR: image reported invalid Tor status '$TOR_STATUS'" >&2
      print_diagnostics
      exit 1
      ;;
  esac
  sleep 1
  fetch_health
  if [ "$HEALTH_STATUS" != 200 ] || [ -z "$HEALTH_BODY" ]; then
    echo "ERROR: image health endpoint stopped responding during Tor bootstrap" >&2
    print_diagnostics
    exit 1
  fi
done

if [ "${REQUIRE_OVERLAY:-0}" != 1 ] &&
  ! docker exec "$CONTAINER_NAME" curl --disable --fail --silent --show-error \
    --max-time 8 https://example.com/ >/dev/null 2>&1; then
  case "$TOR_STATUS" in
    starting | unavailable)
      echo "SKIP: no outbound network; Tor remains $TOR_STATUS" >&2
      exit 0
      ;;
  esac
fi

echo "ERROR: Tor did not become healthy within ${IMAGE_TOR_WAIT}s (status: $TOR_STATUS)" >&2
print_diagnostics
exit 1

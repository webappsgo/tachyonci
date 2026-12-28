#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_PATH="${BASH_SOURCE[0]}"
SCRIPT_DIR="${SCRIPT_PATH%/*}"
if [ "$SCRIPT_DIR" = "$SCRIPT_PATH" ]; then
  SCRIPT_DIR=.
fi
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"
PROJECT_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')"
PROJECT_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')"
INTERNAL_NAME="$(sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')"
PROJECT_NAME="${PROJECT_NAME:-${PWD##*/}}"
PROJECT_PARENT="${PWD%/*}"
PROJECT_ORG="${PROJECT_ORG:-${PROJECT_PARENT##*/}}"
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
TACHYONCI_TEST_NETWORK="${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
NETWORK_CREATED=0
TEMP_ROOT="${PROJECT_TMP_DIR:-${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME}"
RUNS_DIR="$TEMP_ROOT/runs"
GO_CACHE="${GO_CACHE:-$TEMP_ROOT/go/mod}"
GO_BUILD="${GO_BUILD:-$TEMP_ROOT/go/build}"
mkdir -p "$RUNS_DIR" "$GO_CACHE" "$GO_BUILD"
chmod 700 "$TEMP_ROOT" "$RUNS_DIR" "$GO_CACHE" "$GO_BUILD"
TEMP_DIR="$(mktemp -d "$RUNS_DIR/docker-test-XXXXXX")"
chmod 700 "$TEMP_DIR"
__cleanup() {
  for container_name in "$CONTAINER_NAME" "$BUILD_CONTAINER_NAME"; do
    docker stop "$container_name" >/dev/null 2>&1 || true
    docker rm -v "$container_name" >/dev/null 2>&1 || true
  done
  if [ "$NETWORK_CREATED" -eq 1 ] && docker network inspect "$TACHYONCI_TEST_NETWORK" >/dev/null 2>&1; then
    docker network rm "$TACHYONCI_TEST_NETWORK" >/dev/null 2>&1 || true
  fi
  if [ -d "$TEMP_DIR" ]; then
    rm -r -- "$TEMP_DIR"
  fi
}
CONTAINER_NAME="${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
BUILD_CONTAINER_NAME="${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \\n')"
trap __cleanup EXIT INT TERM

command -v docker >/dev/null 2>&1 || {
  echo "ERROR: Docker is required to run this suite" >&2
  exit 69
}

mkdir -p "$TEMP_DIR/bin" "$TEMP_DIR/runtime/tmp" "$TEMP_DIR/tmp" "$GO_CACHE" "$GO_BUILD"
chmod 777 "$TEMP_DIR/runtime" "$TEMP_DIR/runtime/tmp"
chmod 700 "$TEMP_DIR/tmp"
chmod 700 "$GO_CACHE" "$GO_BUILD"
BUILD_VERSION="${VERSION:-$(git rev-parse --short=7 HEAD 2>/dev/null || printf devel)}"
BUILD_COMMIT_ID="$(git rev-parse --short=7 HEAD 2>/dev/null || printf N/A)"
BUILD_EPOCH="$(date -u +%s)"
BUILD_OFFICIAL_SITE="${OFFICIAL_SITE:-}"
BUILD_LDFLAGS="-X 'main.Version=$BUILD_VERSION'"
BUILD_LDFLAGS+=" -X 'main.CommitID=$BUILD_COMMIT_ID'"
BUILD_LDFLAGS+=" -X 'main.BuildEpoch=$BUILD_EPOCH'"
BUILD_LDFLAGS+=" -X 'main.OfficialSite=$BUILD_OFFICIAL_SITE'"
BUILD_LDFLAGS+=" -X 'main.projectName=$PROJECT_NAME'"
if ! docker network inspect "$TACHYONCI_TEST_NETWORK" >/dev/null 2>&1; then
  docker network create --driver bridge "$TACHYONCI_TEST_NETWORK" >/dev/null
  NETWORK_CREATED=1
fi
echo "Building server and CLI in casjaysdev/go:latest..."
# shellcheck disable=SC2016
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck \
  --name "$BUILD_CONTAINER_NAME" --memory=4g --cpus=2 --cpu-shares=256 \
  -v "$PROJECT_ROOT:/app" -v "$TEMP_DIR:$TEMP_DIR" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod \
  -e XDG_CACHE_HOME=/usr/local/share/go/cache/xdg \
  -e GOCACHE=/usr/local/share/go/cache \
  -e TMPDIR="$TEMP_DIR/tmp" \
  -e BUILD_DIR="$TEMP_DIR/bin" -e BUILD_LDFLAGS="$BUILD_LDFLAGS" \
  -e BUILD_GCFLAGS="all=-N -l" -e PROJECT_NAME="$PROJECT_NAME" \
  casjaysdev/go:latest sh -ec '
    go mod download
    ./scripts/verify-generated-api.sh
    GOOS=$(go env GOOS) GOARCH=$(go env GOARCH) go build -buildvcs=false -gcflags "$BUILD_GCFLAGS" -ldflags "$BUILD_LDFLAGS" -o "$BUILD_DIR/$PROJECT_NAME" ./src
    if [ -d src/client ]; then
      GOOS=$(go env GOOS) GOARCH=$(go env GOARCH) go build -buildvcs=false -gcflags "$BUILD_GCFLAGS" -ldflags "$BUILD_LDFLAGS" -o "$BUILD_DIR/$PROJECT_NAME-cli" ./src/client
    fi
    if [ -d src/agent ]; then
      GOOS=$(go env GOOS) GOARCH=$(go env GOARCH) go build -buildvcs=false -gcflags "$BUILD_GCFLAGS" -ldflags "$BUILD_LDFLAGS" -o "$BUILD_DIR/$PROJECT_NAME-agent" ./src/agent
    fi
  '

echo "Running isolated Alpine API checks..."
# The Alpine shell is passed literally; its variable expansions happen in the container.
# shellcheck disable=SC2016
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck --name "$CONTAINER_NAME" --network "$TACHYONCI_TEST_NETWORK" --memory=4g --cpus=2 --cpu-shares=256 \
  -v "$TEMP_DIR/bin:/app:ro" \
  -v "$TEMP_DIR/runtime:/state" \
  -e CONFIG_DIR=/state/config -e DATA_DIR=/state/data \
  -e CACHE_DIR=/state/cache -e LOG_DIR=/state/log \
  -e BACKUP_DIR=/state/backup -e DATABASE_DIR=/state/database \
  -e TMPDIR=/state/tmp \
  -e PROJECT_NAME="$PROJECT_NAME" \
  -e LISTEN=0.0.0.0 -e PORT=64580 \
  alpine:latest sh -ec '
        apk add --no-cache bash curl file jq tor i2pd tzdata ca-certificates >/dev/null
        "/app/$PROJECT_NAME" --version
        "/app/$PROJECT_NAME" --help >/dev/null
        "/app/$PROJECT_NAME-cli" --version
        "/app/$PROJECT_NAME-cli" --help >/dev/null
        if [ -f "/app/$PROJECT_NAME-agent" ]; then
            "/app/$PROJECT_NAME-agent" --version
            "/app/$PROJECT_NAME-agent" --help >/dev/null
        fi

        "/app/$PROJECT_NAME" > /state/server.log 2>&1 &
        server_pid=$!
        __finish() {
            kill "$server_pid" 2>/dev/null || true
            wait "$server_pid" 2>/dev/null || true
        }
        __print_redacted_server_log() {
            sed -E \
                -e "s/(Setup Token: )[[:xdigit:]]{32}/\\1[REDACTED]/Ig" \
                -e "s/(SETUP REQUIRED: token )[[:xdigit:]]{32}/\\1[REDACTED]/Ig" \
                -e "s/(Admin token \\(shown once\\): )[[:alnum:]_-]+/\\1[REDACTED]/Ig" \
                /state/server.log >&2
        }
        trap __finish EXIT INT TERM

        ready=0
        for attempt in $(seq 1 60); do
            if curl --fail --silent http://127.0.0.1:64580/api/v1/server/healthz >/state/health.json; then
                ready=1
                break
            fi
            if ! kill -0 "$server_pid" 2>/dev/null; then
                __print_redacted_server_log
                exit 1
            fi
            sleep 1
        done
        if [ "$ready" -ne 1 ]; then
            __print_redacted_server_log
            echo "server did not become ready" >&2
            exit 1
        fi
        if ! jq -e ".status == \"healthy\" or .status == \"degraded\"" /state/health.json >/dev/null; then
            echo "Health endpoint did not report healthy or degraded:" >&2
            jq . /state/health.json >&2 || true
            __print_redacted_server_log
            exit 1
        fi
        text_health=$(curl --fail --silent --show-error -H "Accept: text/plain" http://127.0.0.1:64580/server/healthz) || { echo "Plain-text health request failed" >&2; exit 1; }
        if ! printf "%s\n" "$text_health" |
            grep -Eiq -- "^[[:space:]]*Status:[[:space:]]+(healthy|degraded)$"; then
            printf "Unexpected plain-text health response:\n%s\n" "$text_health" >&2
            exit 1
        fi
        about_status=$(curl --silent --show-error -o /dev/null -w "%{http_code}" -I http://127.0.0.1:64580/server/about) || { echo "About page request failed" >&2; exit 1; }
        [ "$about_status" = "200" ] || { echo "About page returned HTTP $about_status" >&2; exit 1; }
        root_status=$(curl --silent --show-error -o /dev/null -w "%{http_code}" -I http://127.0.0.1:64580/server/) || { echo "Server root request failed" >&2; exit 1; }
        [ "$root_status" = "301" ] || { echo "Server root returned HTTP $root_status" >&2; exit 1; }
        file "/app/$PROJECT_NAME" | grep -q -- "statically linked"
        test -s /state/config/server.yml
        test -s /state/database/server.db
        echo "Docker API checks passed"
    '

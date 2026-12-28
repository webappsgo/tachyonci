#!/usr/bin/env bash
set -Eeuo pipefail

UPDATE_SNAPSHOTS=0
if [[ "${1:-}" == "--update-snapshots" ]]; then
  UPDATE_SNAPSHOTS=1
  shift
fi
if (($# > 0)); then
  printf '%s\n' 'usage: verify-generated-api.sh [--update-snapshots]' >&2
  exit 2
fi

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd -- "$PROJECT_ROOT"

__read_idea_value() {
  local key="$1"
  awk -v key="$key" '$0 ~ "^" key ":[[:space:]]*" { sub("^" key ":[[:space:]]*", ""); gsub(/[[:space:]]/, ""); print; exit }' IDEA.md
}

PROJECT_ORG="$(__read_idea_value project_org)"
INTERNAL_NAME="$(__read_idea_value internal_name)"
if [[ -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" ]]; then
  printf '%s\n' 'ERROR: IDEA.md must define project_org and internal_name' >&2
  exit 1
fi

TEMP_ROOT="${TMPDIR:-${HOME}/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-${TEMP_ROOT}/${PROJECT_ORG}/${INTERNAL_NAME}}"
if [[ "$PROJECT_TMP_DIR" != /* ]]; then
  printf '%s\n' 'ERROR: PROJECT_TMP_DIR must be an absolute path' >&2
  exit 1
fi

RUNS_DIR="${PROJECT_TMP_DIR}/runs"
mkdir -p -- "$RUNS_DIR"
chmod 700 -- "$PROJECT_TMP_DIR" "$RUNS_DIR"
RUN_DIR="$(mktemp -d "${RUNS_DIR}/${INTERNAL_NAME}-XXXXXX")"
chmod 700 -- "$RUN_DIR"
GENERATED_API_DIR="${RUN_DIR}/generated-api"
mkdir -p -- "$GENERATED_API_DIR"
chmod 700 -- "$GENERATED_API_DIR"

__cleanup() {
  if [[ -d "$RUN_DIR" ]]; then
    rm -r -- "$RUN_DIR"
  fi
}
trap __cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

go run -mod=readonly ./src/swagger/cmd/generate \
  "${GENERATED_API_DIR}/openapi.json"

graphql_project="${GENERATED_API_DIR}/graphql-project"
graphql_candidate="${graphql_project}/src/graphql"
mkdir -p -- "${graphql_project}"
cp -- go.mod go.sum "${graphql_project}/"
cp -R -- src "${graphql_project}/src"
cp -- "$graphql_candidate/schema.graphqls" "$graphql_candidate/schema.graphql"
sed -i 's/^[[:space:]]*- schema\.graphqls$/  - schema.graphql/' \
  "${graphql_candidate}/gqlgen.yml"
(
  cd -- "$graphql_candidate"
  go run -mod=mod github.com/99designs/gqlgen generate --config gqlgen.yml
)

__compare_snapshot() {
  local candidate="$1"
  local snapshot="$2"
  if ! cmp -s -- "$candidate" "$snapshot"; then
    printf 'ERROR: generated API drift: %s differs from %s\n' \
      "$candidate" "$snapshot" >&2
    return 1
  fi
}

if ((UPDATE_SNAPSHOTS)); then
  cp -- "${GENERATED_API_DIR}/openapi.json" src/swagger/openapi.json
  cp -- "${graphql_candidate}/schema.graphql" src/graphql/schema.graphql
  cp -- "${graphql_candidate}/generated.go" src/graphql/generated.go
  cp -- "${graphql_candidate}/models_gen.go" src/graphql/models_gen.go
  cp -- "${graphql_candidate}/resolver.go" src/graphql/resolver.go
else
  __compare_snapshot "${GENERATED_API_DIR}/openapi.json" src/swagger/openapi.json
  __compare_snapshot "${graphql_candidate}/schema.graphql" src/graphql/schema.graphql
  __compare_snapshot "${graphql_candidate}/generated.go" src/graphql/generated.go
  __compare_snapshot "${graphql_candidate}/models_gen.go" src/graphql/models_gen.go
  __compare_snapshot "${graphql_candidate}/resolver.go" src/graphql/resolver.go
fi

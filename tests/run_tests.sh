#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$#" -gt 0 ]; then
  printf 'Usage: %s\n' "${BASH_SOURCE[0]}" >&2
  exit 64
fi

cd "$PROJECT_ROOT"
if ! command -v docker >/dev/null 2>&1; then
  printf 'ERROR: docker not found: every test script builds with Docker\n' >&2
  printf 'Install Docker: https://docker.com/\n' >&2
  exit 69
fi

exec "$SCRIPT_DIR/docker.sh"

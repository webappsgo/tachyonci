#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  YYYYMMDDHHMM-git
# @@Author           :  Jason Hempstead, Casjays Developments
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  README.md
# @@Copyright        :  Copyright (c) 2026 webappsgo
# @@Created          :  Tuesday, November 24, 2026
# @@File             :  verify-licenses.sh
# @@Description      :  Scan Go dependencies for prohibited or unreviewed licenses
# @@Changelog        :  Add project-scoped license verification
# @@TODO             :  None
# @@Other            :  Run inside casjaysdev/go:latest
# @@Resource         :  github.com/google/go-licenses
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="YYYYMMDDHHMM-git"

set -eo pipefail

PROJECT_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')"
INTERNAL_NAME="$(sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')"
if [ -z "$PROJECT_ORG" ] || [ -z "$INTERNAL_NAME" ]; then
  printf 'ERROR: project_org and internal_name are required in IDEA.md\n' >&2
  exit 78
fi
RUNS_DIR="${TMPDIR:-$HOME/.local/tmp}/${PROJECT_ORG}/${INTERNAL_NAME}/runs"
VERIFY_LICENSES_DIR=""

__verify_licenses_usage() {
  cat <<EOF
Usage: ${APPNAME} [--help|--version]

Scan Go dependencies, reject GPL-family licenses and unreviewed licenses,
compare shipped dependency licenses with LICENSE.md, and print a
license report.
Run inside casjaysdev/go:latest with go-licenses and Python 3 installed.

Options:
  --help, --version
EOF
}

__verify_licenses_cleanup() {
  if [ -n "${VERIFY_LICENSES_DIR}" ] && [ -d "${VERIFY_LICENSES_DIR}" ]; then
    rm -r -- "${VERIFY_LICENSES_DIR}"
  fi
}

case "${1:-}" in
  "") ;;
  --help | -h)
    __verify_licenses_usage
    exit 0
    ;;
  --version | -V)
    printf '%s %s\n' "${APPNAME}" "${VERSION}"
    exit 0
    ;;
  *)
    printf 'ERROR: unsupported argument: %s\n' "$1" >&2
    __verify_licenses_usage >&2
    exit 64
    ;;
esac

if [ "$#" -gt 1 ]; then
  printf 'ERROR: expected at most one argument\n' >&2
  __verify_licenses_usage >&2
  exit 64
fi

command -v go-licenses >/dev/null 2>&1 || {
  printf 'ERROR: go-licenses not found; run inside casjaysdev/go:latest\n' >&2
  exit 69
}

umask 077
mkdir -p "${RUNS_DIR}"
VERIFY_LICENSES_DIR="$(mktemp -d "${RUNS_DIR}/${INTERNAL_NAME}-XXXXXX")"
trap __verify_licenses_cleanup EXIT
trap '__verify_licenses_cleanup; exit 130' INT
trap '__verify_licenses_cleanup; exit 143' TERM

printf 'Scanning Go dependency licenses...\n'
command -v python3 >/dev/null 2>&1 || {
  printf 'ERROR: python3 is required to compare dependency attribution\n' >&2
  exit 69
}
OVERRIDE_ARGS=()
while read -r module license_id review_note; do
  [ -n "${module}" ] || continue
  case "${module}" in
    \#*) continue ;;
  esac
  if [ -z "${license_id}" ] || [ -z "${review_note}" ]; then
    printf 'ERROR: malformed license override for %s\n' "${module}" >&2
    exit 1
  fi
  OVERRIDE_ARGS+=(--ignore "${module}")
done <.github/license-overrides.txt
go-licenses csv "${OVERRIDE_ARGS[@]}" ./src/... >"${VERIFY_LICENSES_DIR}/licenses.csv"
while read -r module license_id review_note; do
  [ -n "${module}" ] || continue
  case "${module}" in
    \#*) continue ;;
  esac
  printf '%s,%s\n' "${module}" "${license_id}" >>"${VERIFY_LICENSES_DIR}/licenses.csv"
done <.github/license-overrides.txt

if grep -iE -- 'GPL|AGPL|LGPL' "${VERIFY_LICENSES_DIR}/licenses.csv"; then
  printf 'ERROR: GPL-family dependency license detected\n' >&2
  exit 1
fi

go list -m -f '{{.Path}},{{.Version}}' all >"${VERIFY_LICENSES_DIR}/module-versions.csv"
python3 - "${VERIFY_LICENSES_DIR}/licenses.csv" "${VERIFY_LICENSES_DIR}/module-versions.csv" .github/license-overrides.txt LICENSE.md <<'PY'
import csv
import re
import sys
from collections import defaultdict

licenses_path, modules_path, overrides_path, notice_path = sys.argv[1:]
with open(modules_path, newline="", encoding="utf-8") as source:
    modules = sorted(csv.reader(source), key=lambda row: len(row[0]), reverse=True)
with open(licenses_path, newline="", encoding="utf-8") as source:
    packages = list(csv.reader(source))
with open(overrides_path, encoding="utf-8") as source:
    overrides = [line.split(maxsplit=2) for line in source if line.strip() and not line.lstrip().startswith("#")]
override_map = {}
for row in overrides:
    if len(row) != 3:
        raise SystemExit(f"ERROR: malformed license override: {' '.join(row)}")
    module, license_id, review_note = row
    if not review_note.strip():
        raise SystemExit(f"ERROR: license override for {module} has no review note")
    override_map[module] = license_id
module_versions = {row[0]: row[1] for row in modules if len(row) == 2}
for module, license_id in override_map.items():
    if module not in module_versions or not module_versions[module]:
        raise SystemExit(f"ERROR: license override module is absent: {module}")
    if license_id.lower().find("gpl") >= 0:
        raise SystemExit(f"ERROR: copyleft license override is prohibited: {module}")
expected = defaultdict(set)
errors = []
for package_row in packages:
    if len(package_row) == 2:
        module, license_id = package_row
        path = module
        version = module_versions.get(module, "")
        if not version:
            errors.append(f"license override has no module version: {module}")
            continue
        expected[(path, version)].add(license_id)
        continue
    if len(package_row) != 3:
        errors.append(f"malformed go-licenses CSV row: {package_row}")
        continue
    package, _url, license_id = package_row
    module = next((row for row in modules if package == row[0] or package.startswith(row[0] + "/")), None)
    if module is None:
        errors.append(f"no Go module found for {package}")
        continue
    path, version = module
    if not version:
        continue
    if license_id == "Unknown":
        errors.append(f"unreviewed license: {path} {version}")
        continue
    expected[(path, version)].add(license_id)
text = open(notice_path, encoding="utf-8").read()
actual = set(re.findall(r"^\| ([^|]+) \| ([^|]+) \| ([^|]+) \|", text, re.MULTILINE))
actual = {(module.strip(), version.strip(), license_id.strip()) for module, version, license_id in actual}
expected_rows = {(module, version, license_id) for (module, version), ids in expected.items() for license_id in ids}
for row in sorted(expected_rows - actual):
    errors.append(f"missing LICENSE.md attribution: {row[0]} {row[1]} ({row[2]})")
module_paths = {row[0] for row in modules}
for module, version, license_id in actual:
    if module in module_paths and (module, version, license_id) not in expected_rows:
        errors.append(f"stale LICENSE.md attribution: {module} {version} ({license_id})")
if errors:
    print("\n".join(f"ERROR: {error}" for error in errors), file=sys.stderr)
    raise SystemExit(1)
PY

go-licenses save "${OVERRIDE_ARGS[@]}" ./src/... --save_path="${VERIFY_LICENSES_DIR}/third_party_licenses"
printf 'All dependency licenses are compatible and reviewed.\n\n'
cat "${VERIFY_LICENSES_DIR}/licenses.csv"

# ex: ts=2 sw=2 et filetype=sh

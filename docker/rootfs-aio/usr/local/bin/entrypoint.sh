#!/usr/bin/env bash
set -euo pipefail

export TZ="${TZ:-America/New_York}"
export CONFIG_DIR="${CONFIG_DIR:-/config/tachyonci}"
export DATA_DIR="${DATA_DIR:-/data/tachyonci}"
export CACHE_DIR="${CACHE_DIR:-/data/tachyonci/cache}"
export LOG_DIR="${LOG_DIR:-/data/log/tachyonci}"
export DATABASE_DIR="${DATABASE_DIR:-/data/db/sqlite}"
export BACKUP_DIR="${BACKUP_DIR:-/data/backups/tachyonci}"
export DATABASE_DRIVER=postgres
export DATABASE_URL="${DATABASE_URL:-postgresql:///${DB_NAME:-tachyonci}?host=/run/postgresql&user=${DB_USER:-tachyonci}&sslmode=disable}"

if [ -n "$TZ" ] && [ -e "/usr/share/zoneinfo/$TZ" ]; then
  ln -snf "/usr/share/zoneinfo/$TZ" /etc/localtime
  printf '%s\n' "$TZ" >/etc/timezone
fi

DB_USER="${DB_USER:-tachyonci}"
DB_NAME="${DB_NAME:-tachyonci}"
if [[ ! "$DB_USER" =~ ^[a-z_][a-z0-9_]{0,62}$ || ! "$DB_NAME" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]; then
  printf 'ERROR: DB_USER and DB_NAME must be lowercase PostgreSQL identifiers\n' >&2
  exit 1
fi

install -d -o postgres -g postgres -m 0700 /data/db/postgres
install -d -o postgres -g postgres -m 0750 /data/log/postgres
install -d -o postgres -g tachyonci -m 2770 /run/postgresql
install -d -o valkey -g valkey -m 0750 /data/db/valkey /run/valkey
install -d -o tachyonci -g tachyonci -m 0700 "$CONFIG_DIR" "$DATA_DIR"
install -d -o tachyonci -g tachyonci -m 0700 "$DATABASE_DIR"
install -d -o root -g root -m 0755 /data/log

if [ ! -f /data/db/postgres/PG_VERSION ]; then
  printf 'Initializing PostgreSQL data directory\n'
  PG_BIN="$(pg_config --bindir)"
  runuser -u postgres -- "$PG_BIN/initdb" -D /data/db/postgres
  install -o postgres -g postgres -m 0600 /usr/share/tachyonci/postgres/postgresql.conf /data/db/postgres/postgresql.conf

  runuser -u postgres -- "$PG_BIN/pg_ctl" -D /data/db/postgres -l /data/log/postgres/init.log start
  for _ in $(seq 1 60); do
    if runuser -u postgres -- "$PG_BIN/pg_isready" -h /run/postgresql >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  if ! runuser -u postgres -- "$PG_BIN/pg_isready" -h /run/postgresql >/dev/null 2>&1; then
    printf 'ERROR: PostgreSQL did not become ready during initialization\n' >&2
    exit 1
  fi

  DB_PASSWORD="${DB_PASSWORD:-$(openssl rand -hex 24)}"
  if [[ ! "$DB_PASSWORD" =~ ^[A-Za-z0-9._~!\$-]+$ ]]; then
    printf 'ERROR: DB_PASSWORD contains unsupported characters\n' >&2
    exit 1
  fi
  runuser -u postgres -- "$PG_BIN/psql" --set ON_ERROR_STOP=1 --command "CREATE ROLE \"$DB_USER\" LOGIN PASSWORD '$DB_PASSWORD'"
  runuser -u postgres -- "$PG_BIN/psql" --set ON_ERROR_STOP=1 --command "CREATE DATABASE \"$DB_NAME\" OWNER \"$DB_USER\""
  runuser -u postgres -- "$PG_BIN/pg_ctl" -D /data/db/postgres stop
fi

export DATABASE_URL="${DATABASE_URL:-postgresql:///${DB_NAME}?host=/run/postgresql&user=${DB_USER}&sslmode=disable}"
exec /usr/bin/supervisord -c /etc/supervisor/conf.d/services.conf

#!/usr/bin/env bash
# HAIDR-TIX restore from a backup directory produced by backup.sh.
#
# Usage:
#   deployments/linux/restore.sh --from /var/backups/haidr-tix/haidr-tix-<stamp> [--mode compose|native] [--yes]
#
# Steps: verify checksums -> stop writers -> restore database (pg_restore --clean) ->
# restore data directory -> run migrations -> start services -> verify audit chain.
# This REPLACES the current database and data directory.
set -euo pipefail

# Throwaway helper image for the data volume, pinned by digest.
HELPER_IMAGE=alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

# Split HAIDR_TIX_DATABASE_URL into a libpq URL without the password (PG_URL, safe on a
# command line) and PGPASSWORD (exported to the environment only): command lines are
# visible to every local user through ps and /proc, a process environment is not.
pg_connection_from_env() {
  local parts
  parts=$("${HAIDR_TIX_PYTHON:-python3}" -I - <<'PY'
import os
from urllib.parse import unquote, urlsplit, urlunsplit

url = urlsplit(os.environ["HAIDR_TIX_DATABASE_URL"].replace("postgresql+psycopg:", "postgresql:", 1))
host = url.hostname or ""
netloc = f"[{host}]" if ":" in host else host
if url.port:
    netloc += f":{url.port}"
if url.username:
    netloc = f"{url.username}@{netloc}"
print(urlunsplit((url.scheme, netloc, url.path, url.query, "")))
print(unquote(url.password or ""), end="")
PY
  )
  PG_URL=${parts%%$'\n'*}
  PGPASSWORD=${parts#*$'\n'}
  export PGPASSWORD
}

MODE=compose
FROM=""
ASSUME_YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --from) FROM=$2; shift 2 ;;
    --mode) MODE=$2; shift 2 ;;
    --yes) ASSUME_YES=1; shift ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$FROM" && -d "$FROM" ]] || { echo "--from must be a backup directory" >&2; exit 2; }
( cd "$FROM" && sha256sum --check --strict SHA256SUMS ) || { echo "checksum verification failed" >&2; exit 1; }

if [[ $ASSUME_YES -ne 1 ]]; then
  read -r -p "This replaces the current HAIDR-TIX database and data. Type 'restore' to continue: " ans
  [[ "$ans" == "restore" ]] || { echo "aborted"; exit 1; }
fi

case "$MODE" in
  compose)
    REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
    cd "$REPO_ROOT"
    docker compose stop api worker
    docker compose exec -T postgres pg_restore -U haidr_tix -d haidr_tix --clean --if-exists --no-owner \
      < "$FROM/db.dump"
    docker run --rm -v haidr-tix_haidr-data:/data -v "$FROM":/backup:ro "$HELPER_IMAGE" \
      sh -c 'find /data -mindepth 1 -delete && tar -C /data -xzf /backup/data.tar.gz && chown -R 10001:10001 /data'
    docker compose run --rm migrate
    docker compose start api worker
    docker compose exec -T api haidr-tix audit verify || echo "WARNING: audit chain verification failed or unavailable" >&2
    ;;
  native)
    : "${HAIDR_TIX_DATABASE_URL:?HAIDR_TIX_DATABASE_URL must be set}"
    : "${HAIDR_TIX_DATA_DIR:?HAIDR_TIX_DATA_DIR must be set}"
    pg_connection_from_env
    systemctl stop 'haidr-tix-job@*.timer' haidr-tix-api.service || true
    pg_restore --clean --if-exists --no-owner --dbname="$PG_URL" "$FROM/db.dump"
    find "$HAIDR_TIX_DATA_DIR" -mindepth 1 -delete
    tar -C "$HAIDR_TIX_DATA_DIR" -xzf "$FROM/data.tar.gz"
    /opt/haidr-tix/venv/bin/haidr-tix db upgrade
    systemctl start haidr-tix-api.service haidr-tix-job@indicators.timer haidr-tix-job@rules.timer \
      haidr-tix-job@publish.timer haidr-tix-job@expire.timer haidr-tix-job@rescore.timer \
      haidr-tix-job@audit-verify.timer
    /opt/haidr-tix/venv/bin/haidr-tix audit verify || echo "WARNING: audit chain verification failed" >&2
    ;;
  *) echo "mode must be compose or native" >&2; exit 2 ;;
esac
echo "restore complete from $FROM"

#!/usr/bin/env bash
# HAIDR-TIX backup: PostgreSQL dump + data directory (artifacts, exports, curated files).
#
# Usage:
#   deployments/linux/backup.sh [--mode compose|native] [--dest DIR] [--retention-days N]
#
# compose mode (default): uses `docker compose` in the repository root.
# native  mode: uses pg_dump with HAIDR_TIX_DATABASE_URL and HAIDR_TIX_DATA_DIR from the
#               environment (e.g. `set -a; . /etc/haidr-tix/haidr-tix.env; set +a`).
#
# Output: <dest>/haidr-tix-<UTC timestamp>/{db.dump,data.tar.gz,SHA256SUMS}
# The signing private key is included only if it lives in the data directory; store
# backups encrypted and off-host (e.g. restic/borg to object storage).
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
DEST=${HAIDR_TIX_BACKUP_DIR:-/var/backups/haidr-tix}
RETENTION_DAYS=${HAIDR_TIX_BACKUP_RETENTION_DAYS:-14}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE=$2; shift 2 ;;
    --dest) DEST=$2; shift 2 ;;
    --retention-days) RETENTION_DAYS=$2; shift 2 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] || { echo "retention must be an integer" >&2; exit 2; }

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="$DEST/haidr-tix-$STAMP"
umask 077
mkdir -p "$OUT"

case "$MODE" in
  compose)
    REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
    cd "$REPO_ROOT"
    docker compose exec -T postgres pg_dump -U haidr_tix -d haidr_tix --format=custom --no-owner \
      > "$OUT/db.dump"
    # data volume is mounted read-only into a throwaway container to tar it
    docker run --rm -v haidr-tix_haidr-data:/data:ro -v "$OUT":/backup "$HELPER_IMAGE" \
      tar -C /data -czf /backup/data.tar.gz .
    ;;
  native)
    : "${HAIDR_TIX_DATABASE_URL:?HAIDR_TIX_DATABASE_URL must be set}"
    : "${HAIDR_TIX_DATA_DIR:?HAIDR_TIX_DATA_DIR must be set}"
    pg_connection_from_env
    pg_dump --format=custom --no-owner --dbname="$PG_URL" > "$OUT/db.dump"
    tar -C "$HAIDR_TIX_DATA_DIR" -czf "$OUT/data.tar.gz" .
    ;;
  *) echo "mode must be compose or native" >&2; exit 2 ;;
esac

( cd "$OUT" && sha256sum db.dump data.tar.gz > SHA256SUMS )
echo "backup written to $OUT"

# retention: delete backup directories older than N days
find "$DEST" -maxdepth 1 -type d -name 'haidr-tix-*' -mtime +"$RETENTION_DAYS" -print -exec rm -rf {} +

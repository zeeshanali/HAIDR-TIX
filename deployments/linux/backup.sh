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
    docker run --rm -v haidr-tix_haidr-data:/data:ro -v "$OUT":/backup alpine:3.22 \
      tar -C /data -czf /backup/data.tar.gz .
    ;;
  native)
    : "${HAIDR_TIX_DATABASE_URL:?HAIDR_TIX_DATABASE_URL must be set}"
    : "${HAIDR_TIX_DATA_DIR:?HAIDR_TIX_DATA_DIR must be set}"
    PG_URL=${HAIDR_TIX_DATABASE_URL/postgresql+psycopg:/postgresql:}
    pg_dump --format=custom --no-owner --dbname="$PG_URL" > "$OUT/db.dump"
    tar -C "$HAIDR_TIX_DATA_DIR" -czf "$OUT/data.tar.gz" .
    ;;
  *) echo "mode must be compose or native" >&2; exit 2 ;;
esac

( cd "$OUT" && sha256sum db.dump data.tar.gz > SHA256SUMS )
echo "backup written to $OUT"

# retention: delete backup directories older than N days
find "$DEST" -maxdepth 1 -type d -name 'haidr-tix-*' -mtime +"$RETENTION_DAYS" -print -exec rm -rf {} +

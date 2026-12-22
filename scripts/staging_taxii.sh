#!/usr/bin/env bash
# Local OpenTAXII 1.1.0 staging server for HAIDR-TIX.
#
# The server always binds to 127.0.0.1. It runs from a separate virtual
# environment (.venv-opentaxii) and is never imported by haidr_tix. State lives
# in var/opentaxii/ (gitignored): SQLite databases, logs, the bootstrap summary
# and credentials.env (mode 0600) with a random token secret and random writer
# and reader passwords generated on first use.
#
#   scripts/staging_taxii.sh          # = up: setup (first time only) + start
#   scripts/staging_taxii.sh setup    # create .venv-opentaxii from the hash-pinned requirements
#   scripts/staging_taxii.sh start    # bootstrap (idempotent) and start on 127.0.0.1:${HAIDR_STAGING_PORT:-9000}
#   scripts/staging_taxii.sh status
#   eval "$(scripts/staging_taxii.sh env)"   # export HAIDR_TIX_TAXII_* and HAIDR_TIX_TEST_TAXII_*
#   scripts/staging_taxii.sh stop
#   scripts/staging_taxii.sh reset --yes     # stop and delete var/opentaxii (local staging data only)
set -euo pipefail

ROOT=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
DEPLOY="$ROOT/deployments/docker/opentaxii"
VENV="${HAIDR_OPENTAXII_VENV:-$ROOT/.venv-opentaxii}"
STATE="$ROOT/var/opentaxii"
HOST="127.0.0.1"  # deliberately not configurable
PORT="${HAIDR_STAGING_PORT:-9000}"
CREDS="$STATE/credentials.env"
PIDFILE="$STATE/gunicorn.pid"
LOG="$STATE/opentaxii.log"
SUMMARY="$STATE/bootstrap.json"
BASE_URL="http://$HOST:$PORT"

die() { echo "staging_taxii: $*" >&2; exit 1; }

[[ "$PORT" =~ ^[0-9]{2,5}$ ]] || die "HAIDR_STAGING_PORT must be a port number"

py() { "$VENV/bin/python" "$@"; }

need_venv() {
  [[ -x "$VENV/bin/gunicorn" && -x "$VENV/bin/python" ]] || die "missing $VENV; run: $0 setup"
}

cmd_setup() {
  if [[ ! -x "$VENV/bin/python" ]]; then
    if command -v uv >/dev/null 2>&1; then
      uv venv --python 3.12 "$VENV"
    else
      python3 -m venv "$VENV"
    fi
  fi
  if command -v uv >/dev/null 2>&1; then
    uv pip install --python "$VENV/bin/python" --require-hashes -r "$DEPLOY/requirements.txt"
  else
    "$VENV/bin/python" -m pip install --require-hashes -r "$DEPLOY/requirements.txt"
  fi
  echo "OpenTAXII environment ready in $VENV"
}

ensure_state() {
  umask 077
  mkdir -p "$STATE"
  chmod 0700 "$STATE"
  if [[ ! -s "$CREDS" ]]; then
    need_venv
    py - "$CREDS" <<'PY'
import os, secrets, sys
path = sys.argv[1]
lines = [
    # "s" prefix: the value is parsed as YAML by OpenTAXII and must stay a string
    f"OPENTAXII_AUTH_API__PARAMETERS__SECRET=s{secrets.token_hex(32)}",
    "HAIDR_TAXII_WRITER_USERNAME=haidr-writer",
    f"HAIDR_TAXII_WRITER_PASSWORD={secrets.token_urlsafe(24)}",
    "HAIDR_TAXII_READER_USERNAME=haidr-reader",
    f"HAIDR_TAXII_READER_PASSWORD={secrets.token_urlsafe(24)}",
]
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as fh:
    fh.write("\n".join(lines) + "\n")
PY
    echo "generated random staging credentials in $CREDS (mode 0600)" >&2
  fi
  chmod 0600 "$CREDS"
}

server_env() {
  set -a
  # shellcheck disable=SC1090
  . "$CREDS"
  set +a
  export OPENTAXII_CONFIG="$DEPLOY/opentaxii.yml"
  export OPENTAXII_DOMAIN="$HOST:$PORT"
  export OPENTAXII_AUTH_API__PARAMETERS__DB_CONNECTION="sqlite:///$STATE/auth.db"
  export OPENTAXII_TAXII2__PERSISTENCE_API__PARAMETERS__DB_CONNECTION="sqlite:///$STATE/data.db"
}

running_pid() {
  [[ -s "$PIDFILE" ]] || return 1
  local pid
  pid=$(cat "$PIDFILE")
  [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null && echo "$pid"
}

healthy() {
  py - "$BASE_URL/management/health" <<'PY'
import sys, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=2) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception:
    sys.exit(1)
PY
}

port_in_use() {
  py - "$HOST" "$PORT" <<'PY'
import socket, sys
with socket.socket() as s:
    s.settimeout(1)
    sys.exit(0 if s.connect_ex((sys.argv[1], int(sys.argv[2]))) == 0 else 1)
PY
}

cmd_start() {
  need_venv
  ensure_state
  if pid=$(running_pid); then
    echo "already running (pid $pid) on $BASE_URL"
    return 0
  fi
  if port_in_use; then
    die "port $PORT is already used by another program; choose another with HAIDR_STAGING_PORT=<port>"
  fi
  (
    server_env
    py "$DEPLOY/bootstrap.py" >"$SUMMARY.tmp"
    mv "$SUMMARY.tmp" "$SUMMARY"
    # SQLite staging: one process with threads avoids cross-process write locks.
    "$VENV/bin/gunicorn" opentaxii.http:app \
      --bind "$HOST:$PORT" \
      --workers 1 --threads 4 \
      --timeout 120 \
      --pid "$PIDFILE" \
      --access-logfile "$LOG" --error-logfile "$LOG" --capture-output \
      --daemon
  )
  for _ in $(seq 1 40); do
    if healthy; then
      echo "OpenTAXII staging running on $BASE_URL (pid $(cat "$PIDFILE"))"
      echo "API root: $BASE_URL$(py -c 'import json,sys; print(json.load(open(sys.argv[1]))["api_root_path"])' "$SUMMARY")"
      echo "credentials: $CREDS (mode 0600); export them with: eval \"\$($0 env)\""
      return 0
    fi
    sleep 0.5
  done
  die "server did not become healthy; see $LOG"
}

cmd_stop() {
  if pid=$(running_pid); then
    kill "$pid"
    for _ in $(seq 1 40); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.25
    done
    if kill -0 "$pid" 2>/dev/null; then
      die "pid $pid did not stop"
    fi
    rm -f "$PIDFILE"
    echo "stopped (pid $pid)"
  else
    rm -f "$PIDFILE"
    echo "not running"
  fi
}

cmd_status() {
  if pid=$(running_pid); then
    need_venv
    if healthy; then
      echo "running (pid $pid) on $BASE_URL: healthy"
    else
      echo "running (pid $pid) on $BASE_URL: NOT healthy (see $LOG)"
      return 1
    fi
  else
    echo "not running"
    return 3
  fi
}

cmd_env() {
  [[ -s "$CREDS" && -s "$SUMMARY" ]] || die "not bootstrapped yet; run: $0 start"
  need_venv
  py - "$CREDS" "$SUMMARY" "$BASE_URL" <<'PY'
import json, shlex, sys
creds = dict(line.split("=", 1) for line in open(sys.argv[1]).read().splitlines() if "=" in line)
summary = json.load(open(sys.argv[2]))
base = sys.argv[3]
root = base + summary["api_root_path"]
values = {
    "HAIDR_TIX_TAXII_DISCOVERY_URL": base + "/taxii2/",
    "HAIDR_TIX_TAXII_API_ROOT_URL": root,
    "HAIDR_TIX_TAXII_USERNAME": creds["HAIDR_TAXII_WRITER_USERNAME"],
    "HAIDR_TIX_TAXII_PASSWORD": creds["HAIDR_TAXII_WRITER_PASSWORD"],
    "HAIDR_TIX_TAXII_ALLOW_INSECURE_LOCALHOST": "true",
    "HAIDR_TIX_TEST_TAXII_URL": root,
    "HAIDR_TIX_TEST_TAXII_DISCOVERY_URL": base + "/taxii2/",
    "HAIDR_TIX_TEST_TAXII_WRITER": creds["HAIDR_TAXII_WRITER_USERNAME"],
    "HAIDR_TIX_TEST_TAXII_WRITER_PASSWORD": creds["HAIDR_TAXII_WRITER_PASSWORD"],
    "HAIDR_TIX_TEST_TAXII_READER": creds["HAIDR_TAXII_READER_USERNAME"],
    "HAIDR_TIX_TEST_TAXII_READER_PASSWORD": creds["HAIDR_TAXII_READER_PASSWORD"],
    "HAIDR_TIX_TEST_TAXII_COLLECTION_ID": summary["collections"]["staging"],
}
for key, value in values.items():
    print(f"export {key}={shlex.quote(value)}")
PY
}

cmd_reset() {
  [[ "${1:-}" == "--yes" ]] || die "reset deletes $STATE (local staging data); re-run with --yes"
  cmd_stop
  case "$STATE" in
    "$ROOT"/var/opentaxii) rm -rf -- "$STATE"; echo "removed $STATE" ;;
    *) die "refusing to delete unexpected path $STATE" ;;
  esac
}

case "${1:-up}" in
  up)
    # Default: create the environment if needed, then start.
    [[ -x "$VENV/bin/gunicorn" ]] || cmd_setup
    cmd_start
    ;;
  setup) cmd_setup ;;
  start) cmd_start ;;
  stop) cmd_stop ;;
  status) cmd_status ;;
  env) cmd_env ;;
  reset) shift; cmd_reset "$@" ;;
  *) echo "usage: $0 [up|setup|start|stop|status|env|reset --yes]" >&2; exit 2 ;;
esac

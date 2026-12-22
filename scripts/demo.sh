#!/usr/bin/env bash
# HAIDR-TIX one-command demonstration with synthetic fixtures.
#
#   scripts/demo.sh                 # uses the project virtual environment (.venv)
#   scripts/demo.sh --with-taxii    # also publish to a LOCAL staging TAXII server
#   docker compose --profile demo run --rm demo     # same demo inside the container
#
# Safety:
# - Uses only synthetic fixtures (RFC 5737/3849 addresses, RFC 2606 names).
# - Writes only to its own data directory (var/demo, or the demo volume) and its own
#   SQLite database. Any HAIDR_TIX_DATABASE_URL or TAXII setting in your environment is
#   ignored, so a production database or server is never touched.
# - Publishes nothing, except with --with-taxii, and then only to a TAXII server on
#   localhost (the "staging" collection).
#
# HAIDR-TIX (https://tix.haidr.net), part of the HAIDR ecosystem (https://haidr.net).
# Licensed under Apache-2.0.

set -Eeuo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/demo.sh [--with-taxii] [--keep] [--in-container] [--help]

  --with-taxii    start the local staging TAXII server (scripts/staging_taxii.sh, bound to
                  127.0.0.1) and publish the demo "staging" collection to it
  --keep          keep data from an earlier demo run instead of starting fresh
  --in-container  run inside the HAIDR-TIX image (used by the compose "demo" profile)
EOF
}

WITH_TAXII=0
KEEP=0
IN_CONTAINER=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-taxii) WITH_TAXII=1 ;;
    --keep) KEEP=1 ;;
    --in-container) IN_CONTAINER=1 ;;
    -h | --help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if [[ -t 1 ]]; then
  BOLD=$'\033[1m'; DIM=$'\033[2m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RED=$'\033[31m'; RESET=$'\033[0m'
else
  BOLD=""; DIM=""; GREEN=""; YELLOW=""; RED=""; RESET=""
fi

say() { printf '%s\n' "$*"; }
step() { printf '\n%s==> %s%s\n' "$BOLD" "$*" "$RESET"; }
ok() { printf '%s    ok%s %s\n' "$GREEN" "$RESET" "$*"; }
warn() { printf '%s    skipped%s %s\n' "$YELLOW" "$RESET" "$*"; }
die() { printf '%serror:%s %s\n' "$RED" "$RESET" "$*" >&2; exit 1; }

# ------------------------------------------------------------------ locate things
if [[ "$IN_CONTAINER" -eq 1 ]]; then
  ROOT=/app
  CLI=(haidr-tix)
  DATA_DIR="${HAIDR_TIX_DATA_DIR:-/var/lib/haidr-tix}"
  [[ "$WITH_TAXII" -eq 1 ]] && die "--with-taxii is not available in the container demo; run scripts/demo.sh --with-taxii from a checkout"
else
  ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  if [[ -x "$ROOT/.venv/bin/haidr-tix" ]]; then
    CLI=("$ROOT/.venv/bin/haidr-tix")
  elif command -v haidr-tix >/dev/null 2>&1 && [[ -n "${VIRTUAL_ENV:-}" ]]; then
    CLI=(haidr-tix)
  else
    die "HAIDR-TIX is not installed in a virtual environment. Run:
  python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]'"
  fi
  DATA_DIR="$ROOT/var/demo"
fi
cd "$ROOT"

SOURCES_FILE=""
for candidate in tests/fixtures/demo/sources.yaml tests/fixtures/sources.demo.yaml tests/fixtures/sources.test.yaml; do
  if [[ -f "$candidate" ]]; then SOURCES_FILE="$ROOT/$candidate"; break; fi
done
[[ -n "$SOURCES_FILE" ]] || die "no fixture sources file found under tests/fixtures/"

# ------------------------------------------------------------------ isolated environment
# Drop every HAIDR_TIX_* variable inherited from the caller, then set the demo values.
while IFS='=' read -r name _; do
  [[ "$name" == HAIDR_TIX_* ]] && unset "$name"
done < <(env)

if [[ "$KEEP" -eq 0 && -d "$DATA_DIR" ]]; then
  if [[ "$IN_CONTAINER" -eq 1 ]]; then
    find "$DATA_DIR" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  else
    case "$DATA_DIR" in
      "$ROOT"/var/demo) rm -rf "$DATA_DIR" ;;
      *) die "refusing to delete unexpected directory $DATA_DIR" ;;
    esac
  fi
fi
mkdir -p "$DATA_DIR"

export HAIDR_TIX_ENVIRONMENT=development
export HAIDR_TIX_DATA_DIR="$DATA_DIR"
export HAIDR_TIX_DATABASE_URL="sqlite:///$DATA_DIR/haidr_tix.db"
export HAIDR_TIX_SOURCES_FILE="$SOURCES_FILE"
export HAIDR_TIX_TEST_MODE_ALLOW_RESERVED=true
export HAIDR_TIX_LOG_JSON=false
export HAIDR_TIX_LOG_LEVEL=WARNING
export HAIDR_TIX_HEALTHCHECK_URL=none
for optional in policy.yaml:POLICY_FILE collections.yaml:COLLECTIONS_FILE exclusions.yaml:EXCLUSIONS_FILE; do
  file="${optional%%:*}" var="${optional##*:}"
  for dir in tests/fixtures/demo tests/fixtures; do
    if [[ -f "$dir/$file" ]]; then export "HAIDR_TIX_$var=$ROOT/$dir/$file"; break; fi
  done
done

LOG="$DATA_DIR/demo.log"
: >"$LOG"

# run_step TITLE REQUIRED CMD...  (REQUIRED=1 stops the demo on failure)
run_step() {
  local title="$1" required="$2"
  shift 2
  step "$title"
  printf '%s    $ haidr-tix %s%s\n' "$DIM" "$*" "$RESET"
  local out rc=0
  out="$("${CLI[@]}" "$@" 2>&1)" || rc=$?
  printf '\n$ haidr-tix %s\n%s\n(exit %s)\n' "$*" "$out" "$rc" >>"$LOG"
  if [[ "$rc" -eq 0 ]]; then
    [[ -n "$out" ]] && printf '%s\n' "$out" | sed 's/^/    /' | head -n 25
    ok
    return 0
  fi
  if grep -qE "No such command|No such option" <<<"$out"; then
    warn "(this build does not provide: haidr-tix $1)"
    return 0
  fi
  printf '%s\n' "$out" | sed 's/^/    /' | tail -n 15
  if [[ "$required" -eq 1 ]]; then
    die "step failed (exit $rc). Full log: $LOG"
  fi
  warn "(exit $rc; see $LOG)"
  return 0
}

say "${BOLD}HAIDR-TIX demo${RESET} (synthetic fixtures only; nothing leaves this machine)"
say "  data directory: $DATA_DIR"
say "  sources file:   ${SOURCES_FILE#"$ROOT"/}"

run_step "Version" 1 --version
run_step "Create the demo database (migrations)" 1 db upgrade
run_step "Validate the fixture sources file" 1 source validate
run_step "List sources" 0 source list
run_step "Dry run: fetch, verify, parse and validate without writing" 0 ingest --all --dry-run
run_step "Ingest the fixtures into the registry" 0 ingest --all
run_step "Registry status" 0 status
run_step "Indicators waiting for analyst review" 0 review list --limit 10
run_step "Create a demo signing key (stays in the demo data directory)" 0 keys generate --force
run_step "Build and validate the staging collection" 0 validate --collection staging
run_step "Signed, checksummed export of the staging collection" 0 \
  export --collection staging --format all --out "$DATA_DIR/exports"
say "    note: fixture sources have no completed licence review and nothing has been approved"
say "          by an analyst, so governed collections stay empty: the safety gates at work."
say "          Try: haidr-tix review show <ID>, then review approve <ID> (see QUICKSTART.md)."
run_step "Verify the hash-chained audit log" 0 audit verify

if [[ "$WITH_TAXII" -eq 1 ]]; then
  step "Local staging TAXII server (127.0.0.1 only)"
  [[ -x scripts/staging_taxii.sh ]] || die "scripts/staging_taxii.sh is not available in this build"
  scripts/staging_taxii.sh >>"$LOG" 2>&1 || die "could not start the staging TAXII server (see $LOG)"
  # Take only the HAIDR_TIX_TAXII_* settings for the local writer account.
  taxii_env="$(scripts/staging_taxii.sh env | grep -E '^export HAIDR_TIX_TAXII_[A-Z_]+=')" ||
    die "could not read the staging TAXII settings"
  eval "$taxii_env"
  case "${HAIDR_TIX_TAXII_DISCOVERY_URL:-}" in
    http://127.0.0.1:* | http://localhost:*) ok "staging server at $HAIDR_TIX_TAXII_DISCOVERY_URL" ;;
    *) die "refusing to publish to a non-local TAXII server: ${HAIDR_TIX_TAXII_DISCOVERY_URL:-unset}" ;;
  esac
  run_step "Publish to the LOCAL staging collection (dry run)" 0 publish --collection staging --dry-run
  run_step "Publish to the LOCAL staging collection" 0 publish --collection staging
  say "    stop the server with: scripts/staging_taxii.sh stop"
fi

step "Done"
say "    exports:  $DATA_DIR/exports"
say "    database: $DATA_DIR/haidr_tix.db"
say "    full log: $LOG"
say "    next:     QUICKSTART.md (explore the API and dashboard, connect a staging Sentinel workspace)"

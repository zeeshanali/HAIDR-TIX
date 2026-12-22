#!/usr/bin/env bash
# Create a ready-to-use .env for docker compose from .env.example.
#
# Every CHANGE-ME value gets its own random 256-bit secret (64 hex characters).
# The file is written with mode 0600 and secrets are never printed.
#
#   scripts/init-env.sh                        # writes .env (refuses to overwrite)
#   scripts/init-env.sh --site tix.example.org # also set the public site address
#   scripts/init-env.sh --output /path/.env --force
#
# Afterwards: docker compose up -d --build
set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
example="$here/.env.example"
output="$here/.env"
site=""
force=0

usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --output) output=${2:?--output needs a path}; shift 2 ;;
    --site) site=${2:?--site needs an address}; shift 2 ;;
    --force) force=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -f "$example" ] || { echo "missing $example" >&2; exit 1; }
if [ -e "$output" ] && [ "$force" -ne 1 ]; then
  echo "$output already exists; not overwriting (use --force to replace it)" >&2
  exit 1
fi
if [ -n "$site" ] && ! grep -Eq '^[A-Za-z0-9.-]+(:[0-9]+)?$' <<<"$site"; then
  echo "--site must be a host name (optionally :port), got: $site" >&2
  exit 2
fi

secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
  fi
}

umask 077
tmp=$(mktemp "${output}.XXXXXX")
trap 'rm -f "$tmp"' EXIT

count=0
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    *=CHANGE-ME)
      printf '%s%s\n' "${line%CHANGE-ME}" "$(secret)" >>"$tmp"
      count=$((count + 1))
      ;;
    HAIDR_TIX_SITE_ADDRESS=*)
      if [ -n "$site" ]; then printf 'HAIDR_TIX_SITE_ADDRESS=%s\n' "$site" >>"$tmp"; else printf '%s\n' "$line" >>"$tmp"; fi
      ;;
    *) printf '%s\n' "$line" >>"$tmp" ;;
  esac
done <"$example"

if grep -Eq '^[A-Za-z_][A-Za-z0-9_]*=.*CHANGE-ME' "$tmp"; then
  echo "a CHANGE-ME value could not be replaced; check $example" >&2
  exit 1
fi
chmod 600 "$tmp"
mv -f "$tmp" "$output"
trap - EXIT

echo "Wrote $output with $count generated secrets (mode 0600; secrets not shown)."
echo "Next:"
echo "  docker compose up -d --build"
echo "  The worker fills the TAXII feed on its first pass (a few minutes)."
echo "  Give consumers such as Microsoft Sentinel the TAXII_READER_* account from this file."

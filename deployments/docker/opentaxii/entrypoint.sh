#!/bin/sh
# Container entrypoint for the HAIDR-TIX OpenTAXII image.
#
# 1. Accepts the short variable names used by docker-compose.yml and maps them
#    onto OpenTAXII / bootstrap names:
#      OPENTAXII_AUTH_SECRET          -> OPENTAXII_AUTH_API__PARAMETERS__SECRET
#      TAXII_WRITER_USERNAME/PASSWORD -> HAIDR_TAXII_WRITER_USERNAME/PASSWORD
#      TAXII_READER_USERNAME/PASSWORD -> HAIDR_TAXII_READER_USERNAME/PASSWORD
# 2. Refuses to start without a token secret.
# 3. Runs the idempotent bootstrap (API root, collections, accounts) when both
#    passwords are provided. HAIDR_TAXII_PUBLIC_READ="name1 name2" opts
#    collections into anonymous read access (never "staging").
# 4. Execs the command (gunicorn by default).
set -eu

die() { echo "entrypoint: $*" >&2; exit 64; }

if [ -n "${OPENTAXII_AUTH_SECRET:-}" ] && [ -z "${OPENTAXII_AUTH_API__PARAMETERS__SECRET:-}" ]; then
  OPENTAXII_AUTH_API__PARAMETERS__SECRET=$OPENTAXII_AUTH_SECRET
  export OPENTAXII_AUTH_API__PARAMETERS__SECRET
fi
unset OPENTAXII_AUTH_SECRET  # not an OpenTAXII option

secret=${OPENTAXII_AUTH_API__PARAMETERS__SECRET:-}
[ -n "$secret" ] || die "set OPENTAXII_AUTH_SECRET to a long random value (e.g. openssl rand -hex 32)"
[ "${#secret}" -ge 32 ] || die "OPENTAXII_AUTH_SECRET must be at least 32 characters"
case "$secret" in
  *[!0-9]*) ;;
  *) die "OPENTAXII_AUTH_SECRET must not be purely numeric (OpenTAXII parses it as YAML)" ;;
esac
unset secret

HAIDR_TAXII_WRITER_USERNAME=${HAIDR_TAXII_WRITER_USERNAME:-${TAXII_WRITER_USERNAME:-haidr-writer}}
HAIDR_TAXII_WRITER_PASSWORD=${HAIDR_TAXII_WRITER_PASSWORD:-${TAXII_WRITER_PASSWORD:-}}
HAIDR_TAXII_READER_USERNAME=${HAIDR_TAXII_READER_USERNAME:-${TAXII_READER_USERNAME:-haidr-reader}}
HAIDR_TAXII_READER_PASSWORD=${HAIDR_TAXII_READER_PASSWORD:-${TAXII_READER_PASSWORD:-}}
export HAIDR_TAXII_WRITER_USERNAME HAIDR_TAXII_WRITER_PASSWORD HAIDR_TAXII_READER_USERNAME HAIDR_TAXII_READER_PASSWORD
unset TAXII_WRITER_PASSWORD TAXII_READER_PASSWORD

if [ -n "$HAIDR_TAXII_WRITER_PASSWORD" ] && [ -n "$HAIDR_TAXII_READER_PASSWORD" ]; then
  public_args=""
  for name in ${HAIDR_TAXII_PUBLIC_READ:-}; do
    public_args="$public_args --public-read $name"
  done
  # shellcheck disable=SC2086 # collection names contain no spaces; bootstrap validates them
  python /opt/opentaxii/bootstrap.py $public_args >/data/bootstrap.json
  echo "entrypoint: bootstrap complete (see /data/bootstrap.json)" >&2
else
  echo "entrypoint: TAXII writer/reader passwords not set; skipping bootstrap" >&2
fi

exec "$@"

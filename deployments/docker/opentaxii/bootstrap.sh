#!/bin/sh
# Bootstrap the HAIDR API root, collections and accounts in an OpenTAXII server.
#
# Idempotent: safe to re-run (it updates titles, permissions and passwords).
# Requires HAIDR_TAXII_WRITER_PASSWORD and HAIDR_TAXII_READER_PASSWORD (random,
# 16+ characters) and the same OPENTAXII_* environment the server uses.
#
#   docker run --rm -v haidr-opentaxii-data:/data \
#     -e OPENTAXII_AUTH_API__PARAMETERS__SECRET=... \
#     -e HAIDR_TAXII_WRITER_PASSWORD=... -e HAIDR_TAXII_READER_PASSWORD=... \
#     haidr-tix-opentaxii /opt/opentaxii/bootstrap.sh [--public-read NAME ...]
set -eu

: "${OPENTAXII_CONFIG:=/opt/opentaxii/opentaxii.yml}"
export OPENTAXII_CONFIG

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
exec python "$here/bootstrap.py" "$@"

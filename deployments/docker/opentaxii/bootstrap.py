#!/usr/bin/env python3
"""Idempotent OpenTAXII 1.1 bootstrap for HAIDR-TIX.

Runs inside the OpenTAXII environment (it imports ``opentaxii``, never
``haidr_tix``) and creates or updates:

- the HAIDR API root, with a fixed UUID, as the default API root;
- the five HAIDR collections with fixed UUIDs and ``alias == name``;
- a writer account (read + write on every HAIDR collection) and a reader
  account (read only, and never on ``staging``: the reader goes to consumers).

The UUIDs are uuid5 values in the HAIDR-TIX namespace, so every server
bootstrapped with this script exposes the same collection ids; they equal
``haidr_tix.taxii.collections.default_collection_id(name)``. Collections are
never publicly writable. Anonymous read access is off unless a collection is
named with ``--public-read`` (``staging`` can never be public).

Passwords are read from the environment (HAIDR_TAXII_WRITER_PASSWORD,
HAIDR_TAXII_READER_PASSWORD) and are never printed. The script prints a JSON
summary of identifiers on stdout.

Usage:  OPENTAXII_CONFIG=/path/opentaxii.yml python bootstrap.py [--public-read NAME ...]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid

#: Same namespace as ``haidr_tix.registry.identifiers.HAIDR_STIX_NAMESPACE``.
NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://haidr.net/haidr-tix")

API_ROOT_TITLE = "HAIDR"
API_ROOT_DESCRIPTION = "HAIDR-TIX threat intelligence collections (https://tix.haidr.net)"

#: name -> (title, description). Keep in sync with haidr_tix.taxii.collections.HAIDR_COLLECTIONS.
COLLECTIONS: dict[str, tuple[str, str]] = {
    "haidr-agentic-indicators": (
        "HAIDR Agentic Threat Indicators",
        "Reviewed indicators for AI-agent, MCP and LLM-tooling threats.",
    ),
    "haidr-curated-high-confidence": (
        "HAIDR High-Confidence Curated Indicators",
        "High-confidence, enforcement-grade indicators from curated sources.",
    ),
    "haidr-behavioral": (
        "HAIDR Behavioral Threat Intelligence",
        "Attack patterns, malware, tools and relationships (no atomic indicators).",
    ),
    "haidr-emerging-hunting": (
        "HAIDR Emerging Threats for Hunting",
        "Lower-confidence or shared-infrastructure indicators for hunting, not blocking.",
    ),
    "staging": (
        "HAIDR Staging (private, testing only)",
        "Private staging collection for publication tests. Never public.",
    ),
}
NEVER_PUBLIC = {"staging"}

WRITER_PASSWORD_ENV = "HAIDR_TAXII_WRITER_PASSWORD"  # noqa: S105 - variable name, not a secret
READER_PASSWORD_ENV = "HAIDR_TAXII_READER_PASSWORD"  # noqa: S105 - variable name, not a secret
MIN_PASSWORD_LENGTH = 16


def writer_permissions(ids: dict[str, str]) -> dict[str, list[str]]:
    """Collection id -> permissions for the writer: read and write on every collection."""
    return {cid: ["read", "write"] for cid in ids.values()}


def reader_permissions(ids: dict[str, str]) -> dict[str, list[str]]:
    """Collection id -> permissions for the reader (consumers such as Microsoft Sentinel).

    Never-public collections (staging) are writer-only.
    """
    return {cid: ["read"] for name, cid in ids.items() if name not in NEVER_PUBLIC}


def api_root_id() -> uuid.UUID:
    return uuid.uuid5(NAMESPACE, "taxii-api-root|haidr")


def collection_id(name: str) -> uuid.UUID:
    return uuid.uuid5(NAMESPACE, f"taxii-collection|{name}")


def _password(env: str) -> str:
    value = os.environ.get(env, "")
    if len(value) < MIN_PASSWORD_LENGTH:
        sys.exit(
            f"bootstrap: {env} must be set to a random password of at least {MIN_PASSWORD_LENGTH} characters"
        )
    return value


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Bootstrap the HAIDR API root, collections and accounts in OpenTAXII."
    )
    p.add_argument("--writer", default=os.environ.get("HAIDR_TAXII_WRITER_USERNAME", "haidr-writer"))
    p.add_argument("--reader", default=os.environ.get("HAIDR_TAXII_READER_USERNAME", "haidr-reader"))
    p.add_argument(
        "--public-read",
        action="append",
        default=[],
        metavar="NAME",
        help="Allow anonymous read access to this collection (repeatable; never 'staging').",
    )
    p.add_argument("--no-accounts", action="store_true", help="Only create the API root and collections.")
    args = p.parse_args(argv)
    unknown = sorted(set(args.public_read) - set(COLLECTIONS))
    if unknown:
        p.error(f"unknown collection(s) for --public-read: {', '.join(unknown)}")
    forbidden = sorted(set(args.public_read) & NEVER_PUBLIC)
    if forbidden:
        p.error(f"collection(s) can never be public: {', '.join(forbidden)}")
    if args.writer == args.reader:
        p.error("writer and reader must be different accounts")
    return args


def bootstrap(argv: list[str] | None = None) -> dict[str, object]:
    args = _parse_args(argv)
    writer_password = reader_password = ""
    if not args.no_accounts:
        writer_password = _password(WRITER_PASSWORD_ENV)
        reader_password = _password(READER_PASSWORD_ENV)

    from opentaxii.cli import app
    from opentaxii.entities import Account
    from opentaxii.persistence.sqldb import taxii2models

    root_id = api_root_id()
    with app.app_context():
        api = app.taxii_server.servers.taxii2.persistence.api
        session = api.db.session

        root = session.get(taxii2models.ApiRoot, root_id)
        if root is None:
            api.add_api_root(
                title=API_ROOT_TITLE,
                description=API_ROOT_DESCRIPTION,
                default=True,
                is_public=False,
                api_root_id=root_id,
            )
            root = session.get(taxii2models.ApiRoot, root_id)
        root.title, root.description, root.is_public = API_ROOT_TITLE, API_ROOT_DESCRIPTION, False
        root.set_default(session)
        session.commit()

        ids: dict[str, str] = {}
        for name, (title, description) in COLLECTIONS.items():
            cid = collection_id(name)
            clash = (
                session.query(taxii2models.Collection)
                .filter(taxii2models.Collection.api_root_id == root_id, taxii2models.Collection.alias == name)
                .one_or_none()
            )
            if clash is not None and clash.id != cid:
                sys.exit(
                    f"bootstrap: collection alias {name!r} already exists with id {clash.id}; "
                    "rename or delete it before bootstrapping (ids are fixed by design)"
                )
            row = session.get(taxii2models.Collection, cid)
            if row is None:
                row = taxii2models.Collection(id=cid, api_root_id=root_id)
                session.add(row)
            row.title = title
            row.description = description
            row.alias = name
            row.is_public = name in args.public_read
            row.is_public_write = False  # never: writes always require the writer identity
            ids[name] = str(cid)
        session.commit()

        accounts: dict[str, str] = {}
        if not args.no_accounts:
            auth = app.taxii_server.auth.api
            auth.update_account(
                Account(
                    id=None,
                    username=args.writer,
                    is_admin=False,
                    permissions=writer_permissions(ids),
                ),
                password=writer_password,
            )
            auth.update_account(
                Account(
                    id=None,
                    username=args.reader,
                    is_admin=False,
                    permissions=reader_permissions(ids),
                ),
                password=reader_password,
            )
            accounts = {"writer": args.writer, "reader": args.reader}

    return {
        "api_root_id": str(root_id),
        "api_root_path": f"/taxii2/{root_id}/",
        "collections": ids,
        "public_read": sorted(args.public_read),
        "accounts": accounts,
    }


def main(argv: list[str] | None = None) -> int:
    print(json.dumps(bootstrap(argv), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

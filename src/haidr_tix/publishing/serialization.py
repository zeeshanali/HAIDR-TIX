"""Canonical serialisation helpers for reproducible publication output.

Identical input must always produce byte-identical output (NFR-04), so every
writer in ``haidr_tix.publishing`` uses these helpers instead of ad-hoc
``json.dumps`` calls.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any


def stix_timestamp(value: datetime) -> str:
    """Format an aware datetime as a STIX 2.1 timestamp with millisecond precision.

    STIX requires UTC (``Z``) and, for ``created``/``modified``, at least
    millisecond precision; HAIDR uses milliseconds everywhere for stability.
    """
    if value.tzinfo is None:
        raise ValueError("naive datetimes are not allowed in STIX output")
    v = value.astimezone(UTC)
    return v.strftime("%Y-%m-%dT%H:%M:%S.") + f"{v.microsecond // 1000:03d}Z"


def truncate_ms(value: datetime) -> datetime:
    """Truncate an aware datetime to millisecond precision (UTC)."""
    v = value.astimezone(UTC)
    return v.replace(microsecond=(v.microsecond // 1000) * 1000)


def canonical_dumps(obj: Any) -> bytes:
    """Compact, key-sorted UTF-8 JSON. Used for hashing and TAXII envelopes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def pretty_dumps(obj: Any) -> bytes:
    """Indented, key-sorted UTF-8 JSON with a trailing newline. Used for files."""
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

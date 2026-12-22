"""Deterministic STIX identifiers (ADR-006).

The namespace is fixed forever: changing it would change every published id and
make consumers (e.g. Sentinel, keyed on ``Id``) duplicate instead of update.
"""

from __future__ import annotations

import uuid

#: uuid5(NAMESPACE_URL, "https://haidr.net/haidr-tix") — never change.
HAIDR_STIX_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://haidr.net/haidr-tix")

HAIDR_IDENTITY_NAME = "HAIDR-TIX"


def stix_id(stix_type: str, *natural_key: str) -> str:
    """``<type>--uuid5(HAIDR namespace, "<type>|<key parts joined by '|'>")``."""
    name = "|".join((stix_type, *natural_key))
    return f"{stix_type}--{uuid.uuid5(HAIDR_STIX_NAMESPACE, name)}"


def indicator_stix_id(scope: str, observable_type: str, value: str) -> str:
    return stix_id("indicator", scope, observable_type, value)


def haidr_identity_id() -> str:
    return stix_id("identity", HAIDR_IDENTITY_NAME)

"""Default TAXII 2.1 identifiers for HAIDR collections.

The UUIDs are deterministic (uuid5 in the HAIDR namespace) so every staging or
production server bootstrapped with ``deployments/docker/opentaxii/bootstrap.py``
exposes the same collection ids. Consumers such as Microsoft Sentinel are then
configured once with stable ids. Deployments may override them.
"""

from __future__ import annotations

import uuid

from haidr_tix.registry.identifiers import HAIDR_STIX_NAMESPACE

#: Logical HAIDR collections that map one-to-one onto TAXII collections (alias = name).
HAIDR_COLLECTIONS: dict[str, str] = {
    "haidr-agentic-indicators": "HAIDR Agentic Threat Indicators",
    "haidr-curated-high-confidence": "HAIDR High-Confidence Curated Indicators",
    "haidr-behavioral": "HAIDR Behavioral Threat Intelligence",
    "haidr-emerging-hunting": "HAIDR Emerging Threats for Hunting",
    "staging": "HAIDR Staging (private, testing only)",
}


def default_api_root_id() -> str:
    return str(uuid.uuid5(HAIDR_STIX_NAMESPACE, "taxii-api-root|haidr"))


def default_collection_id(name: str) -> str:
    return str(uuid.uuid5(HAIDR_STIX_NAMESPACE, f"taxii-collection|{name}"))

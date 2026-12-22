"""STIX 2.1 bundle building (OWNER: Agent C — publishing & TAXII).

CONTRACT: ``export_stix_bundle(registry: Registry, collection: str) -> dict`` (public API) and
``build_bundle(records: Sequence[ExportRecord], objects: Sequence[dict], *, collection: CollectionDefinition)
-> dict`` (deterministic, validated).
"""

from __future__ import annotations

"""Publication eligibility and collection selection (OWNER: Agent B).

CONTRACT:
- ``evaluate_indicator(indicator: Indicator, collection: CollectionDefinition, *, policy: Policy,
  sources: Mapping[str, SourceDefinition], now: datetime | None = None) -> Eligibility``
- ``select_export_records(session: Session, collection: CollectionDefinition, *, policy: Policy,
  sources: Mapping[str, SourceDefinition], include_revoked: bool = True, now: datetime | None = None)
  -> list[ExportRecord]`` — only eligible indicators (plus revoked ones previously published, so
  revocations propagate), sorted by stix_id. MUST never return a non-public scope for a public
  collection.
- ``select_stix_objects(session, collection, *, policy, sources) -> list[dict]`` — approved,
  standard STIX SDO/SRO dicts for behavioural collections, sorted by id.
"""

from __future__ import annotations

"""Registry service: the only writer of indicators/assertions (OWNER: Agent B).

CONTRACT (the ingestion pipeline and API call these):

class RegistryService:
    def __init__(self, session: Session, policy: Policy, *, actor: str = "system",
                 now: datetime | None = None) -> None
    def upsert_source(self, source: SourceDefinition) -> Source
    def ingest_assertions(self, source: SourceDefinition, assertions: Iterable[SourceAssertion], *,
                          artifact_id: str | None = None, complete_snapshot: bool = False) -> IngestStats
        # validate+normalize each assertion, dedupe, record history, score, detect conflicts;
        # when complete_snapshot, flag assertions of this source not seen -> needs_reconciliation
        # (never revoke). Never raises for a single bad assertion (counted in stats.rejected).
    def ingest_objects(self, source: SourceDefinition, objects: Iterable[SourceObject], *,
                       complete_snapshot: bool = False) -> IngestStats
    def review(self, indicator_id: str, *, decision: str, analyst: str, reason: str,
               review_due_at: datetime | None = None) -> Indicator
        # decision in {"approve", "reject", "false_positive", "reset"}
    def revoke(self, indicator_id: str, *, analyst: str, reason: str) -> Indicator
    def expire(self) -> int            # mark past-valid_until indicators expired; returns count
    def rescore_all(self) -> int
"""

from __future__ import annotations

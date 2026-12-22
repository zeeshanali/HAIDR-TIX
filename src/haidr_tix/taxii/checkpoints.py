"""Per-object publication checkpoints (``publication_checkpoints`` table).

A checkpoint is keyed by ``(target, collection, stix_id, stix_modified)``. An
object version that reached ``success`` on a target collection is never sent
again, which makes re-running a publication idempotent and lets a failed run be
reconciled by simply publishing the collection again.

States: ``pending`` (sent, outcome unknown), ``success``, ``failed``,
``superseded`` (a newer version of the object exists; the old failure no longer
matters).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from haidr_tix.registry.models import PublicationCheckpoint

ObjectKey = tuple[str, str]  # (stix_id, version timestamp string)
_BATCH = 500


class CheckpointStore:
    def __init__(self, session: Session, *, target: str, collection: str) -> None:
        self.session = session
        self.target = target
        self.collection = collection

    def _query(self, keys: Sequence[ObjectKey]) -> dict[ObjectKey, PublicationCheckpoint]:
        found: dict[ObjectKey, PublicationCheckpoint] = {}
        ids = sorted({k[0] for k in keys})
        wanted = set(keys)
        for i in range(0, len(ids), _BATCH):
            rows = self.session.execute(
                select(PublicationCheckpoint).where(
                    PublicationCheckpoint.target == self.target,
                    PublicationCheckpoint.collection == self.collection,
                    PublicationCheckpoint.stix_id.in_(ids[i : i + _BATCH]),
                )
            ).scalars()
            for row in rows:
                key = (row.stix_id, row.stix_modified)
                if key in wanted:
                    found[key] = row
        return found

    def published(self, keys: Sequence[ObjectKey]) -> set[ObjectKey]:
        return {k for k, row in self._query(keys).items() if row.status == "success"}

    def _upsert(
        self,
        keys: Iterable[ObjectKey],
        *,
        status: str,
        status_id: str | None = None,
        publication_id: str | None = None,
        error: str | None = None,
        count_attempt: bool = False,
    ) -> None:
        keys = list(dict.fromkeys(keys))
        if not keys:
            return
        existing = self._query(keys)
        now = datetime.now(UTC)
        for key in keys:
            row = existing.get(key)
            if row is None:
                row = PublicationCheckpoint(
                    target=self.target,
                    collection=self.collection,
                    stix_id=key[0],
                    stix_modified=key[1],
                    attempts=0,
                )
                self.session.add(row)
            if row.status == "success" and status != "success":
                continue  # never downgrade a confirmed success
            row.status = status
            row.updated_at = now
            if status_id is not None:
                row.status_id = status_id
            if publication_id is not None:
                row.publication_id = publication_id
            if count_attempt:
                row.attempts = (row.attempts or 0) + 1
            row.last_error = error if status == "failed" else None
        self.session.flush()

    def mark_pending(self, keys: Iterable[ObjectKey], *, publication_id: str | None = None) -> None:
        self._upsert(keys, status="pending", publication_id=publication_id, count_attempt=True)

    def mark_status_id(self, keys: Iterable[ObjectKey], status_id: str) -> None:
        self._upsert(keys, status="pending", status_id=status_id)

    def mark_success(self, keys: Iterable[ObjectKey], *, status_id: str | None = None) -> None:
        self._upsert(keys, status="success", status_id=status_id)

    def mark_failed(self, keys: Iterable[ObjectKey], error: str, *, status_id: str | None = None) -> None:
        self._upsert(keys, status="failed", status_id=status_id, error=error[:2000])

    def unsettled(self) -> list[PublicationCheckpoint]:
        return list(
            self.session.execute(
                select(PublicationCheckpoint)
                .where(
                    PublicationCheckpoint.target == self.target,
                    PublicationCheckpoint.collection == self.collection,
                    PublicationCheckpoint.status.in_(("pending", "failed")),
                )
                .order_by(PublicationCheckpoint.stix_id, PublicationCheckpoint.stix_modified)
            ).scalars()
        )

    def supersede(self, current_versions: dict[str, str]) -> int:
        """Mark unsettled checkpoints of objects whose current version is newer."""
        count = 0
        for row in self.unsettled():
            current = current_versions.get(row.stix_id)
            if current is not None and current > row.stix_modified:
                row.status = "superseded"
                row.updated_at = datetime.now(UTC)
                count += 1
        self.session.flush()
        return count

    def commit(self) -> None:
        """Persist progress (called after every chunk so a crash loses at most one chunk)."""
        self.session.commit()

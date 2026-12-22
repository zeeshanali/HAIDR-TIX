"""Public ``Registry`` facade for library users (ARCHITECTURE.md §8).

A thin, typed wrapper over the registry service. It returns public data types
(:class:`~haidr_tix.domain.ExportRecord`, :class:`~haidr_tix.domain.IngestStats`)
rather than ORM rows, commits after each mutating call, and takes the
single-writer lock around writes so library use cannot race scheduled workers.

Example::

    import haidr_tix as tix

    with tix.Registry.open() as registry:
        for record in registry.query_indicators(scope="public", min_confidence=80):
            print(record.value, record.confidence)
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from types import TracebackType
from typing import Any

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, selectinload

from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings, get_settings
from haidr_tix.domain import ExportRecord, IngestStats, SourceAssertion, SourceObject
from haidr_tix.governance.eligibility import to_export_record
from haidr_tix.governance.policy import Policy, load_policy
from haidr_tix.registry.db import create_all, engine_from_settings, make_session_factory
from haidr_tix.registry.lock import writer_lock
from haidr_tix.registry.models import Indicator, IndicatorVersion
from haidr_tix.registry.service import RegistryService
from haidr_tix.sources.models import SourceDefinition

MAX_PAGE = 10_000


def load_source_definitions(settings: Settings) -> dict[str, SourceDefinition]:
    """Source definitions from ``settings.sources_file`` plus its ``sources.d/`` drop-ins
    (empty if the main file is absent)."""
    from haidr_tix.sources.registry import load_sources_for_settings

    path = settings.sources_file
    if not path.exists():
        return {}
    try:
        parsed = load_sources_for_settings(settings)
    except ValueError as exc:
        raise ConfigError(f"invalid sources configuration {path}: {exc}") from exc
    return {s.id: s for s in parsed.sources}


class Registry:
    """Library entry point to the central intelligence registry."""

    def __init__(
        self,
        settings: Settings,
        *,
        engine: Engine | None = None,
        policy: Policy | None = None,
        sources: dict[str, SourceDefinition] | None = None,
        actor: str = "library",
        lock_writes: bool = True,
    ) -> None:
        self.settings = settings
        # Configuration first: a bad policy or sources file must not leak an engine.
        self.policy = policy or load_policy(settings)
        self.sources: dict[str, SourceDefinition] = (
            sources if sources is not None else load_source_definitions(settings)
        )
        self.engine = engine or engine_from_settings(settings)
        self.actor = actor
        self.lock_writes = lock_writes
        self._session_factory = make_session_factory(self.engine)
        self._session: Session | None = None
        self._owns_engine = engine is None

    # ------------------------------------------------------------- lifecycle
    @classmethod
    def open(
        cls,
        settings: Settings | None = None,
        *,
        create_schema: bool = False,
        **kwargs: Any,
    ) -> Registry:
        """Open the registry described by ``settings`` (default: environment).

        ``create_schema=True`` creates tables directly, for local development and
        tests only; production databases are managed with ``haidr-tix db upgrade``.
        """
        settings = settings or get_settings()
        reg = cls(settings, **kwargs)
        if create_schema:
            if settings.environment == "production":
                raise RuntimeError(
                    "create_schema is for development; use 'haidr-tix db upgrade' in production"
                )
            create_all(reg.engine)
        return reg

    @property
    def session(self) -> Session:
        if self._session is None:
            self._session = self._session_factory()
        return self._session

    @property
    def service(self) -> RegistryService:
        return RegistryService(self.session, self.policy, actor=self.actor)

    def commit(self) -> None:
        self.session.commit()

    def rollback(self) -> None:
        self.session.rollback()

    def close(self) -> None:
        if self._session is not None:
            self._session.close()
            self._session = None
        if self._owns_engine:
            self.engine.dispose()

    def __enter__(self) -> Registry:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        try:
            if exc_type is None and self._session is not None:
                self._session.commit()
            elif self._session is not None:
                self._session.rollback()
        finally:
            self.close()

    @contextmanager
    def _write(self) -> Iterator[RegistryService]:
        def run() -> Iterator[RegistryService]:
            try:
                yield self.service
                self.session.commit()
            except BaseException:
                self.session.rollback()
                raise

        if self.lock_writes:
            with writer_lock(self.engine, self.settings.lock_file):
                yield from run()
        else:
            yield from run()

    # ----------------------------------------------------------------- writes
    def _source(self, source_id: str) -> SourceDefinition:
        try:
            return self.sources[source_id]
        except KeyError as exc:
            raise LookupError(f"unknown source {source_id!r}; add it to the sources file") from exc

    def ingest_assertions(
        self,
        assertions: Iterable[SourceAssertion],
        *,
        source_id: str,
        artifact_id: str | None = None,
        complete_snapshot: bool = False,
    ) -> IngestStats:
        """Validate, deduplicate, score and store one source's assertions."""
        src = self._source(source_id)
        with self._write() as svc:
            return svc.ingest_assertions(
                src, assertions, artifact_id=artifact_id, complete_snapshot=complete_snapshot
            )

    def ingest_objects(
        self, objects: Iterable[SourceObject], *, source_id: str, complete_snapshot: bool = False
    ) -> IngestStats:
        src = self._source(source_id)
        with self._write() as svc:
            return svc.ingest_objects(src, objects, complete_snapshot=complete_snapshot)

    def review(
        self,
        indicator_id: str,
        *,
        decision: str,
        analyst: str,
        reason: str,
        review_due_at: datetime | None = None,
    ) -> ExportRecord:
        with self._write() as svc:
            ind = svc.review(
                indicator_id, decision=decision, analyst=analyst, reason=reason, review_due_at=review_due_at
            )
            return to_export_record(ind, self.sources)

    def review_object(
        self, object_id: str, *, decision: str, analyst: str, reason: str
    ) -> list[dict[str, Any]]:
        """Analyst decision on a behavioural STIX object (registry id or STIX id)."""
        with self._write() as svc:
            rows = svc.review_object(object_id, decision=decision, analyst=analyst, reason=reason)
            return [
                {
                    "id": r.id,
                    "stix_id": r.stix_id,
                    "source_id": r.source_id,
                    "scope": r.scope,
                    "approval_status": r.approval_status,
                }
                for r in rows
            ]

    def revoke(self, indicator_id: str, *, analyst: str, reason: str) -> ExportRecord:
        with self._write() as svc:
            return to_export_record(svc.revoke(indicator_id, analyst=analyst, reason=reason), self.sources)

    def expire(self) -> int:
        with self._write() as svc:
            return svc.expire()

    def rescore_all(self) -> int:
        with self._write() as svc:
            return svc.rescore_all()

    # ------------------------------------------------------------------ reads
    def query_indicators(
        self,
        *,
        scope: str | None = "public",
        min_confidence: int | None = None,
        status: str | None = None,
        observable_type: str | None = None,
        framework: str | None = None,
        approval_status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[ExportRecord]:
        """Indicators matching the filters, newest version first. No eligibility filtering:
        callers deciding what to *publish* must use the governance selectors."""
        if limit < 1 or limit > MAX_PAGE or offset < 0:
            raise ValueError(f"limit must be 1..{MAX_PAGE} and offset >= 0")
        stmt = select(Indicator).options(selectinload(Indicator.assertions))
        if scope is not None:
            stmt = stmt.where(Indicator.scope == scope)
        if min_confidence is not None:
            stmt = stmt.where(Indicator.confidence >= min_confidence)
        if status is not None:
            stmt = stmt.where(Indicator.status == status)
        if observable_type is not None:
            stmt = stmt.where(Indicator.observable_type == observable_type)
        if approval_status is not None:
            stmt = stmt.where(Indicator.approval_status == approval_status)
        stmt = stmt.order_by(Indicator.stix_modified.desc(), Indicator.stix_id)
        if framework is None:
            rows = list(self.session.execute(stmt.offset(offset).limit(limit)).scalars())
        else:
            # Framework labels are a JSON list: filter while streaming, stop at the page end.
            fw = framework.strip().lower()
            rows = []
            skipped = 0
            result = self.session.execute(stmt.execution_options(yield_per=500)).scalars()
            try:
                for row in result:
                    if fw not in (row.frameworks or []):
                        continue
                    if skipped < offset:
                        skipped += 1
                        continue
                    rows.append(row)
                    if len(rows) >= limit:
                        break
            finally:
                result.close()
        return [to_export_record(r, self.sources) for r in rows]

    def get_indicator(self, indicator_id: str) -> ExportRecord | None:
        """Look up by HAIDR id or STIX id."""
        ind = self.session.get(Indicator, indicator_id)
        if ind is None:
            ind = self.session.execute(
                select(Indicator).where(Indicator.stix_id == indicator_id)
            ).scalar_one_or_none()
        return to_export_record(ind, self.sources) if ind else None

    def history(self, indicator_id: str) -> list[dict[str, Any]]:
        """Published-content versions of an indicator, oldest first."""
        ind = (
            self.session.get(Indicator, indicator_id)
            or self.session.execute(
                select(Indicator).where(Indicator.stix_id == indicator_id)
            ).scalar_one_or_none()
        )
        if ind is None:
            raise LookupError(f"indicator {indicator_id} not found")
        rows = self.session.execute(
            select(IndicatorVersion)
            .where(IndicatorVersion.indicator_id == ind.id)
            .order_by(IndicatorVersion.version)
        ).scalars()
        return [
            {
                "version": v.version,
                "stix_modified": v.stix_modified,
                "change_reason": v.change_reason,
                "actor": v.actor,
                "created_at": v.created_at,
                "snapshot": v.snapshot,
            }
            for v in rows
        ]

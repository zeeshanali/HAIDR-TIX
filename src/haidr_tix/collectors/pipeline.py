"""Ingestion pipeline: fetch → integrity → quarantine → parse → registry.

Guarantees (FR-ING-03/04/05, ADR-014):

- **Last-known-good.** Each source's registry changes happen in one transaction.
  Any failure (network, integrity, parse, registry) rolls it back and only the
  failure is recorded; existing intelligence is never removed or altered.
- **Isolation.** One source failing never affects another.
- **Single writer.** A non-dry run holds the single-writer lock for its duration;
  if another writer holds it the run is skipped (exit code 75), never queued.
- **Dry run.** Fetches, verifies, parses and validates, but writes nothing:
  no database rows, no quarantine files, no state changes.
- **Format-break guard.** If an upstream format change makes most records
  unparseable, or a full snapshot suddenly parses to nothing, the run fails instead
  of flagging the whole source for reconciliation.
- **Monitor / lead sources** are stored in quarantine for analysts and never parsed;
  a content change writes an audit entry (``source.content_changed``).
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, inspect
from sqlalchemy.orm import Session, sessionmaker

from haidr_tix.collectors.base import FetchContext, HttpFactory, default_http_factory, get_adapter
from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings
from haidr_tix.domain import FetchResult, IngestStats, SourceMode
from haidr_tix.governance import audit
from haidr_tix.monitoring import metrics
from haidr_tix.monitoring.logging import get_logger, redact
from haidr_tix.parsers.common import ParseError, ParseResult
from haidr_tix.parsers.registry import parse_artifact
from haidr_tix.quarantine.store import QuarantineStore, record_artifact, set_status
from haidr_tix.registry.db import create_all, engine_from_settings, make_session_factory, session_scope
from haidr_tix.registry.lock import EXIT_LOCK_HELD, LockHeld, writer_lock
from haidr_tix.registry.models import FetchRun, RawArtifactRecord, Source
from haidr_tix.sources.models import SourceDefinition
from haidr_tix.sources.registry import SourceRegistry
from haidr_tix.validation.rules import ValidationPolicy, validate_observable

log = get_logger(__name__)

ServiceFactory = Callable[[Session, Any, str], Any]
DEFAULT_MAX_ERROR_RATIO = 0.5


class IngestRejected(RuntimeError):
    """The fetched content was rejected as a whole (last-known-good is kept)."""

    kind = "rejected"


@dataclass
class SourceRunResult:
    source_id: str
    status: str  # success | not_modified | changed | unchanged | failed | skipped | dry_run
    mode: str = "ingest"
    run_id: str | None = None
    artifacts: int = 0
    upstream_version: str | None = None
    records_seen: int = 0
    assertions: int = 0
    objects: int = 0
    parse_errors: int = 0
    complete_snapshot: bool = False
    stats: dict[str, Any] | None = None
    validation: dict[str, Any] | None = None
    error: str | None = None
    error_kind: str | None = None
    duration_ms: int = 0
    sample_errors: list[str] = field(default_factory=list)
    integrity: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status not in ("failed",)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IngestRunResult:
    results: list[SourceRunResult] = field(default_factory=list)
    lock_held: bool = False
    dry_run: bool = False

    @property
    def exit_code(self) -> int:
        if self.lock_held:
            return EXIT_LOCK_HELD
        return 1 if any(r.status == "failed" for r in self.results) else 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "lock_held": self.lock_held,
            "exit_code": self.exit_code,
            "results": [r.to_dict() for r in self.results],
        }


# ----------------------------------------------------------------- helpers
def _now() -> datetime:
    return datetime.now(UTC)


def default_service_factory(session: Session, policy: Any, actor: str) -> Any:
    from haidr_tix.registry.service import RegistryService

    return RegistryService(session, policy, actor=actor)


def load_policy_for(settings: Settings) -> Any:
    from haidr_tix.governance.policy import load_policy

    return load_policy(settings)


def ensure_schema(engine: Engine, settings: Settings) -> None:
    """Create tables on a fresh SQLite database (development); require migrations elsewhere."""
    if inspect(engine).has_table("sources"):
        return
    if engine.dialect.name == "sqlite" and settings.environment != "production":
        log.warning(
            "database has no tables; creating them (use `haidr-tix db upgrade` for managed databases)"
        )
        create_all(engine)
        return
    raise ConfigError("database is not initialised; run `haidr-tix db upgrade` first")


def _error_kind(exc: BaseException) -> str:
    return str(getattr(exc, "kind", type(exc).__name__))


def _parse_all(source: SourceDefinition, result: FetchResult) -> tuple[list[ParseResult], ParseResult]:
    """Parse every artifact; returns per-artifact results and a merged view."""
    parser_opts = dict(source.options.get("parser") or {})
    per: list[ParseResult] = []
    merged = ParseResult()
    for art in result.artifacts:
        pr = parse_artifact(source.format, art.content, source_id=source.id, options=parser_opts)
        per.append(pr)
        merged.assertions.extend(pr.assertions)
        merged.objects.extend(pr.objects)
        merged.records_seen += pr.records_seen
        merged.skipped += pr.skipped
        for e in pr.errors:
            merged.error(f"{art.name}: {e}")
    return per, merged


def _integrity_summary(result: FetchResult) -> list[dict[str, Any]]:
    return [
        {
            "name": a.name,
            "sha256": a.sha256,
            "size": a.size,
            "verified": a.integrity.verified,
            "method": a.integrity.method,
        }
        for a in result.artifacts
    ]


def _guard(
    source: SourceDefinition, result: FetchResult, merged: ParseResult, previous_success: bool
) -> None:
    ratio = float(source.options.get("max_error_ratio", DEFAULT_MAX_ERROR_RATIO))
    seen = max(merged.records_seen, merged.error_count)
    if merged.error_count and merged.error_count / seen > ratio:
        raise IngestRejected(
            f"{merged.error_count}/{seen} records failed to parse (> {ratio:.0%}); "
            "upstream format may have changed — keeping last-known-good"
        )
    if (
        result.complete_snapshot
        and previous_success
        and not merged.assertions
        and not merged.objects
        and not source.options.get("allow_empty_snapshot", False)
    ):
        raise IngestRejected("complete snapshot parsed to zero records — keeping last-known-good")


def _merge_stats(a: IngestStats, b: IngestStats) -> IngestStats:
    data = a.model_dump()
    for k, v in b.model_dump().items():
        if isinstance(v, int):
            data[k] = data.get(k, 0) + v
        elif isinstance(v, list):
            data[k] = (data.get(k) or []) + v
    data["rejections"] = data["rejections"][:50]
    return IngestStats.model_validate(data)


def validation_summary(merged: ParseResult, policy: ValidationPolicy) -> dict[str, Any]:
    valid = rejected = 0
    flags: Counter[str] = Counter()
    types: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    for a in merged.assertions:
        res = validate_observable(a.observable_type, a.value, policy)
        types[a.observable_type.value] += 1
        if res.ok:
            valid += 1
            flags.update(res.flags)
        else:
            rejected += 1
            reasons.update(e.split(":", 1)[0] for e in res.errors)
    return {
        "valid": valid,
        "rejected": rejected,
        "by_type": dict(types),
        "flags": dict(flags),
        "rejection_reasons": dict(reasons),
    }


# --------------------------------------------------------------- per source
def _record_failure(
    factory: sessionmaker[Session],
    source: SourceDefinition,
    run_id: str | None,
    exc: BaseException,
    rejected_artifacts: list[tuple[Any, Any]] | None = None,
    store_root: Path | None = None,
) -> str:
    message = redact(f"{_error_kind(exc)}: {exc}")[:2000]
    now = _now()
    try:
        with session_scope(factory) as s:
            row = s.get(Source, source.id)
            if row is not None:
                row.last_attempt_at = now
                row.last_failure_at = now
                row.consecutive_failures = (row.consecutive_failures or 0) + 1
                row.last_error = message
                metrics.SOURCE_CONSECUTIVE_FAILURES.labels(source=source.id).set(row.consecutive_failures)
            if run_id:
                run = s.get(FetchRun, run_id)
                if run is not None:
                    run.status = "failed"
                    run.finished_at = now
                    run.error = message
            store = QuarantineStore(store_root) if (store_root and rejected_artifacts) else None
            for art, reason in rejected_artifacts or [] if store else []:
                assert store is not None
                try:
                    path = store.put(source.id, art)
                    rec = record_artifact(s, source_id=source.id, run_id=run_id, art=art, storage_path=path)
                    set_status(rec, "rejected", str(reason))
                except Exception:
                    log.exception("could not record rejected artifact", extra={"source_id": source.id})
    except Exception:
        log.exception("could not record source failure", extra={"source_id": source.id})
    metrics.SOURCE_FETCH_TOTAL.labels(source=source.id, outcome="failed").inc()
    log.warning("source fetch failed", extra={"source_id": source.id, "error": message})
    return message


def _mark_success(
    s: Session,
    source: SourceDefinition,
    run_id: str,
    result: FetchResult,
    *,
    status: str,
    counts: dict[str, int] | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    now = _now()
    row = s.get(Source, source.id)
    if row is not None:
        row.fetch_state = dict(result.state)
        row.last_attempt_at = now
        row.last_success_at = now
        row.consecutive_failures = 0
        row.last_error = None
        if result.upstream_version:
            row.last_upstream_version = str(result.upstream_version)[:200]
        if result.artifacts:
            row.last_artifact_sha256 = result.artifacts[0].sha256
    run = s.get(FetchRun, run_id)
    if run is not None:
        run.status = status
        run.finished_at = now
        run.artifacts = len(result.artifacts)
        for k, v in (counts or {}).items():
            setattr(run, k, v)
        run.details = details or {}
    metrics.SOURCE_FETCH_TOTAL.labels(source=source.id, outcome=status).inc()
    metrics.SOURCE_LAST_SUCCESS.labels(source=source.id).set(now.timestamp())
    metrics.SOURCE_CONSECUTIVE_FAILURES.labels(source=source.id).set(0)


def _run_source(
    settings: Settings,
    source: SourceDefinition,
    factory: sessionmaker[Session],
    *,
    http_factory: HttpFactory,
    service_factory: ServiceFactory,
    policy: Any,
    job: str,
) -> SourceRunResult:
    t0 = time.monotonic()
    res = SourceRunResult(source_id=source.id, status="failed", mode=source.mode.value)
    actor = f"source:{source.id}"

    # 1. register the source and open a fetch run
    try:
        with session_scope(factory) as s:
            service_factory(s, policy, actor).upsert_source(source)
            row = s.get(Source, source.id)
            state = dict(row.fetch_state or {}) if row else {}
            previous_success = bool(row and row.last_success_at)
            run = FetchRun(source_id=source.id, job=job, status="running")
            s.add(run)
            s.flush()
            res.run_id = run.id
    except Exception as exc:  # noqa: BLE001
        res.error = _record_failure(factory, source, None, exc)
        res.error_kind = _error_kind(exc)
        res.duration_ms = int((time.monotonic() - t0) * 1000)
        return res
    assert res.run_id is not None

    # 2. fetch (no database session is held during network I/O)
    ctx = FetchContext(settings=settings, source=source, state=state, http_factory=http_factory)
    try:
        result = get_adapter(source.adapter).fetch(ctx)
    except Exception as exc:  # noqa: BLE001 - every failure is isolated per source
        res.error = _record_failure(factory, source, res.run_id, exc)
        res.error_kind = _error_kind(exc)
        res.duration_ms = int((time.monotonic() - t0) * 1000)
        return res
    finally:
        ctx.close()
    res.upstream_version = result.upstream_version
    res.artifacts = len(result.artifacts)
    res.complete_snapshot = result.complete_snapshot
    res.integrity = _integrity_summary(result)

    # 3. nothing new
    if result.not_modified:
        with session_scope(factory) as s:
            _mark_success(s, source, res.run_id, result, status="not_modified")
        res.status = "not_modified" if source.mode is SourceMode.INGEST else "unchanged"
        res.duration_ms = int((time.monotonic() - t0) * 1000)
        return res

    store = QuarantineStore(settings.artifacts_dir)
    rejected: list[tuple[Any, Any]] = []
    try:
        with session_scope(factory) as s:
            records: list[RawArtifactRecord] = []
            for art in result.artifacts:
                path = store.put(source.id, art)
                status = "quarantined" if source.mode is SourceMode.INGEST else "monitor"
                records.append(
                    record_artifact(
                        s, source_id=source.id, run_id=res.run_id, art=art, storage_path=path, status=status
                    )
                )
            art_details = [
                {"name": a.name, "sha256": a.sha256, "size": a.size, "integrity": a.integrity.method}
                for a in result.artifacts
            ]

            if source.mode is not SourceMode.INGEST:
                changed = bool(state)
                if changed:
                    audit.append(
                        s,
                        actor=actor,
                        action="source.content_changed",
                        entity_type="source",
                        entity_id=source.id,
                        details={"version": result.upstream_version, "artifacts": art_details},
                    )
                _mark_success(
                    s,
                    source,
                    res.run_id,
                    result,
                    status="success",
                    details={"artifacts": art_details, "changed": changed},
                )
                res.status = "changed" if changed else "success"
                res.duration_ms = int((time.monotonic() - t0) * 1000)
                return res

            try:
                per, merged = _parse_all(source, result)
            except ParseError as exc:
                rejected = [(a, f"parse error: {exc}") for a in result.artifacts]
                raise
            res.records_seen, res.parse_errors = merged.records_seen, merged.error_count
            res.assertions, res.objects = len(merged.assertions), len(merged.objects)
            res.sample_errors = merged.errors[:10]
            try:
                _guard(source, result, merged, previous_success)
            except IngestRejected as exc:
                rejected = [(a, str(exc)) for a in result.artifacts]
                raise
            for rec, pr in zip(records, per, strict=True):
                set_status(rec, "parsed", f"{pr.error_count} record errors" if pr.error_count else None)

            svc = service_factory(s, policy, actor)
            artifact_id = records[0].id if len(records) == 1 else None
            stats = svc.ingest_assertions(
                source, merged.assertions, artifact_id=artifact_id, complete_snapshot=result.complete_snapshot
            )
            if merged.objects:
                stats = _merge_stats(
                    stats,
                    svc.ingest_objects(source, merged.objects, complete_snapshot=result.complete_snapshot),
                )
            res.stats = stats.model_dump()
            for label, n in (
                ("new", stats.assertions_new),
                ("updated", stats.assertions_updated),
                ("unchanged", stats.assertions_unchanged),
                ("rejected", stats.rejected),
            ):
                if n:
                    metrics.ASSERTIONS_INGESTED_TOTAL.labels(source=source.id, result=label).inc(n)
            _mark_success(
                s,
                source,
                res.run_id,
                result,
                status="success",
                counts={
                    "assertions_seen": stats.assertions_seen,
                    "indicators_new": stats.indicators_new,
                    "assertions_updated": stats.assertions_updated,
                    "assertions_unchanged": stats.assertions_unchanged,
                    "rejected": stats.rejected + merged.error_count,
                    "conflicts": stats.conflicts_opened,
                },
                details={
                    "artifacts": art_details,
                    "parse_errors": merged.errors[:20],
                    "objects_seen": stats.objects_seen,
                    "reconciliation_flagged": stats.reconciliation_flagged,
                    "artifact_ids": [r.id for r in records],
                },
            )
            res.status = "success"
    except Exception as exc:  # noqa: BLE001 - rolled back: registry unchanged (last-known-good)
        res.status = "failed"
        res.error = _record_failure(factory, source, res.run_id, exc, rejected, settings.artifacts_dir)
        res.error_kind = _error_kind(exc)
    res.duration_ms = int((time.monotonic() - t0) * 1000)
    return res


def _dry_run_source(
    settings: Settings, source: SourceDefinition, *, http_factory: HttpFactory, validation: ValidationPolicy
) -> SourceRunResult:
    t0 = time.monotonic()
    res = SourceRunResult(source_id=source.id, status="dry_run", mode=source.mode.value)
    ctx = FetchContext(settings=settings, source=source, state={}, http_factory=http_factory, dry_run=True)
    try:
        result = get_adapter(source.adapter).fetch(ctx)
        res.upstream_version = result.upstream_version
        res.artifacts = len(result.artifacts)
        res.complete_snapshot = result.complete_snapshot
        res.integrity = _integrity_summary(result)
        if source.mode is SourceMode.INGEST and result.artifacts:
            _, merged = _parse_all(source, result)
            _guard(source, result, merged, previous_success=False)
            res.records_seen, res.parse_errors = merged.records_seen, merged.error_count
            res.assertions, res.objects = len(merged.assertions), len(merged.objects)
            res.sample_errors = merged.errors[:10]
            res.validation = validation_summary(merged, validation)
    except Exception as exc:  # noqa: BLE001
        res.status = "failed"
        res.error = redact(f"{_error_kind(exc)}: {exc}")[:2000]
        res.error_kind = _error_kind(exc)
    finally:
        ctx.close()
    res.duration_ms = int((time.monotonic() - t0) * 1000)
    return res


# ----------------------------------------------------------------- entry
def select_sources(
    registry: SourceRegistry,
    source_ids: list[str] | None,
    *,
    schedule: str | None,
    include_disabled: bool,
) -> tuple[list[SourceDefinition], list[SourceRunResult]]:
    skipped: list[SourceRunResult] = []
    if source_ids:
        chosen = []
        for sid in source_ids:
            src = registry.get(sid)
            if not src.enabled and not include_disabled:
                skipped.append(
                    SourceRunResult(
                        source_id=sid, status="skipped", mode=src.mode.value, error="source is disabled"
                    )
                )
            else:
                chosen.append(src)
        return chosen, skipped
    return registry.enabled(schedule=schedule), skipped


def run_ingest(
    settings: Settings,
    source_ids: list[str] | None = None,
    *,
    dry_run: bool = False,
    schedule: str | None = None,
    include_disabled: bool = False,
    registry: SourceRegistry | None = None,
    http_factory: HttpFactory = default_http_factory,
    service_factory: ServiceFactory = default_service_factory,
    policy: Any = None,
    engine: Engine | None = None,
    job: str = "ingest",
) -> IngestRunResult:
    """Run ingestion for the selected sources (all enabled sources by default)."""
    registry = registry or SourceRegistry.from_file(settings.sources_file)
    sources, skipped = select_sources(
        registry, source_ids, schedule=schedule, include_disabled=include_disabled
    )
    policy = policy if policy is not None else load_policy_for(settings)
    if dry_run:
        validation = getattr(policy, "validation", None) or ValidationPolicy()
        results = [
            _dry_run_source(settings, s, http_factory=http_factory, validation=validation) for s in sources
        ]
        return IngestRunResult(results=skipped + results, dry_run=True)

    settings.ensure_dirs()
    own_engine = engine is None
    engine = engine or engine_from_settings(settings)
    try:
        ensure_schema(engine, settings)
        factory = make_session_factory(engine)
        try:
            with writer_lock(engine, settings.lock_file):
                results = [
                    _run_source(
                        settings,
                        s,
                        factory,
                        http_factory=http_factory,
                        service_factory=service_factory,
                        policy=policy,
                        job=job,
                    )
                    for s in sources
                ]
        except LockHeld as exc:
            metrics.LOCK_SKIPS_TOTAL.labels(job=job).inc()
            log.warning("ingest skipped: single-writer lock held", extra={"job": job})
            return IngestRunResult(
                results=[
                    SourceRunResult(source_id=s.id, status="skipped", mode=s.mode.value, error=str(exc))
                    for s in sources
                ],
                lock_held=True,
            )
        return IngestRunResult(results=skipped + results)
    finally:
        metrics.write_textfile(settings.metrics_textfile)
        if own_engine:
            engine.dispose()

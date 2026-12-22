"""Scheduled job definitions.

| Job          | Default interval | What it does                                              |
|--------------|------------------|-----------------------------------------------------------|
| ``indicators`` | 4 h            | Ingest enabled sources whose ``schedule`` is ``indicators`` |
| ``rules``      | 24 h           | Ingest / monitor enabled sources with ``schedule: rules``   |
| ``expire``     | 4 h            | Mark indicators past ``valid_until`` as expired             |
| ``health``     | every run      | Read-only reachability probe of every enabled source        |

Intervals can be overridden per job with ``HAIDR_TIX_SCHEDULE_<JOB>_SECONDS``
(minimum 60 s; ``health`` accepts 0, meaning "after every other job run").

Every job that writes registry state takes the single-writer lock; if another
writer holds it the job is *skipped* (exit code 75) rather than queued.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from haidr_tix.collectors.base import (
    FetchContext,
    HttpFactory,
    default_http_factory,
    get_adapter,
    health_from_exception,
)
from haidr_tix.collectors.pipeline import ServiceFactory, default_service_factory, ensure_schema, run_ingest
from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings
from haidr_tix.domain import SourceHealth
from haidr_tix.monitoring.logging import get_logger
from haidr_tix.registry.db import engine_from_settings, make_session_factory, session_scope
from haidr_tix.registry.lock import EXIT_LOCK_HELD, LockHeld, writer_lock
from haidr_tix.sources.registry import SourceRegistry

log = get_logger(__name__)

MIN_INTERVAL_SECONDS = 60
ENV_TEMPLATE = "HAIDR_TIX_SCHEDULE_{job}_SECONDS"


@dataclass
class JobDeps:
    """Injectable collaborators (tests replace them with fakes)."""

    registry: SourceRegistry | None = None
    http_factory: HttpFactory = default_http_factory
    service_factory: ServiceFactory = default_service_factory
    policy: Any = None
    engine: Any = None


@dataclass
class JobOutcome:
    """Result of one job execution."""

    status: str  # success | failed | skipped
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    @property
    def exit_code(self) -> int:
        if self.status == "skipped":
            return EXIT_LOCK_HELD
        return 0 if self.status == "success" else 1


JobFn = Callable[[Settings, JobDeps], JobOutcome]


@dataclass(frozen=True)
class JobSpec:
    name: str
    description: str
    default_interval_seconds: int
    run: JobFn
    writes: bool = True


# ----------------------------------------------------------------- jobs
def _ingest_job(schedule: str) -> JobFn:
    def run(settings: Settings, deps: JobDeps) -> JobOutcome:
        result = run_ingest(
            settings,
            schedule=schedule,
            registry=deps.registry,
            http_factory=deps.http_factory,
            service_factory=deps.service_factory,
            policy=deps.policy,
            engine=deps.engine,
            job=schedule,
        )
        summary: dict[str, Any] = {
            "sources": len(result.results),
            "by_status": _count(r.status for r in result.results),
            "failed": [r.source_id for r in result.results if r.status == "failed"],
        }
        if result.lock_held:
            return JobOutcome("skipped", summary, "single-writer lock held")
        if summary["failed"]:
            return JobOutcome("failed", summary, f"{len(summary['failed'])} source(s) failed")
        return JobOutcome("success", summary)

    return run


def _expire_job(settings: Settings, deps: JobDeps) -> JobOutcome:
    engine = deps.engine or engine_from_settings(settings)
    try:
        ensure_schema(engine, settings)
        factory = make_session_factory(engine)
        try:
            with writer_lock(engine, settings.lock_file), session_scope(factory) as session:
                svc = deps.service_factory(session, deps.policy, "job:expire")
                expired = int(svc.expire())
        except LockHeld as exc:
            return JobOutcome("skipped", {}, str(exc))
        return JobOutcome("success", {"expired": expired})
    finally:
        if deps.engine is None:
            engine.dispose()


def check_sources(
    settings: Settings, deps: JobDeps, source_ids: list[str] | None = None
) -> list[SourceHealth]:
    """Probe each source's reachability (read-only; never touches the registry)."""
    registry = deps.registry or SourceRegistry.from_file(settings.sources_file)
    sources = [registry.get(s) for s in source_ids] if source_ids else registry.enabled()
    out: list[SourceHealth] = []
    for src in sources:
        ctx = FetchContext(
            settings=settings, source=src, state={}, http_factory=deps.http_factory, dry_run=True
        )
        try:
            out.append(get_adapter(src.adapter).check(ctx))
        except Exception as exc:  # noqa: BLE001 - one broken source never hides the others
            out.append(health_from_exception(src.id, exc))
        finally:
            ctx.close()
    return out


def _health_job(settings: Settings, deps: JobDeps) -> JobOutcome:
    results = check_sources(settings, deps)
    unhealthy = [h.source_id for h in results if not h.ok]
    details = {
        "sources": len(results),
        "unhealthy": unhealthy,
        "by_status": _count(h.status for h in results),
    }
    if unhealthy:
        return JobOutcome("failed", details, f"{len(unhealthy)} source(s) unhealthy")
    return JobOutcome("success", details)


def _count(items: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for i in items:
        out[i] = out.get(i, 0) + 1
    return out


JOBS: dict[str, JobSpec] = {
    "indicators": JobSpec("indicators", "Ingest indicator sources", 4 * 3600, _ingest_job("indicators")),
    "rules": JobSpec("rules", "Ingest / monitor detection-rule sources", 24 * 3600, _ingest_job("rules")),
    "expire": JobSpec("expire", "Expire indicators past valid_until", 4 * 3600, _expire_job),
    "health": JobSpec("health", "Probe source reachability (read-only)", 0, _health_job, writes=False),
}


def get_job(name: str) -> JobSpec:
    try:
        return JOBS[name]
    except KeyError as exc:
        raise ConfigError(f"unknown job {name!r} (known: {', '.join(JOBS)})") from exc


def interval_for(job: JobSpec, environ: Mapping[str, str] | None = None) -> int:
    """Effective interval in seconds, honouring ``HAIDR_TIX_SCHEDULE_<JOB>_SECONDS``."""
    env = os.environ if environ is None else environ
    raw = env.get(ENV_TEMPLATE.format(job=job.name.upper()))
    if raw is None or raw.strip() == "":
        return job.default_interval_seconds
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(
            f"{ENV_TEMPLATE.format(job=job.name.upper())} must be an integer, got {raw!r}"
        ) from exc
    minimum = 0 if job.name == "health" else MIN_INTERVAL_SECONDS
    if value < minimum:
        raise ConfigError(f"{ENV_TEMPLATE.format(job=job.name.upper())} must be >= {minimum}, got {value}")
    return value

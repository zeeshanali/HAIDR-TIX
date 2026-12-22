"""Scheduled job definitions.

| Job              | Default interval | What it does                                                |
|------------------|------------------|-------------------------------------------------------------|
| ``indicators``   | 4 h              | Ingest enabled sources whose ``schedule`` is ``indicators`` |
| ``rules``        | 24 h             | Ingest / monitor enabled sources with ``schedule: rules``   |
| ``publish``      | 1 h              | Apply the auto-approval policy, then publish the configured |
|                  |                  | collections to the TAXII server (skipped if none is set)    |
| ``expire``       | 4 h              | Mark indicators past ``valid_until`` as expired             |
| ``rescore``      | 24 h             | Recompute confidence (recency decay, corroboration)         |
| ``audit-verify`` | 24 h             | Verify the audit hash chain (read-only)                     |
| ``health``       | every run        | Read-only reachability probe of every enabled source        |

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
    transport_factory: Callable[[Settings], Any] | None = None  # TAXII transport (tests inject a fake)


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


def _policy(settings: Settings, deps: JobDeps) -> Any:
    if deps.policy is not None:
        return deps.policy
    from haidr_tix.governance.policy import load_policy

    return load_policy(settings)


def _publish_job(settings: Settings, deps: JobDeps) -> JobOutcome:
    """Auto-approve eligible intelligence, then publish the configured collections to TAXII.

    Publication is idempotent: versions the server already confirmed are skipped,
    so running this often costs little. Without a TAXII target it only approves.
    """
    from haidr_tix.governance.auto_approve import run_auto_approval
    from haidr_tix.governance.collections import load_collections
    from haidr_tix.publishing.stix import PublicationIntegrityError
    from haidr_tix.taxii.transport import TaxiiError, transport_from_settings
    from haidr_tix.taxii.workflow import PublicationRefused, publish_collection

    policy = _policy(settings, deps)
    registry = deps.registry or SourceRegistry.from_settings(settings)
    sources = registry.as_mapping()
    engine = deps.engine or engine_from_settings(settings)
    details: dict[str, Any] = {}
    failures: list[str] = []
    try:
        ensure_schema(engine, settings)
        factory = make_session_factory(engine)
        try:
            with writer_lock(engine, settings.lock_file):
                with session_scope(factory) as session:
                    svc = deps.service_factory(session, policy, "job:publish")
                    report = run_auto_approval(svc, policy=policy, sources=sources)
                details["auto_approve"] = report.to_dict()
                if report.capped:
                    failures.append("auto-approval flood guard")

                if not settings.publish_collections:
                    details["publish"] = "disabled (publish_collections is empty)"
                elif not settings.taxii_api_root_url:
                    details["publish"] = "skipped: no TAXII target configured (HAIDR_TIX_TAXII_API_ROOT_URL)"
                else:
                    factory_fn = deps.transport_factory or transport_from_settings
                    transport = factory_fn(settings)
                    definitions = dict(load_collections(settings))
                    published: dict[str, Any] = {}
                    for name in settings.publish_collections:
                        if name not in definitions:
                            published[name] = {"error": "unknown collection"}
                            failures.append(name)
                            continue
                        with session_scope(factory) as session:
                            try:
                                outcome = publish_collection(
                                    session,
                                    name=name,
                                    definition=definitions[name],
                                    policy=policy,
                                    sources=sources,
                                    transport=transport,
                                    target=settings.taxii_target,
                                    actor="job:publish",
                                )
                            except (PublicationRefused, PublicationIntegrityError, TaxiiError) as exc:
                                published[name] = {"error": str(exc)[:300]}
                                failures.append(name)
                                continue
                        r = outcome.result
                        published[name] = {
                            "outcome": r.outcome,
                            "total": r.total,
                            "published": r.published,
                            "skipped": r.skipped,
                            "failed": r.failed,
                        }
                        if r.outcome in ("failed", "partial", "pending"):
                            failures.append(name)
                    details["publish"] = published
        except LockHeld as exc:
            return JobOutcome("skipped", details, str(exc))
    finally:
        if deps.engine is None:
            engine.dispose()
    if failures:
        return JobOutcome("failed", details, f"failed: {', '.join(failures)}")
    return JobOutcome("success", details)


def _rescore_job(settings: Settings, deps: JobDeps) -> JobOutcome:
    """Re-score every indicator (recency decay, policy and exclusion changes)."""
    policy = _policy(settings, deps)
    engine = deps.engine or engine_from_settings(settings)
    try:
        ensure_schema(engine, settings)
        factory = make_session_factory(engine)
        try:
            with writer_lock(engine, settings.lock_file), session_scope(factory) as session:
                svc = deps.service_factory(session, policy, "job:rescore")
                changed = int(svc.rescore_all())
        except LockHeld as exc:
            return JobOutcome("skipped", {}, str(exc))
        return JobOutcome("success", {"rescored": changed})
    finally:
        if deps.engine is None:
            engine.dispose()


def _audit_verify_job(settings: Settings, deps: JobDeps) -> JobOutcome:
    """Verify the hash chain of the audit log (read-only)."""
    from haidr_tix.governance.audit import verify_chain

    engine = deps.engine or engine_from_settings(settings)
    try:
        ensure_schema(engine, settings)
        factory = make_session_factory(engine)
        with session_scope(factory) as session:
            ok, first_bad, checked = verify_chain(session)
        details = {"entries_checked": checked, "first_bad_id": first_bad}
        if not ok:
            return JobOutcome("failed", details, f"audit chain broken at entry {first_bad}")
        return JobOutcome("success", details)
    finally:
        if deps.engine is None:
            engine.dispose()


def check_sources(
    settings: Settings, deps: JobDeps, source_ids: list[str] | None = None
) -> list[SourceHealth]:
    """Probe each source's reachability (read-only; never touches the registry)."""
    registry = deps.registry or SourceRegistry.from_settings(settings)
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
    # Order matters: due jobs run in this order, so a fresh deployment ingests,
    # approves and publishes in its first pass.
    "publish": JobSpec(
        "publish", "Auto-approve eligible intelligence and publish collections to TAXII", 3600, _publish_job
    ),
    "expire": JobSpec("expire", "Expire indicators past valid_until", 4 * 3600, _expire_job),
    "rescore": JobSpec(
        "rescore", "Re-score indicators (recency decay, policy changes)", 24 * 3600, _rescore_job
    ),
    "audit-verify": JobSpec(
        "audit-verify",
        "Verify the audit log hash chain (read-only)",
        24 * 3600,
        _audit_verify_job,
        writes=False,
    ),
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
    raw = env.get(ENV_TEMPLATE.format(job=job.name.upper().replace("-", "_")))
    if raw is None or raw.strip() == "":
        return job.default_interval_seconds
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(
            f"{ENV_TEMPLATE.format(job=job.name.upper().replace('-', '_'))} must be an integer, got {raw!r}"
        ) from exc
    minimum = 0 if job.name == "health" else MIN_INTERVAL_SECONDS
    if value < minimum:
        raise ConfigError(
            f"{ENV_TEMPLATE.format(job=job.name.upper().replace('-', '_'))} must be >= {minimum}, got {value}"
        )
    return value

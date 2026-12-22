"""Job runners: ``run_once`` (cron / systemd / CronJob) and ``run_loop`` (worker).

``run_once`` records a ``JobRun`` row, updates the job metrics and the optional
Prometheus textfile, and returns the process exit code:

- ``0``  success
- ``1``  failed (details in the ``JobRun`` row and the log)
- ``75`` skipped because another writer held the single-writer lock

``run_loop`` keeps a next-due time per job (seeded from the last recorded
``JobRun``), runs due jobs one at a time, and stops cleanly on SIGTERM/SIGINT
between jobs. Jobs never overlap inside one process, and the single-writer lock
prevents overlap across processes.
"""

from __future__ import annotations

import signal
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import FrameType
from typing import Any

from sqlalchemy import Engine, select

from haidr_tix.collectors.pipeline import ensure_schema
from haidr_tix.config.settings import Settings
from haidr_tix.monitoring import metrics
from haidr_tix.monitoring.logging import get_logger, redact
from haidr_tix.registry.db import engine_from_settings, make_session_factory, session_scope
from haidr_tix.registry.models import JobRun
from haidr_tix.scheduler.jobs import JOBS, JobDeps, JobOutcome, JobSpec, get_job, interval_for

log = get_logger(__name__)


@dataclass
class JobRunResult:
    job: str
    status: str
    exit_code: int
    run_id: str | None = None
    duration_seconds: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "job": self.job,
            "status": self.status,
            "exit_code": self.exit_code,
            "run_id": self.run_id,
            "duration_seconds": round(self.duration_seconds, 3),
            "details": self.details,
            "error": self.error,
        }


def _now() -> datetime:
    return datetime.now(UTC)


def _start_run(engine: Engine, job: str) -> str | None:
    try:
        with session_scope(make_session_factory(engine)) as s:
            row = JobRun(job=job, status="running")
            s.add(row)
            s.flush()
            return str(row.id)
    except Exception:
        log.exception("could not record job start", extra={"job": job})
        return None


def _finish_run(engine: Engine, run_id: str | None, outcome: JobOutcome) -> None:
    if run_id is None:
        return
    try:
        with session_scope(make_session_factory(engine)) as s:
            row = s.get(JobRun, run_id)
            if row is not None:
                row.status = outcome.status
                row.finished_at = _now()
                row.details = outcome.details
                row.error = outcome.error
    except Exception:
        log.exception("could not record job result", extra={"job": run_id})


def run_once(settings: Settings, job_name: str, deps: JobDeps | None = None) -> JobRunResult:
    """Run one job now and record it. Never raises for job failures."""
    spec = get_job(job_name)
    deps = deps or JobDeps()
    settings.ensure_dirs()
    own_engine = deps.engine is None
    engine = deps.engine or engine_from_settings(settings)
    deps = JobDeps(
        registry=deps.registry,
        http_factory=deps.http_factory,
        service_factory=deps.service_factory,
        policy=deps.policy if deps.policy is not None else _load_policy(settings, spec),
        engine=engine,
    )
    t0 = time.monotonic()
    run_id: str | None = None
    try:
        ensure_schema(engine, settings)
        run_id = _start_run(engine, spec.name)
        try:
            outcome = spec.run(settings, deps)
        except Exception as exc:
            log.exception("job crashed", extra={"job": spec.name})
            outcome = JobOutcome("failed", {}, redact(f"{type(exc).__name__}: {exc}")[:2000])
        _finish_run(engine, run_id, outcome)
    except Exception as exc:  # noqa: BLE001 - e.g. database unavailable
        outcome = JobOutcome("failed", {}, redact(f"{type(exc).__name__}: {exc}")[:2000])
    finally:
        if own_engine:
            engine.dispose()
    duration = time.monotonic() - t0
    metrics.JOB_DURATION.labels(job=spec.name).observe(duration)
    metrics.JOB_LAST_STATUS.labels(job=spec.name).set(1 if outcome.status == "success" else 0)
    if outcome.status == "skipped":
        metrics.LOCK_SKIPS_TOTAL.labels(job=spec.name).inc()
    metrics.write_textfile(settings.metrics_textfile)
    log.info(
        "job finished",
        extra={"job": spec.name, "status": outcome.status, "duration_s": round(duration, 3)},
    )
    return JobRunResult(
        job=spec.name,
        status=outcome.status,
        exit_code=outcome.exit_code,
        run_id=run_id,
        duration_seconds=duration,
        details=outcome.details,
        error=outcome.error,
    )


def _load_policy(settings: Settings, spec: JobSpec) -> Any:
    if spec.name == "health":
        return None
    from haidr_tix.governance.policy import load_policy

    return load_policy(settings)


# ----------------------------------------------------------------- loop
class StopFlag:
    """Set by SIGTERM/SIGINT; checked between jobs and while sleeping."""

    def __init__(self) -> None:
        self._event = threading.Event()

    def set(self, *_: Any) -> None:
        self._event.set()

    def is_set(self) -> bool:
        return self._event.is_set()

    def wait(self, seconds: float) -> bool:
        return self._event.wait(max(0.0, seconds))

    def install(self) -> None:
        def handler(signum: int, frame: FrameType | None) -> None:
            log.info("stop requested; finishing current job", extra={"signal": signum})
            self.set()

        signal.signal(signal.SIGTERM, handler)
        signal.signal(signal.SIGINT, handler)


def last_runs(settings: Settings, engine: Engine | None = None) -> dict[str, datetime]:
    """Start time of the most recent finished run of each job (best effort)."""
    own = engine is None
    engine = engine or engine_from_settings(settings)
    out: dict[str, datetime] = {}
    try:
        ensure_schema(engine, settings)
        with session_scope(make_session_factory(engine)) as s:
            for name in JOBS:
                started = s.execute(
                    select(JobRun.started_at)
                    .where(JobRun.job == name, JobRun.status != "running")
                    .order_by(JobRun.started_at.desc())
                    .limit(1)
                ).scalar_one_or_none()
                if started is not None:
                    out[name] = started if started.tzinfo else started.replace(tzinfo=UTC)
    except Exception:
        log.exception("could not read previous job runs; all jobs treated as due")
    finally:
        if own:
            engine.dispose()
    return out


def run_loop(
    settings: Settings,
    *,
    jobs: Iterable[str] | None = None,
    deps: JobDeps | None = None,
    stop: StopFlag | None = None,
    tick_seconds: float = 30.0,
    clock: Callable[[], datetime] = _now,
    max_runs: int | None = None,
    install_signals: bool = True,
) -> list[JobRunResult]:
    """Run due jobs until stopped. Returns the results (mainly for tests)."""
    names = list(jobs) if jobs else list(JOBS)
    specs = [get_job(n) for n in names]
    intervals = {s.name: interval_for(s) for s in specs}
    if names == ["health"] and intervals["health"] == 0:
        intervals["health"] = max(int(tick_seconds), 60)  # alone, "every run" means every tick
    stop = stop or StopFlag()
    if install_signals:
        stop.install()
    previous = last_runs(settings, deps.engine if deps else None)
    due: dict[str, datetime] = {}
    start = clock()
    for s in specs:
        if s.name == "health" and intervals[s.name] == 0:
            continue
        last = previous.get(s.name)
        due[s.name] = last + timedelta(seconds=intervals[s.name]) if last else start
    results: list[JobRunResult] = []
    log.info("scheduler started", extra={"jobs": names, "intervals": intervals})
    while not stop.is_set():
        now = clock()
        ran_any = False
        for s in specs:
            if stop.is_set() or (max_runs is not None and len(results) >= max_runs):
                break
            if s.name not in due or due[s.name] > now:
                continue
            results.append(run_once(settings, s.name, deps))
            due[s.name] = clock() + timedelta(seconds=intervals[s.name])
            ran_any = True
        health_after = ran_any and "health" in names and intervals.get("health") == 0
        if health_after and not stop.is_set() and (max_runs is None or len(results) < max_runs):
            results.append(run_once(settings, "health", deps))
        if max_runs is not None and len(results) >= max_runs:
            break
        next_due = min(due.values(), default=None)
        wait = tick_seconds if next_due is None else (next_due - clock()).total_seconds()
        stop.wait(min(max(wait, 0.0), tick_seconds))
    log.info("scheduler stopped", extra={"runs": len(results)})
    return results

"""Scheduler jobs and runners (fake clock, no network)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, select

from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings
from haidr_tix.registry.db import create_all, make_engine, make_session_factory
from haidr_tix.registry.lock import EXIT_LOCK_HELD, writer_lock
from haidr_tix.registry.models import JobRun
from haidr_tix.scheduler import jobs as jobs_mod
from haidr_tix.scheduler.jobs import JOBS, JobDeps, JobOutcome, JobSpec, check_sources, get_job, interval_for
from haidr_tix.scheduler.runner import StopFlag, last_runs, run_loop, run_once


@pytest.fixture
def db(settings: Settings) -> Iterator[Engine]:
    eng = make_engine(settings.resolved_database_url)
    create_all(eng)
    yield eng
    eng.dispose()


def _job_rows(engine: Engine) -> list[JobRun]:
    with make_session_factory(engine)() as s:
        return list(s.execute(select(JobRun).order_by(JobRun.started_at)).scalars())


# ------------------------------------------------------------------ definitions
def test_default_intervals_match_the_architecture() -> None:
    assert {n: j.default_interval_seconds for n, j in JOBS.items()} == {
        "indicators": 4 * 3600,
        "rules": 24 * 3600,
        "publish": 3600,
        "expire": 4 * 3600,
        "rescore": 24 * 3600,
        "audit-verify": 24 * 3600,
        "health": 0,
    }
    # Due jobs run in declaration order: a fresh deployment ingests, then approves and publishes.
    names = list(JOBS)
    assert names.index("indicators") < names.index("rules") < names.index("publish")
    with pytest.raises(ConfigError, match="unknown job"):
        get_job("reboot")


def test_interval_overrides_from_environment() -> None:
    spec = get_job("indicators")
    assert interval_for(spec, {"HAIDR_TIX_SCHEDULE_INDICATORS_SECONDS": "600"}) == 600
    assert interval_for(spec, {"HAIDR_TIX_SCHEDULE_INDICATORS_SECONDS": " "}) == 4 * 3600
    with pytest.raises(ConfigError):
        interval_for(spec, {"HAIDR_TIX_SCHEDULE_INDICATORS_SECONDS": "10"})
    with pytest.raises(ConfigError):
        interval_for(spec, {"HAIDR_TIX_SCHEDULE_INDICATORS_SECONDS": "often"})
    assert interval_for(get_job("health"), {"HAIDR_TIX_SCHEDULE_HEALTH_SECONDS": "0"}) == 0


# ------------------------------------------------------------------ run_once
def test_run_once_indicators_records_job_run(settings: Settings, db: Engine) -> None:
    result = run_once(settings, "indicators", JobDeps(engine=db))
    assert result.status == "success" and result.exit_code == 0, result.error
    assert result.details["sources"] == 3
    rows = _job_rows(db)
    assert [(r.job, r.status) for r in rows] == [("indicators", "success")]
    assert rows[0].finished_at is not None and rows[0].details["sources"] == 3


def test_run_once_lock_held_is_skipped_with_75(settings: Settings, db: Engine) -> None:
    with writer_lock(db, settings.lock_file):
        ingest = run_once(settings, "indicators", JobDeps(engine=db))
        expire = run_once(settings, "expire", JobDeps(engine=db))
    assert ingest.status == expire.status == "skipped"
    assert ingest.exit_code == expire.exit_code == EXIT_LOCK_HELD
    assert {r.status for r in _job_rows(db)} == {"skipped"}


def test_run_once_expire(settings: Settings, db: Engine) -> None:
    result = run_once(settings, "expire", JobDeps(engine=db))
    assert result.status == "success" and result.details == {"expired": 0}


def test_run_once_job_crash_is_recorded(
    settings: Settings, db: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(settings: Settings, deps: JobDeps) -> JobOutcome:
        raise RuntimeError("password=hunter2 exploded")

    monkeypatch.setitem(JOBS, "expire", JobSpec("expire", "test", 60, boom))
    result = run_once(settings, "expire", JobDeps(engine=db))
    assert result.status == "failed" and result.exit_code == 1
    assert result.error is not None and "hunter2" not in result.error
    assert _job_rows(db)[-1].status == "failed"


def test_metrics_textfile_written(settings: Settings, db: Engine, tmp_path: Any) -> None:
    settings.metrics_textfile = tmp_path / "metrics" / "haidr.prom"
    run_once(settings, "expire", JobDeps(engine=db))
    text = settings.metrics_textfile.read_text()
    assert 'haidr_tix_job_last_success{job="expire"} 1.0' in text


# ------------------------------------------------------------------ health
def test_health_job_is_read_only(settings: Settings, db: Engine) -> None:
    results = check_sources(settings, JobDeps())
    assert {h.source_id for h in results} == {"fixture-source", "fixture-csv", "fixture-ecs"}
    assert all(h.ok for h in results)
    outcome = run_once(settings, "health", JobDeps(engine=db))
    assert outcome.status == "success" and outcome.details["unhealthy"] == []


def test_health_job_reports_broken_sources(
    settings: Settings, db: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from haidr_tix.domain import SourceHealth

    class Broken:
        def check(self, ctx: Any) -> SourceHealth:
            raise RuntimeError("adapter bug")

    monkeypatch.setattr(jobs_mod, "get_adapter", lambda kind: Broken())
    outcome = run_once(settings, "health", JobDeps(engine=db))
    assert outcome.status == "failed" and len(outcome.details["unhealthy"]) == 3


# ------------------------------------------------------------------ loop
class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 22, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


class AdvancingStop(StopFlag):
    def __init__(self, clock: FakeClock) -> None:
        super().__init__()
        self.clock = clock
        self.waits: list[float] = []

    def wait(self, seconds: float) -> bool:
        self.waits.append(seconds)
        self.clock.now += timedelta(seconds=seconds)
        return self.is_set()


def test_run_loop_runs_due_jobs_then_health(settings: Settings, db: Engine) -> None:
    clock = FakeClock()
    stop = AdvancingStop(clock)
    results = run_loop(
        settings,
        jobs=["expire", "health"],
        deps=JobDeps(engine=db),
        stop=stop,
        clock=clock,
        max_runs=2,
        install_signals=False,
    )
    assert [r.job for r in results] == ["expire", "health"]


def test_run_loop_respects_previous_runs_and_stop(settings: Settings, db: Engine) -> None:
    run_once(settings, "expire", JobDeps(engine=db))
    started = last_runs(settings, db)["expire"]
    clock = FakeClock()
    clock.now = started + timedelta(minutes=5)  # not yet due (4 h interval)
    stop = AdvancingStop(clock)
    original_wait = stop.wait

    def wait_then_stop(seconds: float) -> bool:
        original_wait(seconds)
        stop.set()
        return True

    stop.wait = wait_then_stop  # type: ignore[method-assign]
    results = run_loop(
        settings, jobs=["expire"], deps=JobDeps(engine=db), stop=stop, clock=clock, install_signals=False
    )
    assert results == []
    assert stop.waits and stop.waits[0] <= 30.0  # sleeps in bounded ticks


def test_stop_flag_signal_handler() -> None:
    import signal

    flag = StopFlag()
    previous = signal.getsignal(signal.SIGTERM)
    try:
        flag.install()
        signal.raise_signal(signal.SIGTERM)
        assert flag.is_set()
    finally:
        signal.signal(signal.SIGTERM, previous)

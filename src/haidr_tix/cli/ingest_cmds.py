"""CLI commands: ``ingest``, ``status`` and ``scheduler run-once | run | list``.

Exit codes: ``0`` success, ``1`` at least one source or job failed, ``2`` configuration
error, ``75`` skipped because another writer held the single-writer lock.
"""

from __future__ import annotations

from typing import Any

import typer
from sqlalchemy import inspect, select

from haidr_tix.cli.sources_cmds import (
    database_exists,
    db_state,
    echo_json,
    echo_table,
    registry_or_exit,
    settings_or_exit,
)
from haidr_tix.config.loader import ConfigError
from haidr_tix.registry.db import engine_from_settings, make_session_factory, session_scope
from haidr_tix.registry.models import JobRun

scheduler_app = typer.Typer(
    help="Scheduled jobs (indicators, rules, publish, expire, rescore, audit-verify, health).",
    no_args_is_help=True,
)

JsonOpt = typer.Option(False, "--json", help="JSON output.")


def _configure_logging() -> None:
    from haidr_tix.monitoring.logging import configure_logging

    settings = settings_or_exit()
    configure_logging(settings.log_level, settings.log_json)


def ingest(
    all_sources: bool = typer.Option(False, "--all", help="All enabled sources."),
    source: list[str] = typer.Option(None, "--source", help="Source id (repeatable)."),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Fetch, verify, parse and validate only; write nothing (no DB, no files)."
    ),
    include_disabled: bool = typer.Option(
        False, "--include-disabled", help="Allow explicitly named sources that are disabled."
    ),
    as_json: bool = JsonOpt,
) -> None:
    """Ingest sources into the registry (or preview with --dry-run)."""
    from haidr_tix.collectors.pipeline import run_ingest

    if bool(all_sources) == bool(source):
        typer.echo("choose exactly one of --all or --source ID", err=True)
        raise typer.Exit(2)
    _configure_logging()
    settings = settings_or_exit()
    reg = registry_or_exit(settings)
    try:
        result = run_ingest(
            settings,
            list(source) if source else None,
            dry_run=dry_run,
            include_disabled=include_disabled,
            registry=reg,
        )
    except ConfigError as exc:
        typer.echo(f"configuration error: {exc}", err=True)
        raise typer.Exit(2) from exc
    if as_json:
        echo_json(result.to_dict())
    else:
        rows: list[dict[str, Any]] = []
        for r in result.results:
            stats = r.stats or {}
            rows.append(
                {
                    "source": r.source_id,
                    "status": r.status,
                    "artifacts": r.artifacts,
                    "records": r.records_seen,
                    "assertions": r.assertions,
                    "objects": r.objects,
                    "parse_errors": r.parse_errors,
                    "new": stats.get("indicators_new"),
                    "updated": stats.get("assertions_updated"),
                    "valid": (r.validation or {}).get("valid"),
                    "invalid": (r.validation or {}).get("rejected"),
                    "error": r.error,
                }
            )
        cols = ["source", "status", "artifacts", "records", "assertions", "objects", "parse_errors"]
        cols += ["valid", "invalid"] if dry_run else ["new", "updated"]
        echo_table(rows, [*cols, "error"], width=70)
        if result.lock_held:
            typer.echo("skipped: another writer holds the single-writer lock", err=True)
    raise typer.Exit(result.exit_code)


def status(as_json: bool = JsonOpt) -> None:
    """Source health and the last run of each job."""
    settings = settings_or_exit()
    reg = registry_or_exit(settings)
    state = db_state(settings)
    sources = []
    for src in reg.all():
        st = state.get(src.id) or {}
        sources.append(
            {
                "id": src.id,
                "enabled": "yes" if src.enabled else "no",
                "mode": src.mode.value,
                "last_success_at": st.get("last_success_at"),
                "failures": st.get("consecutive_failures", 0),
                "version": st.get("last_upstream_version"),
                "last_error": (st.get("last_error") or "")[:120] or None,
            }
        )
    jobs = _last_jobs(settings) if database_exists(settings) else []
    if as_json:
        echo_json({"sources": sources, "jobs": jobs})
        return
    echo_table(sources, ["id", "enabled", "mode", "last_success_at", "failures", "version", "last_error"])
    typer.echo("")
    echo_table(jobs, ["job", "status", "started_at", "finished_at", "error"])


def _last_jobs(settings: Any) -> list[dict[str, Any]]:
    from haidr_tix.scheduler.jobs import JOBS

    engine = engine_from_settings(settings)
    out: list[dict[str, Any]] = []
    try:
        if not inspect(engine).has_table("job_runs"):
            return out
        with session_scope(make_session_factory(engine)) as s:
            for name in JOBS:
                row = s.execute(
                    select(JobRun).where(JobRun.job == name).order_by(JobRun.started_at.desc()).limit(1)
                ).scalar_one_or_none()
                if row is not None:
                    out.append(
                        {
                            "job": name,
                            "status": row.status,
                            "started_at": row.started_at,
                            "finished_at": row.finished_at,
                            "error": (row.error or "")[:120] or None,
                        }
                    )
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"warning: could not read job runs: {type(exc).__name__}", err=True)
    finally:
        engine.dispose()
    return out


@scheduler_app.command("list")
def scheduler_list(as_json: bool = JsonOpt) -> None:
    """Jobs and their effective intervals."""
    from haidr_tix.scheduler.jobs import JOBS, interval_for

    try:
        rows = [
            {
                "job": j.name,
                "interval_seconds": interval_for(j),
                "writes": j.writes,
                "description": j.description,
            }
            for j in JOBS.values()
        ]
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    if as_json:
        echo_json(rows)
    else:
        echo_table(rows, ["job", "interval_seconds", "writes", "description"])


@scheduler_app.command("run-once")
def scheduler_run_once(
    job: str = typer.Option(
        ..., "--job", help="indicators | rules | publish | expire | rescore | audit-verify | health"
    ),
    as_json: bool = JsonOpt,
) -> None:
    """Run one job now (for cron, systemd timers, Kubernetes CronJobs)."""
    from haidr_tix.scheduler.runner import run_once

    _configure_logging()
    settings = settings_or_exit()
    try:
        result = run_once(settings, job)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    if as_json:
        echo_json(result.to_dict())
    else:
        typer.echo(f"{result.job}: {result.status} ({result.duration_seconds:.1f}s)")
        if result.error:
            typer.echo(f"  {result.error}", err=True)
    raise typer.Exit(result.exit_code)


@scheduler_app.command("run")
def scheduler_run(
    job: list[str] = typer.Option(None, "--job", help="Limit to these jobs (repeatable). Default: all."),
    tick: float = typer.Option(30.0, "--tick", min=1.0, max=3600.0, help="Maximum sleep between checks."),
) -> None:
    """Run the in-process scheduler loop until SIGTERM / Ctrl-C."""
    from haidr_tix.scheduler.runner import run_loop

    _configure_logging()
    settings = settings_or_exit()
    try:
        run_loop(settings, jobs=job or None, tick_seconds=tick)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc


def register(app: typer.Typer) -> None:
    """Attach this module's commands to the root app."""
    app.command("ingest")(ingest)
    app.command("status")(status)
    app.add_typer(scheduler_app, name="scheduler")

"""CLI commands: ``source list | show | check | validate``.

All of these are read-only. ``source check`` makes small outbound requests to the
configured, allow-listed hosts; it never writes to the registry.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer
from sqlalchemy import inspect

from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings, get_settings
from haidr_tix.registry.db import engine_from_settings, make_session_factory, session_scope
from haidr_tix.registry.models import Source
from haidr_tix.sources.models import SourceDefinition
from haidr_tix.sources.registry import SourceRegistry

source_app = typer.Typer(help="Configured intelligence sources (config/sources.yaml).", no_args_is_help=True)

JsonOpt = typer.Option(False, "--json", help="JSON output.")


# ---------------------------------------------------------------- helpers
def settings_or_exit() -> Settings:
    try:
        return get_settings()
    except Exception as exc:
        typer.echo(f"configuration error: {exc}", err=True)
        raise typer.Exit(2) from exc


def registry_or_exit(settings: Settings, path: Path | None = None) -> SourceRegistry:
    try:
        return SourceRegistry.from_file(path or settings.sources_file)
    except ConfigError as exc:
        typer.echo(f"sources error: {exc}", err=True)
        raise typer.Exit(2) from exc


def echo_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, default=str, sort_keys=True))


def echo_table(rows: list[dict[str, Any]], cols: list[str], *, width: int = 60) -> None:
    if not rows:
        typer.echo("(none)")
        return
    widths = {
        c: max(len(c), *(len(str(r.get(c, "") if r.get(c) is not None else "-")[:width]) for r in rows))
        for c in cols
    }
    typer.echo("  ".join(c.ljust(widths[c]) for c in cols).rstrip())
    for r in rows:
        cells = [str(r.get(c) if r.get(c) is not None else "-")[:width].ljust(widths[c]) for c in cols]
        typer.echo("  ".join(cells).rstrip())


def source_row(src: SourceDefinition) -> dict[str, Any]:
    return {
        "id": src.id,
        "adapter": src.adapter,
        "mode": src.mode.value,
        "enabled": "yes" if src.enabled else "no",
        "scope": src.scope,
        "schedule": src.schedule,
        "reliability": src.reliability,
        "license": src.license.spdx or "unknown",
        "license_reviewed": "yes" if src.license.reviewed else "no",
        "tlp": src.tlp.value,
    }


def database_exists(settings: Settings) -> bool:
    """False for a SQLite file that does not exist yet (read commands must never create it)."""
    url = settings.resolved_database_url
    if url.startswith("sqlite:///"):
        return Path(url.removeprefix("sqlite:///")).exists()
    return True


def db_state(settings: Settings, source_ids: list[str] | None = None) -> dict[str, dict[str, Any]]:
    """Read health/state rows if the database exists; never creates it."""
    if not database_exists(settings):
        return {}
    engine = engine_from_settings(settings)
    try:
        if not inspect(engine).has_table("sources"):
            return {}
        with session_scope(make_session_factory(engine)) as s:
            q = s.query(Source)
            if source_ids:
                q = q.filter(Source.id.in_(source_ids))
            return {
                row.id: {
                    "last_attempt_at": row.last_attempt_at,
                    "last_success_at": row.last_success_at,
                    "last_failure_at": row.last_failure_at,
                    "consecutive_failures": row.consecutive_failures,
                    "last_error": row.last_error,
                    "last_upstream_version": row.last_upstream_version,
                    "last_artifact_sha256": row.last_artifact_sha256,
                }
                for row in q.all()
            }
    except Exception as exc:  # noqa: BLE001 - status display must not crash on a bad DB URL
        typer.echo(f"warning: could not read registry state: {type(exc).__name__}", err=True)
        return {}
    finally:
        engine.dispose()


# ---------------------------------------------------------------- commands
@source_app.command("list")
def source_list(
    enabled_only: bool = typer.Option(False, "--enabled", help="Only enabled sources."),
    as_json: bool = JsonOpt,
) -> None:
    """List configured sources."""
    reg = registry_or_exit(settings_or_exit())
    sources = reg.enabled() if enabled_only else reg.all()
    rows = [source_row(s) for s in sources]
    if as_json:
        echo_json(rows)
    else:
        echo_table(
            rows,
            [
                "id",
                "adapter",
                "mode",
                "enabled",
                "scope",
                "schedule",
                "reliability",
                "license",
                "license_reviewed",
            ],
        )


@source_app.command("show")
def source_show(source_id: str, as_json: bool = JsonOpt) -> None:
    """Full definition of one source, plus its last recorded fetch state."""
    settings = settings_or_exit()
    reg = registry_or_exit(settings)
    try:
        src = reg.get(source_id)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    data: dict[str, Any] = {
        "definition": src.model_dump(mode="json"),
        "state": db_state(settings, [src.id]).get(src.id),
    }
    if as_json:
        echo_json(data)
        return
    d = data["definition"]
    for key in (
        "id",
        "name",
        "owner",
        "adapter",
        "mode",
        "enabled",
        "scope",
        "url",
        "format",
        "schedule",
        "tlp",
    ):
        typer.echo(f"{key:>18}: {d.get(key)}")
    typer.echo(
        f"{'reliability':>18}: {d['reliability']} — {d.get('reliability_rationale') or 'no rationale'}"
    )
    lic = d["license"]
    typer.echo(
        f"{'license':>18}: {lic.get('spdx') or 'unknown'} "
        f"(redistribution: {lic.get('redistribution')}, reviewed: {lic.get('reviewed')})"
    )
    typer.echo(f"{'allowed_hosts':>18}: {', '.join(d.get('allowed_hosts') or []) or '-'}")
    integ = {k: v for k, v in (d.get("integrity") or {}).items() if v not in (None, False, "")}
    typer.echo(f"{'integrity':>18}: {integ or 'transport only'}")
    state = data["state"] or {}
    typer.echo(f"{'last_success_at':>18}: {state.get('last_success_at') or 'never'}")
    typer.echo(f"{'failures':>18}: {state.get('consecutive_failures', 0)}")
    if state.get("last_error"):
        typer.echo(f"{'last_error':>18}: {state['last_error'][:300]}")


@source_app.command("check")
def source_check(
    source_id: list[str] = typer.Option(None, "--id", help="Source id (repeatable). Default: all enabled."),
    as_json: bool = JsonOpt,
) -> None:
    """Probe reachability of sources (read-only). Exit 1 if any is unhealthy."""
    from haidr_tix.scheduler.jobs import JobDeps, check_sources

    settings = settings_or_exit()
    reg = registry_or_exit(settings)
    try:
        results = check_sources(settings, JobDeps(registry=reg), source_id or None)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    rows = [h.model_dump(mode="json") for h in results]
    if as_json:
        echo_json(rows)
    else:
        echo_table(rows, ["source_id", "ok", "status", "latency_ms", "upstream_version", "detail"], width=80)
    if any(not h.ok for h in results):
        raise typer.Exit(1)


@source_app.command("validate")
def source_validate(
    file: Path | None = typer.Option(None, "--file", help="Sources file (default: configured)."),
) -> None:
    """Validate the sources file and print a summary (exit 2 when invalid)."""
    settings = settings_or_exit()
    reg = registry_or_exit(settings, file)
    enabled = reg.enabled()
    unreviewed = [s.id for s in enabled if s.mode.value == "ingest" and not s.license.reviewed]
    typer.echo(f"ok: {len(reg)} source(s), {len(enabled)} enabled")
    if unreviewed:
        typer.echo(
            "note: enabled ingest sources without a completed licence review "
            f"(not publishable until reviewed): {', '.join(unreviewed)}"
        )


def register(app: typer.Typer) -> None:
    """Attach this module's commands to the root app."""
    app.add_typer(source_app, name="source")

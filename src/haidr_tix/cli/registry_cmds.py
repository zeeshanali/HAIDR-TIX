"""CLI commands: review, revoke, expire, rescore, reconcile, conflicts, db, audit.

Write commands take the single-writer lock and exit with code 75 (EX_TEMPFAIL)
when another writer holds it. Analyst actions always require ``--analyst`` and
``--reason``; both are stored in the review history and the audit log.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime, time
from typing import Any

import typer
from sqlalchemy.orm import Session

from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings, get_settings
from haidr_tix.governance import audit as audit_mod
from haidr_tix.governance.policy import load_policy
from haidr_tix.registry import queries
from haidr_tix.registry.db import create_all, engine_from_settings, make_session_factory, session_scope
from haidr_tix.registry.lock import EXIT_LOCK_HELD, LockHeld, writer_lock
from haidr_tix.registry.models import AuditLog
from haidr_tix.registry.service import RegistryService

review_app = typer.Typer(help="Analyst review queue and decisions.", no_args_is_help=True)
reconcile_app = typer.Typer(
    help="Indicators that disappeared from a complete upstream snapshot.", no_args_is_help=True
)
conflicts_app = typer.Typer(help="Disagreements between sources.", no_args_is_help=True)
db_app = typer.Typer(help="Database schema management.", no_args_is_help=True)
audit_app = typer.Typer(help="Hash-chained audit trail.", no_args_is_help=True)

MIGRATIONS = "haidr_tix:registry/migrations"


# ---------------------------------------------------------------- helpers
def _settings() -> Settings:
    try:
        return get_settings()
    except Exception as exc:  # surface configuration errors cleanly
        typer.echo(f"configuration error: {exc}", err=True)
        raise typer.Exit(2) from exc


def _echo_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, default=str, sort_keys=True))


@contextmanager
def _read_session(settings: Settings) -> Iterator[Session]:
    engine = engine_from_settings(settings)
    try:
        with session_scope(make_session_factory(engine)) as session:
            yield session
    finally:
        engine.dispose()


def _write[T](settings: Settings, actor: str, fn: Callable[[RegistryService], T]) -> T:
    """Run ``fn`` inside the writer lock and one transaction."""
    try:
        policy = load_policy(settings)
    except ConfigError as exc:
        typer.echo(f"policy error: {exc}", err=True)
        raise typer.Exit(2) from exc
    engine = engine_from_settings(settings)
    try:
        with writer_lock(engine, settings.lock_file), session_scope(make_session_factory(engine)) as session:
            return fn(RegistryService(session, policy, actor=actor))
    except LockHeld as exc:
        typer.echo(f"skipped: {exc}", err=True)
        raise typer.Exit(EXIT_LOCK_HELD) from exc
    except LookupError as exc:
        typer.echo(f"not found: {exc}", err=True)
        raise typer.Exit(1) from exc
    except ValueError as exc:
        typer.echo(f"refused: {exc}", err=True)
        raise typer.Exit(1) from exc
    finally:
        engine.dispose()


def _due(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        return datetime.combine(date.fromisoformat(value), time(0, 0), tzinfo=UTC)
    except ValueError as exc:
        raise typer.BadParameter("use YYYY-MM-DD") from exc


def _table(rows: list[dict[str, Any]], cols: list[str]) -> None:
    if not rows:
        typer.echo("(none)")
        return
    widths = {c: max(len(c), *(len(str(r.get(c, ""))[:60]) for r in rows)) for c in cols}
    typer.echo("  ".join(c.ljust(widths[c]) for c in cols))
    for r in rows:
        typer.echo("  ".join(str(r.get(c, ""))[:60].ljust(widths[c]) for c in cols))


AnalystOpt = typer.Option(..., "--analyst", help="Your identity (stored in the audit log).")
ReasonOpt = typer.Option(..., "--reason", help="Why (stored in the audit log).")
JsonOpt = typer.Option(False, "--json", help="JSON output.")


# ------------------------------------------------------------------ review
@review_app.command("list")
def review_list(
    scope: str | None = typer.Option(None, help="Filter by scope (e.g. public)."),
    limit: int = typer.Option(50, min=1, max=1000),
    offset: int = typer.Option(0, min=0),
    as_json: bool = JsonOpt,
) -> None:
    """Pending indicators, highest confidence first."""
    with _read_session(_settings()) as s:
        rows = queries.review_queue(s, scope=scope, limit=limit, offset=offset)
    if as_json:
        _echo_json(rows)
    else:
        _table(rows, ["id", "observable_type", "value", "confidence", "tier", "status", "flags"])


@review_app.command("show")
def review_show(indicator_id: str) -> None:
    """Full provenance, history and decisions of one indicator (JSON)."""
    with _read_session(_settings()) as s:
        detail = queries.indicator_detail(s, indicator_id)
    if detail is None:
        typer.echo(f"indicator {indicator_id} not found", err=True)
        raise typer.Exit(1)
    _echo_json(detail)


def _decide(indicator_id: str, decision: str, analyst: str, reason: str, review_due: str | None) -> None:
    due = _due(review_due)
    ind = _write(
        _settings(),
        analyst,
        lambda svc: svc.review(
            indicator_id, decision=decision, analyst=analyst, reason=reason, review_due_at=due
        ),
    )
    typer.echo(
        f"{ind.id} {ind.value}: approval={ind.approval_status} confidence={ind.confidence} tier={ind.tier}"
    )


@review_app.command("approve")
def review_approve(
    indicator_id: str,
    analyst: str = AnalystOpt,
    reason: str = ReasonOpt,
    review_due: str | None = typer.Option(None, help="Next review date YYYY-MM-DD."),
) -> None:
    """Approve an indicator for publication (subject to all other gates)."""
    _decide(indicator_id, "approve", analyst, reason, review_due)


@review_app.command("reject")
def review_reject(indicator_id: str, analyst: str = AnalystOpt, reason: str = ReasonOpt) -> None:
    """Reject an indicator (caps confidence; never published)."""
    _decide(indicator_id, "reject", analyst, reason, None)


@review_app.command("false-positive")
def review_false_positive(indicator_id: str, analyst: str = AnalystOpt, reason: str = ReasonOpt) -> None:
    """Mark an indicator as a false positive (caps confidence; quarantined)."""
    _decide(indicator_id, "false_positive", analyst, reason, None)


@review_app.command("reset")
def review_reset(indicator_id: str, analyst: str = AnalystOpt, reason: str = ReasonOpt) -> None:
    """Return an indicator to pending review."""
    _decide(indicator_id, "reset", analyst, reason, None)


@review_app.command("object")
def review_object(
    object_id: str,
    decision: str = typer.Option(..., "--decision", help="approve | reject | false-positive | reset"),
    analyst: str = AnalystOpt,
    reason: str = ReasonOpt,
) -> None:
    """Decide on a behavioural STIX object (registry id or STIX id)."""
    rows = _write(
        _settings(),
        analyst,
        lambda svc: [
            {"id": r.id, "stix_id": r.stix_id, "source": r.source_id, "approval": r.approval_status}
            for r in svc.review_object(object_id, decision=decision, analyst=analyst, reason=reason)
        ],
    )
    _table(rows, ["id", "stix_id", "source", "approval"])


# ------------------------------------------------------------ single commands
def revoke(indicator_id: str, analyst: str = AnalystOpt, reason: str = ReasonOpt) -> None:
    """Explicitly revoke an indicator (publishes a revoked STIX version)."""
    ind = _write(_settings(), analyst, lambda svc: svc.revoke(indicator_id, analyst=analyst, reason=reason))
    typer.echo(f"{ind.id} {ind.value}: revoked (version {ind.version})")


def expire() -> None:
    """Mark indicators past valid_until as expired."""
    n = _write(_settings(), "scheduler", lambda svc: svc.expire())
    typer.echo(f"expired {n} indicator(s)")


def rescore() -> None:
    """Re-score all indicators (recency decay, policy or exclusion changes)."""
    n = _write(_settings(), "scheduler", lambda svc: svc.rescore_all())
    typer.echo(f"rescored; {n} indicator(s) received a new version")


# --------------------------------------------------------------- reconcile
@reconcile_app.command("list")
def reconcile_list(limit: int = typer.Option(100, min=1, max=1000), as_json: bool = JsonOpt) -> None:
    """Indicators whose source assertions vanished from a complete upstream snapshot."""
    with _read_session(_settings()) as s:
        rows = queries.reconciliation_queue(s, limit=limit)
    if as_json:
        _echo_json(rows)
    else:
        _table(rows, ["id", "observable_type", "value", "confidence", "status", "approval_status"])


@reconcile_app.command("resolve")
def reconcile_resolve(
    indicator_id: str,
    action: str = typer.Option(..., help="keep | withdraw | revoke"),
    analyst: str = AnalystOpt,
    reason: str = ReasonOpt,
) -> None:
    """Resolve a reconciliation flag. Disappearance alone never revokes."""
    ind = _write(
        _settings(),
        analyst,
        lambda svc: svc.resolve_reconciliation(indicator_id, action=action, analyst=analyst, reason=reason),
    )
    typer.echo(f"{ind.id} {ind.value}: reconciliation resolved ({action}); status={ind.status}")


# --------------------------------------------------------------- conflicts
@conflicts_app.command("list")
def conflicts_list(
    status: str = typer.Option("open", help="open | resolved"),
    limit: int = typer.Option(100, min=1, max=1000),
    as_json: bool = JsonOpt,
) -> None:
    """Disagreements between sources awaiting an analyst."""
    with _read_session(_settings()) as s:
        rows = queries.open_conflicts(s, limit=limit, status=status)
    if as_json:
        _echo_json(rows)
    else:
        _table(rows, ["id", "kind", "observable_type", "value", "status"])


@conflicts_app.command("resolve")
def conflicts_resolve(
    conflict_id: str,
    analyst: str = AnalystOpt,
    resolution: str = typer.Option(..., help="What was decided and why."),
) -> None:
    """Close a conflict with the analyst's resolution (audited)."""
    c = _write(
        _settings(),
        analyst,
        lambda svc: svc.resolve_conflict(conflict_id, analyst=analyst, resolution=resolution),
    )
    typer.echo(f"conflict {c.id} resolved")


# -------------------------------------------------------------------- db
def _alembic_config(settings: Settings) -> Any:
    from alembic.config import Config

    cfg = Config()
    cfg.set_main_option("script_location", MIGRATIONS)
    cfg.set_main_option("sqlalchemy.url", settings.resolved_database_url.replace("%", "%%"))
    return cfg


@db_app.command("upgrade")
def db_upgrade(revision: str = typer.Option("head", help="Target revision.")) -> None:
    """Apply database migrations (production path)."""
    from alembic import command

    settings = _settings()
    if settings.resolved_database_url.startswith("sqlite"):
        settings.data_dir.mkdir(parents=True, exist_ok=True)
    engine = engine_from_settings(settings)
    try:
        with writer_lock(engine, settings.lock_file):
            command.upgrade(_alembic_config(settings), revision)
    except LockHeld as exc:
        typer.echo(f"skipped: {exc}", err=True)
        raise typer.Exit(EXIT_LOCK_HELD) from exc
    finally:
        engine.dispose()
    typer.echo(f"database upgraded to {revision}")


@db_app.command("current")
def db_current() -> None:
    """Show the current schema revision."""
    from alembic.migration import MigrationContext

    settings = _settings()
    engine = engine_from_settings(settings)
    try:
        with engine.connect() as conn:
            rev = MigrationContext.configure(conn).get_current_revision()
    finally:
        engine.dispose()
    typer.echo(rev or "(not initialised: run 'haidr-tix db upgrade')")


@db_app.command("init")
def db_init() -> None:
    """Create tables directly. Local development only; use 'db upgrade' elsewhere."""
    settings = _settings()
    if settings.environment != "development":
        typer.echo("refused: 'db init' is for development; use 'haidr-tix db upgrade'", err=True)
        raise typer.Exit(1)
    engine = engine_from_settings(settings)
    try:
        create_all(engine)
    finally:
        engine.dispose()
    typer.echo(f"tables created in {settings.resolved_database_url.split('@')[-1]}")


# ------------------------------------------------------------------- audit
@audit_app.command("verify")
def audit_verify() -> None:
    """Recompute the audit hash chain; exit 1 if it was tampered with."""
    with _read_session(_settings()) as s:
        ok, bad, n = audit_mod.verify_chain(s)
    if ok:
        typer.echo(f"audit chain OK ({n} entries)")
        return
    typer.echo(f"AUDIT CHAIN BROKEN at entry {bad} (checked {n})", err=True)
    raise typer.Exit(1)


@audit_app.command("tail")
def audit_tail(n: int = typer.Option(20, "-n", min=1, max=1000), as_json: bool = JsonOpt) -> None:
    """Most recent audit entries."""
    from sqlalchemy import select

    with _read_session(_settings()) as s:
        rows = [
            {
                "id": e.id,
                "at": e.at,
                "actor": e.actor,
                "action": e.action,
                "entity": f"{e.entity_type}:{e.entity_id}",
                "details": e.details,
            }
            for e in s.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(n)).scalars()
        ]
    if as_json:
        _echo_json(rows)
    else:
        _table(list(reversed(rows)), ["id", "at", "actor", "action", "entity"])


def register(app: typer.Typer) -> None:
    """Attach this module's commands to the root app."""
    app.add_typer(review_app, name="review")
    app.add_typer(reconcile_app, name="reconcile")
    app.add_typer(conflicts_app, name="conflicts")
    app.add_typer(db_app, name="db")
    app.add_typer(audit_app, name="audit")
    app.command("revoke")(revoke)
    app.command("expire")(expire)
    app.command("rescore")(rescore)

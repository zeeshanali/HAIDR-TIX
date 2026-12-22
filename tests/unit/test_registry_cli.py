"""Registry CLI: migrations, the analyst workflow, audit verification and the lock."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import update
from typer.testing import CliRunner

from haidr_tix.cli.main import app
from haidr_tix.cli.registry_cmds import EXIT_LOCK_HELD
from haidr_tix.config.settings import Settings, get_settings
from haidr_tix.registry.facade import Registry
from haidr_tix.registry.lock import writer_lock
from haidr_tix.registry.models import AuditLog
from haidr_tix.registry.service import RegistryService
from tests.unit.registry_helpers import assertion, make_policy, make_source

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
runner = CliRunner()


@pytest.fixture
def cli_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Settings]:
    monkeypatch.setenv("HAIDR_TIX_DATA_DIR", str(tmp_path / "var"))
    monkeypatch.setenv("HAIDR_TIX_TEST_MODE_ALLOW_RESERVED", "true")
    monkeypatch.setenv("HAIDR_TIX_LOG_JSON", "false")
    monkeypatch.setenv("HAIDR_TIX_SOURCES_FILE", str(FIXTURES / "sources.test.yaml"))
    get_settings.cache_clear()
    yield get_settings()
    get_settings.cache_clear()


def _run(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, list(args))
    return result.exit_code, result.output


def _migrated_with_data(settings: Settings) -> str:
    code, out = _run("db", "upgrade")
    assert code == 0, out
    src = make_source("src-a")
    with Registry(settings, policy=make_policy(), sources={"src-a": src}, actor="test-suite") as reg:
        reg.ingest_assertions(
            [assertion("src-a", "1", "203.0.113.50"), assertion("src-a", "2", "203.0.113.51")],
            source_id="src-a",
        )
        return reg.query_indicators(limit=1)[0].indicator_id


def test_db_upgrade_and_current(cli_settings: Settings) -> None:
    code, out = _run("db", "current")
    assert code == 0 and "not initialised" in out
    code, out = _run("db", "upgrade")
    assert code == 0 and "upgraded to head" in out
    code, out = _run("db", "current")
    assert code == 0 and out.strip() == "0001"
    code, out = _run("db", "upgrade")  # idempotent
    assert code == 0


def test_db_init_is_development_only(cli_settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    code, out = _run("db", "init")
    assert code == 0 and "tables created" in out
    monkeypatch.setenv("HAIDR_TIX_ENVIRONMENT", "staging")
    get_settings.cache_clear()
    code, out = _run("db", "init")
    assert code == 1 and "refused" in out


def test_review_workflow(cli_settings: Settings) -> None:
    ind_id = _migrated_with_data(cli_settings)
    code, out = _run("review", "list")
    assert code == 0 and "203.0.113.50" in out and "203.0.113.51" in out
    code, out = _run("review", "list", "--json")
    assert code == 0 and len(json.loads(out)) == 2
    code, out = _run(
        "review",
        "approve",
        ind_id,
        "--analyst",
        "test-analyst",
        "--reason",
        "confirmed",
        "--review-due",
        "2027-03-01",
    )
    assert code == 0 and "approval=approved" in out
    code, out = _run("review", "show", ind_id)
    detail = json.loads(out)
    assert code == 0 and detail["approval_status"] == "approved" and detail["value"].startswith("203.0.113.")
    code, out = _run("review", "false-positive", ind_id, "--analyst", "test-analyst", "--reason", "shared")
    assert code == 0 and "approval=false_positive" in out
    code, out = _run("review", "reset", ind_id, "--analyst", "test-analyst", "--reason", "re-open")
    assert code == 0 and "approval=pending" in out
    code, out = _run("review", "reject", ind_id, "--analyst", "test-analyst", "--reason", "no")
    assert code == 0 and "approval=rejected" in out
    code, out = _run("revoke", ind_id, "--analyst", "test-analyst", "--reason", "sinkholed")
    assert code == 0 and "revoked" in out
    code, out = _run("audit", "verify")
    assert code == 0 and "audit chain OK" in out
    code, out = _run("audit", "tail", "-n", "3", "--json")
    assert code == 0 and len(json.loads(out)) == 3


def test_errors_exit_non_zero(cli_settings: Settings) -> None:
    _migrated_with_data(cli_settings)
    assert _run("review", "show", "missing")[0] == 1
    assert _run("review", "approve", "missing", "--analyst", "test-analyst", "--reason", "x")[0] == 1
    assert _run("review", "approve", "missing", "--analyst", "test-analyst", "--reason", " ")[0] == 1
    assert _run("review", "approve", "x", "--analyst", "a", "--reason", "r", "--review-due", "soon")[0] == 2
    assert (
        _run("review", "object", "tool--x", "--decision", "maybe", "--analyst", "a", "--reason", "r")[0] == 1
    )
    assert (
        _run("reconcile", "resolve", "missing", "--action", "drop", "--analyst", "a", "--reason", "r")[0] == 1
    )
    assert _run("conflicts", "resolve", "missing", "--analyst", "a", "--resolution", "r")[0] == 1


def test_maintenance_commands(cli_settings: Settings) -> None:
    _migrated_with_data(cli_settings)
    code, out = _run("expire")
    assert code == 0 and "expired 0" in out
    code, out = _run("rescore")
    assert code == 0 and "rescored" in out
    for args in (("reconcile", "list"), ("conflicts", "list"), ("conflicts", "list", "--json")):
        code, out = _run(*args)
        assert code == 0, out


def test_lock_held_exits_75(cli_settings: Settings) -> None:
    ind_id = _migrated_with_data(cli_settings)
    with (
        Registry(cli_settings, policy=make_policy(), sources={}) as reg,
        writer_lock(reg.engine, cli_settings.lock_file),
    ):
        code, out = _run("review", "approve", ind_id, "--analyst", "test-analyst", "--reason", "ok")
        assert code == EXIT_LOCK_HELD == 75 and "skipped" in out
        assert _run("db", "upgrade")[0] == EXIT_LOCK_HELD


def test_tampered_audit_chain_is_detected(cli_settings: Settings) -> None:
    _migrated_with_data(cli_settings)
    with Registry(cli_settings, policy=make_policy(), sources={}) as reg:
        first = reg.session.query(AuditLog).order_by(AuditLog.id).first()
        assert first is not None
        reg.session.execute(update(AuditLog).where(AuditLog.id == first.id).values(actor="someone-else"))
    code, out = _run("audit", "verify")
    assert code == 1 and "AUDIT CHAIN BROKEN" in out


def test_help_lists_registry_commands(cli_settings: Settings) -> None:
    code, out = _run("--help")
    assert code == 0
    for name in ("review", "reconcile", "conflicts", "db", "audit", "revoke", "expire", "rescore"):
        assert name in out
    assert _run("review", "--help")[0] == 0


def test_expire_after_validity(cli_settings: Settings) -> None:
    _migrated_with_data(cli_settings)
    with Registry(cli_settings, policy=make_policy(), sources={}, lock_writes=False) as reg:
        later = RegistryService(
            reg.session, reg.policy, actor="scheduler", now=reg.service.now + timedelta(days=3650)
        )
        assert later.expire() == 2
    code, out = _run("review", "list", "--json")
    assert code == 0 and {r["status"] for r in json.loads(out)} == {"expired"}

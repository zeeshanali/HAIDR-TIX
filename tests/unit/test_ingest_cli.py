"""CLI: source list/show/check/validate, ingest, status, scheduler (synthetic sources only)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from haidr_tix.cli.main import app
from haidr_tix.config.settings import get_settings

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliRunner:
    monkeypatch.setenv("HAIDR_TIX_DATA_DIR", str(tmp_path / "var"))
    monkeypatch.setenv("HAIDR_TIX_SOURCES_FILE", str(FIXTURES / "sources.test.yaml"))
    monkeypatch.setenv("HAIDR_TIX_TEST_MODE_ALLOW_RESERVED", "true")
    monkeypatch.setenv("HAIDR_TIX_LOG_JSON", "false")
    get_settings.cache_clear()
    yield CliRunner()
    get_settings.cache_clear()


def test_source_list_and_json(runner: CliRunner) -> None:
    out = runner.invoke(app, ["source", "list"])
    assert out.exit_code == 0 and "fixture-source" in out.stdout and "license_reviewed" in out.stdout
    data = json.loads(runner.invoke(app, ["source", "list", "--json"]).stdout)
    assert {r["id"] for r in data} == {"fixture-source", "fixture-csv", "fixture-ecs", "fixture-disabled"}
    enabled = json.loads(runner.invoke(app, ["source", "list", "--enabled", "--json"]).stdout)
    assert "fixture-disabled" not in {r["id"] for r in enabled}


def test_source_show(runner: CliRunner) -> None:
    out = runner.invoke(app, ["source", "show", "fixture-source", "--json"])
    assert out.exit_code == 0
    data = json.loads(out.stdout)
    assert data["definition"]["scope"] == "private:fixtures" and data["state"] is None
    text = runner.invoke(app, ["source", "show", "fixture-source"])
    assert "reliability" in text.stdout and "last_success_at" in text.stdout
    missing = runner.invoke(app, ["source", "show", "nope"])
    assert missing.exit_code == 1


def test_source_check(runner: CliRunner) -> None:
    out = runner.invoke(app, ["source", "check", "--json"])
    assert out.exit_code == 0, out.stdout
    assert all(h["ok"] for h in json.loads(out.stdout))
    one = runner.invoke(app, ["source", "check", "--id", "fixture-disabled"])
    assert one.exit_code == 0


def test_source_validate(runner: CliRunner, tmp_path: Path) -> None:
    ok = runner.invoke(app, ["source", "validate"])
    assert ok.exit_code == 0 and "4 source(s)" in ok.stdout
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nsources:\n  - id: X\n    name: x\n")
    out = runner.invoke(app, ["source", "validate", "--file", str(bad)])
    assert out.exit_code == 2


def test_repository_sources_file_is_valid(runner: CliRunner) -> None:
    out = runner.invoke(app, ["source", "validate", "--file", str(REPO_ROOT / "config" / "sources.yaml")])
    assert out.exit_code == 0, out.output


def test_ingest_requires_exactly_one_selector(runner: CliRunner) -> None:
    assert runner.invoke(app, ["ingest"]).exit_code == 2
    assert runner.invoke(app, ["ingest", "--all", "--source", "fixture-csv"]).exit_code == 2


def test_ingest_dry_run_then_real_then_status(runner: CliRunner, tmp_path: Path) -> None:
    dry = runner.invoke(app, ["ingest", "--source", "fixture-source", "--dry-run", "--json"])
    assert dry.exit_code == 0, dry.output
    payload = json.loads(dry.stdout)
    assert payload["dry_run"] and payload["results"][0]["assertions"] == 13
    assert not (tmp_path / "var" / "haidr_tix.db").exists()

    real = runner.invoke(app, ["ingest", "--all"])
    assert real.exit_code == 0, real.output
    assert "fixture-source" in real.stdout and "success" in real.stdout

    status = runner.invoke(app, ["status", "--json"])
    assert status.exit_code == 0
    data = json.loads(status.stdout)
    by_id = {s["id"]: s for s in data["sources"]}
    assert by_id["fixture-source"]["last_success_at"] is not None
    assert by_id["fixture-disabled"]["last_success_at"] is None


def test_ingest_unknown_source_is_a_config_error(runner: CliRunner) -> None:
    out = runner.invoke(app, ["ingest", "--source", "nope", "--dry-run"])
    assert out.exit_code == 2


def test_status_before_any_run(runner: CliRunner) -> None:
    out = runner.invoke(app, ["status"])
    assert out.exit_code == 0 and "fixture-source" in out.stdout


def test_scheduler_commands(runner: CliRunner) -> None:
    listing = json.loads(runner.invoke(app, ["scheduler", "list", "--json"]).stdout)
    assert {j["job"] for j in listing} == {
        "indicators",
        "rules",
        "publish",
        "expire",
        "rescore",
        "audit-verify",
        "health",
    }
    once = runner.invoke(app, ["scheduler", "run-once", "--job", "expire", "--json"])
    assert once.exit_code == 0, once.output
    assert json.loads(once.stdout)["status"] == "success"
    assert runner.invoke(app, ["scheduler", "run-once", "--job", "nope"]).exit_code == 2
    status = json.loads(runner.invoke(app, ["status", "--json"]).stdout)
    assert any(j["job"] == "expire" and j["status"] == "success" for j in status["jobs"])

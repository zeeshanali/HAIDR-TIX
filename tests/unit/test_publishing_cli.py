from __future__ import annotations

import json
import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.testing import CliRunner

from haidr_tix.domain import ObservableType
from tests.unit.publishing_helpers import make_record
from tests.unit.taxii_fakes import FakeTaxiiServer

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _app() -> typer.Typer:
    from haidr_tix.cli.main import app

    return app


def _clear_settings_cache() -> None:
    from haidr_tix.config import settings as settings_mod

    if hasattr(settings_mod.get_settings, "cache_clear"):
        settings_mod.get_settings.cache_clear()


@pytest.fixture
def cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    from haidr_tix.config.settings import get_settings
    from haidr_tix.governance import eligibility
    from haidr_tix.registry.db import create_all, engine_from_settings

    data = tmp_path / "var"
    monkeypatch.setenv("HAIDR_TIX_DATA_DIR", str(data))
    monkeypatch.setenv("HAIDR_TIX_SOURCES_FILE", str(FIXTURES / "sources.test.yaml"))
    monkeypatch.setenv("HAIDR_TIX_TEST_MODE_ALLOW_RESERVED", "true")
    monkeypatch.setenv("HAIDR_TIX_LOG_JSON", "false")
    _clear_settings_cache()
    settings = get_settings()
    settings.ensure_dirs()
    engine = engine_from_settings(settings)
    create_all(engine)
    engine.dispose()

    def records(session: Any, definition: Any, **kw: Any) -> list[Any]:
        if definition.name == "staging":
            return [make_record(ObservableType.DOMAIN, "staging.example.com", scope=definition.scope)]
        if definition.visibility != "public":
            return []
        return [make_record(), make_record(ObservableType.URL, "https://c2.example.net/gate.php")]

    monkeypatch.setattr(eligibility, "select_export_records", records)
    monkeypatch.setattr(eligibility, "select_stix_objects", lambda s, d, **kw: [])
    yield data
    _clear_settings_cache()


def _invoke(*args: str, input: str | None = None) -> Any:
    return CliRunner().invoke(_app(), list(args), input=input)


def test_commands_are_registered() -> None:
    out = _invoke("--help").output
    for name in ("validate", "export", "publish", "keys", "verify-release"):
        assert name in out


def test_keys_generate_and_show(cli_env: Path) -> None:
    res = _invoke("keys", "generate")
    assert res.exit_code == 0, res.output
    priv = cli_env / "keys" / "release-signing.ed25519.pem"
    assert stat.S_IMODE(priv.stat().st_mode) == 0o600
    assert "PRIVATE KEY" not in res.output
    assert _invoke("keys", "generate").exit_code == 2
    show = _invoke("keys", "show")
    assert show.exit_code == 0 and show.output.startswith("ed25519:") and "PUBLIC KEY" in show.output


def test_export_and_verify_release(cli_env: Path) -> None:
    assert _invoke("keys", "generate").exit_code == 0
    res = _invoke("export", "--collection", "haidr-agentic-indicators", "--json")
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    assert payload["signed"] and payload["collections"]["haidr-agentic-indicators"]["indicators"] == 2
    release = Path(payload["path"])
    pub = cli_env / "keys" / "release-signing.ed25519.pub.pem"

    ok = _invoke("verify-release", str(release), "--public-key", str(pub), "--require-signature")
    assert ok.exit_code == 0 and ok.output.startswith("OK") and payload["key_id"] in ok.output

    target = release / "stix" / "haidr-agentic-indicators.json"
    os.chmod(target, 0o644)
    target.write_text(target.read_text().replace("203.0.113.7", "203.0.113.8"))
    bad = _invoke("verify-release", str(release), "--public-key", str(pub))
    assert bad.exit_code == 1 and "checksum mismatch" in bad.output


def test_export_usage_errors(cli_env: Path) -> None:
    assert _invoke("export").exit_code == 2
    assert _invoke("export", "--collection", "haidr-agentic-indicators", "--format", "xml").exit_code == 2
    assert _invoke("export", "--collection", "nope", "--no-sign").exit_code == 1
    unsigned = _invoke("export", "--all", "--no-sign", "--format", "stix")
    assert unsigned.exit_code == 0, unsigned.output
    assert "UNSIGNED" in unsigned.output


def test_export_unsigned_refused_in_production(cli_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HAIDR_TIX_ENVIRONMENT", "production")
    monkeypatch.setenv("HAIDR_TIX_TEST_MODE_ALLOW_RESERVED", "false")
    _clear_settings_cache()
    assert _invoke("export", "--all", "--no-sign").exit_code == 2
    missing_key = _invoke("export", "--all")
    assert missing_key.exit_code == 2 and "signing key" in missing_key.output


def test_validate_bundle_and_collection(cli_env: Path, tmp_path: Path) -> None:
    from haidr_tix.publishing.serialization import pretty_dumps
    from haidr_tix.publishing.stix import build_bundle

    bundle = build_bundle([make_record()], collection="haidr-agentic-indicators")
    path = tmp_path / "bundle.json"
    path.write_bytes(pretty_dumps(bundle))
    res = _invoke("validate", "--bundle", str(path), "--public", "--strict")
    assert res.exit_code == 0 and res.output.startswith("valid"), res.output

    for obj in bundle["objects"]:
        if obj["type"] == "indicator":
            obj["pattern"] = "[broken"
    path.write_bytes(pretty_dumps(bundle))
    assert _invoke("validate", "--bundle", str(path)).exit_code == 1
    path.write_text("{not json")
    assert _invoke("validate", "--bundle", str(path)).exit_code == 1
    assert _invoke("validate").exit_code == 2
    assert _invoke("validate", "--bundle", str(path), "--collection", "staging").exit_code == 2

    col = _invoke("validate", "--collection", "haidr-agentic-indicators", "--json")
    assert col.exit_code == 0, col.output
    assert json.loads(col.output)["counts"]["indicator"] == 2
    assert _invoke("validate", "--collection", "nope").exit_code == 1


def test_publish_dry_run_and_configuration_errors(cli_env: Path) -> None:
    dry = _invoke("publish", "--collection", "staging", "--dry-run", "--json")
    assert dry.exit_code == 0, dry.output
    assert json.loads(dry.output)["outcome"] == "dry_run"
    assert _invoke("publish", "--collection", "staging").exit_code == 2  # no TAXII URL configured
    assert _invoke("publish", "--collection", "nope", "--dry-run").exit_code == 2
    assert _invoke("publish").exit_code == 2


def test_publish_and_reconcile_against_fake_server(cli_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from haidr_tix.taxii import transport as transport_mod

    server = FakeTaxiiServer()  # https://taxii.example.com -> non-local, asks for confirmation
    monkeypatch.setattr(transport_mod, "transport_from_settings", lambda settings, **kw: server)

    refused = _invoke("publish", "--collection", "staging", input="n\n")
    assert refused.exit_code == 1 and server.calls == []

    res = _invoke("publish", "--collection", "staging", "--yes", "--json")
    assert res.exit_code == 0, res.output
    out = json.loads(res.output)
    assert out["outcome"] == "success" and out["published"] == 4  # identity, extension, marking, indicator

    rec = _invoke("publish", "reconcile", "--collection", "staging")
    assert rec.exit_code == 0, rec.output
    assert "noop" in rec.output and "superseded" in rec.output

    server.fail_add_on = {server._adds + 1}
    monkeypatch.setattr(
        "haidr_tix.governance.eligibility.select_export_records",
        lambda s, d, **kw: [make_record(ObservableType.DOMAIN, "other.example.com", scope=d.scope)],
    )
    partial = _invoke("publish", "--collection", "staging", "--yes")
    assert partial.exit_code == 1 and "failed" in partial.output

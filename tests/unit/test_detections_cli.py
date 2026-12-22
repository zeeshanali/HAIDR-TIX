"""`haidr-tix detections ...` and `haidr-tix rules ...` through the Typer CLI (no network)."""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from haidr_tix.cli import detections_cmds
from haidr_tix.cli.main import app
from haidr_tix.config.settings import Settings, get_settings
from haidr_tix.registry.db import create_all, engine_from_settings

from .test_detections_update import UPSTREAMS, FakeFetcher, release_assets

REPO = Path(__file__).resolve().parents[2]
DETECTIONS = REPO / "detections"
FIX = Path(__file__).resolve().parents[1] / "fixtures" / "detections"
runner = CliRunner()


@pytest.fixture
def cli_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Settings]:
    monkeypatch.setenv("HAIDR_TIX_DATA_DIR", str(tmp_path / "var"))
    monkeypatch.setenv("HAIDR_TIX_LOG_JSON", "false")
    get_settings.cache_clear()
    yield get_settings()
    get_settings.cache_clear()


def invoke(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, list(args))
    return result.exit_code, result.output


def test_list_validate_and_build_check() -> None:
    code, out = invoke("detections", "list", "--root", str(DETECTIONS))
    assert code == 0 and "39 rule(s)" in out and "HAIDR-SEN-0013" in out
    code, out = invoke("detections", "list", "--root", str(DETECTIONS), "--platform", "wazuh", "--json")
    assert code == 0 and len(json.loads(out)) == 3
    code, out = invoke("detections", "validate", "--root", str(DETECTIONS), "--strict")
    assert code == 0 and "0 error(s), 0 warning(s)" in out
    code, out = invoke(
        "detections", "build", "--root", str(DETECTIONS), "--platform", "sentinel",
        "--out", str(REPO / "deployments" / "azure" / "sentinel-content"), "--check",
    )  # fmt: skip
    assert code == 0, out


def test_build_writes_prunes_and_detects_drift(tmp_path: Path) -> None:
    out_dir = tmp_path / "content"
    (out_dir / "AnalyticsRules").mkdir(parents=True)
    (out_dir / "AnalyticsRules" / "OLD.json").write_text("{}")
    code, out = invoke("detections", "build", "--root", str(DETECTIONS), "--out", str(out_dir))
    assert code == 0 and "wrote 13" in out and "removed 1 stale" in out
    target = out_dir / "AnalyticsRules" / "HAIDR-SEN-0001.json"
    target.write_text(target.read_text().replace('"enabled": false', '"enabled": true'))
    code, out = invoke("detections", "build", "--root", str(DETECTIONS), "--out", str(out_dir), "--check")
    assert code == 1 and "outdated" in out
    code, _ = invoke(
        "detections", "build", "--root", str(DETECTIONS), "--out", str(out_dir), "--platform", "splunk"
    )
    assert code == 2


def test_validate_fails_on_broken_tree(tmp_path: Path) -> None:
    shutil.copytree(DETECTIONS / "suricata", tmp_path / "suricata")
    rules = tmp_path / "suricata" / "haidr-local.rules"
    rules.write_text(rules.read_text().replace("alert dns", "drop dns", 1))
    code, out = invoke("detections", "validate", "--root", str(tmp_path))
    assert code == 1 and "suricata-enforcement" in out
    code, _ = invoke("detections", "validate", "--root", str(tmp_path / "missing"))
    assert code == 2


def test_catalog_file_and_db_sync(cli_settings: Settings, tmp_path: Path) -> None:
    out = tmp_path / "catalog.json"
    code, text = invoke("detections", "catalog", "--root", str(DETECTIONS), "--out", str(out))
    assert code == 0 and len(json.loads(out.read_text())["rules"]) == 39
    cli_settings.ensure_dirs()
    engine = engine_from_settings(cli_settings)
    create_all(engine)
    engine.dispose()
    code, text = invoke("detections", "catalog", "--root", str(DETECTIONS), "--sync-db")
    assert code == 0 and "39 created, 0 updated" in text
    code, text = invoke("detections", "catalog", "--root", str(DETECTIONS), "--sync-db")
    assert code == 0 and "0 created, 0 updated" in text


def test_sentinel_connector_command(cli_settings: Settings) -> None:
    code, out = invoke(
        "detections", "sentinel-connector", "--server-url", "https://taxii.example.org", "--json"
    )
    assert code == 0
    values = json.loads(out)
    assert values["collection_id"] == "a9d91bfb-d0fa-5a50-af05-709e2a4fcef3"
    assert values["api_root_url"].endswith("/taxii2/b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b/")
    code, out = invoke("detections", "sentinel-connector", "--server-url", "http://insecure.example.org")
    assert code == 2


def test_sentinel_upload_builds_package_and_never_sends(cli_settings: Settings, tmp_path: Path) -> None:
    out = tmp_path / "upload"
    code, text = invoke(
        "detections", "sentinel-upload", "--bundle", str(FIX / "stix_bundle.json"), "--out", str(out)
    )
    assert code == 0 and (out / "payload-0001.json").exists() and (out / "SHA256SUMS").exists()
    cfg = tmp_path / "upload.yaml"
    cfg.write_text("enabled: true\nworkspace_id: 00000000-0000-4000-8000-0000000000aa\n")
    code, text = invoke(
        "detections", "sentinel-upload", "--bundle", str(FIX / "stix_bundle.json"), "--out", str(out),
        "--config", str(cfg), "--send", "--approve",
    )  # fmt: skip
    assert code == 1 and "not sent" in text and "no transport" in text
    code, text = invoke(
        "detections",
        "sentinel-upload",
        "--bundle",
        str(FIX / "stix_bundle.json"),
        "--out",
        str(out),
        "--send",
    )
    assert code == 1 and "disabled" in text


@pytest.fixture
def fake_fetcher(monkeypatch: pytest.MonkeyPatch) -> FakeFetcher:
    fetcher = FakeFetcher("v1.0.0", release_assets())
    monkeypatch.setattr(detections_cmds, "_fetcher", lambda: fetcher)
    return fetcher


def test_rules_check_update_report(cli_settings: Settings, fake_fetcher: FakeFetcher) -> None:
    common = ["--upstreams", str(UPSTREAMS), "--upstream", "example-unreviewed"]
    code, out = invoke("rules", "report", *common)
    assert code == 1 and "no report yet" in out
    code, out = invoke("rules", "check", *common)
    assert code == 10 and "update available" in out
    code, out = invoke("rules", "update", *common)
    assert code == 0 and "[reference-only]" in out and "5 added" in out and "1 failing validation" in out
    assert "agentic-attack-detections-waf.zip" not in fake_fetcher.downloads
    code, out = invoke("rules", "check", *common)
    assert code == 0 and "up to date" in out
    code, out = invoke("rules", "update", *common)
    assert code == 0 and "no new release" in out
    code, out = invoke("rules", "report", *common)
    assert code == 0 and "# Rules update: example-unreviewed v1.0.0" in out
    code, out = invoke("rules", "promote", *common, "--tag", "v1.0.0", "--actor", "analyst")
    assert code == 1 and "reference-only" in out


def test_rules_update_refusals(cli_settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    tampered = FakeFetcher("v1.0.0", release_assets(), tamper={"agentic-attack-detections.rules": b"x"})
    monkeypatch.setattr(detections_cmds, "_fetcher", lambda: tampered)
    common = ["--upstreams", str(UPSTREAMS), "--upstream", "example-unreviewed"]
    code, out = invoke("rules", "update", *common)
    assert code == 1 and "checksum mismatch" in out
    code, out = invoke("rules", "update", *common, "--create-pr")
    assert code == 2 and "--create-branch" in out
    code, out = invoke("rules", "check", "--upstreams", str(UPSTREAMS), "--upstream", "unknown")
    assert code == 2


def test_rules_promote_copy_mode(cli_settings: Settings, fake_fetcher: FakeFetcher, tmp_path: Path) -> None:
    common = ["--upstreams", str(UPSTREAMS), "--upstream", "example-reviewed"]
    code, out = invoke("rules", "update", *common)
    assert code == 0 and "[copy]" in out
    root = tmp_path / "detections"
    root.mkdir()
    code, out = invoke(
        "rules", "promote", *common, "--tag", "v1.0.0", "--actor", "analyst", "--root", str(root)
    )
    assert code == 0 and "promoted 4 rule(s)" in out
    code, out = invoke("detections", "validate", "--root", str(root))
    assert code == 0 and "4 rule(s), 0 error(s)" in out


def test_commands_are_registered() -> None:
    code, out = invoke("--help")
    assert code == 0 and "detections" in out and "rules" in out

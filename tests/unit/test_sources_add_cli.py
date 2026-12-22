"""``haidr-tix source add | remove`` and the origin column of ``source list``."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from haidr_tix.cli.main import app
from haidr_tix.config.settings import get_settings
from haidr_tix.sources.models import SourceDefinition

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
STIX_FIXTURE = FIXTURES / "stix" / "agentic-attack-detections-synthetic.json"
SECRET = "ghp_" + "Q" * 36  # looks like a token; must never be written or echoed


@pytest.fixture
def config_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = tmp_path / "config"
    cfg.mkdir()
    main = {
        "version": 1,
        "sources": [
            {
                "id": "core-feed",
                "name": "Core feed",
                "owner": "test",
                "adapter": "stix_bundle",
                "enabled": False,
                "url": "https://core.example.com/bundle.json",
                "allowed_hosts": ["core.example.com"],
                "format": "stix2.1-bundle",
            }
        ],
    }
    (cfg / "sources.yaml").write_text(yaml.safe_dump(main, sort_keys=False))
    monkeypatch.setenv("HAIDR_TIX_DATA_DIR", str(tmp_path / "var"))
    monkeypatch.setenv("HAIDR_TIX_SOURCES_FILE", str(cfg / "sources.yaml"))
    monkeypatch.setenv("HAIDR_TIX_TEST_MODE_ALLOW_RESERVED", "true")
    monkeypatch.setenv("HAIDR_TIX_LOG_JSON", "false")
    get_settings.cache_clear()
    yield cfg
    get_settings.cache_clear()


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


def _add(runner: CliRunner, *args: str) -> object:
    return runner.invoke(app, ["source", "add", *args])


def _dropins(cfg: Path) -> list[str]:
    d = cfg / "sources.d"
    return sorted(p.name for p in d.iterdir()) if d.exists() else []


def test_add_stix_bundle_writes_valid_dropin_and_list_shows_origin(
    runner: CliRunner, config_dir: Path
) -> None:
    out = _add(
        runner,
        "--id", "partner-feed",
        "--adapter", "stix_bundle",
        "--url", "https://feeds.example.com/agentic/bundle.json",
        "--license-spdx", "CC0-1.0",
        "--redistribution", "allowed",
        "--license-reviewed-by", "SOC team",
        "--reliability", "b",
        "--framework", "artex",
    )  # fmt: skip
    assert out.exit_code == 0, out.output
    assert "next steps" in out.stdout and "source check --id partner-feed" in out.stdout

    path = config_dir / "sources.d" / "partner-feed.yaml"
    text = path.read_text()
    assert text.startswith("# HAIDR-TIX source definition") and "Never put secrets" in text
    assert stat.S_IMODE(path.stat().st_mode) == 0o644
    src = SourceDefinition.model_validate(yaml.safe_load(text))
    assert src.enabled is False and src.reliability == "B" and src.frameworks == ["artex"]
    assert src.allowed_hosts == ["feeds.example.com"] and src.format == "stix2.1-bundle"
    assert src.license.reviewed and src.license.reviewed_by == "SOC team"
    assert src.license.reviewed_at == datetime.now(UTC).date()

    rows = {r["id"]: r for r in json.loads(runner.invoke(app, ["source", "list", "--json"]).stdout)}
    assert rows["partner-feed"]["origin"].endswith("sources.d/partner-feed.yaml")
    assert rows["core-feed"]["origin"].endswith("config/sources.yaml")
    table = runner.invoke(app, ["source", "list"]).stdout
    assert "origin" in table and "partner-feed.yaml" in table
    validate = runner.invoke(app, ["source", "validate"])
    assert validate.exit_code == 0 and "drop-in files:" in validate.stdout


def test_add_taxii_feed_with_auth_env_name(runner: CliRunner, config_dir: Path) -> None:
    out = _add(
        runner,
        "--id", "isac-taxii",
        "--adapter", "taxii21",
        "--url", "https://taxii.example.org/api1/collections/indicators/",
        "--auth-env", "ISAC_TAXII_TOKEN",
        "--taxii-per-request", "200",
        "--enabled",
    )  # fmt: skip
    assert out.exit_code == 0, out.output
    doc = yaml.safe_load((config_dir / "sources.d" / "isac-taxii.yaml").read_text())
    assert doc["auth"] == {"type": "bearer", "token_env": "ISAC_TAXII_TOKEN"}
    assert doc["format"] == "taxii2.1-envelope" and doc["enabled"] is True
    assert doc["options"] == {"per_request": 200}
    assert "--include-disabled" not in out.stdout


def test_add_basic_and_header_auth(runner: CliRunner, config_dir: Path) -> None:
    basic = _add(
        runner, "--id", "basic-feed", "--adapter", "csv_feed", "--url", "https://csv.example.com/iocs.csv",
        "--auth-username-env", "CSV_USER", "--auth-password-env", "CSV_PASS",
    )  # fmt: skip
    assert basic.exit_code == 0, basic.output
    doc = yaml.safe_load((config_dir / "sources.d" / "basic-feed.yaml").read_text())
    assert doc["auth"] == {"type": "basic", "username_env": "CSV_USER", "password_env": "CSV_PASS"}
    assert doc["format"] == "csv"

    header = _add(
        runner, "--id", "header-feed", "--adapter", "https_feed", "--url", "https://api.example.com/v1/iocs",
        "--auth-env", "VENDOR_KEY", "--auth-header", "X-Api-Key",
    )  # fmt: skip
    assert header.exit_code == 0, header.output
    doc = yaml.safe_load((config_dir / "sources.d" / "header-feed.yaml").read_text())
    assert doc["auth"] == {"type": "header", "token_env": "VENDOR_KEY", "header_name": "X-Api-Key"}

    missing = _add(runner, "--id", "half-basic", "--adapter", "csv_feed", "--url",
                   "https://csv.example.com/x.csv", "--auth-type", "basic")  # fmt: skip
    assert missing.exit_code == 2 and not (config_dir / "sources.d" / "half-basic.yaml").exists()


@pytest.mark.parametrize("flag", ["--auth-env", "--auth-username-env", "--auth-password-env"])
def test_secret_values_are_refused_and_never_echoed(runner: CliRunner, config_dir: Path, flag: str) -> None:
    args = [
        "--id",
        "leaky",
        "--adapter",
        "stix_bundle",
        "--url",
        "https://x.example.com/b.json",
        flag,
        SECRET,
    ]
    out = _add(runner, *args)
    assert out.exit_code == 2
    assert "NAME of an environment variable" in out.output
    assert SECRET not in out.output
    assert _dropins(config_dir) == []


@pytest.mark.parametrize(
    "url",
    [
        "https://user:pa55@feeds.example.com/bundle.json",
        "https://feeds.example.com/bundle.json?api_key=abc123",
        "https://feeds.example.com/bundle.json?token=abc123",
        "http://feeds.example.com/bundle.json",
    ],
)
def test_unsafe_urls_are_refused(runner: CliRunner, config_dir: Path, url: str) -> None:
    out = _add(runner, "--id", "unsafe", "--adapter", "stix_bundle", "--url", url)
    assert out.exit_code == 2
    assert "abc123" not in out.output and "pa55" not in out.output
    assert _dropins(config_dir) == []


@pytest.mark.parametrize(
    "extra",
    [
        ["--reliability", "Z"],
        ["--scope", "Not A Scope"],
        ["--tlp", "purple"],
        ["--mode", "lead"],  # lead sources must be web_page or curated_file
        ["--default-confidence", "150"],
    ],
)
def test_invalid_definitions_are_never_written(runner: CliRunner, config_dir: Path, extra: list[str]) -> None:
    out = _add(runner, "--id", "invalid", "--adapter", "stix_bundle",
               "--url", "https://x.example.com/b.json", *extra)  # fmt: skip
    assert out.exit_code == 2, out.output
    assert _dropins(config_dir) == []


def test_bad_id_and_adapter_are_refused(runner: CliRunner, config_dir: Path) -> None:
    assert _add(runner, "--id", "Bad ID", "--adapter", "stix_bundle",
                "--url", "https://x.example.com/b.json").exit_code == 2  # fmt: skip
    assert (
        _add(runner, "--id", "ok-id", "--adapter", "ftp", "--url", "https://x.example.com/b").exit_code == 2
    )
    assert _add(runner, "--id", "no-url", "--adapter", "stix_bundle").exit_code == 2
    assert _dropins(config_dir) == []


def test_dry_run_prints_yaml_and_writes_nothing(runner: CliRunner, config_dir: Path) -> None:
    out = _add(runner, "--id", "preview", "--adapter", "stix_bundle",
               "--url", "https://x.example.com/b.json", "--dry-run")  # fmt: skip
    assert out.exit_code == 0, out.output
    assert "id: preview" in out.stdout and "dry run" in out.output
    SourceDefinition.model_validate(yaml.safe_load(out.stdout))
    assert _dropins(config_dir) == []


def test_force_is_needed_to_overwrite(runner: CliRunner, config_dir: Path) -> None:
    base = ["--id", "feed-x", "--adapter", "stix_bundle", "--url", "https://x.example.com/b.json"]
    assert _add(runner, *base).exit_code == 0
    again = _add(runner, *base, "--name", "Renamed")
    assert again.exit_code == 1 and "--force" in again.output
    forced = _add(runner, *base, "--name", "Renamed", "--force")
    assert forced.exit_code == 0, forced.output
    assert yaml.safe_load((config_dir / "sources.d" / "feed-x.yaml").read_text())["name"] == "Renamed"
    assert [n for n in _dropins(config_dir) if n.startswith(".")] == []  # no temp files left


def test_force_refuses_file_holding_other_sources(runner: CliRunner, config_dir: Path) -> None:
    d = config_dir / "sources.d"
    d.mkdir()
    shared = {"sources": [{"id": "multi", "name": "m", "owner": "o", "adapter": "curated_file",
                           "format": "curated-yaml", "enabled": False},
                          {"id": "other", "name": "o", "owner": "o", "adapter": "curated_file",
                           "format": "curated-yaml", "enabled": False}]}  # fmt: skip
    (d / "multi.yaml").write_text(yaml.safe_dump(shared))
    out = _add(runner, "--id", "multi", "--adapter", "curated_file", "--force")
    assert out.exit_code == 1 and "edit it by hand" in out.output


def test_id_already_in_main_file_is_refused(runner: CliRunner, config_dir: Path) -> None:
    out = _add(runner, "--id", "core-feed", "--adapter", "stix_bundle",
               "--url", "https://x.example.com/b.json", "--force")  # fmt: skip
    assert out.exit_code == 1 and "main sources file" in out.output
    assert _dropins(config_dir) == []


def test_github_release_defaults(runner: CliRunner, config_dir: Path) -> None:
    out = _add(
        runner, "--id", "gh-feed", "--adapter", "github_release", "--github-repo", "acme/intel",
        "--github-asset", "bundle.json", "--sha256sums-asset", "SHA256SUMS.txt", "--require-integrity",
        "--auth-env", "GITHUB_TOKEN",
    )  # fmt: skip
    assert out.exit_code == 0, out.output
    doc = yaml.safe_load((config_dir / "sources.d" / "gh-feed.yaml").read_text())
    assert doc["options"] == {"repo": "acme/intel", "assets": ["bundle.json"]}
    assert "api.github.com" in doc["allowed_hosts"] and doc["owner"] == "acme"
    assert doc["auth"] == {"type": "github_token", "token_env": "GITHUB_TOKEN"}
    assert doc["integrity"] == {"sha256sums_asset": "SHA256SUMS.txt", "require": True}
    assert _add(runner, "--id", "gh-norepo", "--adapter", "github_release").exit_code == 2


def test_generic_options(runner: CliRunner, config_dir: Path) -> None:
    out = _add(runner, "--id", "opts", "--adapter", "https_feed", "--url", "https://x.example.com/f.json",
               "--option", "max_error_ratio=0.2", "--option", "items_path=data.items")  # fmt: skip
    assert out.exit_code == 0, out.output
    doc = yaml.safe_load((config_dir / "sources.d" / "opts.yaml").read_text())
    assert doc["options"] == {"max_error_ratio": 0.2, "items_path": "data.items"}
    headers = _add(runner, "--id", "hdr", "--adapter", "https_feed", "--url", "https://x.example.com/f.json",
                   "--option", f"headers={{Authorization: {SECRET}}}")  # fmt: skip
    assert headers.exit_code == 2 and SECRET not in headers.output
    assert _add(runner, "--id", "badopt", "--adapter", "https_feed", "--url",
                "https://x.example.com/f", "--option", "NoEquals").exit_code == 2  # fmt: skip


def test_remove_dropin_only(runner: CliRunner, config_dir: Path) -> None:
    assert _add(runner, "--id", "temp-feed", "--adapter", "stix_bundle",
                "--url", "https://x.example.com/b.json").exit_code == 0  # fmt: skip
    gone = runner.invoke(app, ["source", "remove", "temp-feed", "--yes"])
    assert gone.exit_code == 0, gone.output
    assert not (config_dir / "sources.d" / "temp-feed.yaml").exists()

    core = runner.invoke(app, ["source", "remove", "core-feed", "--yes"])
    assert core.exit_code == 1 and "only drop-in sources" in core.output
    assert "core-feed" in (config_dir / "sources.yaml").read_text()
    assert runner.invoke(app, ["source", "remove", "unknown-feed", "--yes"]).exit_code == 1


def test_remove_asks_for_confirmation(runner: CliRunner, config_dir: Path) -> None:
    assert _add(runner, "--id", "keep-me", "--adapter", "stix_bundle",
                "--url", "https://x.example.com/b.json").exit_code == 0  # fmt: skip
    out = runner.invoke(app, ["source", "remove", "keep-me"], input="n\n")
    assert out.exit_code != 0 and (config_dir / "sources.d" / "keep-me.yaml").exists()


def test_added_local_feed_is_ingested_in_dry_run(runner: CliRunner, config_dir: Path) -> None:
    """End to end: a drop-in source is visible to the ingest pipeline."""
    added = _add(runner, "--id", "local-bundle", "--adapter", "local_fixture", "--format", "stix2.1-bundle",
                 "--option", f"path={STIX_FIXTURE}")  # fmt: skip
    assert added.exit_code == 0, added.output
    out = runner.invoke(
        app, ["ingest", "--source", "local-bundle", "--include-disabled", "--dry-run", "--json"]
    )
    assert out.exit_code == 0, out.output
    assert "local-bundle" in out.stdout

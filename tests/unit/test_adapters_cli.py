"""``haidr-tix adapters`` CLI (Typer CliRunner, files only)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from haidr_tix.cli.main import app
from tests.unit.adapters_factory import mixed_records

runner = CliRunner()


@pytest.fixture
def export_file(tmp_path: Path) -> Path:
    path = tmp_path / "export.json"
    path.write_text(json.dumps({"records": [r.model_dump(mode="json") for r in mixed_records()]}))
    return path


def test_list_json() -> None:
    result = runner.invoke(app, ["adapters", "list", "--json"])
    assert result.exit_code == 0, result.output
    names = {row["name"] for row in json.loads(result.output)}
    assert {"aws_waf", "cloud_armor", "azure_firewall", "azure_waf", "wazuh", "defender_xdr"} <= names


def test_build_writes_package(tmp_path: Path, export_file: Path) -> None:
    out = tmp_path / "pkg"
    result = runner.invoke(app, ["adapters", "build", "-p", "wazuh", "-i", str(export_file), "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert "Nothing has been applied." in result.output
    assert (out / "REVIEW.md").is_file() and (out / "SHA256SUMS").is_file()
    assert (out / "etc/rules/haidr_tix_rules.xml").is_file()


def test_build_with_config_section_and_current(tmp_path: Path, export_file: Path) -> None:
    cfg = tmp_path / "adapters.yaml"
    cfg.write_text("cloud-armor:\n  rule_priority: 2000\n  project: example-project\n")
    current = tmp_path / "current.json"
    current.write_text(json.dumps({"haidr-tix-ipv4": ["203.0.113.10/32", "203.0.113.22/32"]}))
    out = tmp_path / "pkg"
    result = runner.invoke(
        app,
        [
            "adapters",
            "build",
            "-p",
            "cloud-armor",
            "-i",
            str(export_file),
            "-o",
            str(out),
            "--config",
            str(cfg),
            "--current",
            str(current),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    summary = json.loads(result.output)
    assert summary["applied"] is False and summary["changes"]["expired_removals"] == 1
    preview = json.loads((out / "security-policy-rule.preview.json").read_text())
    assert preview["priority"] == 2000
    assert (out / "changeset.json").is_file() and (out / "rollback.json").is_file()


def test_diff_and_rollback_from_proposal(tmp_path: Path, export_file: Path) -> None:
    out = tmp_path / "pkg"
    assert (
        runner.invoke(
            app, ["adapters", "build", "-p", "suricata", "-i", str(export_file), "-o", str(out)]
        ).exit_code
        == 0
    )
    current = tmp_path / "current.json"
    current.write_text(json.dumps({"targets": {"haidr-tix-domains": ["old.example.com"]}}))
    proposal = out / "proposal.json"
    result = runner.invoke(
        app, ["adapters", "diff", "-p", "suricata", "--proposal", str(proposal), "--current", str(current)]
    )
    assert result.exit_code == 0, result.output
    assert "haidr-tix-domains: +1 -1" in result.output
    rb = tmp_path / "rb"
    result = runner.invoke(
        app,
        [
            "adapters",
            "rollback-plan",
            "-p",
            "suricata",
            "--proposal",
            str(proposal),
            "--current",
            str(current),
            "-o",
            str(rb),
        ],
    )
    assert result.exit_code == 0, result.output
    plan = json.loads((rb / "rollback.json").read_text())
    assert plan["inverse"]["targets"]["haidr-tix-domains"]["add"] == ["old.example.com"]


def test_diff_rejects_wrong_platform(tmp_path: Path, export_file: Path) -> None:
    out = tmp_path / "pkg"
    runner.invoke(app, ["adapters", "build", "-p", "generic", "-i", str(export_file), "-o", str(out)])
    result = runner.invoke(
        app,
        [
            "adapters",
            "diff",
            "-p",
            "splunk",
            "--proposal",
            str(out / "proposal.json"),
            "--current",
            str(out / "proposal.json"),
        ],
    )
    assert result.exit_code == 2


def test_usage_errors(tmp_path: Path, export_file: Path) -> None:
    base = ["adapters", "build", "-o", str(tmp_path / "x")]
    assert runner.invoke(app, [*base, "-p", "nope", "-i", str(export_file)]).exit_code == 2
    assert runner.invoke(app, [*base, "-p", "wazuh"]).exit_code == 2  # neither --input nor --collection
    bad_cfg = tmp_path / "bad.json"
    bad_cfg.write_text(json.dumps({"unknown_option": True}))
    result = runner.invoke(app, [*base, "-p", "wazuh", "-i", str(export_file), "--config", str(bad_cfg)])
    assert result.exit_code == 2
    not_json = tmp_path / "x.json"
    not_json.write_text("{")
    assert runner.invoke(app, [*base, "-p", "wazuh", "-i", str(not_json)]).exit_code == 2


def test_limit_exceeded_exit_code(tmp_path: Path, export_file: Path) -> None:
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({"tenant_budget": 1}))
    result = runner.invoke(
        app,
        [
            "adapters",
            "build",
            "-p",
            "defender-xdr",
            "-i",
            str(export_file),
            "-o",
            str(tmp_path / "d"),
            "--config",
            str(cfg),
        ],
    )
    assert result.exit_code == 1
    assert (tmp_path / "d" / "REVIEW.md").is_file()


def test_assess_azure_firewall(tmp_path: Path) -> None:
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"properties": {"sku": {"tier": "Standard"}, "threatIntelMode": "Off"}}))
    report = tmp_path / "report.md"
    result = runner.invoke(
        app, ["adapters", "assess", "azure-firewall", "--policy", str(policy), "-o", str(report)]
    )
    assert result.exit_code == 0, result.output
    assert "AZFW-TI-01" in result.output and "AZFW-TI-01" in report.read_text()
    result = runner.invoke(app, ["adapters", "assess", "azure-firewall", "--policy", str(policy), "--json"])
    assert {f["id"] for f in json.loads(result.output)["findings"]} >= {"AZFW-TI-01", "AZFW-IDPS-01"}

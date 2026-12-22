"""CI/CD workflows, release hygiene, cloud templates and public-repository privacy rules."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
SHA_PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# ----------------------------------------------------------------------------- CI/CD
def test_workflows_exist() -> None:
    assert {p.name for p in WORKFLOWS} >= {"ci.yml", "release.yml"}


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_is_valid_and_least_privilege(path: Path) -> None:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict) and data.get("jobs")
    assert data["permissions"] == {"contents": "read"}, "default token permissions must be read-only"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_actions_are_pinned_to_commit_sha(path: Path) -> None:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    uses = [step["uses"] for job in data["jobs"].values() for step in job.get("steps", []) if "uses" in step]
    assert uses
    for ref in uses:
        assert SHA_PINNED.match(ref), f"{path.name}: {ref} must be pinned to a full commit SHA"


def test_release_is_gated_and_drafted() -> None:
    data = yaml.safe_load(read(".github/workflows/release.yml"))
    on = data.get("on", data.get(True))  # PyYAML reads the bare key `on` as True
    assert on["push"]["tags"] == ["v*.*.*"]
    assert any(job.get("environment") == "release" for job in data["jobs"].values())
    assert "--draft" in read(".github/workflows/release.yml")


def test_dependabot_covers_all_ecosystems() -> None:
    data = yaml.safe_load(read(".github/dependabot.yml"))
    assert {u["package-ecosystem"] for u in data["updates"]} >= {"pip", "github-actions", "docker"}


def test_issue_templates_are_valid_yaml() -> None:
    for path in (ROOT / ".github" / "ISSUE_TEMPLATE").glob("*.yml"):
        assert isinstance(yaml.safe_load(path.read_text(encoding="utf-8")), dict), path.name


# ------------------------------------------------------------------------ boundaries
def test_boundary_check_passes() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_boundaries.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


# --------------------------------------------------------------------------- privacy
ALLOWED_ENV_VALUES = {
    "",
    "CHANGE-ME",
    "development",
    "INFO",
    "localhost",
    "127.0.0.1",
    "8443",
    "haidr-publisher",
    "taxii-reader",
    "/var/lib/haidr-tix/api-keys.yaml",
}


def test_env_example_contains_placeholders_only() -> None:
    for line in read(".env.example").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, _, value = stripped.partition("=")
        assert re.fullmatch(r"[A-Z][A-Z0-9_]*", key), line
        assert value in ALLOWED_ENV_VALUES, f"{key} must be a placeholder, not {value!r}"


def test_env_files_are_ignored_by_git() -> None:
    ignored = read(".gitignore").splitlines()
    assert ".env" in ignored and ".env.*" in ignored and "!.env.example" in ignored


def test_gitleaks_config_extends_defaults_with_cloud_id_rules() -> None:
    config = tomllib.loads(read(".gitleaks.toml"))
    assert config["extend"]["useDefault"] is True
    ids = {rule["id"] for rule in config["rules"]}
    assert ids >= {"oci-ocid", "azure-subscription-or-tenant-id", "aws-account-id-in-arn", "email-address"}


CLOUD_TEMPLATES = ["deployments/azure", "deployments/aws", "deployments/gcp", "deployments/oci"]


@pytest.mark.parametrize("rel", CLOUD_TEMPLATES)
def test_cloud_templates_are_labelled_honestly(rel: str) -> None:
    text = read(f"{rel}/README.md").lower()
    assert "not integration-tested" in text
    assert "cost" in text


def test_templates_hold_no_real_identifiers() -> None:
    patterns = [
        re.compile(r"ocid1\.[a-z0-9]+\.oc\d+\.[a-z0-9-]*\.[a-z0-9]{20,}"),
        re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{12}:"),
        re.compile(r"/subscriptions/[0-9a-f]{8}-[0-9a-f]{4}-"),
        re.compile(r"\b\d{12}\.dkr\.ecr\."),
    ]
    for path in (ROOT / "deployments").rglob("*"):
        if path.is_file() and path.suffix in {
            ".tf",
            ".bicep",
            ".yaml",
            ".yml",
            ".md",
            ".json",
            ".sh",
            ".env",
        }:
            text = path.read_text(encoding="utf-8")
            for pattern in patterns:
                assert not pattern.search(text), (
                    f"{path.relative_to(ROOT)} contains a real-looking identifier"
                )


# ---------------------------------------------------------------- scheduled jobs
@pytest.mark.parametrize(
    "rel",
    [
        "deployments/aws/variables.tf",
        "deployments/gcp/variables.tf",
        "deployments/oci/variables.tf",
        "deployments/azure/main.bicep",
    ],
)
def test_cloud_schedules_include_every_job(rel: str) -> None:
    text = read(rel)
    for job in ("indicators", "rules", "expire", "rescore", "audit-verify"):
        assert re.search(rf"^\s+'?\"?{job}'?\"?\s*[=:]", text, re.M), f"{rel}: missing schedule for {job}"


def test_systemd_timers_cover_every_job() -> None:
    systemd = ROOT / "deployments" / "linux" / "systemd"
    timers = {p.name for p in systemd.glob("*.timer")}
    assert timers == {
        "haidr-tix-job@indicators.timer",
        "haidr-tix-job@rules.timer",
        "haidr-tix-job@expire.timer",
        "haidr-tix-rescore.timer",
        "haidr-tix-audit-verify.timer",
    }
    for service in systemd.glob("haidr-tix-*.service"):
        text = service.read_text(encoding="utf-8")
        assert "NoNewPrivileges=yes" in text and "ProtectSystem=strict" in text, service.name
        if "Type=oneshot" in text:
            assert "SuccessExitStatus=75" in text, service.name


# ------------------------------------------------------------------------ guides
GUIDES = ["AZURE.md", "AWS.md", "GCP.md", "ORACLE.md", "KUBERNETES.md", "SELF_HOSTED.md"]


@pytest.mark.parametrize("name", GUIDES)
def test_cloud_guides_cover_required_topics(name: str) -> None:
    text = read(f"docs/cloud/{name}")
    for needle in (
        "Integration-test status:",
        "## Prerequisites",
        "## Architecture",
        "Secrets",
        "Database",
        "Scheduled jobs",
        "single writer",
        "HTTPS",
        "## Staging TAXII server",
        "## Connect Microsoft Sentinel",
        "## Backups and upgrades",
        "## Teardown",
        "https://tix.haidr.net",
        "https://haidr.net",
    ):
        assert needle in text, f"{name}: missing {needle!r}"


def test_guides_are_linked_from_entry_documents() -> None:
    for doc in ("README.md", "INSTALL.md", "docs/DEPLOYMENT.md"):
        text = read(doc)
        for name in GUIDES:
            assert f"cloud/{name}" in text, f"{doc} does not link {name}"

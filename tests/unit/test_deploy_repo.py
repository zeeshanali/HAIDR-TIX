"""CI/CD workflows, release hygiene, cloud templates and public-repository privacy rules."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

from haidr_tix.scheduler.jobs import JOBS
from haidr_tix.taxii.collections import default_api_root_id

ROOT = Path(__file__).resolve().parents[2]
# Jobs that run on a schedule (health has interval 0: on demand only).
SCHEDULED_JOBS = [name for name, spec in JOBS.items() if spec.default_interval_seconds > 0]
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
    assert SCHEDULED_JOBS == ["indicators", "rules", "publish", "expire", "rescore", "audit-verify"]
    text = read(rel)
    for job in SCHEDULED_JOBS:
        assert re.search(rf"^\s+'?\"?{job}'?\"?\s*[=:]", text, re.M), f"{rel}: missing schedule for {job}"


@pytest.mark.parametrize(
    "rel",
    [
        "deployments/aws/main.tf",
        "deployments/gcp/main.tf",
        "deployments/oci/main.tf",
        "deployments/azure/main.bicep",
    ],
)
def test_cloud_jobs_run_through_the_scheduler_and_only_publish_gets_taxii(rel: str) -> None:
    text = read(rel)
    assert "scheduler run-once --job" in text
    assert "haidr-tix rescore" not in text and "audit verify" not in text
    assert "HAIDR_TIX_TAXII_API_ROOT_URL" in text
    # The TAXII writer settings are attached conditionally, to the publish job only.
    assert re.search(r"(?:each\.key|job) == ['\"]publish['\"] \?", text), rel
    assert not re.search(r"HAIDR_TIX_TAXII_USERNAME['\"]?,? *(?:value)? *[=:] *['\"]haidr-publisher", text), (
        f"{rel}: the writer account name must be a variable"
    )


def test_cloud_databases_are_private() -> None:
    azure = read("deployments/azure/main.bicep")
    assert "AllowAzureServices" not in azure and "firewallRules" not in azure
    assert "publicNetworkAccess: 'Disabled'" in azure and "delegatedSubnetResourceId" in azure
    assert "sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt" in azure
    gcp = read("deployments/gcp/main.tf")
    assert re.search(r"ipv4_enabled\s*=\s*false", gcp) and "private_network" in gcp
    assert "cloudsql" not in gcp
    for rel in ("deployments/aws/main.tf", "deployments/oci/main.tf"):
        assert "var.database_sslmode" in read(rel), rel


def test_cloud_apis_trust_forwarded_headers_from_their_proxy_only() -> None:
    assert "{ name: 'FORWARDED_ALLOW_IPS', value: appsSubnetPrefix }" in read("deployments/azure/main.bicep")
    aws = read("deployments/aws/api.tf")
    assert 'name = "FORWARDED_ALLOW_IPS", value = data.aws_vpc.this.cidr_block' in aws
    assert "FORWARDED_ALLOW_IPS = var.public_subnet_cidr" in read("deployments/oci/main.tf")


def test_aws_api_load_balancer_is_https_only() -> None:
    text = read("deployments/aws/api.tf")
    assert 'protocol          = "HTTPS"' in text and "certificate_arn   = var.api_certificate_arn" in text
    listeners = text.split('resource "aws_lb_listener"')[1:]
    assert len(listeners) == 2
    for block in listeners:
        block = block.split("\nresource ")[0]
        if 'protocol          = "HTTP"' in block:
            # Plain HTTP only redirects; it never forwards to the API.
            assert 'type = "redirect"' in block and 'status_code = "HTTP_301"' in block
            assert "target_group_arn" not in block
        else:
            assert 'protocol          = "HTTPS"' in block and "ssl_policy" in block


def test_backup_scripts_keep_database_passwords_off_the_command_line() -> None:
    for rel in ("deployments/linux/backup.sh", "deployments/linux/restore.sh"):
        text = read(rel)
        assert "pg_connection_from_env" in text and "export PGPASSWORD" in text, rel
        assert "${HAIDR_TIX_DATABASE_URL/" not in text, rel
        assert re.search(r"^HELPER_IMAGE=alpine:[\d.]+@sha256:[0-9a-f]{64}$", text, re.M), rel
        assert "alpine:3.22 " not in text, rel


def test_release_builds_and_signs_the_opentaxii_image() -> None:
    text = read(".github/workflows/release.yml")
    assert "context: deployments/docker/opentaxii" in text
    assert "haidr-tix-opentaxii@${{ steps.image-opentaxii.outputs.digest }}" in text
    kustomization = read("deployments/kubernetes/base/kustomization.yaml")
    assert "/haidr-tix-opentaxii" in kustomization


def test_systemd_timers_cover_every_job() -> None:
    systemd = ROOT / "deployments" / "linux" / "systemd"
    timers = {p.name: p.read_text(encoding="utf-8") for p in systemd.glob("*.timer")}
    assert set(timers) == {f"haidr-tix-job@{job}.timer" for job in SCHEDULED_JOBS}
    assert not list(systemd.glob("haidr-tix-rescore.*")) and not list(
        systemd.glob("haidr-tix-audit-verify.*")
    )
    for job in SCHEDULED_JOBS:
        text = timers[f"haidr-tix-job@{job}.timer"]
        assert f"Unit=haidr-tix-job@{job}.service" in text, job
        assert "Persistent=true" in text, job
        (calendar,) = re.findall(r"^OnCalendar=\*-\*-\* (\S+):(\d\d):00$", text, re.M)
        hours = calendar[0]
        interval = JOBS[job].default_interval_seconds
        expected = {3600: r"\*", 4 * 3600: r"\d\d/4", 24 * 3600: r"\d\d"}[interval]
        assert re.fullmatch(expected, hours), f"{job}: OnCalendar hours {hours!r} vs interval {interval}s"
    for service in systemd.glob("haidr-tix-*.service"):
        text = service.read_text(encoding="utf-8")
        assert "NoNewPrivileges=yes" in text and "ProtectSystem=strict" in text, service.name
        if "Type=oneshot" in text:
            assert "SuccessExitStatus=75" in text, service.name
    job_unit = (systemd / "haidr-tix-job@.service").read_text(encoding="utf-8")
    assert "scheduler run-once --job %i" in job_unit


def test_only_the_publish_job_reads_the_taxii_writer_file() -> None:
    linux = ROOT / "deployments" / "linux"
    systemd = linux / "systemd"
    readers = sorted(
        str(p.relative_to(systemd))
        for p in systemd.rglob("*")
        if p.is_file() and "taxii-writer.env" in p.read_text(encoding="utf-8")
    )
    assert readers == ["haidr-tix-job@publish.service.d/taxii-writer.conf"]
    assert "EnvironmentFile=/etc/haidr-tix/taxii-writer.env" in (systemd / readers[0]).read_text(
        encoding="utf-8"
    )
    shared = (linux / "haidr-tix.env.example").read_text(encoding="utf-8")
    assert not re.search(r"^HAIDR_TIX_TAXII_", shared, re.M)
    writer = (linux / "taxii-writer.env.example").read_text(encoding="utf-8")
    assert f"HAIDR_TIX_TAXII_API_ROOT_URL=https://taxii.example.org/taxii2/{default_api_root_id()}/" in writer
    assert "HAIDR_TIX_TAXII_PASSWORD=CHANGE-ME" in writer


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

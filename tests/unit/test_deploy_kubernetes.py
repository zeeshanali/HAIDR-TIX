"""Kubernetes manifests: scheduling, pod security and network policy."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from haidr_tix.scheduler.jobs import JOBS
from haidr_tix.taxii.collections import default_api_root_id

BASE = Path(__file__).resolve().parents[2] / "deployments" / "kubernetes" / "base"
# Jobs that run on a schedule (health has interval 0: on demand only).
SCHEDULED_JOBS = [name for name, spec in JOBS.items() if spec.default_interval_seconds > 0]


def _docs(name: str) -> list[dict[str, Any]]:
    return [d for d in yaml.safe_load_all((BASE / name).read_text(encoding="utf-8")) if d]


@pytest.fixture(scope="module")
def manifests() -> list[dict[str, Any]]:
    kustomization = yaml.safe_load((BASE / "kustomization.yaml").read_text(encoding="utf-8"))
    docs: list[dict[str, Any]] = []
    for resource in kustomization["resources"]:
        assert (BASE / resource).is_file(), resource
        docs.extend(_docs(resource))
    return docs


def _pod_specs(manifests: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    specs = []
    for doc in manifests:
        kind, name = doc["kind"], doc["metadata"]["name"]
        if kind in ("Deployment", "Job"):
            specs.append((name, doc["spec"]["template"]["spec"]))
        elif kind == "CronJob":
            specs.append((name, doc["spec"]["jobTemplate"]["spec"]["template"]["spec"]))
    return specs


def test_example_secret_is_not_applied() -> None:
    kustomization = yaml.safe_load((BASE / "kustomization.yaml").read_text(encoding="utf-8"))
    assert "secret.example.yaml" not in kustomization["resources"]


def _cronjobs(manifests: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {d["metadata"]["name"]: d for d in manifests if d["kind"] == "CronJob"}


def _container(cronjob: dict[str, Any]) -> dict[str, Any]:
    (container,) = cronjob["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"]
    return container


def test_cronjobs_never_overlap(manifests: list[dict[str, Any]]) -> None:
    cronjobs = _cronjobs(manifests)
    assert set(cronjobs) == {f"haidr-tix-{job}" for job in SCHEDULED_JOBS}
    for name, cj in cronjobs.items():
        assert cj["spec"]["concurrencyPolicy"] == "Forbid", name
        job = cj["spec"]["jobTemplate"]["spec"]
        assert job["activeDeadlineSeconds"] <= 3600, name
        (container,) = job["template"]["spec"]["containers"]
        script = " ".join(container["args"])
        assert "if [ $rc -eq 75 ]; then exit 0; fi" in script, name


def test_every_cronjob_runs_its_scheduler_job(manifests: list[dict[str, Any]]) -> None:
    cronjobs = _cronjobs(manifests)
    for job in SCHEDULED_JOBS:
        cj = cronjobs[f"haidr-tix-{job}"]
        script = " ".join(_container(cj)["args"])
        assert script.startswith(f"haidr-tix scheduler run-once --job {job};"), job
        labels = cj["spec"]["jobTemplate"]["spec"]["template"]["metadata"]["labels"]
        assert labels["haidr-tix/job"] == job
        assert labels["app.kubernetes.io/component"] == "job"  # selected by the "jobs" NetworkPolicy
        minute, hour = cj["spec"]["schedule"].split()[:2]
        interval = JOBS[job].default_interval_seconds
        expected = {3600: r"\*", 4 * 3600: r"(?:\*|\d+-\d+)/4", 24 * 3600: r"\d+"}[interval]
        assert re.fullmatch(expected, hour), (
            f"{job}: schedule {cj['spec']['schedule']!r} vs interval {interval}s"
        )
        assert minute.isdigit(), job


def test_only_the_publish_cronjob_gets_the_taxii_writer_secret(manifests: list[dict[str, Any]]) -> None:
    writers = set()
    for name, spec in _pod_specs(manifests):
        for container in spec["containers"]:
            refs = {ref.get("secretRef", {}).get("name") for ref in container.get("envFrom", [])} | {
                env.get("valueFrom", {}).get("secretKeyRef", {}).get("name")
                for env in container.get("env", [])
            }
            if "haidr-tix-taxii-writer" in refs:
                writers.add(name)
            assert not any(e["name"].startswith("HAIDR_TIX_TAXII_") for e in container.get("env", [])), name
    assert writers == {"haidr-tix-publish"}
    example = _docs("secret.example.yaml")
    secrets = {d["metadata"]["name"]: d["stringData"] for d in example}
    assert set(secrets) == {"haidr-tix-secrets", "haidr-tix-taxii-writer", "opentaxii-secrets"}
    assert not any(k.startswith("HAIDR_TIX_TAXII_") for k in secrets["haidr-tix-secrets"])
    assert set(secrets["haidr-tix-taxii-writer"]) == {"HAIDR_TIX_TAXII_USERNAME", "HAIDR_TIX_TAXII_PASSWORD"}
    assert (
        secrets["haidr-tix-taxii-writer"]["HAIDR_TIX_TAXII_USERNAME"]
        == (secrets["opentaxii-secrets"]["TAXII_WRITER_USERNAME"])
    )


def test_pods_run_as_non_root(manifests: list[dict[str, Any]]) -> None:
    specs = _pod_specs(manifests)
    assert specs
    for name, spec in specs:
        pod_ctx = spec["securityContext"]
        assert pod_ctx["runAsNonRoot"] is True, name
        assert pod_ctx["seccompProfile"]["type"] == "RuntimeDefault", name
        assert spec.get("automountServiceAccountToken") is False, name
        for container in spec["containers"]:
            ctx = container["securityContext"]
            assert ctx["allowPrivilegeEscalation"] is False, name
            assert ctx["capabilities"]["drop"] == ["ALL"], name
            assert ctx["readOnlyRootFilesystem"] is True, name
            assert "limits" in container["resources"], name


def test_haidr_tix_pods_use_uid_10001(manifests: list[dict[str, Any]]) -> None:
    for name, spec in _pod_specs(manifests):
        if name.startswith("haidr-tix"):
            assert spec["securityContext"]["runAsUser"] == 10001, name


def test_default_deny_network_policy(manifests: list[dict[str, Any]]) -> None:
    policies = [d for d in manifests if d["kind"] == "NetworkPolicy"]
    deny = [p for p in policies if p["spec"]["podSelector"] in ({}, None)]
    assert any(
        set(p["spec"]["policyTypes"]) == {"Ingress", "Egress"}
        and not p["spec"].get("ingress")
        and not p["spec"].get("egress")
        for p in deny
    ), "a default-deny-all NetworkPolicy is required"


def test_namespace_enforces_restricted_pod_security(manifests: list[dict[str, Any]]) -> None:
    (ns,) = [d for d in manifests if d["kind"] == "Namespace"]
    assert ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"


def test_taxii_publication_url_is_https(manifests: list[dict[str, Any]]) -> None:
    (cm,) = [d for d in manifests if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "haidr-tix-config"]
    data = cm["data"]
    assert data["HAIDR_TIX_ENVIRONMENT"] == "production"
    assert data["HAIDR_TIX_TAXII_DISCOVERY_URL"].startswith("https://")
    assert data["HAIDR_TIX_TAXII_API_ROOT_URL"].startswith("https://")
    assert data["HAIDR_TIX_TAXII_API_ROOT_URL"].endswith(f"/taxii2/{default_api_root_id()}/")
    assert "HAIDR_TIX_TAXII_ALLOW_INSECURE_LOCALHOST" not in data
    # sources.yaml and its sources.d/ drop-ins ship in the image next to each other.
    assert data["HAIDR_TIX_SOURCES_FILE"] == "/app/config/sources.yaml"


def test_api_trusts_forwarded_headers_from_the_cluster_only(manifests: list[dict[str, Any]]) -> None:
    (api,) = [d for d in manifests if d["kind"] == "Deployment" and d["metadata"]["name"] == "haidr-tix-api"]
    (container,) = api["spec"]["template"]["spec"]["containers"]
    env = {e["name"]: e.get("value") for e in container["env"]}
    assert env["FORWARDED_ALLOW_IPS"]
    assert "*" not in env["FORWARDED_ALLOW_IPS"]

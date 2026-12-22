"""Kubernetes manifests: scheduling, pod security and network policy."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

BASE = Path(__file__).resolve().parents[2] / "deployments" / "kubernetes" / "base"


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


def test_cronjobs_never_overlap(manifests: list[dict[str, Any]]) -> None:
    cronjobs = {d["metadata"]["name"]: d for d in manifests if d["kind"] == "CronJob"}
    assert set(cronjobs) == {
        "haidr-tix-indicators",
        "haidr-tix-rules",
        "haidr-tix-expire",
        "haidr-tix-rescore",
        "haidr-tix-audit-verify",
    }
    for name, cj in cronjobs.items():
        assert cj["spec"]["concurrencyPolicy"] == "Forbid", name
        job = cj["spec"]["jobTemplate"]["spec"]
        assert job["activeDeadlineSeconds"] <= 3600, name
        (container,) = job["template"]["spec"]["containers"]
        script = " ".join(container["args"])
        assert "if [ $rc -eq 75 ]; then exit 0; fi" in script, name


def test_daily_maintenance_cronjobs(manifests: list[dict[str, Any]]) -> None:
    by_name = {d["metadata"]["name"]: d for d in manifests if d["kind"] == "CronJob"}
    args = {
        name: " ".join(cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["args"])
        for name, cj in by_name.items()
    }
    assert args["haidr-tix-rescore"].startswith("haidr-tix rescore;")
    assert args["haidr-tix-audit-verify"].startswith("haidr-tix audit verify;")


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
            if not name.startswith("opentaxii"):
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
    assert cm["data"]["HAIDR_TIX_TAXII_DISCOVERY_URL"].startswith("https://")

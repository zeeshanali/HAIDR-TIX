"""Docker Compose stack, Caddy routing and container image policy."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


class ComposeLoader(yaml.SafeLoader):
    """SafeLoader that also accepts the Compose merge tags ``!override`` and ``!reset``."""


def _passthrough(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    return loader.construct_scalar(node)  # type: ignore[arg-type]


ComposeLoader.add_constructor("!override", _passthrough)
ComposeLoader.add_constructor("!reset", _passthrough)


def load_compose(rel: str) -> dict[str, Any]:
    data = yaml.load(read(rel), Loader=ComposeLoader)
    assert isinstance(data, dict)
    return data


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


APP_SERVICES = ("migrate", "api", "worker", "maintenance", "publisher", "demo")


@pytest.fixture(scope="module")
def compose() -> dict:
    return load_compose("docker-compose.yml")


def test_only_caddy_publishes_ports(compose: dict) -> None:
    published = {name for name, svc in compose["services"].items() if svc.get("ports")}
    assert published == {"caddy"}


def test_caddy_binds_to_loopback_by_default(compose: dict) -> None:
    (port,) = compose["services"]["caddy"]["ports"]
    assert port.startswith("${HAIDR_TIX_BIND_ADDRESS:-127.0.0.1}:")


@pytest.mark.parametrize("name", APP_SERVICES)
def test_app_containers_are_hardened(compose: dict, name: str) -> None:
    svc = compose["services"][name]
    assert svc.get("read_only") is True
    assert svc.get("cap_drop") == ["ALL"]
    assert "no-new-privileges:true" in svc.get("security_opt", [])


def test_required_secrets_have_no_defaults(compose: dict) -> None:
    text = read("docker-compose.yml")
    for var in (
        "POSTGRES_PASSWORD",
        "OPENTAXII_AUTH_SECRET",
        "TAXII_WRITER_PASSWORD",
        "TAXII_READER_PASSWORD",
    ):
        assert re.search(r"\$\{" + var + r":\?", text), f"{var} must be required (${{{var}:?...}})"
        assert not re.search(r"\$\{" + var + r":-[^}]", text), f"{var} must not have a default value"


def test_only_publisher_is_configured_to_publish(compose: dict) -> None:
    with_taxii = {
        name
        for name, svc in compose["services"].items()
        if isinstance(svc.get("environment"), dict) and "HAIDR_TIX_TAXII_PASSWORD" in svc["environment"]
    }
    assert with_taxii == {"publisher"}
    publisher = compose["services"]["publisher"]
    assert publisher["profiles"] == ["tools"]
    assert publisher["network_mode"] == "service:opentaxii"
    assert "localhost" in publisher["environment"]["HAIDR_TIX_TAXII_DISCOVERY_URL"]


def test_demo_is_isolated(compose: dict) -> None:
    demo = compose["services"]["demo"]
    assert demo["profiles"] == ["demo"]
    env = demo["environment"]
    assert env["HAIDR_TIX_ENVIRONMENT"] == "development"
    assert env["HAIDR_TIX_TEST_MODE_ALLOW_RESERVED"] == "true"
    assert "HAIDR_TIX_DATABASE_URL" not in env
    assert any(v.startswith("demo-data:") for v in demo["volumes"])
    assert not any(v.startswith("haidr-data:") for v in demo["volumes"])


def test_daily_maintenance_runs_rescore_and_audit_verify(compose: dict) -> None:
    script = compose["services"]["maintenance"]["command"][0]
    assert "haidr-tix rescore" in script
    assert "haidr-tix audit verify" in script
    assert "sleep 86400" in script


def test_production_override_switches_everything_to_production() -> None:
    prod = load_compose("deployments/linux/docker-compose.prod.yml")["services"]
    for name in ("migrate", "api", "worker", "maintenance", "publisher"):
        assert prod[name]["environment"]["HAIDR_TIX_ENVIRONMENT"] == "production", name
    publisher = prod["publisher"]["environment"]
    assert publisher["HAIDR_TIX_TAXII_DISCOVERY_URL"].startswith("https://")
    assert publisher["HAIDR_TIX_TAXII_ALLOW_INSECURE_LOCALHOST"] == "false"
    assert "demo" not in prod


def _route_body(caddyfile: str) -> str:
    match = re.search(r"\n\troute \{\n(.*?)\n\t\}\n", caddyfile, re.S)
    assert match, "routing must be inside a `route` block so Caddy keeps the written order"
    return match.group(1)


@pytest.mark.parametrize("rel", ["deployments/docker/caddy/Caddyfile", "deployments/linux/Caddyfile.prod"])
def test_caddy_blocks_before_proxying(rel: str) -> None:
    text = read(rel)
    body = _route_body(text)
    assert re.search(r"@blocked path [^\n]*/management/\*[^\n]*/metrics", text)
    assert body.index("respond @blocked 404") < body.index("handle")


def test_production_caddy_restricts_admin_paths() -> None:
    text = read("deployments/linux/Caddyfile.prod")
    admin = re.search(r"@admin \{(.*?)\n\t\}", text, re.S)
    assert admin
    for path in ("/admin/*", "/api/v1/*", "/grafana/*", "/openapi.json"):
        assert path in admin.group(1)
    assert "not path /api/v1/public /api/v1/public/*" in admin.group(1)
    assert "not remote_ip {$HAIDR_TIX_ADMIN_ALLOWLIST}" in admin.group(1)
    body = _route_body(text)
    assert body.index("respond @admin 403") < body.index("handle")


def test_dockerfile_runs_as_non_root_with_pinned_base() -> None:
    text = read("Dockerfile")
    assert re.search(r"^ARG PYTHON_IMAGE=python:[\w.-]+@sha256:[0-9a-f]{64}$", text, re.M)
    assert re.search(r"^USER 10001:10001$", text, re.M)
    assert "HEALTHCHECK" in text
    assert not re.search(r"^ADD\s+https?://", text, re.M)
    assert "COPY migrations" not in text  # migrations ship inside the package


def test_dockerignore_keeps_secrets_out_of_the_build_context() -> None:
    lines = set(read(".dockerignore").split())
    for pattern in (".git", ".env", ".env.*", "*.pem", "*.key", "secrets", "keys", "var", ".venv"):
        assert pattern in lines, pattern


def test_demo_script_is_executable_and_isolated() -> None:
    path = ROOT / "scripts" / "demo.sh"
    assert path.stat().st_mode & 0o111
    text = path.read_text(encoding="utf-8")
    assert 'export HAIDR_TIX_DATABASE_URL="sqlite:///$DATA_DIR/haidr_tix.db"' in text
    assert "HAIDR_TIX_TEST_MODE_ALLOW_RESERVED=true" in text
    assert "refusing to publish to a non-local TAXII server" in text

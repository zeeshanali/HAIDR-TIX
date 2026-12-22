"""Docker Compose stack, Caddy routing and container image policy."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from haidr_tix.scheduler.jobs import JOBS
from haidr_tix.taxii.collections import default_api_root_id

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


def _app_services() -> tuple[str, ...]:
    """Every service that runs the haidr-tix application image, read from the real file."""
    services = load_compose("docker-compose.yml")["services"]
    return tuple(
        sorted(
            name
            for name, svc in services.items()
            if str(svc.get("image", "")).startswith("${HAIDR_TIX_IMAGE")
        )
    )


APP_SERVICES = _app_services()
API_ROOT_PATH = f"/taxii2/{default_api_root_id()}/"


@pytest.fixture(scope="module")
def compose() -> dict:
    return load_compose("docker-compose.yml")


def test_only_caddy_publishes_ports(compose: dict) -> None:
    published = {name for name, svc in compose["services"].items() if svc.get("ports")}
    assert published == {"caddy"}


def test_caddy_binds_to_loopback_by_default(compose: dict) -> None:
    (port,) = compose["services"]["caddy"]["ports"]
    assert port.startswith("${HAIDR_TIX_BIND_ADDRESS:-127.0.0.1}:")


def test_every_container_is_least_privilege(compose: dict) -> None:
    for name, svc in compose["services"].items():
        assert svc.get("read_only") is True, name
        assert svc.get("cap_drop") == ["ALL"], name
        assert "cap_add" not in svc and "privileged" not in svc, name
        assert "no-new-privileges:true" in svc.get("security_opt", []), name
        assert svc.get("mem_limit") and svc.get("pids_limit"), name


def test_dotenv_is_never_passed_wholesale(compose: dict) -> None:
    # .env only feeds ${...} interpolation; each container gets just what it needs.
    for name, svc in compose["services"].items():
        assert "env_file" not in svc, name
    api = compose["services"]["api"]["environment"]
    for key in api:
        assert not key.startswith(("HAIDR_TIX_TAXII_", "TAXII_", "OPENTAXII_", "GF_")), key
    worker = compose["services"]["worker"]["environment"]
    assert not any(k.startswith(("OPENTAXII_", "GF_", "TAXII_READER")) for k in worker)


def test_third_party_images_are_pinned_by_digest(compose: dict) -> None:
    for name, svc in compose["services"].items():
        if "build" in svc or str(svc.get("image", "")).startswith("${HAIDR_TIX_IMAGE"):
            continue
        assert re.search(r":[\w.-]+@sha256:[0-9a-f]{64}$", svc["image"]), name
    for rel in ("deployments/docker/caddy/Dockerfile", "deployments/docker/opentaxii/Dockerfile"):
        for line in read(rel).splitlines():
            if line.startswith("FROM "):
                assert re.search(r"@sha256:[0-9a-f]{64}", line), f"{rel}: {line}"


@pytest.mark.parametrize(
    ("name", "var", "entrypoint"),
    [
        ("postgres", "POSTGRES_PASSWORD", "exec docker-entrypoint.sh"),
        ("grafana", "GF_SECURITY_ADMIN_PASSWORD", "exec /run.sh"),
    ],
)
def test_passwords_fail_closed_on_placeholders(compose: dict, name: str, var: str, entrypoint: str) -> None:
    svc = compose["services"][name]
    assert svc["entrypoint"][:2] == ["/bin/sh", "-c"]
    script = svc["entrypoint"][2]
    assert f'case "$${{{var}:-}}" in' in script
    assert '"" | *CHANGE-ME*)' in script and "exit 64" in script
    assert "scripts/init-env.sh" in script
    assert f'{entrypoint} "$$@"' in script


def test_api_trusts_forwarded_headers_from_caddy_only(compose: dict) -> None:
    proxy = "${HAIDR_TIX_PROXY_IP:-10.231.47.10}"
    assert compose["services"]["api"]["environment"]["FORWARDED_ALLOW_IPS"] == proxy
    assert compose["services"]["caddy"]["networks"]["backend"]["ipv4_address"] == proxy
    (subnet,) = compose["networks"]["backend"]["ipam"]["config"]
    assert subnet["subnet"] == "${HAIDR_TIX_BACKEND_SUBNET:-10.231.47.0/24}"
    # TAXII writes are accepted from OpenTAXII's address (the worker's), never the subnet.
    opentaxii_ip = "${HAIDR_TIX_OPENTAXII_IP:-10.231.47.11}"
    assert compose["services"]["opentaxii"]["networks"]["backend"]["ipv4_address"] == opentaxii_ip
    assert compose["services"]["caddy"]["environment"]["HAIDR_TIX_OPENTAXII_IP"] == opentaxii_ip
    assert "*" not in proxy


def test_prometheus_scrapes_the_api_with_a_reader_key(compose: dict) -> None:
    key_file = "/run/prometheus/metrics-api-key"
    prometheus = compose["services"]["prometheus"]
    assert prometheus["environment"] == {"HAIDR_TIX_METRICS_API_KEY": "${HAIDR_TIX_METRICS_API_KEY:-}"}
    # Compose cannot mount a secret into a read-only container: the entrypoint writes the
    # key to a private tmpfs, refuses to start without it, and drops it from the env.
    assert "secrets" not in prometheus and "secrets" not in compose
    assert "/run/prometheus:uid=65534,gid=65534,mode=0700" in prometheus["tmpfs"]
    assert prometheus["entrypoint"][:2] == ["/bin/sh", "-c"]
    script = prometheus["entrypoint"][2]
    assert '"" | *CHANGE-ME*)' in script and "exit 64" in script
    assert f'umask 077; printf %s "$$HAIDR_TIX_METRICS_API_KEY" > {key_file}' in script
    assert 'unset HAIDR_TIX_METRICS_API_KEY; exec /bin/prometheus "$$@"' in script
    config = yaml.safe_load(read("deployments/docker/prometheus/prometheus.yml"))
    (api,) = [j for j in config["scrape_configs"] if j["job_name"] == "haidr-tix-api"]
    assert api["authorization"] == {"type": "Bearer", "credentials_file": key_file}


def test_app_service_list_is_current() -> None:
    # Guards the parametrisation below: a renamed or removed service must show up here.
    assert set(APP_SERVICES) == {"migrate", "api", "worker", "publisher", "demo"}


@pytest.mark.parametrize("name", APP_SERVICES)
def test_app_containers_are_hardened(compose: dict, name: str) -> None:
    svc = compose["services"][name]
    assert svc.get("read_only") is True
    assert svc.get("cap_drop") == ["ALL"]
    assert "no-new-privileges:true" in svc.get("security_opt", [])
    assert any(str(m).startswith("/tmp") for m in svc.get("tmpfs", [])), name
    assert "ports" not in svc and "privileged" not in svc and "user" not in svc, name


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


def test_only_the_worker_and_publisher_get_taxii_writer_settings(compose: dict) -> None:
    with_taxii = {
        name
        for name, svc in compose["services"].items()
        if isinstance(svc.get("environment"), dict)
        and any(key.startswith("HAIDR_TIX_TAXII_") for key in svc["environment"])
    }
    assert with_taxii == {"worker", "publisher"}
    for name in with_taxii:
        svc = compose["services"][name]
        # Sharing OpenTAXII's network namespace is what makes http://localhost:9000 valid.
        assert svc["network_mode"] == "service:opentaxii", name
        assert "networks" not in svc, name
        assert svc["depends_on"]["opentaxii"]["condition"] == "service_healthy", name
    assert compose["services"]["publisher"]["profiles"] == ["tools"]


def test_worker_publishes_to_the_bundled_taxii_server_by_default(compose: dict) -> None:
    worker = compose["services"]["worker"]
    assert "profiles" not in worker  # part of the default `docker compose up`
    assert worker["command"] == ["scheduler", "run"]
    assert worker["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    env = worker["environment"]
    assert env["HAIDR_TIX_TAXII_API_ROOT_URL"] == (
        "${HAIDR_TIX_PUBLISH_API_ROOT_URL:-http://localhost:9000" + API_ROOT_PATH + "}"
    )
    assert (
        env["HAIDR_TIX_TAXII_DISCOVERY_URL"]
        == "${HAIDR_TIX_PUBLISH_DISCOVERY_URL:-http://localhost:9000/taxii2/}"
    )
    assert (
        env["HAIDR_TIX_TAXII_ALLOW_INSECURE_LOCALHOST"]
        == "${HAIDR_TIX_PUBLISH_ALLOW_INSECURE_LOCALHOST:-true}"
    )
    assert env["HAIDR_TIX_TAXII_USERNAME"] == "${TAXII_WRITER_USERNAME:-haidr-publisher}"
    # The same writer account OpenTAXII is bootstrapped with, required (no default).
    assert env["HAIDR_TIX_TAXII_PASSWORD"].startswith("${TAXII_WRITER_PASSWORD:?")
    opentaxii = compose["services"]["opentaxii"]["environment"]
    assert opentaxii["TAXII_WRITER_PASSWORD"].startswith("${TAXII_WRITER_PASSWORD:?")
    assert opentaxii["TAXII_WRITER_USERNAME"] == env["HAIDR_TIX_TAXII_USERNAME"]
    assert env["HAIDR_TIX_ENVIRONMENT"] == "${HAIDR_TIX_ENVIRONMENT:-development}"
    assert env["HAIDR_TIX_HEALTHCHECK_URL"] == "none"


def test_demo_is_isolated(compose: dict) -> None:
    demo = compose["services"]["demo"]
    assert demo["profiles"] == ["demo"]
    env = demo["environment"]
    assert env["HAIDR_TIX_ENVIRONMENT"] == "development"
    assert env["HAIDR_TIX_TEST_MODE_ALLOW_RESERVED"] == "true"
    assert "HAIDR_TIX_DATABASE_URL" not in env
    assert any(v.startswith("demo-data:") for v in demo["volumes"])
    assert not any(v.startswith("haidr-data:") for v in demo["volumes"])


def test_the_worker_runs_every_scheduled_job(compose: dict) -> None:
    # `scheduler run` executes every job in JOBS (rescore and audit-verify included);
    # no separate service runs them, so nothing else needs a writer lock or a sleep loop.
    assert "maintenance" not in compose["services"]
    assert list(JOBS)[:3] == ["indicators", "rules", "publish"]  # ingest, then approve and publish
    assert JOBS["publish"].default_interval_seconds == 3600
    assert JOBS["rescore"].default_interval_seconds == 24 * 3600
    assert JOBS["audit-verify"].default_interval_seconds == 24 * 3600
    text = read("docker-compose.yml")
    assert "haidr-tix rescore" not in text
    assert "audit verify" not in text
    long_running = [n for n, s in compose["services"].items() if s.get("command") == ["scheduler", "run"]]
    assert long_running == ["worker"]


def test_production_override_switches_everything_to_production() -> None:
    prod = load_compose("deployments/linux/docker-compose.prod.yml")["services"]
    assert "maintenance" not in prod
    assert "demo" not in prod
    for name in ("migrate", "api", "worker", "publisher"):
        assert prod[name]["environment"]["HAIDR_TIX_ENVIRONMENT"] == "production", name
    site = "https://${HAIDR_TIX_SITE_ADDRESS:?"
    for name in ("worker", "publisher"):
        env = prod[name]["environment"]
        assert env["HAIDR_TIX_TAXII_DISCOVERY_URL"].startswith(site), name
        assert env["HAIDR_TIX_TAXII_DISCOVERY_URL"].endswith("}/taxii2/"), name
        assert env["HAIDR_TIX_TAXII_API_ROOT_URL"].startswith(site), name
        assert env["HAIDR_TIX_TAXII_API_ROOT_URL"].endswith("}" + API_ROOT_PATH), name
        # Plain HTTP is refused in production; the override must not re-enable it.
        assert env["HAIDR_TIX_TAXII_ALLOW_INSECURE_LOCALHOST"] == "false", name
    for name in ("migrate", "api"):
        assert not any(k.startswith("HAIDR_TIX_TAXII_") for k in prod[name]["environment"]), name
    # Inside the stack the public name resolves to Caddy, so publishing comes from the
    # backend network (the only source, besides the allow-list, that may write to TAXII).
    assert prod["opentaxii"]["extra_hosts"] == [
        "${HAIDR_TIX_SITE_ADDRESS:?set a public DNS name}:${HAIDR_TIX_PROXY_IP:-10.231.47.10}"
    ]
    assert "preload" not in prod["caddy"]["environment"]["HAIDR_TIX_HSTS"]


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


@pytest.mark.parametrize("rel", ["deployments/docker/caddy/Caddyfile", "deployments/linux/Caddyfile.prod"])
def test_caddy_access_log_drops_api_keys(rel: str) -> None:
    log = re.search(r"\n\tlog \{(.*?)\n\t\}\n", read(rel), re.S)
    assert log, rel
    assert "format filter" in log.group(1) and "wrap json" in log.group(1)
    assert "request>headers>X-Api-Key delete" in log.group(1)


def test_production_taxii_is_read_only_from_the_internet() -> None:
    text = read("deployments/linux/Caddyfile.prod")
    write = re.search(r"@taxii_write \{(.*?)\n\t\}", text, re.S)
    assert write
    assert "path /taxii2 /taxii2/*" in write.group(1)
    assert "not method GET HEAD OPTIONS" in write.group(1)
    assert "not remote_ip {$HAIDR_TIX_OPENTAXII_IP:10.231.47.11} {$HAIDR_TIX_ADMIN_ALLOWLIST}" in write.group(
        1
    )
    body = _route_body(text)
    assert body.index("respond @taxii_write 403") < body.index("handle")
    hsts = re.search(r'Strict-Transport-Security "([^"]*)"', text)
    assert hsts and "preload" not in hsts.group(1)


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
    # sources.yaml, its sources.d/ drop-ins and the curated sources ship in the image.
    assert re.search(r"^COPY config \./config$", text, re.M)
    assert (ROOT / "config" / "sources.d").is_dir()
    assert (ROOT / "config" / "curated" / "microsoft-aof.yaml").is_file()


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

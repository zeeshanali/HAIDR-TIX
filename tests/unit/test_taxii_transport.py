from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from pydantic import SecretStr

from haidr_tix.config.settings import Settings
from haidr_tix.taxii.transport import (
    MEDIA_TYPE_TAXII_V21,
    Taxii2ClientTransport,
    TaxiiAuthError,
    TaxiiConfigError,
    TaxiiError,
    check_target_url,
    transport_from_settings,
)

ROOT = "/taxii2/api1/"
COLL = "4c3c4cd4-1b1f-5a43-9a43-9b7c0b0a0001"


class _Handler(BaseHTTPRequestHandler):
    routes: dict[tuple[str, str], tuple[int, Any]] = {}
    seen: list[dict[str, Any]] = []
    delay = 0.0

    def log_message(self, *args: Any) -> None:  # silence test output
        pass

    def _reply(self, method: str) -> None:
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.seen.append({"method": method, "path": self.path, "headers": dict(self.headers), "body": body})
        if self.delay:
            time.sleep(self.delay)
        code, payload = self.routes.get((method, path), (404, {"title": "not found"}))
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", MEDIA_TYPE_TAXII_V21)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self._reply("GET")

    def do_POST(self) -> None:
        self._reply("POST")


@pytest.fixture
def http_server() -> Iterator[str]:
    _Handler.routes = {}
    _Handler.seen = []
    _Handler.delay = 0.0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _transport(base: str, **kw: Any) -> Taxii2ClientTransport:
    kw.setdefault("allow_insecure_localhost", True)
    return Taxii2ClientTransport(base + ROOT, user="writer", password="runtime-test-password", **kw)


def test_check_target_url() -> None:
    assert check_target_url("https://taxii.example.com/api1", allow_insecure_localhost=False).endswith(
        "/api1/"
    )
    assert check_target_url("http://127.0.0.1:9000/taxii2/x/", allow_insecure_localhost=True)
    assert check_target_url("http://[::1]:9000/taxii2/x/", allow_insecure_localhost=True)
    assert check_target_url("http://localhost:9000/taxii2/x/", allow_insecure_localhost=True)
    for bad, allow in [
        ("http://127.0.0.1:9000/taxii2/", False),
        ("http://taxii.example.com/api1/", True),
        ("http://10.0.0.5/api1/", True),
        ("https://user:pw@taxii.example.com/api1/", False),
        ("ftp://taxii.example.com/", False),
        ("not a url", False),
    ]:
        with pytest.raises(TaxiiConfigError):
            check_target_url(bad, allow_insecure_localhost=allow)


def test_transport_refuses_disabled_tls() -> None:
    with pytest.raises(TaxiiConfigError, match="TLS"):
        Taxii2ClientTransport("https://taxii.example.com/api1/", verify=False)


def test_transport_from_settings(tmp_path: Any) -> None:
    with pytest.raises(TaxiiConfigError, match="API_ROOT_URL"):
        transport_from_settings(Settings(data_dir=tmp_path))
    with pytest.raises(TaxiiConfigError, match="TLS"):
        transport_from_settings(
            Settings(
                data_dir=tmp_path,
                taxii_api_root_url="https://taxii.example.com/api1/",
                taxii_verify_tls=False,
            )
        )
    with pytest.raises(TaxiiConfigError, match="plain HTTP"):
        transport_from_settings(
            Settings(data_dir=tmp_path, taxii_api_root_url="http://127.0.0.1:9000/taxii2/x/")
        )
    t = transport_from_settings(
        Settings(
            data_dir=tmp_path,
            taxii_api_root_url="http://127.0.0.1:9000/taxii2/x",
            taxii_username="reader",
            taxii_password=SecretStr("runtime-test-password"),
            taxii_allow_insecure_localhost=True,
        )
    )
    assert t.api_root_url == "http://127.0.0.1:9000/taxii2/x/"
    with pytest.raises(ValueError, match="production"):
        Settings(data_dir=tmp_path, environment="production", taxii_allow_insecure_localhost=True)


def test_requests_carry_auth_user_agent_and_media_type(http_server: str) -> None:
    _Handler.routes[("GET", ROOT)] = (200, {"title": "api1", "max_content_length": 1000})
    info = _transport(http_server).api_root_info()
    assert info["max_content_length"] == 1000
    headers = _Handler.seen[0]["headers"]
    assert headers["Accept"] == MEDIA_TYPE_TAXII_V21
    assert headers["Authorization"].startswith("Basic ")
    assert headers["User-Agent"].startswith("haidr-tix/")


def test_add_objects_and_status(http_server: str) -> None:
    coll_info = {"id": COLL, "title": "s", "can_read": True, "can_write": True}
    _Handler.routes[("GET", f"{ROOT}collections/{COLL}/")] = (200, coll_info)
    status = {
        "id": "s-1",
        "status": "pending",
        "total_count": 1,
        "success_count": 0,
        "failure_count": 0,
        "pending_count": 1,
        "pendings": [{"id": "indicator--x", "version": "v"}],
    }
    _Handler.routes[("POST", f"{ROOT}collections/{COLL}/objects/")] = (202, status)
    _Handler.routes[("GET", f"{ROOT}status/s-1/")] = (200, dict(status, status="complete"))
    t = _transport(http_server)
    out = t.add_objects(COLL, b'{"objects":[]}')
    assert out["id"] == "s-1" and out["status"] == "pending" and out["pendings"]
    post = next(r for r in _Handler.seen if r["method"] == "POST")
    assert post["body"] == b'{"objects":[]}' and post["headers"]["Content-Type"] == MEDIA_TYPE_TAXII_V21
    assert t.get_status("s-1")["status"] == "complete"


def test_read_only_collection_is_an_auth_error(http_server: str) -> None:
    _Handler.routes[("GET", f"{ROOT}collections/{COLL}/")] = (
        200,
        {"id": COLL, "title": "s", "can_read": True, "can_write": False},
    )
    with pytest.raises(TaxiiAuthError):
        _transport(http_server).add_objects(COLL, b'{"objects":[]}')


@pytest.mark.parametrize(("code", "exc"), [(401, TaxiiAuthError), (403, TaxiiAuthError), (500, TaxiiError)])
def test_http_errors_are_mapped(http_server: str, code: int, exc: type[Exception]) -> None:
    _Handler.routes[("GET", f"{ROOT}collections/")] = (code, {"title": "error"})
    with pytest.raises(exc):
        _transport(http_server).list_collections()


def test_timeouts_are_enforced(http_server: str) -> None:
    _Handler.routes[("GET", ROOT)] = (200, {"title": "slow"})
    _Handler.delay = 1.5
    started = time.monotonic()
    with pytest.raises(TaxiiError, match="timeout"):
        _transport(http_server, read_timeout=0.3).api_root_info()
    assert time.monotonic() - started < 1.4


def test_connection_refused_is_a_taxii_error() -> None:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(TaxiiError, match="connection error"):
        Taxii2ClientTransport(
            f"http://127.0.0.1:{port}{ROOT}", allow_insecure_localhost=True, connect_timeout=0.5
        ).api_root_info()


def test_discover_requires_url(http_server: str) -> None:
    with pytest.raises(TaxiiConfigError):
        _transport(http_server).discover()
    _Handler.routes[("GET", "/taxii2/")] = (200, {"title": "d", "api_roots": [http_server + ROOT]})
    t = _transport(http_server, discovery_url=http_server + "/taxii2/")
    assert t.discover()["api_roots"] == [http_server + ROOT]


def test_bearer_token_from_settings(http_server: str) -> None:
    from types import SimpleNamespace

    from haidr_tix.taxii.transport import BearerAuth

    _Handler.routes[("GET", ROOT)] = (200, {"title": "api1", "max_content_length": 1000})
    settings = SimpleNamespace(
        taxii_api_root_url=http_server + ROOT,
        taxii_verify_tls=True,
        taxii_password=None,
        taxii_username="ignored",
        taxii_token=SecretStr("runtime-test-token"),
        http_ca_bundle=None,
        taxii_discovery_url=None,
        http_connect_timeout_seconds=2.0,
        http_read_timeout_seconds=2.0,
        taxii_allow_insecure_localhost=True,
    )
    transport_from_settings(settings).api_root_info()
    assert _Handler.seen[-1]["headers"]["Authorization"] == "Bearer runtime-test-token"
    assert "runtime-test-token" not in repr(BearerAuth("runtime-test-token"))
    with pytest.raises(TaxiiConfigError):
        BearerAuth("bad\r\nInjected: header")

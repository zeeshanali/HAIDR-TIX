"""TAXII 2.1 reader against a fake server (requests transport adapter, no network)."""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from requests.adapters import BaseAdapter
from urllib3.response import HTTPResponse

from haidr_tix.collectors.base import AdapterError
from haidr_tix.collectors.http import HostNotAllowed, InternalAddressRefused, ResponseTooLarge
from haidr_tix.collectors.taxii21 import Taxii21Adapter
from haidr_tix.config.settings import Settings
from haidr_tix.parsers.registry import parse_artifact
from tests.unit.ingest_helpers import context, make_source, public_resolver, resolver_to

COLLECTION = "https://taxii.example.com/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/"
TAXII = "application/taxii+json;version=2.1"

Route = Callable[[requests.PreparedRequest], tuple[int, dict[str, str], bytes]]


class FakeTaxiiAdapter(BaseAdapter):
    """Serves canned TAXII responses as streaming urllib3 responses (like the real adapter)."""

    def __init__(self, route: Route) -> None:
        super().__init__()
        self.route = route
        self.requests: list[requests.PreparedRequest] = []

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:  # type: ignore[override]
        self.requests.append(request)
        status, headers, body = self.route(request)
        raw = HTTPResponse(
            body=io.BytesIO(body), headers=headers, status=status, preload_content=False, decode_content=False
        )
        resp = requests.Response()
        resp.status_code = status
        resp.headers = requests.structures.CaseInsensitiveDict(headers)
        resp.raw = raw
        resp.url = request.url or ""
        resp.request = request
        resp.reason = "OK"
        return resp

    def close(self) -> None:
        pass


def _objects(fixtures_dir: Path) -> list[dict[str, Any]]:
    doc = json.loads((fixtures_dir / "stix" / "agentic-attack-detections-synthetic.json").read_text())
    return [o for o in doc["objects"] if isinstance(o, dict) and o.get("type") == "indicator"][:9]


def _server(objects: list[dict[str, Any]], *, page_size: int = 4, extra: Route | None = None) -> Route:
    pages = [objects[i : i + page_size] for i in range(0, len(objects), page_size)]

    def route(req: requests.PreparedRequest) -> tuple[int, dict[str, str], bytes]:
        if extra is not None:
            hit = extra(req)
            if hit is not None:  # type: ignore[comparison-overlap]
                return hit
        url = urlsplit(req.url or "")
        base = f"{url.scheme}://{url.netloc}{url.path}"
        if base == COLLECTION:
            info = {"id": "91a7b528-80eb-42ed-a74d-c6fbd5a26116", "title": "Example", "can_read": True,
                    "can_write": False, "media_types": [TAXII]}  # fmt: skip
            return 200, {"Content-Type": TAXII}, json.dumps(info).encode()
        if base == COLLECTION + "objects/":
            q = parse_qs(url.query)
            index = int(q.get("next", ["0"])[0])
            page = pages[index] if index < len(pages) else []
            more = index + 1 < len(pages)
            env: dict[str, Any] = {"more": more, "objects": page}
            if more:
                env["next"] = str(index + 1)
            stamp = f"2026-12-0{index + 1}T00:00:00.000Z"
            headers = {
                "Content-Type": TAXII,
                "X-TAXII-Date-Added-First": stamp,
                "X-TAXII-Date-Added-Last": stamp,
            }
            return 200, headers, json.dumps(env).encode()
        return 404, {"Content-Type": "application/json"}, b"{}"

    return route


def _source(**overrides: Any) -> Any:
    data: dict[str, Any] = {
        "id": "taxii-src",
        "adapter": "taxii21",
        "format": "stix2.1-bundle",
        "url": COLLECTION,
        "allowed_hosts": ["taxii.example.com"],
        "options": {"per_request": 4},
    }
    data.update(overrides)
    return make_source(**data)


@pytest.fixture
def taxii(monkeypatch: pytest.MonkeyPatch) -> Callable[[Route], FakeTaxiiAdapter]:
    monkeypatch.setattr(Taxii21Adapter, "resolver", staticmethod(public_resolver))

    def install(route: Route) -> FakeTaxiiAdapter:
        fake = FakeTaxiiAdapter(route)

        def factory() -> requests.Session:
            s = requests.Session()
            s.mount("https://", fake)
            return s

        monkeypatch.setattr(Taxii21Adapter, "session_factory", staticmethod(factory))
        return fake

    return install


def test_taxii_reads_all_pages_and_checkpoints(settings: Settings, fixtures_dir: Path, taxii: Any) -> None:
    objects = _objects(fixtures_dir)
    fake = taxii(_server(objects))
    ctx = context(settings, _source())
    result = Taxii21Adapter().fetch(ctx)

    assert len(result.artifacts) == 1
    bundle = json.loads(result.artifacts[0].content)
    assert len(bundle["objects"]) == len(objects) == 9
    assert result.state["added_after"] == "2026-12-03T00:00:00.000Z"
    assert result.complete_snapshot  # full read without added_after
    object_calls = [r for r in fake.requests if "/objects/" in (r.url or "")]
    assert len(object_calls) == 3
    assert all(r.headers.get("User-Agent") == settings.http_user_agent for r in object_calls)

    parsed = parse_artifact("stix2.1-bundle", result.artifacts[0].content, source_id="taxii-src")
    assert len(parsed.assertions) == 9 and parsed.error_count == 0


def test_taxii_incremental_uses_added_after(settings: Settings, fixtures_dir: Path, taxii: Any) -> None:
    fake = taxii(_server(_objects(fixtures_dir)[:2]))
    ctx = context(settings, _source(), state={"added_after": "2026-11-30T00:00:00.000Z"})
    result = Taxii21Adapter().fetch(ctx)
    first = next(r for r in fake.requests if "/objects/" in (r.url or ""))
    assert parse_qs(urlsplit(first.url or "").query)["added_after"] == ["2026-11-30T00:00:00.000Z"]
    assert not result.complete_snapshot  # a delta is never a full snapshot


def test_taxii_empty_delta_is_not_modified(settings: Settings, taxii: Any) -> None:
    taxii(_server([]))
    ctx = context(settings, _source(), state={"added_after": "2026-12-01T00:00:00.000Z"})
    result = Taxii21Adapter().fetch(ctx)
    assert result.not_modified and not result.artifacts


def test_taxii_page_limit_marks_snapshot_incomplete(
    settings: Settings, fixtures_dir: Path, taxii: Any
) -> None:
    taxii(_server(_objects(fixtures_dir)))
    ctx = context(settings, _source(limits={"max_pages": 2}))
    result = Taxii21Adapter().fetch(ctx)
    assert len(json.loads(result.artifacts[0].content)["objects"]) == 8
    assert not result.complete_snapshot


def test_taxii_redirect_is_refused(settings: Settings, taxii: Any) -> None:
    def redirect(req: requests.PreparedRequest) -> Any:
        if "/objects/" in (req.url or ""):
            return 302, {"Location": "https://attacker.example.net/objects/", "Content-Type": TAXII}, b""
        return None

    taxii(_server([], extra=redirect))
    with pytest.raises(AdapterError) as err:
        Taxii21Adapter().fetch(context(settings, _source()))
    assert err.value.kind == "host_not_allowed"


def test_taxii_size_cap_enforced(settings: Settings, fixtures_dir: Path, taxii: Any) -> None:
    taxii(_server(_objects(fixtures_dir)))
    with pytest.raises(ResponseTooLarge):
        Taxii21Adapter().fetch(context(settings, _source(limits={"max_bytes": 300})))


def test_taxii_host_must_be_allow_listed(settings: Settings, taxii: Any) -> None:
    taxii(_server([]))
    with pytest.raises(HostNotAllowed):
        Taxii21Adapter().fetch(context(settings, _source(allowed_hosts=["other.example.com"])))


def test_taxii_private_resolution_refused(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Taxii21Adapter, "resolver", staticmethod(resolver_to("10.0.0.8")))
    with pytest.raises(InternalAddressRefused):
        Taxii21Adapter().fetch(context(settings, _source()))


def test_taxii_requires_https(settings: Settings, taxii: Any) -> None:
    src = _source(url="http://taxii.example.com/api1/collections/x/")
    with pytest.raises(AdapterError) as err:
        Taxii21Adapter().fetch(context(settings, src))
    assert err.value.kind == "insecure_scheme"


def test_taxii_server_error_is_reported(settings: Settings, taxii: Any) -> None:
    def boom(req: requests.PreparedRequest) -> Any:
        if "/objects/" in (req.url or ""):
            return 500, {"Content-Type": "text/plain"}, b"internal error"
        return None

    taxii(_server([], extra=boom))
    with pytest.raises(AdapterError) as err:
        Taxii21Adapter().fetch(context(settings, _source()))
    assert err.value.kind == "transport_error"


def test_taxii_check(settings: Settings, taxii: Any) -> None:
    taxii(_server([]))
    health = Taxii21Adapter().check(context(settings, _source()))
    assert health.ok and "Example" in health.detail


def test_taxii_bearer_auth_requires_env(
    settings: Settings, taxii: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = taxii(_server([]))
    src = _source(auth={"type": "bearer", "token_env": "HAIDR_TIX_TEST_TAXII_TOKEN"})
    monkeypatch.delenv("HAIDR_TIX_TEST_TAXII_TOKEN", raising=False)
    with pytest.raises(AdapterError) as err:
        Taxii21Adapter().fetch(context(settings, src))
    assert err.value.kind == "auth_failed"
    monkeypatch.setenv("HAIDR_TIX_TEST_TAXII_TOKEN", "test-token")
    Taxii21Adapter().fetch(context(settings, src))
    assert fake.requests[-1].headers["Authorization"] == "Bearer test-token"

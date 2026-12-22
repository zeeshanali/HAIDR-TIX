"""Feed, vendor API, web page, local fixture and curated file adapters."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from haidr_tix.collectors.base import AdapterError, adapter_kinds, get_adapter, register_adapter
from haidr_tix.collectors.integrity import IntegrityError
from haidr_tix.collectors.web_page import visible_text
from haidr_tix.config.settings import Settings
from haidr_tix.sources.models import ADAPTER_KINDS
from tests.unit.ingest_helpers import context, make_source

FEED = "https://feed.example.com/feed.json"


def test_every_configured_adapter_kind_is_available() -> None:
    assert set(ADAPTER_KINDS) <= set(adapter_kinds())
    for kind in ADAPTER_KINDS:
        adapter = get_adapter(kind)
        assert hasattr(adapter, "fetch") and hasattr(adapter, "check")
    with pytest.raises(AdapterError):
        get_adapter("ftp_mirror")


def test_third_party_adapters_can_be_registered() -> None:
    class Dummy:
        kind = "dummy_test_kind"

        def check(self, ctx: Any) -> Any: ...

        def fetch(self, ctx: Any) -> Any: ...

    register_adapter("dummy_test_kind", Dummy)
    assert isinstance(get_adapter("dummy_test_kind"), Dummy)


# ------------------------------------------------------------------ single URL feeds
def test_https_feed_conditional_and_content_hash(settings: Settings) -> None:
    body = b'{"items": []}'
    router = respx.Router(assert_all_called=False)
    route = router.get(FEED)
    route.side_effect = [
        httpx.Response(200, content=body, headers={"ETag": '"e1"'}),
        httpx.Response(304),
        httpx.Response(200, content=body),  # server lost its validators; same bytes
        httpx.Response(200, content=b'{"items": [1]}'),
    ]
    adapter = get_adapter("https_feed")
    src = make_source()
    state: dict[str, Any] = {}
    outcomes = []
    for _ in range(4):
        ctx = context(settings, src, httpx.MockTransport(router.handler), state=state)
        try:
            res = adapter.fetch(ctx)
        finally:
            ctx.close()
        outcomes.append(res.not_modified)
        state = res.state
    assert outcomes == [False, True, True, False]
    assert route.calls[1].request.headers["If-None-Match"] == '"e1"'
    assert state["sha256"] == hashlib.sha256(b'{"items": [1]}').hexdigest()


def test_stix_bundle_feed_pinned_hash_mismatch(settings: Settings) -> None:
    src = make_source(
        adapter="stix_bundle",
        format="stix2.1-bundle",
        integrity={"require": True, "pinned_sha256": {"feed.json": "0" * 64}},
    )
    ctx = context(settings, src, httpx.MockTransport(lambda r: httpx.Response(200, content=b"{}")))
    try:
        with pytest.raises(IntegrityError):
            get_adapter("stix_bundle").fetch(ctx)
    finally:
        ctx.close()


def test_csv_feed_fetch_and_check(settings: Settings, fixtures_dir: Path) -> None:
    csv_bytes = (fixtures_dir / "csv" / "indicators.csv").read_bytes()
    src = make_source(adapter="csv_feed", format="csv", url="https://feed.example.com/iocs.csv")
    transport = httpx.MockTransport(lambda r: httpx.Response(200, content=csv_bytes))
    adapter = get_adapter("csv_feed")
    ctx = context(settings, src, transport)
    try:
        res = adapter.fetch(ctx)
        assert res.artifacts[0].name == "iocs.csv" and res.artifacts[0].content == csv_bytes
        assert res.complete_snapshot
        assert adapter.check(ctx).ok
    finally:
        ctx.close()


def test_feed_check_reports_unreachable_and_misconfigured(settings: Settings) -> None:
    adapter = get_adapter("https_feed")
    ctx = context(settings, make_source(), httpx.MockTransport(lambda r: httpx.Response(500)))
    try:
        assert adapter.check(ctx).status == "unreachable"
    finally:
        ctx.close()
    ctx = context(settings, make_source(), httpx.MockTransport(lambda r: httpx.Response(401)))
    try:
        assert adapter.check(ctx).status == "auth_failed"
    finally:
        ctx.close()
    src = make_source(url="https://elsewhere.example.org/feed.json")
    ctx = context(settings, src, httpx.MockTransport(lambda r: httpx.Response(200)))
    try:
        health = adapter.check(ctx)
    finally:
        ctx.close()
    assert not health.ok and health.status == "misconfigured"


# ------------------------------------------------------------------ vendor API
def _vendor_source(**options: Any) -> Any:
    return make_source(
        adapter="vendor_api",
        url="https://api.example.com/v1/indicators",
        allowed_hosts=["api.example.com"],
        options={"items_path": "data", **options},
    )


def test_vendor_api_cursor_pagination(settings: Settings) -> None:
    pages = {
        None: {"data": [{"ioc": "192.0.2.1"}], "next": "c2"},
        "c2": {"data": [{"ioc": "192.0.2.2"}], "next": "c3"},
        "c3": {"data": [{"ioc": "192.0.2.3"}], "next": None},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=pages[request.url.params.get("cursor")])

    src = _vendor_source(next_cursor_path="next", cursor_param="cursor")
    ctx = context(settings, src, httpx.MockTransport(handler))
    try:
        res = get_adapter("vendor_api").fetch(ctx)
    finally:
        ctx.close()
    items = json.loads(res.artifacts[0].content)["items"]
    assert [i["ioc"] for i in items] == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    assert res.complete_snapshot


def test_vendor_api_page_cap_keeps_checkpoint(settings: Settings) -> None:
    def handler(request: httpx.Request) -> httpx.Response:  # a cursor that never ends
        return httpx.Response(200, json={"data": [{"ioc": "192.0.2.9"}], "next": "again", "ts": "2026-12-22"})

    src = make_source(
        adapter="vendor_api",
        url="https://api.example.com/v1/indicators",
        allowed_hosts=["api.example.com"],
        limits={"max_pages": 3},
        options={
            "items_path": "data",
            "next_cursor_path": "next",
            "since_param": "since",
            "since_state_path": "ts",
        },
    )
    ctx = context(settings, src, httpx.MockTransport(handler), state={"since": "2026-12-01"})
    try:
        res = get_adapter("vendor_api").fetch(ctx)
    finally:
        ctx.close()
    assert len(json.loads(res.artifacts[0].content)["items"]) == 3
    assert not res.complete_snapshot
    assert res.state["since"] == "2026-12-01"  # unread pages: checkpoint not advanced


def test_vendor_api_bad_shapes(settings: Settings) -> None:
    for response in (httpx.Response(200, content=b"<html>"), httpx.Response(200, json={"data": "x"})):
        ctx = context(settings, _vendor_source(), httpx.MockTransport(lambda r, resp=response: resp))
        try:
            with pytest.raises(AdapterError):
                get_adapter("vendor_api").fetch(ctx)
        finally:
            ctx.close()


# ------------------------------------------------------------------ web page
PAGE = b"""<html><head><title>Report</title><style>.x{}</style>
<script>var tracking = Date.now();</script></head>
<body><h1>Agentic frameworks</h1><p>User agent <code>example-enrich/*</code>.</p></body></html>"""


def test_visible_text_ignores_scripts_and_styles() -> None:
    text = visible_text(PAGE.decode())
    assert "example-enrich/*" in text and "Agentic frameworks" in text
    assert "tracking" not in text and ".x{}" not in text


def test_web_page_monitor_change_detection(settings: Settings) -> None:
    src = make_source(
        adapter="web_page",
        mode="monitor",
        format="html",
        url="https://blog.example.com/post",
        allowed_hosts=["blog.example.com"],
    )
    adapter = get_adapter("web_page")
    responses = [
        httpx.Response(200, content=PAGE),
        httpx.Response(200, content=PAGE.replace(b"Date.now()", b"12345")),  # script-only change
        httpx.Response(200, content=PAGE.replace(b"example-enrich", b"example-enrich2")),
    ]
    state: dict[str, Any] = {}
    results = []
    for resp in responses:
        ctx = context(settings, src, httpx.MockTransport(lambda r, resp=resp: resp), state=state)
        try:
            res = adapter.fetch(ctx)
        finally:
            ctx.close()
        results.append(res)
        state = res.state
    assert [r.not_modified for r in results] == [False, True, False]
    assert results[0].artifacts[0].media_type == "text/html"


def test_lead_sources_are_never_fetched_by_the_pipeline_model() -> None:
    with pytest.raises(ValueError, match="lead"):
        make_source(adapter="https_feed", mode="lead")


# ------------------------------------------------------------------ local fixture
def test_local_fixture_relative_to_sources_file(settings: Settings) -> None:
    src = make_source(
        adapter="local_fixture",
        format="stix2.1-bundle",
        url=None,
        allowed_hosts=[],
        options={"path": "stix/agentic-attack-detections-synthetic.json"},
    )
    adapter = get_adapter("local_fixture")
    ctx = context(settings, src)
    first = adapter.fetch(ctx)
    assert first.artifacts[0].url is None  # local paths are not provenance URLs
    again = adapter.fetch(context(settings, src, state=first.state))
    assert again.not_modified
    assert adapter.check(ctx).ok


def test_local_fixture_refuses_symlinks_and_missing_files(settings: Settings, tmp_path: Path) -> None:
    target = tmp_path / "secret.txt"
    target.write_text("secret")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    adapter = get_adapter("local_fixture")
    for path in (link, tmp_path / "missing.json"):
        src = make_source(adapter="local_fixture", url=None, allowed_hosts=[], options={"path": str(path)})
        with pytest.raises(AdapterError):
            adapter.fetch(context(settings, src))
        assert not adapter.check(context(settings, src)).ok


def test_local_fixture_directory_glob_and_size_cap(settings: Settings, tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text("{}")
    (tmp_path / "b.json").write_text("[]")
    (tmp_path / "c.txt").write_text("ignored")
    src = make_source(
        adapter="local_fixture",
        url=None,
        allowed_hosts=[],
        options={"directory": str(tmp_path), "glob": "*.json"},
    )
    res = get_adapter("local_fixture").fetch(context(settings, src))
    assert sorted(a.name for a in res.artifacts) == ["a.json", "b.json"]
    big = make_source(
        adapter="local_fixture",
        url=None,
        allowed_hosts=[],
        limits={"max_bytes": 1},
        options={"path": str(tmp_path / "a.json")},
    )
    with pytest.raises(AdapterError) as err:
        get_adapter("local_fixture").fetch(context(settings, big))
    assert err.value.kind == "response_too_large"


# ------------------------------------------------------------------ curated file
def test_curated_file_reads_from_curated_dir(settings: Settings, fixtures_dir: Path) -> None:
    curated = settings.resolved_curated_dir
    curated.mkdir(parents=True, exist_ok=True)
    (curated / "aof.yaml").write_bytes((fixtures_dir / "curated" / "synthetic-aof.yaml").read_bytes())
    src = make_source(
        adapter="curated_file",
        format="curated-yaml",
        url=None,
        allowed_hosts=[],
        options={"file": "aof.yaml"},
    )
    adapter = get_adapter("curated_file")
    res = adapter.fetch(context(settings, src))
    assert res.artifacts[0].name == "aof.yaml" and res.complete_snapshot
    assert adapter.fetch(context(settings, src, state=res.state)).not_modified


@pytest.mark.parametrize("name", ["../sources.yaml", "/etc/passwd", "sub/../../x.yaml"])
def test_curated_file_cannot_escape_curated_dir(settings: Settings, name: str) -> None:
    src = make_source(
        adapter="curated_file", format="curated-yaml", url=None, allowed_hosts=[], options={"file": name}
    )
    with pytest.raises(AdapterError, match="escapes"):
        get_adapter("curated_file").fetch(context(settings, src))
    assert get_adapter("curated_file").check(context(settings, src)).status == "misconfigured"

"""Read-only MCP tools: approved, in-scope data only; no writes; HTTP transport needs a key."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from haidr_tix.api.auth import ApiKeyStore, add_key_to_file
from haidr_tix.config.settings import Settings
from haidr_tix.mcp import server as mcp_server
from haidr_tix.mcp.tools import MAX_RESULTS, IntelTools, _clamp
from haidr_tix.registry.models import AuditLog, Indicator
from tests.unit._api_support import RAW_MARKER, Seeded, seed, write_sources_yaml


@pytest.fixture
def seeded(session_factory: sessionmaker[Session]) -> Seeded:
    with session_factory() as s:
        return seed(s)


@pytest.fixture
def mcp_settings(settings: Settings, tmp_path: Path) -> Settings:
    sources = tmp_path / "sources.yaml"
    write_sources_yaml(sources)
    return settings.model_copy(update={"sources_file": sources})


@pytest.fixture
def tools(session_factory: sessionmaker[Session], mcp_settings: Settings, seeded: Seeded) -> IntelTools:
    return IntelTools(session_factory, mcp_settings)


def _values(result: dict[str, Any]) -> set[str]:
    return {i["value"] for i in result["items"]}


def _snapshot(session_factory: sessionmaker[Session]) -> tuple[Any, ...]:
    with session_factory() as s:
        audit_rows = s.execute(select(func.count()).select_from(AuditLog)).scalar_one()
        states = tuple(
            s.execute(
                select(Indicator.id, Indicator.approval_status, Indicator.confidence, Indicator.status)
            ).all()
        )
        return audit_rows, states


def test_search_returns_only_approved_public_active(tools: IntelTools) -> None:
    result = tools.search_indicators()
    assert _values(result) == {"approved.example.com", "unreviewed.example.com"}
    assert result["scopes"] == ["public"]
    assert all(i["scope"] == "public" for i in result["items"])
    dumped = json.dumps(result)
    assert RAW_MARKER not in dumped and "client-only" not in dumped and "pending.example.com" not in dumped
    assert "raw" not in result["items"][0]


def test_search_inactive_and_filters(tools: IntelTools) -> None:
    inactive = _values(tools.search_indicators(include_inactive=True))
    assert "revoked.example.com" in inactive
    assert "pending.example.com" not in inactive and "client-only.example.com" not in inactive
    assert _values(tools.search_indicators(query="approved")) == {"approved.example.com"}
    assert _values(tools.search_indicators(query="%")) == set()  # LIKE wildcards are escaped
    assert _values(tools.search_indicators(framework="strix")) == set()
    assert _values(tools.search_indicators(observable_type="ipv4-addr")) == set()
    assert _values(tools.search_indicators(min_confidence=99)) == set()
    assert tools.search_indicators(limit=1)["count"] == 1


def test_limits_are_clamped() -> None:
    assert _clamp(10**6) == MAX_RESULTS
    assert _clamp(-5) == 1
    assert _clamp(None) == 50


def test_private_scope_only_with_explicit_allow_list(
    session_factory: sessionmaker[Session], mcp_settings: Settings, seeded: Seeded
) -> None:
    trusted = IntelTools(session_factory, mcp_settings, allowed_scopes=("public", "private:client-a"))
    assert "client-only.example.com" in _values(trusted.search_indicators())
    assert trusted.get_indicator(seeded.private_stix)["found"] is True
    other = IntelTools(session_factory, mcp_settings, allowed_scopes=("private:client-b",))
    assert _values(other.search_indicators()) == set()


@pytest.mark.parametrize("scopes", [(), ("",), ("admin",), ("public", "everything")])
def test_invalid_scopes_rejected(
    session_factory: sessionmaker[Session], mcp_settings: Settings, scopes: tuple[str, ...]
) -> None:
    with pytest.raises(ValueError):
        IntelTools(session_factory, mcp_settings, allowed_scopes=scopes)


def test_get_indicator_hides_private_and_unapproved(tools: IntelTools, seeded: Seeded) -> None:
    assert tools.get_indicator(seeded.private_stix) == {"found": False}
    assert tools.get_indicator(seeded.private_approved) == {"found": False}
    assert tools.get_indicator("client-only.example.com") == {"found": False}
    assert tools.get_indicator(seeded.public_pending) == {"found": False}
    found = tools.get_indicator(seeded.public_approved_stix)
    assert found["found"] is True and found["value"] == "approved.example.com"
    assert found["provenance"]["evidence"] == [
        {"source_name": "Example Research", "url": "https://research.example.com/report-1"}
    ]
    assert RAW_MARKER not in json.dumps(found)
    assert tools.get_indicator("approved.example.com")["id"] == seeded.public_approved


def test_tools_never_write(tools: IntelTools, session_factory: sessionmaker[Session], seeded: Seeded) -> None:
    before = _snapshot(session_factory)
    tools.search_indicators(include_inactive=True)
    tools.get_indicator(seeded.public_approved)
    tools.list_frameworks()
    tools.detection_coverage(framework="artex")
    tools.get_detection_rules()
    tools.sentinel_query_references()
    tools.mitigation_recommendations(framework="artex", technique="T1190")
    tools.source_provenance()
    assert _snapshot(session_factory) == before


def test_detection_coverage_and_rules(tools: IntelTools) -> None:
    cov = tools.detection_coverage(framework="artex")
    assert cov["covered_techniques"]["T1190"] == ["sentinel"]
    assert cov["covered_techniques"]["T1595.002"] == ["suricata"]
    assert set(cov["platforms"]) == {"sentinel", "suricata"}
    rules = tools.get_detection_rules(platform="sentinel")
    assert rules["total"] == 1 and rules["items"][0]["version"] == "1.1.0"
    assert "query" not in rules["items"][0] and "body" not in rules["items"][0]
    assert tools.detection_coverage(framework="nonexistent")["rules"] == 0


def test_sentinel_references(tools: IntelTools) -> None:
    refs = tools.sentinel_query_references(framework="artex")
    assert [r["rule_id"] for r in refs["analytics_rules"]] == ["haidr-sen-001"]
    kql = refs["active_indicator_query"]
    assert "Revoked == false" in kql and "IsDeleted == false" in kql and "arg_max" in kql


def test_mitigations_are_advisory(tools: IntelTools) -> None:
    recs = tools.mitigation_recommendations(technique="t1190")
    assert recs["advisory"] is True and recs["by_technique"]["T1190"]
    assert any("auto-block" in g for g in recs["general"])
    sub = tools.mitigation_recommendations(technique="T1595.003")
    assert sub["by_technique"]["T1595.003"]  # parent technique guidance applies


def test_frameworks_and_provenance_respect_scope(tools: IntelTools) -> None:
    fws = {f["framework"]: f for f in tools.list_frameworks()["items"]}
    assert "artex" in fws and fws["artex"]["rules"] >= 1
    ids = {s["id"] for s in tools.source_provenance()["items"]}
    assert "client-a" not in ids and "pub-reviewed" in ids
    assert tools.source_provenance("client-a")["items"] == []


def test_allowed_scopes_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    assert mcp_server.allowed_scopes_from_env() == ["public"]
    monkeypatch.setenv("HAIDR_TIX_MCP_ALLOWED_SCOPES", " public , private:soc ,")
    assert mcp_server.allowed_scopes_from_env() == ["public", "private:soc"]


# -- MCP server wiring (requires the optional 'mcp' extra) -------------------------------


def _result_payload(result: Any) -> dict[str, Any]:
    if isinstance(result, tuple):  # mcp 1.x: (content, structured)
        result = result[0]
    content = getattr(result, "content", result)
    return json.loads(content[0].text)  # type: ignore[no-any-return]


def test_server_registers_read_only_tools(tools: IntelTools, seeded: Seeded) -> None:
    pytest.importorskip("mcp")
    srv = mcp_server.build_server(tools)

    async def go() -> tuple[list[Any], Any, Any]:
        listed = await srv.list_tools()
        hidden = await srv.call_tool("get_indicator", {"indicator": seeded.private_stix})
        search = await srv.call_tool("search_indicators", {"query": "example"})
        return listed, hidden, search

    listed, hidden, search = asyncio.run(go())
    assert {t.name for t in listed} == set(mcp_server.TOOL_NAMES)
    for t in listed:
        ann = t.annotations.model_dump(by_alias=True)
        assert ann["readOnlyHint"] is True and ann["destructiveHint"] is False, t.name
    assert _result_payload(hidden) == {"found": False}
    assert _values(_result_payload(search)) == {"approved.example.com", "unreviewed.example.com"}


def test_http_gate_requires_api_key(tmp_path: Path) -> None:
    keys_file = tmp_path / "keys.yaml"
    key = add_key_to_file(keys_file, name="agent", role="reader")

    async def ok(_request: Any) -> PlainTextResponse:
        return PlainTextResponse("ok")

    inner = Starlette(routes=[Route("/mcp", ok, methods=["GET", "POST"])])
    client = TestClient(mcp_server.ApiKeyGate(inner, ApiKeyStore.from_file(keys_file)))
    assert client.get("/mcp").status_code == 401
    assert client.get("/mcp", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.post("/mcp", headers={"X-API-Key": key + "x"}).status_code == 401
    r = client.get("/mcp", headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 200 and r.text == "ok"
    assert client.post("/mcp", headers={"X-API-Key": key}).status_code == 200


def test_http_transport_refuses_without_keys(monkeypatch: pytest.MonkeyPatch, mcp_settings: Settings) -> None:
    pytest.importorskip("mcp")
    monkeypatch.setattr(
        mcp_server, "get_settings", lambda: mcp_settings.model_copy(update={"api_keys_file": None})
    )
    with pytest.raises(RuntimeError, match="without API keys"):
        mcp_server.run("streamable-http")
    with pytest.raises(ValueError):
        mcp_server.run("sse")

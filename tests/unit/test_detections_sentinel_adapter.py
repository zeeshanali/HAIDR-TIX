"""Sentinel TAXII-connector helper and the optional upload-API payload builder (no network)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from haidr_tix.adapters.sentinel import taxii_connector as tc
from haidr_tix.adapters.sentinel import upload_api as ua
from haidr_tix.config.settings import Settings
from haidr_tix.registry.identifiers import haidr_identity_id

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "detections"
API_ROOT = "b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b"


def bundle() -> dict:
    return json.loads((FIX / "stix_bundle.json").read_text())


# ---------------------------------------------------------------- connector
def test_connector_values_match_taxii_docs(settings: Settings) -> None:
    v = tc.connector_values(settings, server_url="https://taxii.example.org/")
    assert v.api_root_url == f"https://taxii.example.org/taxii2/{API_ROOT}/"
    assert v.collection_name == "haidr-curated-high-confidence"
    assert v.collection_id == "a9d91bfb-d0fa-5a50-af05-709e2a4fcef3"
    assert v.username == "haidr-reader"
    assert v.polling_frequency == "Once an hour"
    assert v.warnings == ()
    text = v.render()
    assert "Threat Intelligence - TAXII" in text and v.friendly_name in text
    other = tc.connector_values(
        settings, collection="haidr-agentic-indicators", server_url="https://taxii.example.org"
    )
    assert other.collection_id == "f10768be-4582-50d3-890f-94dc538be23a"


def test_connector_placeholder_and_warnings(settings: Settings) -> None:
    v = tc.connector_values(settings, collection="staging")
    assert v.api_root_url.startswith("https://<TAXII_HOST>/")
    assert any("server URL" in w for w in v.warnings)
    assert any("private collection" in w for w in v.warnings)
    behavioural = tc.connector_values(
        settings, collection="haidr-behavioral", server_url="https://t.example.org"
    )
    assert any("behavioural objects" in w for w in behavioural.warnings)


def test_connector_env_override_and_api_root_setting(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(
        "HAIDR_TIX_COLLECTION_HAIDR_CURATED_HIGH_CONFIDENCE_ID", "00000000-0000-4000-8000-000000000001"
    )
    s = settings.model_copy(update={"taxii_api_root_url": "https://taxii.example.org/custom/root"})
    v = tc.connector_values(s)
    assert v.collection_id == "00000000-0000-4000-8000-000000000001"
    assert v.api_root_url == "https://taxii.example.org/custom/root/"


@pytest.mark.parametrize(
    "url",
    [
        "http://taxii.example.org",
        "https://user:pw@taxii.example.org",
        "https://taxii.example.org/?x=1",
        "ftp://x",
    ],
)
def test_connector_rejects_unsafe_urls(settings: Settings, url: str) -> None:
    with pytest.raises(tc.ConnectorConfigError):
        tc.connector_values(settings, server_url=url)


def test_connector_rejects_unknown_values(settings: Settings) -> None:
    with pytest.raises(tc.ConnectorConfigError):
        tc.connector_values(settings, collection="nope")
    with pytest.raises(tc.ConnectorConfigError):
        tc.connector_values(settings, polling_frequency="Every second")
    with pytest.raises(tc.ConnectorConfigError):
        tc.connector_values(settings, import_from="Forever")


# --------------------------------------------------------------- upload API
def test_payloads_put_shared_objects_first_and_skip_invalid() -> None:
    plan = ua.build_payloads(bundle())
    assert len(plan.payloads) == 1
    objs = plan.payloads[0]["stixobjects"]
    assert [o["type"] for o in objs[:2]] == ["identity", "marking-definition"]
    assert objs[0]["id"] == haidr_identity_id()
    assert plan.counts == {"identity": 1, "indicator": 2, "marking-definition": 1}
    skipped = dict(plan.skipped)
    assert "pattern" in skipped["indicator--33333333-3333-4333-8333-333333333333"]
    assert "not uploaded" in skipped["note--44444444-4444-4444-8444-444444444444"]
    assert plan.payloads[0]["sourcesystem"] == "HAIDR-TIX"


def test_payloads_are_batched_at_most_100() -> None:
    base = bundle()["objects"][2]
    objects = [
        dict(
            base,
            id=f"indicator--{i:08d}-0000-4000-8000-000000000000",
            pattern=f"[ipv4-addr:value = '192.0.2.{i % 250}']",
        )
        for i in range(250)
    ]
    plan = ua.build_payloads(objects)
    assert [len(p["stixobjects"]) for p in plan.payloads] == [100, 100, 50]
    small = ua.build_payloads(objects, ua.SentinelUploadConfig(batch_size=30))
    assert max(len(p["stixobjects"]) for p in small.payloads) == 30
    with pytest.raises(ValueError):
        ua.SentinelUploadConfig(batch_size=101)


def test_review_package(tmp_path: Path) -> None:
    plan = ua.build_payloads(bundle())
    files = ua.write_review_package(plan, tmp_path)
    assert [f.name for f in files] == ["payload-0001.json", "REVIEW.md", "SHA256SUMS"]
    review = (tmp_path / "REVIEW.md").read_text()
    assert "Nothing has been sent" in review and "<WORKSPACE_ID>" in review
    assert "https://tix.haidr.net" in review
    for line in (tmp_path / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ")
        assert hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() == digest


def test_config_validation() -> None:
    with pytest.raises(ValueError):
        ua.SentinelUploadConfig(workspace_id="not-a-guid")
    with pytest.raises(ValueError):
        ua.SentinelUploadConfig(endpoint="http://api.example.org/{workspace_id}")
    with pytest.raises(ValueError):
        ua.SentinelUploadConfig(object_types=["note"])
    cfg = ua.SentinelUploadConfig(endpoint="https://api.example.org/{workspace_id}/upload")
    with pytest.raises(ua.UploadRefused, match="allowed_hosts"):
        cfg.url()
    assert ua.SentinelUploadConfig().enabled is False


class FakeTransport:
    def __init__(self, statuses: list[int]) -> None:
        self.statuses = statuses
        self.calls: list[tuple[str, dict, dict]] = []

    def post(self, url: str, *, json: dict, headers: dict) -> tuple[int, str]:
        self.calls.append((url, json, dict(headers)))
        return self.statuses[len(self.calls) - 1], "{}"


WS = "00000000-0000-4000-8000-0000000000aa"


@pytest.mark.parametrize(
    ("config", "approved", "transport", "message"),
    [
        (ua.SentinelUploadConfig(workspace_id=WS), True, FakeTransport([200]), "disabled"),
        (ua.SentinelUploadConfig(enabled=True, workspace_id=WS), False, FakeTransport([200]), "approval"),
        (ua.SentinelUploadConfig(enabled=True), True, FakeTransport([200]), "workspace_id"),
        (ua.SentinelUploadConfig(enabled=True, workspace_id=WS), True, None, "no transport"),
    ],
)
def test_send_refuses_without_every_control(config, approved, transport, message) -> None:
    plan = ua.build_payloads(bundle())
    with pytest.raises(ua.UploadRefused, match=message):
        ua.send(plan, config, approved=approved, transport=transport, token_provider=lambda: "token")
    if transport is not None:
        assert transport.calls == []


def test_send_with_every_control_and_stop_on_error() -> None:
    base = bundle()["objects"][2]
    objects = [dict(base, id=f"indicator--{i:08d}-0000-4000-8000-000000000000") for i in range(250)]
    plan = ua.build_payloads(objects)
    transport = FakeTransport([200, 429, 200])
    cfg = ua.SentinelUploadConfig(enabled=True, workspace_id=WS)
    results = ua.send(plan, cfg, approved=True, transport=transport, token_provider=lambda: "synthetic-token")
    assert [r.status_code for r in results] == [200, 429]  # stops at the first failure
    url, payload, headers = transport.calls[0]
    assert url.startswith(f"https://api.ti.sentinel.azure.com/workspaces/{WS}/") and "api-version=" in url
    assert headers["Authorization"] == "Bearer synthetic-token"
    assert len(payload["stixobjects"]) == 100

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from haidr_tix.api import data
from haidr_tix.api.app import create_app
from haidr_tix.api.config import ApiSettings
from haidr_tix.config.settings import Settings
from haidr_tix.registry.db import make_engine
from haidr_tix.registry.models import AuditLog, Indicator
from tests.unit._api_support import RAW_MARKER, SESSION_SECRET, ApiEnv, FakeService, api_env, build_env  # noqa: F401

READ_ENDPOINTS = [
    "/api/v1/whoami",
    "/api/v1/sources",
    "/api/v1/sources/pub-reviewed",
    "/api/v1/indicators",
    "/api/v1/indicators/stats",
    "/api/v1/review/queue",
    "/api/v1/rules",
    "/api/v1/publications",
    "/api/v1/system/health",
    "/api/v1/system/jobs",
    "/api/v1/system/freshness",
    "/api/v1/public/indicators",
    "/metrics",
]
ADMIN_ENDPOINTS = ["/api/v1/system/audit", "/api/v1/system/audit/verify"]


@pytest.mark.parametrize("path", READ_ENDPOINTS + ADMIN_ENDPOINTS)
def test_anonymous_is_rejected(env: ApiEnv, path: str) -> None:
    r = env.client.get(path)
    assert r.status_code == 401
    assert r.headers.get("www-authenticate") == "Bearer"


@pytest.mark.parametrize("path", READ_ENDPOINTS)
@pytest.mark.parametrize("role", ["reader", "analyst", "admin"])
def test_read_endpoints_for_every_role(env: ApiEnv, path: str, role: str) -> None:
    assert env.client.get(path, headers=env.h(role)).status_code == 200


@pytest.mark.parametrize("path", ADMIN_ENDPOINTS)
def test_admin_only_endpoints(env: ApiEnv, path: str) -> None:
    assert env.client.get(path, headers=env.h("reader")).status_code == 403
    assert env.client.get(path, headers=env.h("analyst")).status_code == 403
    assert env.client.get(path, headers=env.h("admin")).status_code == 200


def test_invalid_key_and_x_api_key_header(env: ApiEnv) -> None:
    assert env.client.get("/api/v1/whoami", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert (
        env.client.get("/api/v1/whoami", headers={"Authorization": "Basic Zm9vOmJhcg=="}).status_code == 401
    )
    r = env.client.get("/api/v1/whoami", headers={"X-API-Key": env.keys["analyst"]})
    assert r.json() == {"name": "analyst-key", "role": "analyst"}


def test_review_requires_analyst_and_reason(env: ApiEnv) -> None:
    url = f"/api/v1/indicators/{env.seeded.public_pending}/review"
    body = {"decision": "approve", "reason": "verified against original report"}
    assert env.client.post(url, json=body).status_code == 401
    assert env.client.post(url, json=body, headers=env.h("reader")).status_code == 403
    assert (
        env.client.post(url, json={"decision": "approve", "reason": ""}, headers=env.h("analyst")).status_code
        == 422
    )
    assert (
        env.client.post(
            url, json={"decision": "malicious", "reason": "x" * 5}, headers=env.h("analyst")
        ).status_code
        == 422
    )
    r = env.client.post(url, json=body, headers=env.h("analyst"))
    assert r.status_code == 200, r.text
    assert r.json()["approval_status"] == "approved"
    assert FakeService.calls[-1][2]["analyst"] == "analyst-key"
    with env.session_factory() as s:
        assert s.get(Indicator, env.seeded.public_pending).approval_status == "approved"
        assert s.execute(select(AuditLog).where(AuditLog.action == "review.approve")).scalar_one()


def test_review_unknown_indicator_404(env: ApiEnv) -> None:
    r = env.client.post("/api/v1/indicators/does-not-exist/review",
                        json={"decision": "reject", "reason": "nope"}, headers=env.h("admin"))  # fmt: skip
    assert r.status_code == 404


def test_revoke(env: ApiEnv) -> None:
    url = f"/api/v1/indicators/{env.seeded.public_approved}/revoke"
    assert (
        env.client.post(url, json={"reason": "upstream retracted"}, headers=env.h("reader")).status_code
        == 403
    )
    r = env.client.post(url, json={"reason": "upstream retracted"}, headers=env.h("analyst"))
    assert r.status_code == 200 and r.json()["revoked"] is True


def test_review_service_unavailable_returns_503(
    tmp_path: Path, settings: Settings, engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    e = build_env(tmp_path, settings, engine, session_factory)

    def broken(*_: object) -> object:
        raise NotImplementedError

    e.client.app.state.haidr.service_factory = broken  # type: ignore[attr-defined]
    r = e.client.post(
        f"/api/v1/indicators/{e.seeded.public_pending}/review",
        json={"decision": "approve", "reason": "looks right"},
        headers=e.h("analyst"),
    )
    assert r.status_code == 503


def test_indicator_detail_provenance_and_raw_by_role(env: ApiEnv) -> None:
    url = f"/api/v1/indicators/{env.seeded.public_approved}"
    reader = env.client.get(url, headers=env.h("reader")).json()
    assert reader["provenance"]["independent_reports"] == 1
    assert reader["assertions"][0]["evidence"][0]["url"] == "https://research.example.com/report-1"
    assert "raw" not in reader["assertions"][0]
    assert RAW_MARKER not in str(reader)
    analyst = env.client.get(url, headers=env.h("analyst")).json()
    assert analyst["assertions"][0]["raw"] == {"note": RAW_MARKER}
    by_stix = env.client.get(f"/api/v1/indicators/{env.seeded.public_approved_stix}", headers=env.h("reader"))
    assert by_stix.status_code == 200
    assert env.client.get("/api/v1/indicators/nope", headers=env.h("reader")).status_code == 404
    assert env.client.get("/api/v1/indicators/bad%20id", headers=env.h("reader")).status_code == 422


def test_indicator_filters_and_pagination_caps(env: ApiEnv) -> None:
    h = env.h("reader")
    assert env.client.get("/api/v1/indicators?limit=501", headers=h).status_code == 422
    assert env.client.get("/api/v1/indicators?limit=0", headers=h).status_code == 422
    assert env.client.get("/api/v1/indicators?offset=-1", headers=h).status_code == 422
    assert env.client.get("/api/v1/indicators?status=bogus", headers=h).status_code == 422
    r = env.client.get("/api/v1/indicators?limit=2", headers=h).json()
    assert len(r["items"]) == 2 and r["total"] == 5
    r = env.client.get("/api/v1/indicators?scope=private:client-a", headers=h).json()
    assert [i["value"] for i in r["items"]] == ["client-only.example.com"]
    r = env.client.get("/api/v1/indicators?approval=pending", headers=h).json()
    assert r["total"] == 1
    r = env.client.get("/api/v1/indicators?framework=ARTEX&limit=1", headers=h).json()
    assert r["total"] == 5 and len(r["items"]) == 1
    r = env.client.get("/api/v1/indicators?q=50%25_%5C", headers=h).json()  # LIKE metacharacters are literal
    assert r["total"] == 0


def test_page_size_respects_api_setting(
    tmp_path: Path, settings: Settings, engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    e = build_env(tmp_path, settings, engine, session_factory, max_page_size=2)
    assert len(e.client.get("/api/v1/indicators?limit=500", headers=e.h("reader")).json()["items"]) == 2


def test_stats_queue_rules_publications(env: ApiEnv) -> None:
    h = env.h("reader")
    st = env.client.get("/api/v1/indicators/stats", headers=h).json()
    assert st["total"] == 5 and st["by_framework"]["artex"] == 5
    assert sum(b["count"] for b in st["confidence_histogram"]) == 5
    q = env.client.get("/api/v1/review/queue", headers=h).json()
    assert q["counts"]["pending_reviews"] == 1 and q["counts"]["open_conflicts"] == 1
    assert q["counts"]["failed_publication_checkpoints"] == 1
    rules = env.client.get("/api/v1/rules", headers=h).json()
    sen = next(r for r in rules["items"] if r["rule_id"] == "haidr-sen-001")
    assert sen["version"] == "1.1.0" and sen["change"] == "changed" and sen["versions"] == ["1.0.0", "1.1.0"]
    assert rules["platforms"] == ["sentinel", "suricata"] and rules["new"] == 1
    pubs = env.client.get("/api/v1/publications", headers=h).json()
    assert pubs["failures"][0]["error"] == "connection refused"
    assert pubs["failed_objects"][0]["attempts"] == 2
    assert any("Sentinel" in c["consumer"] for c in pubs["consumer_compatibility"])


def test_sources_view(env: ApiEnv) -> None:
    items = {s["id"]: s for s in env.client.get("/api/v1/sources", headers=env.h("reader")).json()["items"]}
    assert items["pub-reviewed"]["health"] == "ok" and items["pub-reviewed"]["license"]["reviewed"] is True
    assert items["pub-reviewed"]["next_run_estimate"] is not None
    assert (
        items["disabled-src"]["health"] == "disabled" and items["disabled-src"]["next_run_estimate"] is None
    )
    assert items["pub-unreviewed"]["health"] == "failing"
    assert env.client.get("/api/v1/sources/missing-src", headers=env.h("reader")).status_code == 404


def test_system_endpoints(env: ApiEnv) -> None:
    h = env.h("admin")
    health = env.client.get("/api/v1/system/health", headers=h).json()
    assert health["database"]["ok"] is True and "artifacts" in health["storage"]
    jobs = env.client.get("/api/v1/system/jobs", headers=h).json()
    assert jobs["jobs"][0]["job"] == "indicators" and jobs["fetch_runs"][0]["source_id"] == "pub-reviewed"
    assert env.client.get("/api/v1/system/audit/verify", headers=h).json()["ok"] is True
    assert env.client.get("/api/v1/system/audit", headers=h).json()["items"][0]["action"] == "seed"


# ------------------------------------------------------------------ public feed
def test_public_feed_never_exposes_private_unapproved_or_raw(env: ApiEnv) -> None:
    body = env.client.get("/api/v1/public/indicators", headers=env.h("reader")).json()
    text = str(body)
    for forbidden in ("client-only.example.com", "pending.example.com", "revoked.example.com", RAW_MARKER,
                      "private:", "assertions", "confidence_rationale"):  # fmt: skip
        assert forbidden not in text
    for item in body["items"]:
        assert set(item) <= set(data._PUBLIC_FIELDS)


def test_conservative_public_selector(env: ApiEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(data, "_governed_public_records", lambda *_: None)
    body = env.client.get("/api/v1/public/indicators", headers=env.h("reader")).json()
    # only the approved indicator whose every source is public, reviewed and redistributable
    assert [i["value"] for i in body["items"]] == ["approved.example.com"]
    assert body["items"][0]["attributions"] == ["pub-reviewed"]
    assert body["items"][0]["references"][0]["url"] == "https://research.example.com/report-1"


def test_governed_records_are_filtered_defensively(env: ApiEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from haidr_tix.governance import eligibility

    leaked = SimpleNamespace(scope="private:client-a", revoked=False, approval_status="approved")
    monkeypatch.setattr(eligibility, "select_export_records", lambda *a, **k: [leaked], raising=False)
    items = data._governed_public_records(env.session_factory(), env.settings)
    assert items == [] or items is None


def test_public_feed_anonymous_only_when_enabled(
    tmp_path: Path, settings: Settings, engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    e = build_env(tmp_path, settings, engine, session_factory, public_read=True)
    assert e.client.get("/api/v1/public/indicators").status_code == 200
    assert e.client.get("/api/v1/indicators").status_code == 401  # admin API stays protected
    assert (
        e.client.get("/api/v1/public/indicators", headers={"Authorization": "Bearer bad"}).status_code == 401
    )


# ---------------------------------------------------------- health / metrics
def test_health_and_readiness(env: ApiEnv) -> None:
    assert env.client.get("/healthz").json()["status"] == "ok"
    r = env.client.get("/readyz")
    assert r.status_code == 200 and r.json()["migrations"] == "unmanaged"


def test_readiness_when_database_down(tmp_path: Path) -> None:
    s = Settings(data_dir=tmp_path / "var", sources_file=tmp_path / "none.yaml")
    bad = make_engine(f"sqlite:///{tmp_path}/missing-dir/sub/x.db")
    app = create_app(s, api_settings=ApiSettings(session_secret=SESSION_SECRET), engine=bad)
    with TestClient(app) as c:
        r = c.get("/readyz")
        assert r.status_code == 503 and r.json()["database"] == "unavailable"
        assert c.get("/healthz").status_code == 200


def test_readiness_unmanaged_schema_not_ready_in_production(
    tmp_path: Path, settings: Settings, engine: Engine
) -> None:
    s = settings.model_copy(update={"environment": "production", "test_mode_allow_reserved": False})
    app = create_app(s, api_settings=ApiSettings(session_secret=SESSION_SECRET), engine=engine)
    with TestClient(app) as c:
        assert c.get("/readyz").status_code == 503


def test_metrics_include_registry_gauges(env: ApiEnv) -> None:
    text = env.client.get("/metrics", headers=env.h("reader")).text
    assert 'haidr_tix_indicators{scope="public",status="active",tier="high"}' in text
    assert "haidr_tix_source_last_success_timestamp_seconds" in text


def test_metrics_anonymous_option(
    tmp_path: Path, settings: Settings, engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    e = build_env(tmp_path, settings, engine, session_factory, metrics_anonymous=True)
    assert e.client.get("/metrics").status_code == 200


def test_openapi_documented_and_docs_disabled_in_production(
    env: ApiEnv, settings: Settings, engine: Engine
) -> None:
    spec = env.client.get("/openapi.json").json()
    tags = {t["name"] for t in spec["tags"]}
    assert {"public feed", "intelligence", "review", "system"} <= tags
    assert "/admin/login" not in spec["paths"]
    prod = settings.model_copy(update={"environment": "production", "test_mode_allow_reserved": False})
    app = create_app(prod, api_settings=ApiSettings(session_secret=SESSION_SECRET), engine=engine)
    with TestClient(app) as c:
        assert c.get("/docs").status_code == 404
        assert c.get("/openapi.json").status_code == 404


def test_security_headers_on_api(env: ApiEnv) -> None:
    r = env.client.get("/api/v1/whoami", headers=env.h("reader"))
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_review_and_revoke_through_real_registry_service(
    tmp_path: Path, settings: Settings, engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    """End to end with the default service factory (no fake): decisions reach the public feed."""
    e = build_env(tmp_path, settings, engine, session_factory, service_factory=None)
    pending, approved = e.seeded.public_pending, e.seeded.public_approved
    with e.client as c:
        r = c.post(
            f"/api/v1/indicators/{pending}/review",
            headers=e.h("analyst"),
            json={"decision": "approve", "reason": "Confirmed by two independent reports"},
        )
        assert r.status_code == 200, r.text
        r = c.post(
            f"/api/v1/indicators/{approved}/revoke",
            headers=e.h("analyst"),
            json={"reason": "Infrastructure reassigned"},
        )
        assert r.status_code == 200, r.text
        feed = {i["value"] for i in c.get("/api/v1/public/indicators", headers=e.h("reader")).json()["items"]}
    with session_factory() as s:
        assert s.get(Indicator, pending).approval_status == "approved"
        assert s.get(Indicator, approved).revoked is True
        actions = set(s.execute(select(AuditLog.action)).scalars())
    assert "pending.example.com" in feed and "approved.example.com" not in feed
    assert "client-only.example.com" not in feed and "unreviewed.example.com" not in feed
    assert any("review" in a for a in actions) and any("revoke" in a for a in actions)

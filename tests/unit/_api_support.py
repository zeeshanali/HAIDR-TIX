"""Shared helpers and fixtures for API, dashboard, MCP and assistant tests (synthetic data only)."""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from haidr_tix.api.app import create_app
from haidr_tix.api.auth import add_key_to_file
from haidr_tix.api.config import ApiSettings
from haidr_tix.config.settings import Settings
from haidr_tix.governance import audit
from haidr_tix.registry.models import (
    Assertion,
    Conflict,
    DetectionRuleRecord,
    EvidenceLink,
    FetchRun,
    Indicator,
    JobRun,
    Publication,
    PublicationCheckpoint,
    Source,
)

RAW_MARKER = "SECRET-RAW-UPSTREAM-MARKER"
# Generated per test run: no secret-looking literals are committed.
SESSION_SECRET = secrets.token_urlsafe(48)
NOW = datetime.now(UTC)


@dataclass
class Seeded:
    public_approved: str
    public_pending: str
    private_approved: str
    public_unreviewed_source: str
    public_revoked: str
    public_approved_stix: str
    private_stix: str


def _ind(session: Session, iid: str, scope: str, value: str, **kw: Any) -> Indicator:
    ind = Indicator(
        id=iid,
        scope=scope,
        observable_type=kw.pop("observable_type", "domain-name"),
        value=value,
        pattern=f"[domain-name:value = '{value}']",
        name=f"Synthetic {value}",
        stix_id=f"indicator--{iid}",
        frameworks=kw.pop("frameworks", ["artex"]),
        attack_techniques=kw.pop("attack_techniques", ["T1190"]),
        confidence=kw.pop("confidence", 85),
        tier=kw.pop("tier", "high"),
        first_seen=NOW - timedelta(days=3),
        last_seen=NOW - timedelta(hours=2),
        valid_from=NOW - timedelta(days=3),
        valid_until=NOW + timedelta(days=60),
        tlp=kw.pop("tlp", "clear"),
        redistribution=kw.pop("redistribution", "attribution_required"),
        **kw,
    )
    session.add(ind)
    return ind


def _assert(session: Session, ind: Indicator, source_id: str) -> None:
    a = Assertion(
        id=f"a-{ind.id}-{source_id}",
        indicator_id=ind.id,
        source_id=source_id,
        upstream_ref=f"up-{ind.id}",
        content_hash="0" * 64,
        raw={"note": RAW_MARKER},
        normalized={"value": ind.value},
        source_confidence=80,
        frameworks=list(ind.frameworks),
        evidence=[{"source_name": "Example Research", "url": "https://research.example.com/report-1"}],
        evidence_keys=["url:https://research.example.com/report-1"],
    )
    session.add(a)
    session.flush()
    session.add(
        EvidenceLink(
            assertion_id=a.id,
            evidence_key="url:https://research.example.com/report-1",
            source_name="Example Research",
            url="https://research.example.com/report-1",
        )
    )


def seed(session: Session) -> Seeded:
    session.add_all(
        [
            Source(id="pub-reviewed", name="Public reviewed", adapter="stix_bundle", scope="public",
                   reliability="B", license_spdx="MIT", redistribution="attribution_required",
                   license_reviewed=True, tlp="clear", last_success_at=NOW - timedelta(hours=1),
                   last_attempt_at=NOW - timedelta(hours=1)),
            Source(id="pub-unreviewed", name="Public unreviewed", adapter="stix_bundle", scope="public",
                   reliability="C", license_spdx="MIT", redistribution="attribution_required",
                   license_reviewed=False, tlp="clear", consecutive_failures=4,
                   last_attempt_at=NOW - timedelta(hours=5), last_error="upstream timeout (synthetic)"),
            Source(id="client-a", name="Client A private", adapter="local_fixture", scope="private:client-a",
                   reliability="A", redistribution="prohibited", license_reviewed=True, tlp="amber"),
        ]
    )  # fmt: skip
    session.flush()
    a = _ind(session, "11111111-1111-4111-8111-111111111111", "public", "approved.example.com",
             approval_status="approved")  # fmt: skip
    b = _ind(session, "22222222-2222-4222-8222-222222222222", "public", "pending.example.com",
             approval_status="pending", tier="contextual", confidence=60)  # fmt: skip
    c = _ind(session, "33333333-3333-4333-8333-333333333333", "private:client-a", "client-only.example.com",
             approval_status="approved", tlp="amber", redistribution="prohibited")  # fmt: skip
    d = _ind(session, "44444444-4444-4444-8444-444444444444", "public", "unreviewed.example.com",
             approval_status="approved")  # fmt: skip
    e = _ind(session, "55555555-5555-4555-8555-555555555555", "public", "revoked.example.com",
             approval_status="approved", status="revoked", revoked=True, revoked_at=NOW)  # fmt: skip
    session.flush()
    _assert(session, a, "pub-reviewed")
    _assert(session, b, "pub-reviewed")
    _assert(session, c, "client-a")
    _assert(session, d, "pub-unreviewed")
    _assert(session, e, "pub-reviewed")
    session.add(Conflict(indicator_id=b.id, kind="framework_mismatch", details={"a": "artex", "b": "strix"}))
    session.add_all(
        [
            DetectionRuleRecord(rule_id="haidr-sen-001", version="1.0.0", platform="sentinel",
                                rule_format="kql", title="Web request burst", source="haidr-tix",
                                sha256="a" * 64,
                                frameworks=["artex"], attack_techniques=["T1190", "T1595.003"],
                                required_telemetry=["W3CIISLog"], status="experimental",
                                validation_status="static", license="Apache-2.0",
                                last_update=NOW - timedelta(days=30),
                                meta={"false_positives": "Load tests and vulnerability scanners"}),
            DetectionRuleRecord(rule_id="haidr-sen-001", version="1.1.0", platform="sentinel",
                                rule_format="kql", title="Web request burst", source="haidr-tix",
                                sha256="b" * 64,
                                frameworks=["artex"], attack_techniques=["T1190", "T1595.003"],
                                required_telemetry=["W3CIISLog"], status="experimental",
                                validation_status="static", license="Apache-2.0", last_update=NOW),
            DetectionRuleRecord(rule_id="haidr-sur-001", version="1.0.0", platform="suricata",
                                rule_format="suricata", title="Framework UA marker", source="haidr-tix",
                                sha256="c" * 64, frameworks=["artex"], attack_techniques=["T1595.002"],
                                status="experimental", validation_status="syntax", last_update=NOW),
        ]
    )  # fmt: skip
    pub = Publication(collection="haidr-agentic-indicators", target="taxii:staging", status="failed",
                      object_count=3, failed_count=3, error="connection refused")  # fmt: skip
    session.add(pub)
    session.flush()
    session.add(PublicationCheckpoint(target="taxii:staging", collection="haidr-agentic-indicators",
                                      stix_id=a.stix_id, stix_modified="2026-12-01T00:00:00.000Z",
                                      status="failed", publication_id=pub.id, attempts=2,
                                      last_error="503"))  # fmt: skip
    session.add(JobRun(job="indicators", status="success", finished_at=NOW))
    session.add(FetchRun(source_id="pub-reviewed", status="success", assertions_seen=3, finished_at=NOW))
    audit.append(session, actor="system", action="seed", entity_type="test", entity_id="1")
    session.commit()
    return Seeded(a.id, b.id, c.id, d.id, e.id, a.stix_id, c.stix_id)


class FakeService:
    """Stands in for RegistryService.review/revoke (records calls, applies a minimal effect)."""

    calls: list[tuple[str, str, dict[str, Any]]] = []

    def __init__(self, session: Session, settings: Settings, actor: str) -> None:
        self.session = session
        self.actor = actor

    def review(self, indicator_id: str, *, decision: str, analyst: str, reason: str,
               review_due_at: datetime | None = None) -> Indicator:  # fmt: skip
        FakeService.calls.append(
            ("review", indicator_id, {"decision": decision, "analyst": analyst, "reason": reason})
        )
        ind = self.session.get(Indicator, indicator_id)
        assert ind is not None
        mapping = {
            "approve": "approved",
            "reject": "rejected",
            "false_positive": "false_positive",
            "reset": "pending",
        }
        ind.approval_status = mapping[decision]
        audit.append(self.session, actor=analyst, action=f"review.{decision}", entity_type="indicator",
                     entity_id=indicator_id, details={"reason": reason})  # fmt: skip
        return ind

    def revoke(self, indicator_id: str, *, analyst: str, reason: str) -> Indicator:
        FakeService.calls.append(("revoke", indicator_id, {"analyst": analyst, "reason": reason}))
        ind = self.session.get(Indicator, indicator_id)
        assert ind is not None
        ind.revoked = True
        ind.status = "revoked"
        ind.revoked_at = datetime.now(UTC)
        ind.revocation_reason = reason
        return ind


@dataclass
class ApiEnv:
    client: TestClient
    keys: dict[str, str]
    seeded: Seeded
    settings: Settings
    session_factory: sessionmaker[Session]

    def h(self, role: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.keys[role]}"}


def write_sources_yaml(path: Path) -> None:
    path.write_text(
        """version: 1
sources:
  - id: pub-reviewed
    name: Public reviewed
    owner: Example Org
    adapter: stix_bundle
    url: https://feeds.example.com/bundle.json
    allowed_hosts: [feeds.example.com]
    format: stix2.1-bundle
    reliability: B
    license: {spdx: MIT, redistribution: attribution_required, reviewed: true, reviewed_by: tester,
              reviewed_at: 2026-12-01, attribution: "Example Org (MIT)"}
  - id: disabled-src
    name: Disabled source
    owner: Example Org
    adapter: https_feed
    enabled: false
    url: https://feeds.example.com/x.json
    allowed_hosts: [feeds.example.com]
    format: json
""",
        encoding="utf-8",
    )


def build_env(
    tmp_path: Path,
    settings: Settings,
    engine: Engine,
    session_factory: sessionmaker[Session],
    *,
    public_read: bool = False,
    service_factory: Any = FakeService,
    **api_kw: Any,
) -> ApiEnv:
    keys_file = tmp_path / "api-keys.yaml"
    keys = {
        role: add_key_to_file(keys_file, name=f"{role}-key", role=role)
        for role in ("reader", "analyst", "admin")
    }
    sources = tmp_path / "sources.yaml"
    write_sources_yaml(sources)
    s = settings.model_copy(
        update={"api_keys_file": keys_file, "sources_file": sources, "api_public_read": public_read}
    )
    with session_factory() as session:
        seeded = seed(session)
    api = ApiSettings(session_secret=SESSION_SECRET, **api_kw)
    FakeService.calls = []
    app = create_app(s, api_settings=api, engine=engine, service_factory=service_factory)
    return ApiEnv(TestClient(app), keys, seeded, s, session_factory)


@pytest.fixture(name="env")
def api_env(
    tmp_path: Path, settings: Settings, engine: Engine, session_factory: sessionmaker[Session]
) -> Iterator[ApiEnv]:
    """Import ``api_env`` into a test module to make the ``env`` fixture available there."""
    e = build_env(tmp_path, settings, engine, session_factory)
    with e.client:
        yield e


def login(client: TestClient, key: str) -> None:
    page = client.get("/admin/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert token
    r = client.post(
        "/admin/login", data={"api_key": key, "csrf_token": token.group(1)}, follow_redirects=False
    )
    assert r.status_code == 303 and r.headers["location"] == "/admin/", r.text


def csrf_from(html: str) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m
    return m.group(1)

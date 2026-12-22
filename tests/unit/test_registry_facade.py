"""The public ``Registry`` facade: lifecycle, writes under the lock, reads."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import Engine, func, select

from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings
from haidr_tix.domain import SourceObject
from haidr_tix.registry.facade import Registry, load_source_definitions
from haidr_tix.registry.lock import LockHeld, writer_lock
from haidr_tix.registry.models import Assertion, AuditLog, Source
from haidr_tix.registry.service import RegistryService
from tests.unit.registry_helpers import NOW, assertion, make_policy, make_source

SOURCES = {"src-a": make_source("src-a"), "src-b": make_source("src-b")}


@pytest.fixture
def registry(settings: Settings) -> Registry:
    reg = Registry.open(
        settings, create_schema=True, policy=make_policy(), sources=SOURCES, actor="test-suite"
    )
    yield reg  # type: ignore[misc]
    reg.close()


def _seed(reg: Registry) -> None:
    reg.ingest_assertions(
        [
            assertion("src-a", "1", "203.0.113.1", frameworks=["artex"]),
            assertion("src-a", "2", "203.0.113.2", frameworks=["other"]),
            assertion("src-a", "3", "203.0.113.3", confidence=40, frameworks=[]),
        ],
        source_id="src-a",
    )


def test_ingest_query_get_and_history(registry: Registry) -> None:
    _seed(registry)
    all_public = registry.query_indicators()
    assert {r.value for r in all_public} == {"203.0.113.1", "203.0.113.2", "203.0.113.3"}
    assert [r.value for r in registry.query_indicators(framework="ARTEX")] == ["203.0.113.1"]
    assert len(registry.query_indicators(limit=2)) == 2
    assert len(registry.query_indicators(limit=2, offset=2)) == 1
    assert len(registry.query_indicators(framework="artex", offset=1)) == 0
    assert all(r.confidence >= 60 for r in registry.query_indicators(min_confidence=60))
    assert registry.query_indicators(scope="private:none") == []
    rec = all_public[0]
    assert registry.get_indicator(rec.indicator_id) == registry.get_indicator(rec.stix_id)
    assert registry.get_indicator("indicator--missing") is None
    history = registry.history(rec.stix_id)
    assert [h["version"] for h in history] == [1]
    with pytest.raises(LookupError):
        registry.history("missing")


@pytest.mark.parametrize("kw", [{"limit": 0}, {"limit": 10_001}, {"offset": -1}])
def test_query_bounds(registry: Registry, kw: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        registry.query_indicators(**kw)


def test_review_revoke_rescore_expire(registry: Registry) -> None:
    _seed(registry)
    rec = registry.query_indicators(observable_type="ipv4-addr", limit=1)[0]
    approved = registry.review(rec.indicator_id, decision="approve", analyst="test-analyst", reason="ok")
    assert approved.approval_status.value == "approved"
    revoked = registry.revoke(rec.stix_id, analyst="test-analyst", reason="sinkholed")
    assert revoked.revoked
    assert [h["version"] for h in registry.history(rec.stix_id)][-1] > 1
    assert registry.rescore_all() >= 0
    assert registry.expire() == 0
    with pytest.raises(LookupError):
        registry.review("missing", decision="approve", analyst="test-analyst", reason="x")


def test_review_object(registry: Registry) -> None:
    tool = {
        "type": "tool",
        "spec_version": "2.1",
        "id": "tool--22222222-1111-4111-8111-111111111111",
        "created": "2026-11-21T00:00:00.000Z",
        "modified": "2026-11-21T00:00:00.000Z",
        "name": "ExampleTool",
    }
    stats = registry.ingest_objects(
        [SourceObject(source_id="src-a", stix_type="tool", stix_id=tool["id"], object=tool)],
        source_id="src-a",
    )
    assert stats.assertions_new == 1
    rows = registry.review_object(tool["id"], decision="approve", analyst="test-analyst", reason="ok")
    assert [r["approval_status"] for r in rows] == ["approved"]


def test_unknown_source_is_refused(registry: Registry) -> None:
    with pytest.raises(LookupError, match="unknown source"):
        registry.ingest_assertions([assertion("src-z", "1", "203.0.113.9")], source_id="src-z")


def test_mismatched_source_is_rejected_not_stored(registry: Registry) -> None:
    stats = registry.ingest_assertions([assertion("src-b", "1", "203.0.113.9")], source_id="src-a")
    assert stats.rejected == 1 and stats.indicators_new == 0
    assert registry.query_indicators() == []


def test_failed_write_rolls_back(registry: Registry, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> bool:
        raise RuntimeError("simulated failure mid-write")

    monkeypatch.setattr(RegistryService, "_refresh", boom)
    with pytest.raises(RuntimeError, match="simulated"):
        _seed(registry)
    monkeypatch.undo()
    # nothing half-written: no indicator, no assertion, no audit entry survived
    assert registry.query_indicators() == []
    assert registry.session.execute(select(func.count()).select_from(Assertion)).scalar_one() == 0
    assert registry.session.execute(select(func.count()).select_from(AuditLog)).scalar_one() == 0


def test_writes_respect_the_single_writer_lock(registry: Registry, engine: Engine) -> None:
    with writer_lock(registry.engine, registry.settings.lock_file), pytest.raises(LockHeld):
        _seed(registry)
    _seed(registry)  # released: works again
    assert len(registry.query_indicators()) == 3


def test_create_schema_refused_in_production(tmp_path: Path) -> None:
    prod = Settings(environment="production", data_dir=tmp_path / "var", log_json=False)
    with pytest.raises(RuntimeError, match="db upgrade"):
        Registry.open(prod, create_schema=True, policy=make_policy(), sources={})


def test_context_manager_commits_and_closes(settings: Settings) -> None:
    with Registry.open(settings, create_schema=True, policy=make_policy(), sources=SOURCES) as reg:
        reg.service.upsert_source(SOURCES["src-a"])
    with Registry.open(settings, policy=make_policy(), sources=SOURCES) as reg:
        assert reg.service.counts() == {}
        assert reg.session.get(Source, "src-a") is not None


def test_source_definitions_loading(settings: Settings, tmp_path: Path) -> None:
    loaded = load_source_definitions(settings)
    assert "fixture-source" in loaded
    missing = settings.model_copy(update={"sources_file": tmp_path / "absent.yaml"})
    assert load_source_definitions(missing) == {}
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nsources:\n  - id: X\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_source_definitions(settings.model_copy(update={"sources_file": bad}))


def test_now_is_not_frozen_for_library_writes(registry: Registry) -> None:
    _seed(registry)
    rec = registry.query_indicators(limit=1)[0]
    assert rec.modified > NOW - timedelta(days=3650)

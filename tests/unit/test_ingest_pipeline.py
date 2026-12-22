"""Ingestion pipeline: dry run, last-known-good, single-writer lock, source isolation.

Uses the real registry service on a temporary SQLite database, and wrappers around
it to inject failures at precise points.
"""

from __future__ import annotations

import json
import shutil
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from haidr_tix.collectors.pipeline import default_service_factory, run_ingest
from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings
from haidr_tix.registry.db import make_engine, make_session_factory, session_scope
from haidr_tix.registry.lock import EXIT_LOCK_HELD, writer_lock
from haidr_tix.registry.models import AuditLog, FetchRun, Indicator, RawArtifactRecord, Source
from haidr_tix.sources.models import SourceDefinition, SourcesFile
from haidr_tix.sources.registry import SourceRegistry

BUNDLE = "stix/agentic-attack-detections-synthetic.json"


# ------------------------------------------------------------------ helpers
@pytest.fixture
def db(settings: Settings) -> Iterator[Engine]:
    eng = make_engine(settings.resolved_database_url)
    yield eng
    eng.dispose()


def _session(engine: Engine) -> Session:
    return make_session_factory(engine)()


def _local(source_id: str, path: Path, **overrides: Any) -> SourceDefinition:
    data: dict[str, Any] = {
        "id": source_id,
        "name": source_id,
        "owner": "Example Owner",
        "adapter": "local_fixture",
        "format": "stix2.1-bundle",
        "scope": "private:fixtures",
        "license": {"spdx": "Apache-2.0", "redistribution": "allowed"},
        "options": {"path": str(path)},
    }
    data.update(overrides)
    return SourceDefinition.model_validate(data)


def _registry(*sources: SourceDefinition) -> SourceRegistry:
    return SourceRegistry(SourcesFile(sources=list(sources)))


def _snapshot(engine: Engine) -> dict[str, Any]:
    with _session(engine) as s:
        rows = s.execute(select(Indicator.id, Indicator.status, Indicator.updated_at)).all()
        return {"indicators": sorted((r[0], r[1], str(r[2])) for r in rows)}


@pytest.fixture
def feed_copy(tmp_path: Path, fixtures_dir: Path) -> Path:
    target = tmp_path / "feed" / "bundle.json"
    target.parent.mkdir()
    shutil.copyfile(fixtures_dir / BUNDLE, target)
    return target


class FailingService:
    """Real service that raises *after* writing, to prove the transaction is rolled back."""

    def __init__(self, session: Session, policy: Any, actor: str) -> None:
        self._svc = default_service_factory(session, policy, actor)

    def upsert_source(self, source: SourceDefinition) -> Any:
        return self._svc.upsert_source(source)

    def ingest_assertions(self, *args: Any, **kwargs: Any) -> Any:
        self._svc.ingest_assertions(*args, **kwargs)
        self._svc.session.flush()
        raise RuntimeError("simulated registry failure after partial writes")

    def ingest_objects(self, *args: Any, **kwargs: Any) -> Any:  # pragma: no cover - not reached
        return self._svc.ingest_objects(*args, **kwargs)


# ------------------------------------------------------------------ dry run
def test_dry_run_writes_nothing(settings: Settings) -> None:
    result = run_ingest(settings, ["fixture-source", "fixture-csv", "fixture-ecs"], dry_run=True)
    assert result.dry_run and result.exit_code == 0
    by_id = {r.source_id: r for r in result.results}
    stix = by_id["fixture-source"]
    assert (stix.status, stix.assertions, stix.objects, stix.parse_errors) == ("dry_run", 13, 8, 4)
    assert stix.validation is not None and stix.validation["valid"] + stix.validation["rejected"] == 13
    assert stix.integrity[0]["verified"] and stix.integrity[0]["method"] == "pinned-sha256"
    assert by_id["fixture-csv"].assertions == 6 and by_id["fixture-ecs"].assertions == 5

    assert not Path(settings.resolved_database_url.removeprefix("sqlite:///")).exists()
    assert not any(settings.artifacts_dir.rglob("*"))
    assert not settings.lock_file.exists()


def test_dry_run_reports_failures_without_writing(settings: Settings, tmp_path: Path) -> None:
    reg = _registry(_local("broken-src", tmp_path / "missing.json"))
    result = run_ingest(settings, dry_run=True, registry=reg)
    assert result.results[0].status == "failed" and result.exit_code == 1
    assert not any(settings.artifacts_dir.rglob("*"))


# ------------------------------------------------------------------ success path
def test_ingest_success_then_not_modified(settings: Settings, db: Engine) -> None:
    first = run_ingest(settings, ["fixture-source"])
    res = first.results[0]
    assert res.status == "success", res.error
    assert res.stats is not None and res.stats["assertions_seen"] == 13
    assert first.exit_code == 0

    with _session(db) as s:
        src = s.get(Source, "fixture-source")
        assert src is not None and src.last_success_at is not None
        assert src.consecutive_failures == 0 and src.last_error is None
        assert src.fetch_state.get("sha256")
        run = s.get(FetchRun, res.run_id)
        assert run is not None and run.status == "success" and run.assertions_seen == 13
        assert run.rejected >= 4  # the malformed fixture objects are counted
        rec = s.execute(select(RawArtifactRecord)).scalar_one()
        assert rec.status == "parsed" and rec.integrity_verified
        stored = Path(rec.storage_path)
        assert stored.is_file() and stat.S_IMODE(stored.stat().st_mode) == 0o440
        assert s.scalar(select(func.count()).select_from(Indicator)) > 0

    second = run_ingest(settings, ["fixture-source"])
    assert second.results[0].status == "not_modified"
    with _session(db) as s:
        assert s.scalar(select(func.count()).select_from(FetchRun)) == 2


# ------------------------------------------------------------------ last-known-good
@pytest.mark.parametrize(
    ("bad_content", "expected"),
    [
        (b"{ this is not json", "parse"),
        (json.dumps({"type": "bundle", "objects": []}).encode(), "zero records"),
        (
            json.dumps(
                {"type": "bundle", "objects": [{"type": "indicator", "id": f"bad-{i}"} for i in range(10)]}
            ).encode(),
            "failed to parse",
        ),
    ],
    ids=["invalid-json", "empty-snapshot", "format-break"],
)
def test_failure_keeps_last_known_good(
    settings: Settings, db: Engine, feed_copy: Path, bad_content: bytes, expected: str
) -> None:
    good = feed_copy.read_bytes()
    reg = _registry(_local("lkg-src", feed_copy))
    assert run_ingest(settings, registry=reg).results[0].status == "success"
    before = _snapshot(db)
    with _session(db) as s:
        good_state = dict(s.get(Source, "lkg-src").fetch_state)  # type: ignore[union-attr]

    feed_copy.write_bytes(bad_content)
    failed = run_ingest(settings, registry=reg)
    res = failed.results[0]
    assert res.status == "failed" and failed.exit_code == 1
    assert expected in (res.error or "")

    assert _snapshot(db) == before  # registry untouched
    with _session(db) as s:
        src = s.get(Source, "lkg-src")
        assert src is not None
        assert src.consecutive_failures == 1 and src.last_failure_at is not None
        assert src.last_error and expected in src.last_error
        assert src.fetch_state == good_state  # checkpoint not advanced
        run = s.get(FetchRun, res.run_id)
        assert run is not None and run.status == "failed" and run.error
        rejected = (
            s.execute(select(RawArtifactRecord).where(RawArtifactRecord.status == "rejected")).scalars().all()
        )
        assert len(rejected) == 1 and rejected[0].rejection_reason
        assert Path(rejected[0].storage_path).read_bytes() == bad_content  # kept for analysis

    feed_copy.write_bytes(good)  # upstream recovers -> same content as last good
    recovered = run_ingest(settings, registry=reg).results[0]
    assert recovered.status == "not_modified"
    with _session(db) as s:
        assert s.get(Source, "lkg-src").consecutive_failures == 0  # type: ignore[union-attr]


def test_registry_failure_rolls_back_partial_writes(settings: Settings, db: Engine, feed_copy: Path) -> None:
    reg = _registry(_local("lkg-src", feed_copy))
    failed = run_ingest(settings, registry=reg, service_factory=FailingService)
    assert failed.results[0].status == "failed"
    assert "simulated registry failure" in (failed.results[0].error or "")
    with _session(db) as s:
        assert s.scalar(select(func.count()).select_from(Indicator)) == 0
        assert s.scalar(select(func.count()).select_from(RawArtifactRecord)) == 0
        src = s.get(Source, "lkg-src")
        assert src is not None and src.consecutive_failures == 1 and not src.fetch_state


def test_consecutive_failures_accumulate(settings: Settings, db: Engine, tmp_path: Path) -> None:
    reg = _registry(_local("gone-src", tmp_path / "missing.json"))
    for _ in range(3):
        assert run_ingest(settings, registry=reg).results[0].status == "failed"
    with _session(db) as s:
        assert s.get(Source, "gone-src").consecutive_failures == 3  # type: ignore[union-attr]
        statuses = s.execute(select(FetchRun.status)).scalars().all()
        assert statuses == ["failed"] * 3


# ------------------------------------------------------------------ lock
def test_lock_held_skips_without_writing(settings: Settings, db: Engine) -> None:
    from haidr_tix.registry.db import create_all

    create_all(db)
    with writer_lock(db, settings.lock_file):
        result = run_ingest(settings, ["fixture-source", "fixture-csv"])
    assert result.lock_held and result.exit_code == EXIT_LOCK_HELD
    assert {r.status for r in result.results} == {"skipped"}
    with _session(db) as s:
        assert s.scalar(select(func.count()).select_from(FetchRun)) == 0
    assert run_ingest(settings, ["fixture-csv"]).exit_code == 0  # released afterwards


# ------------------------------------------------------------------ isolation
def test_one_source_failure_never_affects_others(
    settings: Settings, db: Engine, fixtures_dir: Path, tmp_path: Path
) -> None:
    reg = _registry(
        _local("good-a", fixtures_dir / BUNDLE),
        _local("broken", tmp_path / "missing.json"),
        _local("good-b", fixtures_dir / "ecs" / "indicators.ndjson", format="ecs-ndjson"),
    )
    result = run_ingest(settings, registry=reg)
    statuses = {r.source_id: r.status for r in result.results}
    assert statuses == {"good-a": "success", "broken": "failed", "good-b": "success"}
    assert result.exit_code == 1
    with _session(db) as s:
        assert s.get(Source, "good-b").last_success_at is not None  # type: ignore[union-attr]
        assert s.get(Source, "broken").consecutive_failures == 1  # type: ignore[union-attr]


def test_scope_change_is_refused_and_recorded(settings: Settings, db: Engine, fixtures_dir: Path) -> None:
    path = fixtures_dir / BUNDLE
    assert run_ingest(settings, registry=_registry(_local("scoped", path))).exit_code == 0
    moved = _registry(_local("scoped", path, scope="public"), _local("other", path))
    result = run_ingest(settings, registry=moved)
    statuses = {r.source_id: r.status for r in result.results}
    assert statuses == {"scoped": "failed", "other": "success"}
    with _session(db) as s:
        src = s.get(Source, "scoped")
        assert src is not None and src.scope == "private:fixtures" and src.consecutive_failures == 1


# ------------------------------------------------------------------ monitor / selection
def test_monitor_source_is_stored_not_parsed(settings: Settings, db: Engine, tmp_path: Path) -> None:
    page = tmp_path / "page.html"
    page.write_text("<html><body>first</body></html>")
    reg = _registry(_local("watch", page, mode="monitor", format="html"))
    first = run_ingest(settings, registry=reg).results[0]
    assert first.status == "success" and first.assertions == 0
    page.write_text("<html><body>second</body></html>")
    changed = run_ingest(settings, registry=reg).results[0]
    assert changed.status == "changed"
    with _session(db) as s:
        assert s.scalar(select(func.count()).select_from(Indicator)) == 0
        statuses = set(s.execute(select(RawArtifactRecord.status)).scalars())
        assert statuses == {"monitor"}
        actions = s.execute(select(AuditLog.action)).scalars().all()
        assert "source.content_changed" in actions


def test_disabled_and_unknown_sources(settings: Settings) -> None:
    result = run_ingest(settings, ["fixture-disabled"], dry_run=True)
    assert result.results[0].status == "skipped" and result.exit_code == 0
    forced = run_ingest(settings, ["fixture-disabled"], dry_run=True, include_disabled=True)
    assert forced.results[0].status == "dry_run"
    with pytest.raises(ConfigError, match="unknown source"):
        run_ingest(settings, ["no-such-source"], dry_run=True)


def test_all_enabled_sources_by_schedule(settings: Settings) -> None:
    result = run_ingest(settings, dry_run=True, schedule="indicators")
    assert {r.source_id for r in result.results} == {"fixture-source", "fixture-csv", "fixture-ecs"}
    assert run_ingest(settings, dry_run=True, schedule="rules").results == []


def test_failure_messages_are_redacted(settings: Settings, db: Engine, tmp_path: Path) -> None:
    secret_path = tmp_path / "token=abcd1234secretvalue" / "feed.json"
    reg = _registry(_local("redact-src", secret_path))
    res = run_ingest(settings, registry=reg).results[0]
    assert res.status == "failed"
    with session_scope(make_session_factory(db)) as s:
        err = s.get(Source, "redact-src").last_error  # type: ignore[union-attr]
    assert err is not None and len(err) <= 2000
    assert "abcd1234secretvalue" not in err and "REDACTED" in err
    assert "abcd1234secretvalue" not in (res.error or "")

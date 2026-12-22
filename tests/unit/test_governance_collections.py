"""Collection definitions: packaged defaults, environment ids and safety validators."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings
from haidr_tix.domain import Tier
from haidr_tix.governance.collections import CollectionDefinition, get_collection, load_collections

PUBLIC = (
    "haidr-agentic-indicators",
    "haidr-curated-high-confidence",
    "haidr-behavioral",
    "haidr-emerging-hunting",
)
CURATED_ID = "0f0e0d0c-0b0a-4909-8807-060504030201"


def test_packaged_collections(settings: Settings) -> None:
    cols = load_collections(settings)
    assert set(cols) == {*PUBLIC, "staging"}
    for name in PUBLIC:
        c = cols[name]
        assert c.is_public and c.scope == "public" and c.require_approval and not c.allow_pending
    curated = cols["haidr-curated-high-confidence"]
    assert curated.enforcement_only and curated.tiers == [Tier.HIGH]
    assert curated.observable_types is not None
    assert "stix-pattern" not in {t.value for t in curated.observable_types}
    assert cols["haidr-behavioral"].carries_objects and not cols["haidr-behavioral"].carries_indicators
    assert cols["haidr-emerging-hunting"].max_age_days == 30
    staging = cols["staging"]
    assert not staging.is_public and staging.allow_pending
    assert staging.carries_indicators and staging.carries_objects
    # no real collection ids ship in the defaults
    assert all(c.taxii_collection_id is None for c in cols.values())


def test_collection_id_from_environment(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    curated = get_collection(settings, "haidr-curated-high-confidence")
    assert curated.env_var() == "HAIDR_TIX_COLLECTION_HAIDR_CURATED_HIGH_CONFIDENCE_ID"
    monkeypatch.setenv(curated.env_var(), CURATED_ID.upper())
    assert get_collection(settings, curated.name).taxii_collection_id == CURATED_ID
    monkeypatch.setenv(curated.env_var(), "not-a-uuid")
    with pytest.raises(ConfigError):
        load_collections(settings)


def test_unknown_collection(settings: Settings) -> None:
    with pytest.raises(ConfigError, match="unknown collection"):
        get_collection(settings, "nope")


def _c(**kw: Any) -> CollectionDefinition:
    data: dict[str, Any] = {"name": "test-col", "title": "Test", "visibility": "public"}
    data.update(kw)
    return CollectionDefinition.model_validate(data)


@pytest.mark.parametrize(
    "bad",
    [
        {"scope": "private:acme"},  # public collection reading a private scope
        {"allow_pending": True},  # public collection with unreviewed items
        {"require_approval": False},
        {"object_types": ["x-custom-thing"]},  # non-standard STIX types never published
        {"taxii_collection_id": "1234"},
        {"name": "Bad Name"},
        {"scope": "secret"},
        {"min_confidence": 101},
    ],
)
def test_public_collection_safety(bad: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _c(**bad)


def test_private_collection_may_include_pending() -> None:
    c = _c(visibility="private", scope="private:acme", allow_pending=True)
    assert not c.is_public and c.allow_pending


def _write_collections(tmp_path: Path, body: str) -> Settings:
    path = tmp_path / "collections.yaml"
    path.write_text(body, encoding="utf-8")
    return Settings(data_dir=tmp_path / "var", collections_file=path, log_json=False)


def test_duplicate_names_and_ids_rejected(tmp_path: Path) -> None:
    dup_names = (
        "version: 1\ncollections:\n"
        "  - {name: aa, title: A, visibility: private}\n"
        "  - {name: aa, title: B, visibility: private}\n"
    )
    with pytest.raises(ConfigError, match="duplicate"):
        load_collections(_write_collections(tmp_path, dup_names))
    dup_ids = (
        "version: 1\ncollections:\n"
        f"  - {{name: aa, title: A, visibility: private, taxii_collection_id: {CURATED_ID}}}\n"
        f"  - {{name: bb, title: B, visibility: private, taxii_collection_id: {CURATED_ID}}}\n"
    )
    with pytest.raises(ConfigError, match="share"):
        load_collections(_write_collections(tmp_path, dup_ids))


def test_custom_private_collection(tmp_path: Path) -> None:
    body = (
        "version: 1\ncollections:\n"
        "  - name: private-acme\n    title: Acme private\n    visibility: private\n"
        "    scope: private:acme\n    tiers: [high, contextual, quarantine]\n"
    )
    cols = load_collections(_write_collections(tmp_path, body))
    assert cols["private-acme"].scope == "private:acme"


def test_collections_file_must_be_a_mapping(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_collections(_write_collections(tmp_path, "- a\n"))

"""Live, read-only checks against the real upstream sources.

Skipped unless ``HAIDR_TIX_TEST_NETWORK=1``. These tests use ``--dry-run`` semantics only:
they fetch, verify, parse and validate, and never write to a database or to disk.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from haidr_tix.collectors.pipeline import run_ingest
from haidr_tix.config.settings import Settings
from haidr_tix.scheduler.jobs import JobDeps, check_sources
from haidr_tix.sources.registry import SourceRegistry

pytestmark = pytest.mark.skipif(
    os.environ.get("HAIDR_TIX_TEST_NETWORK") != "1", reason="set HAIDR_TIX_TEST_NETWORK=1 to run live checks"
)
SOURCES = Path(__file__).resolve().parents[2] / "config" / "sources.yaml"


def test_threatdefence_release_dry_run(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path / "var", sources_file=SOURCES)
    result = run_ingest(settings, ["threatdefence-agentic-attack-detections"], dry_run=True)
    res = result.results[0]
    assert res.status == "dry_run", res.error
    assert res.integrity and all(i["verified"] for i in res.integrity)
    assert res.assertions > 0 and res.parse_errors == 0
    assert not (tmp_path / "var").exists()


def test_enabled_sources_are_reachable(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path / "var", sources_file=SOURCES)
    health = check_sources(settings, JobDeps(registry=SourceRegistry.from_file(SOURCES)))
    unhealthy = {h.source_id: h.detail for h in health if not h.ok}
    assert not unhealthy

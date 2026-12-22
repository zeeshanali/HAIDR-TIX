"""Shared pytest fixtures.

All fixtures use synthetic data only: RFC 5737/3849 documentation addresses and
RFC 2606 names. Nothing here may be published to a public feed.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from haidr_tix.config.settings import Settings
from haidr_tix.registry.db import create_all, make_engine, make_session_factory
from haidr_tix.validation.rules import ValidationPolicy

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let a developer's HAIDR_TIX_* environment leak into tests."""
    for key in list(os.environ):
        if key.startswith("HAIDR_TIX_") and not key.startswith("HAIDR_TIX_TEST_"):
            monkeypatch.delenv(key, raising=False)


@pytest.fixture(autouse=True)
def _isolate_logging() -> Iterator[None]:
    """Restore the root logger after each test; CLI commands reconfigure it."""
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield
    root.handlers[:] = handlers
    root.setLevel(level)


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Isolated settings: SQLite in tmp, test-mode reserved ranges allowed."""
    s = Settings(
        data_dir=tmp_path / "var",
        sources_file=FIXTURES / "sources.test.yaml",
        test_mode_allow_reserved=True,
        log_json=False,
    )
    s.ensure_dirs()
    return s


@pytest.fixture
def engine(settings: Settings) -> Iterator[Engine]:
    eng = make_engine(settings.resolved_database_url)
    create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session_factory(engine: Engine) -> sessionmaker[Session]:
    return make_session_factory(engine)


@pytest.fixture
def session(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    s = session_factory()
    try:
        yield s
    finally:
        s.rollback()
        s.close()


@pytest.fixture
def test_validation_policy() -> ValidationPolicy:
    return ValidationPolicy(allow_reserved_for_tests=True)

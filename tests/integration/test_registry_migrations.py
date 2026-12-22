"""Alembic migrations: the schema they build is exactly the ORM metadata (no drift).

SQLite runs everywhere. The PostgreSQL variant runs only when
``HAIDR_TIX_TEST_POSTGRES_URL`` names an *empty* database (it downgrades to base,
which drops every registry table, so it refuses a database that has tables).
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import Engine, create_engine, inspect

from haidr_tix.registry.models import Base

REPO = Path(__file__).resolve().parents[2]
MIGRATIONS = "haidr_tix:registry/migrations"


def _config(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", MIGRATIONS)
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


def _drift(engine: Engine) -> list[Any]:
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn, opts={"compare_type": True})
        return list(compare_metadata(ctx, Base.metadata))


def _tables(engine: Engine) -> set[str]:
    return set(inspect(engine).get_table_names())


def _round_trip(url: str) -> None:
    engine = create_engine(url)
    try:
        command.upgrade(_config(url), "head")
        assert _tables(engine) >= set(Base.metadata.tables)
        assert _drift(engine) == []
        with engine.connect() as conn:
            assert MigrationContext.configure(conn).get_current_revision() == "0001"
        command.downgrade(_config(url), "base")
        assert _tables(engine) <= {"alembic_version"}
        command.upgrade(_config(url), "head")
        assert _drift(engine) == []
    finally:
        engine.dispose()


def test_sqlite_upgrade_has_no_drift_and_downgrades(tmp_path: Path) -> None:
    _round_trip(f"sqlite:///{tmp_path / 'registry.db'}")


def test_repo_alembic_ini_works(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'cli.db'}"
    env = {k: v for k, v in os.environ.items() if not k.startswith("HAIDR_TIX_")}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            str(REPO / "alembic.ini"),
            "-x",
            f"url={url}",
            "upgrade",
            "head",
        ],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    engine = create_engine(url)
    try:
        assert _drift(engine) == []
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_postgres_upgrade_has_no_drift() -> None:
    url = os.environ.get("HAIDR_TIX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("set HAIDR_TIX_TEST_POSTGRES_URL to an empty PostgreSQL database")
    engine = create_engine(url)
    try:
        existing = _tables(engine)
    finally:
        engine.dispose()
    if existing:
        pytest.skip("HAIDR_TIX_TEST_POSTGRES_URL must point at an empty database (this test drops tables)")
    _round_trip(url)

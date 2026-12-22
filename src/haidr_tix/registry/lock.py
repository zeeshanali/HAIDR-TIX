"""Single-writer lock (ADR-009).

PostgreSQL: session-level advisory lock held on a dedicated connection.
SQLite: exclusive non-blocking ``fcntl.flock`` on a lock file next to the data.
Acquisition never waits: a held lock raises :class:`LockHeld` so the job can exit
with status "skipped" (exit code 75) instead of queueing behind another writer.
"""

from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import Engine, text

ADVISORY_LOCK_KEY = 0x48414944  # "HAID"
EXIT_LOCK_HELD = 75  # EX_TEMPFAIL


class LockHeld(RuntimeError):
    """Another writer holds the single-writer lock."""


@contextmanager
def file_lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LockHeld(f"single-writer lock {path} is held by another process") from exc
        os.ftruncate(fd, 0)
        os.write(fd, str(os.getpid()).encode())
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


@contextmanager
def postgres_advisory_lock(engine: Engine, key: int = ADVISORY_LOCK_KEY) -> Iterator[None]:
    conn = engine.connect()
    try:
        got = conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": key}).scalar()
        if not got:
            raise LockHeld("single-writer advisory lock is held by another worker")
        try:
            yield
        finally:
            conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": key})
            conn.commit()
    finally:
        conn.close()


@contextmanager
def writer_lock(engine: Engine, lock_file: Path) -> Iterator[None]:
    """Acquire the single-writer lock appropriate for ``engine``."""
    if engine.dialect.name == "postgresql":
        with postgres_advisory_lock(engine):
            yield
    else:
        with file_lock(lock_file):
            yield

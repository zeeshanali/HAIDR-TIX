"""Content-addressed raw artifact store and quarantine records (ARCHITECTURE §4.2).

Files are stored at ``<artifacts_dir>/<source_id>/<sha256[:2]>/<sha256>`` with mode
``0o440`` (read-only, never executable), written atomically. The path is derived
only from the validated source id and the hex digest, never from upstream names,
so upstream content cannot choose where it is written.

Status lifecycle of a :class:`RawArtifactRecord`::

    quarantined -> parsed | rejected
    monitor            (monitor/lead sources: stored for analysts, never parsed)
"""

from __future__ import annotations

import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from haidr_tix.domain import RawArtifact
from haidr_tix.registry.models import RawArtifactRecord

_SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,99}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
STATUSES = frozenset({"quarantined", "parsed", "rejected", "monitor"})
FILE_MODE = 0o440


class QuarantineError(ValueError):
    """Invalid store input or a stored file failed re-verification."""


class QuarantineStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    def path_for(self, source_id: str, sha256: str) -> Path:
        if not _SOURCE_ID.match(source_id) or ".." in source_id:
            raise QuarantineError(f"invalid source id {source_id!r}")
        if not _SHA.match(sha256):
            raise QuarantineError("invalid sha256")
        return self.root / source_id / sha256[:2] / sha256

    def put(self, source_id: str, art: RawArtifact) -> Path:
        """Store ``art`` (idempotent). Returns the storage path."""
        sha = art.sha256
        path = self.path_for(source_id, sha)
        if path.exists():
            self.read(source_id, sha)  # re-verify existing content
            return path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(art.content)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, FILE_MODE)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return path

    def read(self, source_id: str, sha256: str) -> bytes:
        import hashlib

        data = self.path_for(source_id, sha256).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise QuarantineError(f"stored artifact {sha256[:16]}… failed re-verification")
        return data


def record_artifact(
    session: Session,
    *,
    source_id: str,
    run_id: str | None,
    art: RawArtifact,
    storage_path: Path,
    status: str = "quarantined",
) -> RawArtifactRecord:
    """Insert or refresh the quarantine record for ``art`` (unique per source + sha256)."""
    if status not in STATUSES:
        raise QuarantineError(f"invalid status {status!r}")
    rec = session.execute(
        select(RawArtifactRecord).where(
            RawArtifactRecord.source_id == source_id, RawArtifactRecord.sha256 == art.sha256
        )
    ).scalar_one_or_none()
    if rec is None:
        rec = RawArtifactRecord(source_id=source_id, sha256=art.sha256, name=art.name[:500])
        session.add(rec)
    rec.run_id = run_id
    rec.name = art.name[:500]
    rec.size = art.size
    rec.media_type = art.media_type[:200]
    rec.storage_path = str(storage_path)
    rec.upstream_url = art.url[:2000] if art.url else None
    rec.upstream_version = art.upstream_version[:200] if art.upstream_version else None
    rec.retrieved_at = art.retrieved_at if art.retrieved_at.tzinfo else art.retrieved_at.replace(tzinfo=UTC)
    rec.integrity_verified = art.integrity.verified
    rec.integrity_method = art.integrity.method[:40]
    rec.integrity_detail = art.integrity.detail[:2000] if art.integrity.detail else None
    rec.status = status
    rec.rejection_reason = None
    session.flush()
    return rec


def set_status(rec: RawArtifactRecord, status: str, reason: str | None = None) -> None:
    if status not in STATUSES:
        raise QuarantineError(f"invalid status {status!r}")
    rec.status = status
    rec.rejection_reason = reason[:4000] if reason else None


def utc_now() -> datetime:
    return datetime.now(UTC)

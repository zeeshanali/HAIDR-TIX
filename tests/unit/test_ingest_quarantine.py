"""Quarantine store and safe archive reading (traversal, bombs, links)."""

from __future__ import annotations

import io
import os
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from haidr_tix.collectors.base import artifact
from haidr_tix.quarantine.archive import (
    ArchiveLimits,
    UnsafeArchiveError,
    read_archive,
    read_tar_gz,
    read_zip,
)
from haidr_tix.quarantine.store import QuarantineError, QuarantineStore, record_artifact, set_status
from haidr_tix.registry.models import RawArtifactRecord, Source


# ------------------------------------------------------------------ zip
def test_zip_traversal_fixture_is_rejected(fixtures_dir: Path) -> None:
    data = (fixtures_dir / "archives" / "traversal.zip").read_bytes()
    with pytest.raises(UnsafeArchiveError, match="unsafe member"):
        read_zip(data)
    # also when the caller only asks for the safe member: every name is checked
    with pytest.raises(UnsafeArchiveError):
        read_zip(data, only=["feeds/ok.txt"])


# (NUL bytes cannot reach us: zipfile itself truncates names at the first NUL)
@pytest.mark.parametrize("name", ["../evil.txt", "a/../../evil.txt", "/abs.txt", "dir\\evil.txt"])
def test_zip_unsafe_names(name: str) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("placeholder")
        info.filename = name  # bypass zipfile's own normalisation, as a hostile archive would
        zf.writestr(info, b"x")
    with pytest.raises(UnsafeArchiveError):
        read_zip(buf.getvalue())


def test_zip_bomb_is_rejected_by_ratio() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.bin", b"\0" * (20 * 1024 * 1024))
    assert len(buf.getvalue()) < 100_000
    with pytest.raises(UnsafeArchiveError, match="ratio"):
        read_zip(buf.getvalue())


def test_zip_member_and_total_caps() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("a.bin", os.urandom(4000))
        zf.writestr("b.bin", os.urandom(4000))
    data = buf.getvalue()
    with pytest.raises(UnsafeArchiveError, match="exceeds"):
        read_zip(data, limits=ArchiveLimits(max_member_bytes=1000))
    with pytest.raises(UnsafeArchiveError, match="exceeds"):
        read_zip(data, limits=ArchiveLimits(max_total_bytes=5000))
    with pytest.raises(UnsafeArchiveError, match="members"):
        read_zip(data, limits=ArchiveLimits(max_members=1))


def test_zip_symlink_member_is_rejected() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(UnsafeArchiveError, match="symlink"):
        read_zip(buf.getvalue())


def test_zip_reads_selected_members(fixtures_dir: Path) -> None:
    data = (fixtures_dir / "archives" / "indicators.zip").read_bytes()
    out = read_archive("indicators.zip", data, only=["iocs/indicators.csv"])
    assert list(out) == ["iocs/indicators.csv"] and b"\ntype,value," in out["iocs/indicators.csv"]
    with pytest.raises(UnsafeArchiveError, match="missing"):
        read_zip(data, only=["not-there.json"])


def test_not_a_zip() -> None:
    with pytest.raises(UnsafeArchiveError):
        read_zip(b"PK\x03\x04 truncated")
    with pytest.raises(UnsafeArchiveError, match="unsupported"):
        read_archive("feed.rar", b"")


# ------------------------------------------------------------------ tar
def _tar(members: list[tarfile.TarInfo], payloads: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for m in members:
            data = payloads.get(m.name)
            if data is not None:
                m.size = len(data)
                tf.addfile(m, io.BytesIO(data))
            else:
                tf.addfile(m)
    return buf.getvalue()


def test_tar_regular_files_are_read() -> None:
    data = _tar([tarfile.TarInfo("lists/a.lst")], {"lists/a.lst": b"192.0.2.1\n"})
    assert read_tar_gz(data) == {"lists/a.lst": b"192.0.2.1\n"}


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE])
def test_tar_links_and_devices_are_rejected(kind: bytes) -> None:
    m = tarfile.TarInfo("evil")
    m.type = kind
    m.linkname = "/etc/passwd"
    with pytest.raises(UnsafeArchiveError, match="regular file"):
        read_tar_gz(_tar([m], {}))


def test_tar_traversal_is_rejected() -> None:
    with pytest.raises(UnsafeArchiveError):
        read_tar_gz(_tar([tarfile.TarInfo("../../etc/cron.d/x")], {"../../etc/cron.d/x": b"x"}))


def test_tar_bomb_is_rejected() -> None:
    big = b"\0" * (8 * 1024 * 1024)
    data = _tar([tarfile.TarInfo("bomb")], {"bomb": big})
    with pytest.raises(UnsafeArchiveError):
        read_tar_gz(data, limits=ArchiveLimits(max_member_bytes=1024 * 1024))
    with pytest.raises(UnsafeArchiveError, match="ratio"):
        read_tar_gz(data, limits=ArchiveLimits(max_ratio=10))


# ------------------------------------------------------------------ store
def test_store_put_is_atomic_read_only_and_idempotent(tmp_path: Path) -> None:
    store = QuarantineStore(tmp_path / "artifacts")
    art = artifact("feed.json", b'{"a": 1}', media_type="application/json")
    path = store.put("src-a", art)
    assert path.read_bytes() == b'{"a": 1}'
    assert stat.S_IMODE(path.stat().st_mode) == 0o440
    assert store.put("src-a", art) == path
    assert store.read("src-a", art.sha256) == b'{"a": 1}'
    assert not any(p.name.startswith(".tmp-") for p in path.parent.iterdir())


def test_store_detects_tampering(tmp_path: Path) -> None:
    store = QuarantineStore(tmp_path)
    art = artifact("feed.json", b"original", media_type="text/plain")
    path = store.put("src-a", art)
    os.chmod(path, 0o640)
    path.write_bytes(b"tampered")
    with pytest.raises(QuarantineError, match="re-verification"):
        store.read("src-a", art.sha256)
    with pytest.raises(QuarantineError):
        store.put("src-a", art)


@pytest.mark.parametrize("source_id", ["../escape", "UPPER", "a/b", ".", ""])
def test_store_rejects_unsafe_source_ids(tmp_path: Path, source_id: str) -> None:
    with pytest.raises(QuarantineError):
        QuarantineStore(tmp_path).path_for(source_id, "a" * 64)
    with pytest.raises(QuarantineError):
        QuarantineStore(tmp_path).path_for("ok-id", "../" + "a" * 61)


def test_record_artifact_upserts_and_sets_status(session: Session, tmp_path: Path) -> None:
    session.add(Source(id="src-a", name="A", adapter="local_fixture", scope="public", config_sha256="0" * 64))
    session.flush()
    art = artifact("feed.json", b"data", media_type="application/json", url="https://feed.example.com/x")
    rec = record_artifact(session, source_id="src-a", run_id=None, art=art, storage_path=tmp_path / "x")
    again = record_artifact(session, source_id="src-a", run_id=None, art=art, storage_path=tmp_path / "x")
    assert rec.id == again.id
    assert session.query(RawArtifactRecord).count() == 1
    set_status(rec, "rejected", "bad")
    assert rec.status == "rejected" and rec.rejection_reason == "bad"
    with pytest.raises(QuarantineError):
        set_status(rec, "deleted")

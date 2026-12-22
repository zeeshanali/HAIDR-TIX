"""Safe in-memory archive reading (THREAT_MODEL T2).

Archives are never extracted to disk. Members are read into memory with limits on
member count, per-member size, total size and compression ratio; names that are
absolute, contain ``..`` or backslashes are rejected, as are symlinks, hard links
and device/FIFO entries. Declared sizes are not trusted: reads are capped.
"""

from __future__ import annotations

import io
import stat
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any


class UnsafeArchiveError(ValueError):
    """The archive is malformed, too large or contains unsafe entries."""


@dataclass(frozen=True)
class ArchiveLimits:
    max_members: int = 2000
    max_member_bytes: int = 64 * 1024 * 1024
    max_total_bytes: int = 256 * 1024 * 1024
    max_ratio: float = 200.0


def _check_name(name: str) -> str:
    if not name or "\x00" in name or "\\" in name:
        raise UnsafeArchiveError(f"unsafe member name {name!r}")
    p = PurePosixPath(name)
    if p.is_absolute() or any(part == ".." for part in p.parts):
        raise UnsafeArchiveError(f"unsafe member path {name!r}")
    return str(p)


def _read_capped(stream: Any, cap: int, name: str) -> bytes:
    buf = bytearray()
    read = stream.read
    while True:
        chunk = read(65536)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > cap:
            raise UnsafeArchiveError(f"member {name!r} exceeds {cap} bytes")
    return bytes(buf)


def read_zip(
    data: bytes, *, limits: ArchiveLimits = ArchiveLimits(), only: list[str] | None = None
) -> dict[str, bytes]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise UnsafeArchiveError(f"not a valid zip archive: {exc}") from exc
    infos = zf.infolist()
    if len(infos) > limits.max_members:
        raise UnsafeArchiveError(f"archive has {len(infos)} members (limit {limits.max_members})")
    out: dict[str, bytes] = {}
    total = 0
    wanted = set(only) if only is not None else None
    for info in infos:
        name = _check_name(info.filename)
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
            raise UnsafeArchiveError(f"symlink member {name!r} is not allowed")
        if info.is_dir():
            continue
        if info.flag_bits & 0x1:
            raise UnsafeArchiveError(f"encrypted member {name!r} is not supported")
        if info.compress_size and info.file_size / max(info.compress_size, 1) > limits.max_ratio:
            raise UnsafeArchiveError(f"member {name!r} compression ratio exceeds {limits.max_ratio}")
        if wanted is not None and name not in wanted:
            continue
        with zf.open(info) as fh:
            content = _read_capped(fh, limits.max_member_bytes, name)
        total += len(content)
        if total > limits.max_total_bytes:
            raise UnsafeArchiveError(f"archive content exceeds {limits.max_total_bytes} bytes")
        out[name] = content
    if wanted is not None:
        missing = wanted - set(out)
        if missing:
            raise UnsafeArchiveError(f"archive is missing expected members: {sorted(missing)}")
    return out


def read_tar_gz(
    data: bytes, *, limits: ArchiveLimits = ArchiveLimits(), only: list[str] | None = None
) -> dict[str, bytes]:
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")  # noqa: SIM115 - closed below
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise UnsafeArchiveError(f"not a valid tar archive: {exc}") from exc
    out: dict[str, bytes] = {}
    total = 0
    count = 0
    wanted = set(only) if only is not None else None
    try:
        for member in tf:
            count += 1
            if count > limits.max_members:
                raise UnsafeArchiveError(f"archive has more than {limits.max_members} members")
            name = _check_name(member.name)
            if member.isdir():
                continue
            if not member.isfile():
                raise UnsafeArchiveError(
                    f"member {name!r} is not a regular file (links/devices are not allowed)"
                )
            if wanted is not None and name not in wanted:
                continue
            fh = tf.extractfile(member)
            if fh is None:
                raise UnsafeArchiveError(f"cannot read member {name!r}")
            content = _read_capped(fh, limits.max_member_bytes, name)
            total += len(content)
            if total > limits.max_total_bytes:
                raise UnsafeArchiveError(f"archive content exceeds {limits.max_total_bytes} bytes")
            out[name] = content
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise UnsafeArchiveError(f"corrupt tar archive: {exc}") from exc
    finally:
        tf.close()
    if total > 0 and len(data) and total / len(data) > limits.max_ratio * 10:
        raise UnsafeArchiveError("archive decompression ratio is implausibly high")
    if wanted is not None:
        missing = wanted - set(out)
        if missing:
            raise UnsafeArchiveError(f"archive is missing expected members: {sorted(missing)}")
    return out


def read_archive(
    name: str, data: bytes, *, limits: ArchiveLimits = ArchiveLimits(), only: list[str] | None = None
) -> dict[str, bytes]:
    """Dispatch on the archive name: ``.zip`` or ``.tar.gz``/``.tgz``/``.tar``."""
    lower = name.lower()
    if lower.endswith(".zip"):
        return read_zip(data, limits=limits, only=only)
    if lower.endswith((".tar.gz", ".tgz", ".tar")):
        return read_tar_gz(data, limits=limits, only=only)
    raise UnsafeArchiveError(f"unsupported archive type for {name!r}")

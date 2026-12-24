"""Release manifests, ``SHA256SUMS`` and release verification (ADR-008).

Layout of a release directory::

    <release-id>/
      stix/<collection>.json   csv/<collection>.csv   json/<collection>.json   platforms/**
      manifest.json            # every data file with size + sha256, counts, attributions
      manifest.json.sig        # Ed25519 signature document over manifest.json (if signed)
      SHA256SUMS               # sha256 of every file above (sha256sum -c compatible)
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from haidr_tix import __version__
from haidr_tix.publishing.serialization import pretty_dumps, sha256_hex
from haidr_tix.publishing.signing import SigningError, verify_signature_document

MANIFEST_SCHEMA = "haidr-tix/release-manifest-v1"
MANIFEST_NAME = "manifest.json"
SIGNATURE_NAME = "manifest.json.sig"
SUMS_NAME = "SHA256SUMS"
_CONTROL_FILES = {MANIFEST_NAME, SIGNATURE_NAME, SUMS_NAME}


def file_entries(root: Path) -> list[dict[str, Any]]:
    """Size and sha256 of every data file under ``root`` (sorted, POSIX paths)."""
    entries = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        if rel in _CONTROL_FILES:
            continue
        data = path.read_bytes()
        entries.append({"path": rel, "size": len(data), "sha256": sha256_hex(data)})
    return entries


def build_manifest(
    root: Path,
    *,
    release_id: str,
    created: str,
    collections: dict[str, dict[str, Any]],
    attributions: list[str],
    sources: list[str],
    registry_info: dict[str, Any] | None = None,
    signing: dict[str, Any] | None = None,
    notes: list[str] | None = None,
) -> bytes:
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "release_id": release_id,
        "created": created,
        "tool": {"name": "haidr-tix", "version": __version__, "homepage": "https://tix.haidr.net"},
        "collections": collections,
        "files": file_entries(root),
        "attributions": sorted(set(attributions)),
        "sources": sorted(set(sources)),
        "registry": registry_info or {},
        "signing": signing,
        "notes": notes or [],
    }
    return pretty_dumps(manifest)


def write_sha256sums(root: Path) -> Path:
    lines = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        if rel == SUMS_NAME:
            continue
        lines.append(f"{sha256_hex(path.read_bytes())}  {rel}")
    target = root / SUMS_NAME
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


@dataclass
class ReleaseVerification:
    ok: bool
    errors: list[str] = field(default_factory=list)
    signed: bool = False
    key_id: str | None = None
    files_checked: int = 0


_DIGEST = re.compile(r"[0-9a-f]{64}")
_KEY_ID = re.compile(r"ed25519:[0-9a-f]{16}")
_MAX_CONTROL_BYTES = 32 * 1024 * 1024
_MAX_SIGNATURE_BYTES = 64 * 1024


def _canonical_path(value: object) -> bool:
    if not isinstance(value, str) or not value or "\\" in value:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return False
    path = PurePosixPath(value)
    return (
        not path.is_absolute()
        and ".." not in path.parts
        and path.as_posix() == value
        and value != "."
    )


def _inventory(root: Path) -> dict[str, Path]:
    """Inventory only real regular files, never following directory symlinks."""
    if root.is_symlink() or not root.is_dir():
        raise ValueError("release root is not a real directory")
    files: dict[str, Path] = {}

    def on_error(exc: OSError) -> None:
        raise exc

    for current, directories, names in os.walk(root, followlinks=False, onerror=on_error):
        for name in (*directories, *names):
            path = Path(current) / name
            rel = path.relative_to(root).as_posix()
            mode = path.lstat().st_mode
            if not _canonical_path(rel):
                raise ValueError(f"invalid release path: {rel!r}")
            if stat.S_ISDIR(mode):
                continue
            if not stat.S_ISREG(mode):
                raise ValueError(f"release contains a symbolic link or non-regular file: {rel!r}")
            files[rel] = path
    return files


def _read_control(path: Path, limit: int = _MAX_CONTROL_BYTES) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"release control file exceeds {limit} bytes: {path.name}")
    return data


def _hash_file(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def verify_release(
    root: Path, public_key_pem: bytes | None = None, *, require_signature: bool = False
) -> ReleaseVerification:
    """Verify an immutable, fully extracted release directory.

    Every regular data file must appear exactly once in the manifest, which
    is authenticated when a trusted public key is supplied. SHA256SUMS must
    cover exactly the data plus the manifest and any signature. Neither
    unsigned checksum entries nor manifest paths can authorize reading files
    outside this inventory. A caller requiring authenticity must pass a
    trusted key and require_signature=True.
    """
    errors: list[str] = []
    checked = 0
    signed = False
    key_id: str | None = None
    try:
        files = _inventory(root)
        if SUMS_NAME not in files or MANIFEST_NAME not in files:
            return ReleaseVerification(ok=False, errors=["missing SHA256SUMS or manifest.json"])
        signed = SIGNATURE_NAME in files
        sums_bytes = _read_control(files[SUMS_NAME])
        manifest_bytes = _read_control(files[MANIFEST_NAME])
        sums_text = sums_bytes.decode("utf-8")
        expected_sums = set(files) - {SUMS_NAME}
        expected_data = set(files) - _CONTROL_FILES
        listed: set[str] = set()
        # Hash each file at most once; bind these same bytes to both indexes.
        hashes = {MANIFEST_NAME: sha256_hex(manifest_bytes)}
        signature_bytes = None
        if signed:
            signature_bytes = _read_control(files[SIGNATURE_NAME], _MAX_SIGNATURE_BYTES)
            hashes[SIGNATURE_NAME] = sha256_hex(signature_bytes)

        def digest_for(rel: str) -> str:
            if rel not in hashes:
                hashes[rel] = _hash_file(files[rel])
            return hashes[rel]

        for line in sums_text.splitlines():
            if not line.strip():
                continue
            digest, separator, rel = line.partition("  ")
            if not separator or not _DIGEST.fullmatch(digest):
                errors.append("malformed SHA256SUMS line")
                continue
            if not _canonical_path(rel):
                errors.append(f"SHA256SUMS path escapes or is not canonical: {rel!r}")
                continue
            if rel in listed:
                errors.append(f"duplicate SHA256SUMS path: {rel!r}")
                continue
            listed.add(rel)
            if rel not in expected_sums:
                errors.append(f"unexpected or missing SHA256SUMS file: {rel!r}")
                continue
            checked += 1
            if digest_for(rel) != digest:
                errors.append(f"checksum mismatch: {rel}")
        for rel in sorted(expected_sums - listed):
            errors.append(f"file not covered by SHA256SUMS: {rel}")

        try:
            manifest = json.loads(manifest_bytes, object_pairs_hook=_unique_json_object)
        except ValueError as exc:
            raise ValueError(f"manifest.json is not valid JSON: {exc}") from exc
        if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
            raise ValueError("invalid release manifest schema")
        entries = manifest.get("files")
        if not isinstance(entries, list):
            raise ValueError("manifest files must be an array")

        manifest_paths: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                errors.append("manifest file entry must be an object")
                continue
            rel = entry.get("path")
            if not isinstance(rel, str) or not _canonical_path(rel):
                errors.append("manifest file path is not a canonical relative path")
                continue
            if rel in manifest_paths:
                errors.append(f"duplicate manifest path: {rel!r}")
                continue
            manifest_paths.add(rel)
            if rel not in expected_data:
                errors.append(f"manifest lists unexpected or missing file: {rel!r}")
                continue
            size = entry.get("size")
            if (
                not isinstance(size, int)
                or isinstance(size, bool)
                or size < 0
                or size != files[rel].stat().st_size
            ):
                errors.append(f"manifest size mismatch: {rel}")
            digest = entry.get("sha256")
            if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
                errors.append(f"invalid manifest sha256: {rel}")
            elif digest_for(rel) != digest:
                errors.append(f"manifest checksum mismatch: {rel}")
        for rel in sorted(expected_data - manifest_paths):
            errors.append(f"file not covered by signed manifest data list: {rel}")

        signing = manifest.get("signing")
        if signed:
            if (
                not isinstance(signing, dict)
                or signing.get("algorithm") != "ed25519"
                or not isinstance(signing.get("key_id"), str)
                or not _KEY_ID.fullmatch(signing["key_id"])
            ):
                errors.append("manifest does not declare valid signature metadata")
            if public_key_pem is not None and signature_bytes is not None:
                try:
                    key_id = verify_signature_document(manifest_bytes, signature_bytes, public_key_pem)
                    if not isinstance(signing, dict) or signing.get("key_id") != key_id:
                        errors.append("manifest signing key id does not match verified public key")
                except SigningError as exc:
                    errors.append(f"signature: {exc}")
            elif require_signature:
                errors.append("no public key supplied to verify the signature")
        elif require_signature or signing is not None:
            errors.append("release is not signed")
    except (OSError, ValueError, RecursionError) as exc:
        errors.append(f"release verification failed: {exc}")

    return ReleaseVerification(
        ok=not errors, errors=errors, signed=signed, key_id=key_id, files_checked=checked
    )

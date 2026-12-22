"""Release manifests, ``SHA256SUMS`` and release verification (ADR-008).

Layout of a release directory::

    <release-id>/
      stix/<collection>.json   csv/<collection>.csv   json/<collection>.json   platforms/**
      manifest.json            # every data file with size + sha256, counts, attributions
      manifest.json.sig        # Ed25519 signature document over manifest.json (if signed)
      SHA256SUMS               # sha256 of every file above (sha256sum -c compatible)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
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


def verify_release(
    root: Path, public_key_pem: bytes | None = None, *, require_signature: bool = False
) -> ReleaseVerification:
    """Verify ``SHA256SUMS``, the manifest file list and (optionally) the signature."""
    errors: list[str] = []
    sums_path = root / SUMS_NAME
    manifest_path = root / MANIFEST_NAME
    if not sums_path.is_file() or not manifest_path.is_file():
        return ReleaseVerification(ok=False, errors=["missing SHA256SUMS or manifest.json"])

    checked = 0
    listed: set[str] = set()
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            digest, rel = line.split("  ", 1)
        except ValueError:
            errors.append(f"malformed SHA256SUMS line: {line!r}")
            continue
        target = (root / rel).resolve()
        if root.resolve() not in target.parents:
            errors.append(f"SHA256SUMS path escapes the release directory: {rel!r}")
            continue
        listed.add(rel)
        if not target.is_file():
            errors.append(f"listed file missing: {rel}")
            continue
        checked += 1
        if sha256_hex(target.read_bytes()) != digest:
            errors.append(f"checksum mismatch: {rel}")
    for path in root.rglob("*"):
        rel = path.relative_to(root).as_posix()
        if path.is_file() and rel != SUMS_NAME and rel not in listed:
            errors.append(f"file not covered by SHA256SUMS: {rel}")

    manifest_bytes = manifest_path.read_bytes()
    try:
        manifest = json.loads(manifest_bytes)
    except ValueError as exc:
        return ReleaseVerification(ok=False, errors=[*errors, f"manifest.json is not JSON: {exc}"])
    for entry in manifest.get("files", []):
        target = root / entry.get("path", "")
        if not target.is_file():
            errors.append(f"manifest lists missing file: {entry.get('path')}")
        elif sha256_hex(target.read_bytes()) != entry.get("sha256"):
            errors.append(f"manifest checksum mismatch: {entry.get('path')}")

    signed = (root / SIGNATURE_NAME).is_file()
    key_id: str | None = None
    if signed and public_key_pem is not None:
        try:
            key_id = verify_signature_document(
                manifest_bytes, (root / SIGNATURE_NAME).read_bytes(), public_key_pem
            )
        except SigningError as exc:
            errors.append(f"signature: {exc}")
    elif require_signature:
        errors.append(
            "release is not signed" if not signed else "no public key supplied to verify the signature"
        )
    return ReleaseVerification(
        ok=not errors, errors=errors, signed=signed, key_id=key_id, files_checked=checked
    )

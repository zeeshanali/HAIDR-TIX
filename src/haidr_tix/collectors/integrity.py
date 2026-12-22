"""Artifact integrity verification (THREAT_MODEL T5).

Supported mechanisms:

- ``sha256sums``: a ``SHA256SUMS``-style file (``<hex>  <name>`` or ``<hex> *<name>``);
- ``github-digest``: the ``digest`` field GitHub publishes for release assets
  (``sha256:<hex>``);
- ``git-blob-sha1``: the blob id GitHub's contents API reports for a file;
- ``pinned-sha256``: a hash pinned in ``sources.yaml``;
- ``signed-manifest``: an Ed25519 signature over a JSON manifest that lists file
  hashes, verified with a public key pinned in ``sources.yaml``.

A mismatch is always fatal for the artifact. An artifact that cannot be verified
is only rejected when the source sets ``integrity.require``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from typing import Any

from haidr_tix.domain import IntegrityReport

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class IntegrityError(ValueError):
    """An artifact failed verification (hash mismatch, bad signature, malformed sums)."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_blob_sha1(data: bytes) -> str:
    """Git's blob object id: ``sha1(b"blob <len>\\0" + data)``."""
    return hashlib.sha1(b"blob %d\x00" % len(data) + data, usedforsecurity=False).hexdigest()


def _eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.strip().lower(), b.strip().lower())


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse ``sha256sum`` output. Raises :class:`IntegrityError` on malformed or conflicting lines."""
    out: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise IntegrityError(f"SHA256SUMS line {lineno} is malformed")
        digest, name = parts[0].lower(), parts[1].strip()
        if name.startswith("*"):
            name = name[1:]
        if not _HEX64.match(digest) or not name:
            raise IntegrityError(f"SHA256SUMS line {lineno} is malformed")
        if name in out and out[name] != digest:
            raise IntegrityError(f"SHA256SUMS lists {name!r} twice with different digests")
        out[name] = digest
    if not out:
        raise IntegrityError("SHA256SUMS is empty")
    return out


def verify_sha256(data: bytes, expected: str, *, method: str, name: str) -> IntegrityReport:
    actual = sha256_hex(data)
    if not _eq(actual, expected):
        raise IntegrityError(
            f"{name}: sha256 mismatch ({method}): expected {expected[:16]}…, got {actual[:16]}…"
        )
    return IntegrityReport(verified=True, method=method, detail=f"sha256 {actual}")


def verify_github_digest(data: bytes, digest: str, *, name: str) -> IntegrityReport:
    algo, _, value = digest.partition(":")
    if algo.lower() != "sha256" or not value:
        raise IntegrityError(f"{name}: unsupported GitHub digest {digest!r}")
    return verify_sha256(data, value, method="github-digest", name=name)


def verify_git_blob(data: bytes, blob_sha: str, *, name: str) -> IntegrityReport:
    actual = git_blob_sha1(data)
    if not _eq(actual, blob_sha):
        raise IntegrityError(f"{name}: git blob sha1 mismatch")
    return IntegrityReport(
        verified=True, method="git-blob-sha1", detail=f"blob {actual}; sha256 {sha256_hex(data)}"
    )


def load_ed25519_public_key(pem: str) -> Any:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    try:
        key = load_pem_public_key(pem.encode())
    except ValueError as exc:
        raise IntegrityError(f"invalid public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise IntegrityError("pinned public key is not an Ed25519 key")
    return key


def _decode_signature(sig: bytes) -> bytes:
    if len(sig) == 64:  # raw signature (checked before stripping: raw bytes may look like whitespace)
        return sig
    raw = sig.strip()
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise IntegrityError("signature is neither raw Ed25519 bytes nor base64") from exc
    if len(decoded) != 64:
        raise IntegrityError("Ed25519 signature must be 64 bytes")
    return decoded


def verify_signed_manifest(manifest: bytes, signature: bytes, public_key_pem: str) -> dict[str, str]:
    """Verify an Ed25519 signature over ``manifest`` and return ``{file name: sha256}``.

    Manifest formats accepted: ``{"files": [{"path"|"name": str, "sha256": str}, ...]}`` or
    ``{"files": {"<name>": "<sha256>"}}``.
    """
    from cryptography.exceptions import InvalidSignature

    key = load_ed25519_public_key(public_key_pem)
    try:
        key.verify(_decode_signature(signature), manifest)
    except InvalidSignature as exc:
        raise IntegrityError("manifest signature is invalid") from exc
    try:
        doc = json.loads(manifest)
    except ValueError as exc:
        raise IntegrityError("signed manifest is not JSON") from exc
    files = doc.get("files") if isinstance(doc, dict) else None
    out: dict[str, str] = {}
    if isinstance(files, dict):
        out = {str(k): str(v).lower() for k, v in files.items()}
    elif isinstance(files, list):
        for entry in files:
            if not isinstance(entry, dict):
                continue
            name = entry.get("path") or entry.get("name")
            digest = entry.get("sha256")
            if isinstance(name, str) and isinstance(digest, str):
                out[name] = digest.lower()
                out.setdefault(name.rsplit("/", 1)[-1], digest.lower())
    if not out or not all(_HEX64.match(v) for v in out.values()):
        raise IntegrityError("signed manifest lists no valid sha256 entries")
    return out


def combine(reports: list[IntegrityReport]) -> IntegrityReport:
    """Merge several successful checks into one report (all passed; any mismatch already raised)."""
    verified = [r for r in reports if r.verified]
    if not verified:
        return IntegrityReport(verified=False, method="none", detail="no integrity data available")
    return IntegrityReport(
        verified=True,
        method="+".join(dict.fromkeys(r.method for r in verified)),
        detail="; ".join(r.detail for r in verified),
    )

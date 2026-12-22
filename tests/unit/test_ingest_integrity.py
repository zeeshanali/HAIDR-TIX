"""Integrity verification: SHA256SUMS, GitHub digests, git blobs, Ed25519 signed manifests.

Signing keys are generated at test time and never written to the repository.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key

from haidr_tix.collectors.feeds import verify_with_config
from haidr_tix.collectors.integrity import (
    IntegrityError,
    combine,
    git_blob_sha1,
    parse_sha256sums,
    verify_git_blob,
    verify_github_digest,
    verify_sha256,
    verify_signed_manifest,
)
from haidr_tix.config.settings import Settings
from tests.unit.ingest_helpers import context, make_source

DATA = b'{"type": "bundle", "objects": []}\n'
SHA = hashlib.sha256(DATA).hexdigest()


def _keypair() -> tuple[Ed25519PrivateKey, str]:
    key = Ed25519PrivateKey.generate()
    pem = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return key, pem


# ------------------------------------------------------------------ SHA256SUMS
def test_parse_sha256sums_accepts_text_and_binary_markers() -> None:
    text = f"{SHA}  feed.json\n{'a' * 64} *archive.zip\n\n"
    assert parse_sha256sums(text) == {"feed.json": SHA, "archive.zip": "a" * 64}


@pytest.mark.parametrize(
    "text",
    [
        "not-a-hash  feed.json\n",
        f"{SHA}\n",
        f"{SHA}  feed.json\n{'b' * 64}  feed.json\n",  # conflicting entries
    ],
)
def test_parse_sha256sums_rejects_malformed_or_conflicting(text: str) -> None:
    with pytest.raises(IntegrityError):
        parse_sha256sums(text)


def test_sha256sums_mismatch_rejects() -> None:
    with pytest.raises(IntegrityError, match="mismatch"):
        verify_sha256(DATA + b"tampered", SHA, method="sha256sums", name="feed.json")
    report = verify_sha256(DATA, SHA.upper(), method="sha256sums", name="feed.json")
    assert report.verified and report.method == "sha256sums"


# ------------------------------------------------------------------ GitHub
def test_github_digest_verifies_and_rejects() -> None:
    assert verify_github_digest(DATA, f"sha256:{SHA}", name="a").verified
    with pytest.raises(IntegrityError):
        verify_github_digest(DATA, f"sha256:{'0' * 64}", name="a")
    with pytest.raises(IntegrityError):
        verify_github_digest(DATA, f"md5:{'0' * 32}", name="a")


def test_git_blob_sha_matches_git() -> None:
    # `printf 'hello\n' | git hash-object --stdin`
    assert git_blob_sha1(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"
    assert verify_git_blob(b"hello\n", "ce013625030ba8dba906f756967f9e9ca394464a", name="x").verified
    with pytest.raises(IntegrityError):
        verify_git_blob(b"hello!\n", "ce013625030ba8dba906f756967f9e9ca394464a", name="x")


def test_combine_reports() -> None:
    a = verify_sha256(DATA, SHA, method="sha256sums", name="x")
    b = verify_github_digest(DATA, f"sha256:{SHA}", name="x")
    assert combine([a, b]).method == "sha256sums+github-digest"
    assert not combine([]).verified


# ------------------------------------------------------------------ signed manifest
@pytest.mark.parametrize("files_format", ["list", "dict"])
@pytest.mark.parametrize("encoding", ["raw", "base64"])
def test_signed_manifest_verifies(files_format: str, encoding: str) -> None:
    key, pem = _keypair()
    files: Any = (
        [{"path": "collections/public/indicators.json", "sha256": SHA}]
        if files_format == "list"
        else {"indicators.json": SHA}
    )
    manifest = json.dumps({"files": files}).encode()
    sig = key.sign(manifest)
    signature = sig if encoding == "raw" else base64.b64encode(sig)
    out = verify_signed_manifest(manifest, signature, pem)
    assert out["indicators.json"] == SHA


def test_signed_manifest_rejects_tampering_and_wrong_key() -> None:
    key, pem = _keypair()
    _, other_pem = _keypair()
    manifest = json.dumps({"files": {"indicators.json": SHA}}).encode()
    sig = key.sign(manifest)
    with pytest.raises(IntegrityError, match="invalid"):
        verify_signed_manifest(manifest.replace(b"indicators", b"indicatorz"), sig, pem)
    with pytest.raises(IntegrityError, match="invalid"):
        verify_signed_manifest(manifest, sig, other_pem)
    with pytest.raises(IntegrityError):
        verify_signed_manifest(manifest, b"short", pem)


def test_signed_manifest_requires_an_ed25519_key() -> None:
    rsa_pem = (
        generate_private_key(public_exponent=65537, key_size=2048)
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    with pytest.raises(IntegrityError, match="Ed25519"):
        verify_signed_manifest(b"{}", b"x" * 64, rsa_pem)
    with pytest.raises(IntegrityError):
        verify_signed_manifest(b"{}", b"x" * 64, "not a key")


def test_signed_manifest_without_valid_entries_is_rejected() -> None:
    key, pem = _keypair()
    manifest = json.dumps({"files": {"a.json": "nothex"}}).encode()
    with pytest.raises(IntegrityError):
        verify_signed_manifest(manifest, key.sign(manifest), pem)


# ------------------------------------------------------------------ source config
def test_verify_with_config_signed_manifest_over_http(settings: Settings) -> None:
    key, pem = _keypair()
    manifest = json.dumps({"files": {"feed.json": SHA}}).encode()
    signature = base64.b64encode(key.sign(manifest))

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=manifest if request.url.path.endswith("manifest.json") else signature
        )

    src = make_source(
        integrity={
            "require": True,
            "signed_manifest_url": "https://feed.example.com/manifest.json",
            "signature_url": "https://feed.example.com/manifest.json.sig",
            "public_key_pem": pem,
        }
    )
    ctx = context(settings, src, httpx.MockTransport(handler))
    try:
        report = verify_with_config(ctx, "feed.json", DATA)
        assert report.verified and report.method == "signed-manifest"
        with pytest.raises(IntegrityError):
            verify_with_config(ctx, "feed.json", DATA + b"x")
        with pytest.raises(IntegrityError, match="not listed"):
            verify_with_config(ctx, "other.json", DATA)
    finally:
        ctx.close()


def test_verify_with_config_require_without_any_method_fails(settings: Settings) -> None:
    ctx = context(settings, make_source(integrity={"require": True}))
    with pytest.raises(IntegrityError, match="required"):
        verify_with_config(ctx, "feed.json", DATA)
    ok = verify_with_config(context(settings, make_source()), "feed.json", DATA)
    assert not ok.verified  # allowed: integrity not required, transport only


def test_verify_with_config_pinned_hash(settings: Settings) -> None:
    ctx = context(settings, make_source(integrity={"pinned_sha256": {"feed.json": SHA}}))
    assert verify_with_config(ctx, "feed.json", DATA).method == "pinned-sha256"
    with pytest.raises(IntegrityError):
        verify_with_config(ctx, "feed.json", DATA + b"!")

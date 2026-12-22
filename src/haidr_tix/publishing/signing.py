"""Ed25519 release signing (ADR-008).

The private key is a PKCS#8 PEM file written with mode 0600 into a 0700 directory
(by default ``<data_dir>/keys``, which is git-ignored). It must never be committed.
Production deployments should keep the key in a KMS/HSM (open item OI-12); the
:class:`Signer` interface only needs ``sign`` and ``public_key_pem``.

Signature documents (``manifest.json.sig``) are small JSON files::

    {"algorithm": "ed25519", "key_id": "ed25519:<16 hex>", "signature": "<base64>"}
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from haidr_tix.publishing.serialization import sha256_hex

ALGORITHM = "ed25519"


class SigningError(RuntimeError):
    """Key handling or signature verification failed."""


def key_id_for(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return f"{ALGORITHM}:{sha256_hex(raw)[:16]}"


def _public_pem(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _write_secret(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def generate_keypair(
    private_path: Path, public_path: Path, *, force: bool = False, passphrase: bytes | None = None
) -> str:
    """Create a new Ed25519 key pair. Refuses to overwrite unless ``force``."""
    if private_path.exists() and not force:
        raise SigningError(f"{private_path} already exists (use force to replace it)")
    key = Ed25519PrivateKey.generate()
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()
    )
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    if private_path.exists():
        private_path.unlink()
    _write_secret(private_path, pem)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.write_bytes(_public_pem(key.public_key()))
    os.chmod(public_path, 0o644)
    return key_id_for(key.public_key())


@dataclass(frozen=True)
class Signer:
    private_key: Ed25519PrivateKey

    @classmethod
    def from_pem_file(cls, path: Path, passphrase: bytes | None = None) -> Signer:
        try:
            mode = path.stat().st_mode & 0o777
        except OSError as exc:
            raise SigningError(f"cannot read signing key {path}: {exc}") from exc
        if mode & 0o077:
            raise SigningError(
                f"signing key {path} is accessible by group/other (mode {oct(mode)}); chmod 600 it"
            )
        try:
            key = serialization.load_pem_private_key(path.read_bytes(), password=passphrase)
        except (ValueError, TypeError) as exc:
            raise SigningError(f"cannot load signing key {path}: {exc}") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise SigningError(f"{path} is not an Ed25519 private key")
        return cls(key)

    @property
    def key_id(self) -> str:
        return key_id_for(self.private_key.public_key())

    @property
    def public_key_pem(self) -> bytes:
        return _public_pem(self.private_key.public_key())

    def sign(self, data: bytes) -> bytes:
        return self.private_key.sign(data)


def signature_document(data: bytes, signer: Signer) -> bytes:
    doc = {
        "algorithm": ALGORITHM,
        "key_id": signer.key_id,
        "signature": base64.b64encode(signer.sign(data)).decode("ascii"),
    }
    return (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode()


def load_public_key(pem: bytes) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except ValueError as exc:
        raise SigningError(f"invalid public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise SigningError("public key is not Ed25519")
    return key


def verify_signature_document(data: bytes, sig_doc: bytes, public_key_pem: bytes) -> str:
    """Verify ``sig_doc`` over ``data``; return the key id or raise :class:`SigningError`."""
    try:
        doc = json.loads(sig_doc)
        signature = base64.b64decode(doc["signature"], validate=True)
        algorithm = doc["algorithm"]
    except (ValueError, KeyError, TypeError) as exc:
        raise SigningError(f"malformed signature document: {exc}") from exc
    if algorithm != ALGORITHM:
        raise SigningError(f"unsupported signature algorithm {algorithm!r}")
    public_key = load_public_key(public_key_pem)
    key_id = key_id_for(public_key)
    if doc.get("key_id") not in (None, key_id):
        raise SigningError(f"signature key id {doc.get('key_id')!r} does not match public key {key_id!r}")
    try:
        public_key.verify(signature, data)
    except InvalidSignature as exc:
        raise SigningError("signature does not verify") from exc
    return key_id

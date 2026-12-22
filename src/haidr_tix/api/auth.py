"""API-key authentication and role-based authorisation.

Keys are never stored: the key file holds only SHA-256 digests::

    keys:
      - name: sentinel-ops
        role: reader          # reader < analyst < admin
        sha256: "<hex digest of the key>"

Clients send ``Authorization: Bearer <key>`` or ``X-API-Key: <key>``. Every stored
digest is compared with :func:`hmac.compare_digest` (no early exit), so timing does
not reveal which entry matched.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import stat
from enum import IntEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from haidr_tix.config.loader import ConfigError, load_yaml

KEY_PREFIX = "htix_"


class Role(IntEnum):
    READER = 1
    ANALYST = 2
    ADMIN = 3

    @classmethod
    def parse(cls, value: str) -> Role:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown role {value!r}; use reader, analyst or admin") from exc

    @property
    def label(self) -> str:
        return self.name.lower()


class Principal(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    role: Role

    def has(self, required: Role) -> bool:
        return self.role >= required


class ApiKeyEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.@-]*$")
    role: str
    sha256: str

    @field_validator("role")
    @classmethod
    def _role(cls, v: str) -> str:
        Role.parse(v)
        return v.strip().lower()

    @field_validator("sha256")
    @classmethod
    def _digest(cls, v: str) -> str:
        v = v.strip().lower()
        if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
            raise ValueError("sha256 must be a 64-character hex digest (never a plain key)")
        return v


class ApiKeysFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    keys: list[ApiKeyEntry] = Field(default_factory=list)


SESSION_FINGERPRINT_LENGTH = 16


def hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_key() -> str:
    """A new random API key (shown to the operator once, never stored)."""
    return KEY_PREFIX + secrets.token_urlsafe(32)


class ApiKeyStore:
    """In-memory view of the key file (digests only)."""

    def __init__(self, entries: list[ApiKeyEntry] | None = None) -> None:
        self._entries = list(entries or [])
        names = [e.name for e in self._entries]
        if len(names) != len(set(names)):
            raise ConfigError("duplicate API key names")

    @classmethod
    def from_file(cls, path: Path | None) -> ApiKeyStore:
        if path is None or not path.exists():
            return cls([])
        data = load_yaml(path)
        if isinstance(data, list):
            data = {"keys": data}
        try:
            return cls(ApiKeysFile.model_validate(data).keys)
        except ValueError as exc:
            raise ConfigError(f"invalid API keys file {path}: {exc}") from exc

    def __len__(self) -> int:
        return len(self._entries)

    def authenticate(self, raw_key: str | None) -> Principal | None:
        if not raw_key or len(raw_key) > 512:
            return None
        digest = hash_key(raw_key)
        match: ApiKeyEntry | None = None
        for entry in self._entries:  # constant work regardless of which entry matches
            if hmac.compare_digest(entry.sha256, digest):
                match = entry
        if match is None:
            return None
        return Principal(name=match.name, role=Role.parse(match.role))

    def fingerprint(self, name: str) -> str | None:
        """Short, non-reversible tag of the key currently registered under ``name``.

        Dashboard sessions carry it, so removing, rotating or re-roling a key ends
        every session that was opened with the old key.
        """
        for entry in self._entries:
            if entry.name == name:
                return entry.sha256[:SESSION_FINGERPRINT_LENGTH]
        return None

    def session_still_valid(self, principal: Principal, fingerprint: str) -> bool:
        """True only if ``principal`` still exists with the same role and key."""
        for entry in self._entries:
            if entry.name == principal.name:
                return Role.parse(entry.role) == principal.role and hmac.compare_digest(
                    entry.sha256[:SESSION_FINGERPRINT_LENGTH], fingerprint
                )
        return False


def extract_key(authorization: str | None, x_api_key: str | None) -> str | None:
    if x_api_key:
        return x_api_key.strip()
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            return value.strip()
    return None


def add_key_to_file(path: Path, *, name: str, role: str) -> str:
    """Create a key, append its digest to ``path`` (mode 0600) and return the plain key."""
    store = ApiKeyStore.from_file(path)
    entries = list(store._entries)
    if any(e.name == name for e in entries):
        raise ConfigError(f"an API key named {name!r} already exists in {path}")
    key = generate_key()
    entries.append(ApiKeyEntry(name=name, role=role, sha256=hash_key(key)))
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = yaml.safe_dump({"keys": [e.model_dump() for e in entries]}, sort_keys=False)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("# HAIDR-TIX API keys: SHA-256 digests only. Never store plain keys here.\n")
        fh.write(payload)
    os.replace(tmp, path)
    return key

"""Logical collection definitions.

A collection is a governed *view* of the registry. Packaged defaults live in
``haidr_tix/config/defaults/collections.yaml``.

CONTRACT:
- ``CollectionDefinition`` with at least ``name``, ``title``, ``description``,
  ``visibility`` ("public" | "private"), ``scope`` ("public" or "private:<name>"),
  ``taxii_collection_id`` (UUID on the TAXII server, from YAML or env) and
  ``content`` ("indicators" | "objects" | "mixed").
- ``load_collections(settings) -> dict[str, CollectionDefinition]``.

Safety invariants enforced at load time:
- a public collection reads scope ``public`` only and can never include pending items;
- a private collection bound to a private scope must be private.
"""

from __future__ import annotations

import os
import re
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from haidr_tix.config.loader import ConfigError, load_yaml
from haidr_tix.config.settings import Settings
from haidr_tix.domain import ObservableType, Tier

_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,99}$")
_SCOPE = re.compile(r"^(public|private:[a-z0-9][a-z0-9_.-]{0,99})$")

#: Standard STIX 2.1 SDO/SRO types allowed in behavioural collections.
STANDARD_OBJECT_TYPES = (
    "attack-pattern",
    "campaign",
    "course-of-action",
    "grouping",
    "identity",
    "infrastructure",
    "intrusion-set",
    "location",
    "malware",
    "malware-analysis",
    "note",
    "observed-data",
    "opinion",
    "report",
    "threat-actor",
    "tool",
    "vulnerability",
    "relationship",
    "sighting",
)
DEFAULT_OBJECT_TYPES = (
    "attack-pattern",
    "campaign",
    "course-of-action",
    "identity",
    "infrastructure",
    "intrusion-set",
    "malware",
    "threat-actor",
    "tool",
    "relationship",
)


class CollectionDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    title: str
    description: str = ""
    visibility: Literal["public", "private"]
    scope: str = "public"
    content: Literal["indicators", "objects", "mixed"] = "indicators"
    taxii_collection_id: str | None = None
    taxii_alias: str | None = None
    tiers: list[Tier] = Field(default_factory=lambda: [Tier.HIGH, Tier.CONTEXTUAL])
    min_confidence: int | None = Field(default=None, ge=0, le=100)
    observable_types: list[ObservableType] | None = None
    object_types: list[str] = Field(default_factory=lambda: list(DEFAULT_OBJECT_TYPES))
    enforcement_only: bool = Field(
        default=False, description="Exclude any indicator carrying an enforcement-blocking flag"
    )
    require_approval: bool = True
    allow_pending: bool = Field(default=False, description="Private collections only: include pending items")
    max_age_days: int | None = Field(
        default=None, ge=1, description="Only indicators first seen within N days"
    )
    include_expired: bool = False

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not _NAME.match(v):
            raise ValueError("collection name must be lowercase letters, digits and '-'")
        return v

    @field_validator("scope")
    @classmethod
    def _scope(cls, v: str) -> str:
        if not _SCOPE.match(v):
            raise ValueError("scope must be 'public' or 'private:<name>'")
        return v

    @field_validator("taxii_collection_id")
    @classmethod
    def _uuid(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        try:
            return str(uuid.UUID(v))
        except ValueError as exc:
            raise ValueError(f"taxii_collection_id must be a UUID, got {v!r}") from exc

    @field_validator("object_types")
    @classmethod
    def _object_types(cls, v: list[str]) -> list[str]:
        bad = [t for t in v if t not in STANDARD_OBJECT_TYPES]
        if bad:
            raise ValueError(f"non-standard STIX object types are not allowed in collections: {bad}")
        return v

    @model_validator(mode="after")
    def _safety(self) -> CollectionDefinition:
        if self.visibility == "public":
            if self.scope != "public":
                raise ValueError(f"public collection {self.name} must read scope 'public' only")
            if self.allow_pending:
                raise ValueError(f"public collection {self.name} cannot include pending items")
            if not self.require_approval:
                raise ValueError(f"public collection {self.name} must require approval")
        elif self.scope.startswith("private:") and self.visibility != "private":  # pragma: no cover
            raise ValueError("private scopes can only feed private collections")
        return self

    @property
    def is_public(self) -> bool:
        return self.visibility == "public"

    @property
    def carries_indicators(self) -> bool:
        return self.content in ("indicators", "mixed")

    @property
    def carries_objects(self) -> bool:
        return self.content in ("objects", "mixed")

    def env_var(self) -> str:
        return "HAIDR_TIX_COLLECTION_" + self.name.upper().replace("-", "_") + "_ID"


class CollectionsFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    collections: list[CollectionDefinition]

    @model_validator(mode="after")
    def _unique(self) -> CollectionsFile:
        names = [c.name for c in self.collections]
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ValueError(f"duplicate collection names: {sorted(dupes)}")
        ids = [c.taxii_collection_id for c in self.collections if c.taxii_collection_id]
        if len(ids) != len(set(ids)):
            raise ValueError("two collections share a taxii_collection_id")
        return self


def load_collections(settings: Settings) -> dict[str, CollectionDefinition]:
    """Load collection definitions, applying ``HAIDR_TIX_COLLECTION_<NAME>_ID`` overrides."""
    path = settings.config_path("collections")
    raw = load_yaml(path)
    if not isinstance(raw, dict):
        raise ConfigError(f"{path} must contain a mapping")
    try:
        parsed = CollectionsFile.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"invalid collections file {path}: {exc}") from exc
    out: dict[str, CollectionDefinition] = {}
    for c in parsed.collections:
        env_id = os.environ.get(c.env_var())
        if env_id:
            try:
                c = c.model_copy(update={"taxii_collection_id": str(uuid.UUID(env_id))})
            except ValueError as exc:
                raise ConfigError(f"{c.env_var()} must be a UUID") from exc
        out[c.name] = c
    return out


def get_collection(settings: Settings, name: str) -> CollectionDefinition:
    collections = load_collections(settings)
    try:
        return collections[name]
    except KeyError as exc:
        raise ConfigError(f"unknown collection {name!r}; known: {', '.join(sorted(collections))}") from exc

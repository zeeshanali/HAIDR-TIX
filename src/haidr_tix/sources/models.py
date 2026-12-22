"""Source definitions (``config/sources.yaml``) and their schema.

A source definition never contains secrets: authentication refers to environment
variable *names*. Licence review defaults to closed (ADR-015).
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import date
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from haidr_tix.domain import TLP, Redistribution, SourceMode

ADAPTER_KINDS = (
    "github_release",
    "github_repo",
    "taxii21",
    "stix_bundle",
    "https_feed",
    "csv_feed",
    "vendor_api",
    "local_fixture",
    "curated_file",
    "web_page",
)
#: Admiralty source reliability -> base reliability score (0-100). F = cannot be judged.
RELIABILITY_SCORES = {"A": 95, "B": 80, "C": 65, "D": 45, "E": 25, "F": 50}
_SCOPE = re.compile(r"^(public|private:[a-z0-9][a-z0-9_.-]{0,99})$")
_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,99}$")


class LicenseInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    spdx: str | None = Field(default=None, description="SPDX id, or a short licence name if none exists")
    redistribution: Redistribution = Redistribution.UNKNOWN
    attribution: str | None = Field(default=None, description="Attribution notice required in exports")
    terms_url: str | None = None
    reviewed: bool = False
    reviewed_by: str | None = None
    reviewed_at: date | None = None
    notes: str | None = None

    @model_validator(mode="after")
    def _review_needs_reviewer(self) -> LicenseInfo:
        if self.reviewed and not (self.reviewed_by and self.reviewed_at):
            raise ValueError("license.reviewed=true requires reviewed_by and reviewed_at")
        return self

    @property
    def publishable(self) -> bool:
        return self.reviewed and self.redistribution not in (
            Redistribution.PROHIBITED,
            Redistribution.UNKNOWN,
        )


class AuthConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["none", "bearer", "basic", "header", "github_token"] = "none"
    token_env: str | None = None
    username_env: str | None = None
    password_env: str | None = None
    header_name: str | None = None

    @model_validator(mode="after")
    def _env_names_only(self) -> AuthConfig:
        for name in (self.token_env, self.username_env, self.password_env):
            if name is not None and not re.fullmatch(r"[A-Z_][A-Z0-9_]*", name):
                raise ValueError(f"auth must reference environment variable names, got {name!r}")
        return self


class IntegrityConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    require: bool = Field(default=False, description="Reject artifacts that cannot be verified")
    sha256sums_asset: str | None = Field(default=None, description="Release asset listing SHA-256 sums")
    use_github_digest: bool = True
    pinned_sha256: dict[str, str] = Field(
        default_factory=dict, description="artifact name -> expected sha256"
    )
    signed_manifest_url: str | None = None
    signature_url: str | None = None
    public_key_pem: str | None = Field(default=None, description="Pinned Ed25519 public key (PEM)")


class HttpLimits(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timeout_seconds: float | None = None
    max_bytes: int | None = None
    max_retries: int | None = None
    rate_limit_per_minute: int | None = None
    max_pages: int = 1000


class SourceDefinition(BaseModel):
    """One entry of ``sources.yaml``."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    owner: str
    adapter: Literal[
        "github_release", "github_repo", "taxii21", "stix_bundle", "https_feed",
        "csv_feed", "vendor_api", "local_fixture", "curated_file", "web_page",
    ]  # fmt: skip
    mode: SourceMode = SourceMode.INGEST
    enabled: bool = True
    scope: str = "public"
    url: str | None = None
    homepage: str | None = None
    format: str = Field(description="e.g. stix2.1-bundle, csv, ecs-ndjson, json, curated-yaml, html")
    update_frequency: str | None = Field(default=None, description="Observed upstream cadence (research)")
    schedule: str = Field(default="indicators", description="Job name that runs this source")
    api_available: bool = False
    auth_required: bool = False
    auth: AuthConfig = Field(default_factory=AuthConfig)
    allowed_hosts: list[str] = Field(default_factory=list)
    license: LicenseInfo = Field(default_factory=LicenseInfo)
    tlp: TLP = TLP.CLEAR
    reliability: Literal["A", "B", "C", "D", "E", "F"] = "F"
    reliability_rationale: str | None = None
    default_confidence: int | None = Field(default=None, ge=0, le=100)
    indicator_types: list[str] = Field(default_factory=list)
    detection_rules: list[str] = Field(default_factory=list, description="Rule formats offered upstream")
    frameworks: list[str] = Field(default_factory=list)
    integrity: IntegrityConfig = Field(default_factory=IntegrityConfig)
    limits: HttpLimits = Field(default_factory=HttpLimits)
    options: dict[str, Any] = Field(default_factory=dict, description="Adapter-specific options")
    research: dict[str, Any] = Field(default_factory=dict, description="Phase 1 research notes")
    notes: str | None = None

    @field_validator("id")
    @classmethod
    def _id_format(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("id must be lowercase letters, digits, '.', '_' or '-' (2-100 chars)")
        return v

    @field_validator("scope")
    @classmethod
    def _scope_format(cls, v: str) -> str:
        if not _SCOPE.match(v):
            raise ValueError("scope must be 'public' or 'private:<name>'")
        return v

    @field_validator("allowed_hosts")
    @classmethod
    def _hosts_lower(cls, v: list[str]) -> list[str]:
        return [h.strip().lower() for h in v if h.strip()]

    @model_validator(mode="after")
    def _consistency(self) -> SourceDefinition:
        remote = self.adapter not in ("local_fixture", "curated_file")
        if remote and self.enabled and not self.url and self.adapter != "github_release":
            raise ValueError(f"source {self.id}: remote adapters need a url")
        if remote and self.enabled and not self.allowed_hosts:
            raise ValueError(f"source {self.id}: remote adapters need allowed_hosts")
        if self.scope != "public" and self.tlp in (TLP.CLEAR,):
            # private intelligence defaults to at least AMBER unless explicitly GREEN
            object.__setattr__(self, "tlp", TLP.AMBER)
        if self.mode is SourceMode.LEAD and self.adapter not in ("web_page", "curated_file"):
            raise ValueError(f"source {self.id}: lead sources are recorded only (web_page/curated_file)")
        return self

    @property
    def is_public(self) -> bool:
        return self.scope == "public"

    @property
    def reliability_score(self) -> int:
        return RELIABILITY_SCORES[self.reliability]

    def config_sha256(self) -> str:
        return hashlib.sha256(json.dumps(self.model_dump(mode="json"), sort_keys=True).encode()).hexdigest()


class SourcesFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    sources: list[SourceDefinition]

    @model_validator(mode="after")
    def _unique_ids(self) -> SourcesFile:
        seen: set[str] = set()
        for s in self.sources:
            if s.id in seen:
                raise ValueError(f"duplicate source id {s.id!r}")
            seen.add(s.id)
        return self

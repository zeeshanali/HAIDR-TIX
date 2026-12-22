"""Domain types shared by every layer (and part of the public API).

These are plain Pydantic models with no database or network behaviour, so the
collectors, parsers, registry, publishers and platform adapters can exchange data
without depending on each other.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(UTC)


# --------------------------------------------------------------------------- enums
class ObservableType(StrEnum):
    IPV4 = "ipv4-addr"  # single address or reviewed CIDR (e.g. 203.0.113.0/24)
    IPV6 = "ipv6-addr"
    DOMAIN = "domain-name"
    URL = "url"
    FILE_SHA256 = "file:sha256"
    FILE_SHA1 = "file:sha1"
    FILE_MD5 = "file:md5"
    FILE_SHA512 = "file:sha512"
    USER_AGENT = "user-agent"  # exact value, or prefix when it ends with "*"
    STIX_PATTERN = "stix-pattern"  # any other valid STIX 2.1 pattern (hunting only)

    @property
    def is_network(self) -> bool:
        return self in {ObservableType.IPV4, ObservableType.IPV6, ObservableType.DOMAIN, ObservableType.URL}

    @property
    def is_hash(self) -> bool:
        return self.value.startswith("file:")


class IndicatorStatus(StrEnum):
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"
    QUARANTINED = "quarantined"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    FALSE_POSITIVE = "false_positive"


class Tier(StrEnum):
    HIGH = "high"  # >= high threshold (default 80): curated candidate
    CONTEXTUAL = "contextual"  # >= contextual threshold (default 50): hunting / context
    QUARANTINE = "quarantine"  # below: analyst review


class Redistribution(StrEnum):
    ALLOWED = "allowed"
    ATTRIBUTION_REQUIRED = "attribution_required"
    NON_COMMERCIAL = "non_commercial"
    PROHIBITED = "prohibited"
    UNKNOWN = "unknown"


class TLP(StrEnum):
    CLEAR = "clear"  # TLP 2.0 CLEAR == TLP 1.0 WHITE
    GREEN = "green"
    AMBER = "amber"
    AMBER_STRICT = "amber+strict"
    RED = "red"

    @classmethod
    def parse(cls, value: str | None) -> TLP | None:
        if value is None:
            return None
        v = value.strip().lower().removeprefix("tlp:").removeprefix("tlp-")
        if v == "white":
            v = "clear"
        return cls(v)

    @property
    def public_ok(self) -> bool:
        return self in {TLP.CLEAR, TLP.GREEN}


class Severity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SourceMode(StrEnum):
    INGEST = "ingest"  # parse into the registry
    MONITOR = "monitor"  # fetch + hash; alert analysts on change; never parsed
    LEAD = "lead"  # recorded only (e.g. social media); requires verification


# ---------------------------------------------------------------- value objects
class Observable(BaseModel):
    """A canonical observable (see ``haidr_tix.normalization``)."""

    model_config = ConfigDict(frozen=True)

    type: ObservableType
    value: str

    @property
    def key(self) -> str:
        return f"{self.type.value}|{self.value}"


class ValidationResult(BaseModel):
    ok: bool
    observable: Observable | None = None
    flags: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def canonical_evidence_url(url: str) -> str:
    """Normalise a report URL so the same report cited twice yields one key."""
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower().removeprefix("www.")
    path = parts.path.rstrip("/") or "/"
    return urlunsplit(("https", host, path, "", ""))


class EvidenceRef(BaseModel):
    """A reference to the original evidence (report, advisory, code review...)."""

    model_config = ConfigDict(frozen=True)

    source_name: str
    url: str | None = None
    external_id: str | None = None
    description: str | None = None

    @property
    def evidence_key(self) -> str:
        if self.url:
            return "url:" + canonical_evidence_url(self.url)
        if self.external_id:
            return f"id:{self.source_name.strip().lower()}:{self.external_id.strip().lower()}"
        return "name:" + " ".join(self.source_name.lower().split())


class SourceAssertion(BaseModel):
    """One source's claim about one observable. Never a HAIDR conclusion."""

    source_id: str
    upstream_ref: str = Field(description="Stable upstream identifier, e.g. a STIX id or feed row key")
    upstream_modified: datetime | None = None
    observable_type: ObservableType
    value: str = Field(description="Value as given upstream (normalized later)")
    pattern: str | None = Field(default=None, description="Original STIX pattern, if any")
    name: str | None = None
    description: str | None = None
    frameworks: list[str] = Field(default_factory=list)
    labels: list[str] = Field(default_factory=list)
    indicator_types: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    source_confidence: int | None = Field(default=None, ge=0, le=100)
    severity: Severity | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    revoked: bool = False
    tlp: TLP | None = None
    evidence: list[EvidenceRef] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict, description="Original upstream object, verbatim")

    @field_validator("frameworks", "labels", mode="after")
    @classmethod
    def _lower_unique(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for item in v:
            s = item.strip().lower()
            if s and s not in out:
                out.append(s)
        return out

    def evidence_keys(self) -> list[str]:
        keys = sorted({e.evidence_key for e in self.evidence})
        return keys or [f"source:{self.source_id}"]

    def content_hash(self) -> str:
        """Hash of the upstream content, used for exact-duplicate detection."""
        payload = self.model_dump_json(exclude={"raw"}) + "|" + _stable_json(self.raw)
        return hashlib.sha256(payload.encode()).hexdigest()


class SourceObject(BaseModel):
    """A non-indicator STIX object asserted by a source (attack-pattern, tool,
    intrusion-set, malware, relationship...). Kept verbatim and governed separately."""

    source_id: str
    stix_type: str
    stix_id: str
    modified: datetime | None = None
    object: dict[str, Any]
    frameworks: list[str] = Field(default_factory=list)
    tlp: TLP | None = None


class IntegrityReport(BaseModel):
    verified: bool
    method: str = "none"  # sha256sums | github-digest | signed-manifest | pinned-sha256 | none
    detail: str = ""


class RawArtifact(BaseModel):
    """Bytes fetched from a source, before any parsing. Untrusted."""

    name: str
    content: bytes = Field(repr=False)
    media_type: str = "application/octet-stream"
    url: str | None = None
    upstream_version: str | None = None
    retrieved_at: datetime = Field(default_factory=utcnow)
    integrity: IntegrityReport = Field(default_factory=lambda: IntegrityReport(verified=False))

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content).hexdigest()

    @property
    def size(self) -> int:
        return len(self.content)


class FetchResult(BaseModel):
    source_id: str
    not_modified: bool = False
    artifacts: list[RawArtifact] = Field(default_factory=list)
    upstream_version: str | None = None
    state: dict[str, Any] = Field(
        default_factory=dict, description="New incremental state (ETag, cursors...)"
    )
    complete_snapshot: bool = Field(
        default=False,
        description="True when the artifacts are the full current upstream set (enables reconciliation)",
    )
    errors: list[str] = Field(default_factory=list)


class SourceHealth(BaseModel):
    source_id: str
    ok: bool
    status: str  # ok | degraded | unreachable | auth_failed | disabled | misconfigured
    detail: str = ""
    latency_ms: int | None = None
    upstream_version: str | None = None
    checked_at: datetime = Field(default_factory=utcnow)


class FactorContribution(BaseModel):
    factor: str
    input: str
    contribution: float
    note: str = ""


class ConfidenceResult(BaseModel):
    score: int = Field(ge=0, le=100)
    tier: Tier
    rationale: list[FactorContribution] = Field(default_factory=list)


class Eligibility(BaseModel):
    eligible: bool
    reasons: list[str] = Field(default_factory=list)


class IngestStats(BaseModel):
    assertions_seen: int = 0
    indicators_new: int = 0
    assertions_new: int = 0
    assertions_updated: int = 0
    assertions_unchanged: int = 0
    rejected: int = 0
    conflicts_opened: int = 0
    reconciliation_flagged: int = 0
    objects_seen: int = 0
    rejections: list[str] = Field(default_factory=list, description="Sampled reasons (bounded)")


class ExportRecord(BaseModel):
    """Flattened, publication-ready view of one indicator (input to exporters and
    platform adapters). Produced only by the governance layer, after eligibility."""

    stix_id: str
    indicator_id: str
    scope: str
    observable_type: ObservableType
    value: str
    pattern: str
    name: str
    description: str | None = None
    frameworks: list[str] = Field(default_factory=list)
    labels: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    confidence: int
    tier: Tier
    severity: Severity | None = None
    flags: list[str] = Field(default_factory=list)
    tlp: TLP = TLP.CLEAR
    created: datetime
    modified: datetime
    valid_from: datetime
    valid_until: datetime | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    revoked: bool = False
    status: IndicatorStatus = IndicatorStatus.ACTIVE
    approval_status: ApprovalStatus = ApprovalStatus.PENDING
    sources: list[str] = Field(default_factory=list, description="Source ids")
    attributions: list[str] = Field(default_factory=list, description="Required attribution notices")
    evidence: list[EvidenceRef] = Field(default_factory=list)
    confidence_rationale: list[FactorContribution] = Field(default_factory=list)


def _stable_json(obj: Any) -> str:
    import json

    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)

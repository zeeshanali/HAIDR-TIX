"""Confidence, expiration, publication and validation policy.

The policy is configuration, not code. Packaged defaults live in
``haidr_tix/config/defaults/policy.yaml`` and ``exclusions.yaml``. A deployment
points ``HAIDR_TIX_POLICY_FILE`` / ``HAIDR_TIX_EXCLUSIONS_FILE`` at its own copies.

CONTRACT (other modules rely on these names):

- ``Policy`` with at least ``.validation: ValidationPolicy``.
- ``load_policy(settings) -> Policy`` reads ``settings.config_path("policy")`` and
  ``settings.config_path("exclusions")`` and sets ``validation.allow_reserved_for_tests``
  from ``settings.test_mode_allow_reserved``.

All thresholds are starting points for analysts, not proof of malice.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from haidr_tix.config.loader import ConfigError, load_yaml
from haidr_tix.config.settings import Settings
from haidr_tix.domain import TLP, ObservableType
from haidr_tix.validation.rules import ValidationPolicy

_TYPE_KEYS = {t.value for t in ObservableType}


def _check_type_keys(mapping: dict[str, Any], what: str) -> dict[str, Any]:
    unknown = set(mapping) - _TYPE_KEYS
    if unknown:
        raise ValueError(f"{what}: unknown observable types {sorted(unknown)}")
    return mapping


class ConfidenceWeights(BaseModel):
    """Relative weights of the three base components (normalised at use)."""

    model_config = ConfigDict(extra="forbid")

    reliability: float = Field(default=0.4, ge=0)
    evidence: float = Field(default=0.4, ge=0)
    recency: float = Field(default=0.2, ge=0)

    @model_validator(mode="after")
    def _non_zero(self) -> ConfidenceWeights:
        if self.reliability + self.evidence + self.recency <= 0:
            raise ValueError("confidence weights must not all be zero")
        return self


class ConfidencePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    high_threshold: int = Field(default=80, ge=1, le=100)
    contextual_threshold: int = Field(default=50, ge=0, le=100)
    weights: ConfidenceWeights = Field(default_factory=ConfidenceWeights)
    default_evidence_confidence: int = Field(
        default=50, ge=0, le=100, description="Evidence strength when neither assertion nor source states one"
    )
    corroboration_bonus_per_report: float = Field(default=5.0, ge=0)
    corroboration_bonus_max: float = Field(default=15.0, ge=0)
    type_adjustments: dict[str, float] = Field(
        default_factory=lambda: {
            "ipv4-addr": -5.0,
            "ipv6-addr": -5.0,
            "domain-name": 0.0,
            "url": 3.0,
            "file:sha256": 5.0,
            "file:sha512": 5.0,
            "file:sha1": 2.0,
            "file:md5": 0.0,
            "user-agent": -5.0,
            "stix-pattern": -10.0,
        }
    )
    flag_penalties: dict[str, float] = Field(
        default_factory=lambda: {
            "shared_infrastructure": 25.0,
            "generic_user_agent": 40.0,
            "legitimate_scanner": 50.0,
            "non_routable": 40.0,
            "documentation_address": 40.0,
            "reserved_name": 40.0,
            "protected": 60.0,
            "cidr_requires_review": 10.0,
            "complex_pattern": 5.0,
        }
    )
    benign_type_penalty: float = Field(
        default=30.0, ge=0, description="Applied when a source labels the observable 'benign'"
    )
    recency_half_life_days: dict[str, int] = Field(
        default_factory=lambda: {
            "ipv4-addr": 30,
            "ipv6-addr": 30,
            "domain-name": 90,
            "url": 60,
            "file:sha256": 365,
            "file:sha512": 365,
            "file:sha1": 365,
            "file:md5": 365,
            "user-agent": 180,
            "stix-pattern": 180,
        }
    )
    default_half_life_days: int = Field(default=90, ge=1)
    recency_step: float = Field(
        default=0.1,
        gt=0,
        le=1,
        description="Recency is rounded to the nearest step so scores (and STIX versions) change rarely",
    )
    near_expiry_days: int = Field(default=7, ge=0)
    near_expiry_penalty: float = Field(default=10.0, ge=0)
    approved_bonus: float = Field(default=5.0, ge=0)
    false_positive_cap: int = Field(default=10, ge=0, le=100)
    rejected_cap: int = Field(default=30, ge=0, le=100)

    _check_adj = field_validator("type_adjustments")(lambda v: _check_type_keys(v, "type_adjustments"))
    _check_hl = field_validator("recency_half_life_days")(
        lambda v: _check_type_keys(v, "recency_half_life_days")
    )

    @model_validator(mode="after")
    def _ordered(self) -> ConfidencePolicy:
        if self.contextual_threshold >= self.high_threshold:
            raise ValueError("contextual_threshold must be below high_threshold")
        return self


class ExpirationPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    default_validity_days: dict[str, int] = Field(
        default_factory=lambda: {
            "ipv4-addr": 30,
            "ipv6-addr": 30,
            "domain-name": 90,
            "url": 90,
            "file:sha256": 365,
            "file:sha512": 365,
            "file:sha1": 365,
            "file:md5": 365,
            "user-agent": 180,
            "stix-pattern": 180,
        }
    )
    fallback_validity_days: int = Field(default=90, ge=1)
    review_interval_days: int = Field(default=90, ge=1)

    _check = field_validator("default_validity_days")(lambda v: _check_type_keys(v, "default_validity_days"))

    def validity_days(self, observable_type: str) -> int:
        return self.default_validity_days.get(observable_type, self.fallback_validity_days)


AUTO_APPROVE_DEFAULT_BLOCKING_FLAGS = (
    "protected",
    "shared_infrastructure",
    "non_routable",
    "documentation_address",
    "reserved_name",
    "cidr_requires_review",
    "generic_user_agent",
    "legitimate_scanner",
)


AutoTier = Literal["high", "contextual"]
Reliability = Literal["A", "B", "C", "D", "E", "F"]


def _default_auto_tiers() -> list[AutoTier]:
    return ["high", "contextual"]


def _default_auto_reliability() -> list[Reliability]:
    return ["A", "B"]


class AutoApprovePolicy(BaseModel):
    """Policy-based approval so a deployment publishes without waiting for a person.

    Only indicators from licence-reviewed, sufficiently reliable sources, in the
    listed tiers and with none of the blocking flags, are approved. Everything
    else stays pending for an analyst. Analyst decisions always win: a rejected or
    false-positive indicator is never re-approved, and an indicator approved by a
    person is never reverted. Off unless a policy file enables it.
    """

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    tiers: list[AutoTier] = Field(default_factory=_default_auto_tiers)
    source_reliability: list[Reliability] = Field(default_factory=_default_auto_reliability)
    blocking_flags: list[str] = Field(default_factory=lambda: list(AUTO_APPROVE_DEFAULT_BLOCKING_FLAGS))
    include_objects: bool = True
    max_per_run: int = Field(
        default=5000,
        ge=1,
        description="Flood guard: if more candidates than this appear at once, approve none and alert",
    )


class PublicationPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    public_tlps: list[TLP] = Field(default_factory=lambda: [TLP.CLEAR, TLP.GREEN])
    require_approval: bool = True
    require_license_review: bool = True
    auto_approve: AutoApprovePolicy = Field(default_factory=AutoApprovePolicy)
    allow_non_commercial_sources: bool = Field(
        default=False, description="Public feeds are reused commercially; non-commercial sources stay private"
    )

    @field_validator("public_tlps")
    @classmethod
    def _no_restricted(cls, v: list[TLP]) -> list[TLP]:
        bad = [t for t in v if not t.public_ok]
        if bad:
            raise ValueError(f"TLP {', '.join(t.value for t in bad)} can never be published publicly")
        return v


class ConflictPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confidence_spread: int = Field(default=40, ge=0, le=100)
    detect_framework_disagreement: bool = True


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    validation: ValidationPolicy = Field(default_factory=ValidationPolicy)
    confidence: ConfidencePolicy = Field(default_factory=ConfidencePolicy)
    expiration: ExpirationPolicy = Field(default_factory=ExpirationPolicy)
    publication: PublicationPolicy = Field(default_factory=PublicationPolicy)
    conflicts: ConflictPolicy = Field(default_factory=ConflictPolicy)


_EXCLUSION_KEYS = (
    "protected_networks",
    "protected_domains",
    "shared_infrastructure_networks",
    "shared_infrastructure_domains",
    "generic_user_agents",
    "scanner_user_agents",
)


class ExclusionsFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    mode: Literal["extend", "replace"] = "extend"
    protected_networks: list[str] = Field(default_factory=list)
    protected_domains: list[str] = Field(default_factory=list)
    shared_infrastructure_networks: list[str] = Field(default_factory=list)
    shared_infrastructure_domains: list[str] = Field(default_factory=list)
    generic_user_agents: list[str] = Field(default_factory=list)
    scanner_user_agents: list[str] = Field(default_factory=list)


def apply_exclusions(validation: ValidationPolicy, exclusions: ExclusionsFile) -> ValidationPolicy:
    """Return a new ``ValidationPolicy`` with the exclusion lists merged in."""
    data = validation.model_dump()
    for key in _EXCLUSION_KEYS:
        extra = [str(x).strip() for x in getattr(exclusions, key) if str(x).strip()]
        if key.endswith("_domains"):
            extra = [x.lower().rstrip(".") for x in extra]
        if exclusions.mode == "replace":
            data[key] = extra
        else:
            merged = list(data[key])
            merged.extend(x for x in extra if x not in merged)
            data[key] = merged
    try:
        return ValidationPolicy.model_validate(data)
    except ValidationError as exc:  # pragma: no cover - lists are plain strings
        raise ConfigError(f"invalid exclusions: {exc}") from exc


def load_policy(settings: Settings) -> Policy:
    """Load the policy and exclusion files named by ``settings`` (or packaged defaults)."""
    policy_path = settings.config_path("policy")
    raw = load_yaml(policy_path)
    if not isinstance(raw, dict):
        raise ConfigError(f"{policy_path} must contain a mapping")
    try:
        policy = Policy.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"invalid policy {policy_path}: {exc}") from exc

    excl_path = settings.config_path("exclusions")
    if excl_path.exists():
        raw_excl = load_yaml(excl_path)
        if not isinstance(raw_excl, dict):
            raise ConfigError(f"{excl_path} must contain a mapping")
        try:
            exclusions = ExclusionsFile.model_validate(raw_excl)
        except ValidationError as exc:
            raise ConfigError(f"invalid exclusions {excl_path}: {exc}") from exc
        policy.validation = apply_exclusions(policy.validation, exclusions)
    elif settings.exclusions_file is not None:
        raise ConfigError(f"exclusions file {excl_path} does not exist")

    # Validate network entries eagerly so a typo fails at load time, not mid-ingest.
    try:
        _ = policy.validation._protected_nets, policy.validation._shared_nets
        _ = policy.validation._generic_ua, policy.validation._scanner_ua
    except ValueError as exc:
        raise ConfigError(f"invalid exclusion entry: {exc}") from exc
    except Exception as exc:  # re.error is not a ValueError subclass in all versions
        raise ConfigError(f"invalid exclusion pattern: {exc}") from exc

    policy.validation = policy.validation.model_copy(
        update={"allow_reserved_for_tests": settings.test_mode_allow_reserved}
    )
    return policy

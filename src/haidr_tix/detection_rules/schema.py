"""Detection-rule metadata schema (Phase 9).

Every rule in ``detections/`` carries one :class:`RuleMetadata` record, either
embedded (Sentinel analytics YAML, under the ``haidr`` key) or in a sidecar file
``<content file>.meta.yaml`` that lists the rules defined in that content file.

Rules are a separate distribution channel from indicators (ADR-013). A rule may
only be ``stable`` after validation against real telemetry (ADR-012).
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from haidr_tix.domain import Severity

SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$")
ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,119}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")

Platform = Literal["sentinel", "defender_xdr", "sigma", "suricata", "zeek", "yara", "azure_waf", "wazuh"]
RuleFormat = Literal["kql", "sigma", "suricata", "zeek", "zeek_intel", "yara", "azure_waf_json", "wazuh_xml"]

#: Platforms and the formats they accept.
PLATFORM_FORMATS: dict[str, set[str]] = {
    "sentinel": {"kql"},
    "defender_xdr": {"kql"},
    "sigma": {"sigma"},
    "suricata": {"suricata"},
    "zeek": {"zeek", "zeek_intel"},
    "yara": {"yara"},
    "azure_waf": {"azure_waf_json"},
    "wazuh": {"wazuh_xml"},
}


class ValidationBlock(BaseModel):
    """What has actually been done to validate a rule. Never overstated."""

    model_config = ConfigDict(extra="forbid")

    method: Literal["static", "synthetic", "staging-workspace", "production"] = "static"
    validated_at: date | None = None
    environment: str | None = Field(default=None, description="Staging workspace / lab name, if any")
    notes: str = "Statically validated only (schema, syntax, lint). Not run against live telemetry."


class TestResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    status: Literal["pass", "fail", "not_run"]
    detail: str = ""
    at: date | None = None


class RuleMetadata(BaseModel):
    """All Phase-9 fields for one rule."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    version: str = "1.0.0"
    title: str
    platform: Platform
    format: RuleFormat
    source: str = "HAIDR-TIX"
    source_ref: str | None = Field(default=None, description="Upstream commit SHA or release tag")
    sha256: str | None = Field(default=None, description="Pinned content hash (imported rules)")
    frameworks: list[str] = Field(default_factory=list)
    behavior: str = Field(description="What behaviour the rule detects")
    required_telemetry: list[str] = Field(min_length=1)
    severity: Severity
    confidence: Literal["low", "medium", "high"] = "medium"
    attack_techniques: list[str] = Field(default_factory=list)
    false_positives: list[str] = Field(min_length=1)
    test_results: list[TestResult] = Field(default_factory=list)
    license: str = "Apache-2.0"
    last_update: date
    status: Literal["experimental", "stable", "deprecated"] = "experimental"
    validation: ValidationBlock = Field(default_factory=ValidationBlock)
    references: list[str] = Field(default_factory=list)
    selector: dict[str, Any] = Field(
        default_factory=dict,
        description="Locates the rule inside a multi-rule file, e.g. {'sid': 9100001} or {'name': 'X'}",
    )

    @field_validator("rule_id")
    @classmethod
    def _rule_id(cls, v: str) -> str:
        if not RULE_ID.match(v):
            raise ValueError(f"invalid rule_id {v!r}")
        return v

    @field_validator("version")
    @classmethod
    def _semver(cls, v: str) -> str:
        if not SEMVER.match(v):
            raise ValueError(f"version must be semantic (MAJOR.MINOR.PATCH), got {v!r}")
        return v

    @field_validator("attack_techniques")
    @classmethod
    def _attack(cls, v: list[str]) -> list[str]:
        bad = [t for t in v if not ATTACK_ID.match(t)]
        if bad:
            raise ValueError(f"invalid ATT&CK technique ids: {bad}")
        return v

    @field_validator("sha256")
    @classmethod
    def _sha(cls, v: str | None) -> str | None:
        if v is not None and not SHA256.match(v):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        return v

    @field_validator("frameworks")
    @classmethod
    def _frameworks(cls, v: list[str]) -> list[str]:
        return sorted({f.strip().lower() for f in v if f.strip()})

    @model_validator(mode="after")
    def _consistency(self) -> RuleMetadata:
        if self.format not in PLATFORM_FORMATS[self.platform]:
            raise ValueError(f"format {self.format!r} is not valid for platform {self.platform!r}")
        if self.status == "stable" and self.validation.method in ("static", "synthetic"):
            raise ValueError(
                "a rule can only be 'stable' after validation against real telemetry "
                "(validation.method staging-workspace or production), see ADR-012"
            )
        if self.validation.method in ("staging-workspace", "production") and not self.validation.validated_at:
            raise ValueError("telemetry validation requires validation.validated_at")
        return self


class SidecarFile(BaseModel):
    """``<content>.meta.yaml``: metadata for every rule in one content file."""

    model_config = ConfigDict(extra="forbid")

    rules: list[RuleMetadata] = Field(min_length=1)

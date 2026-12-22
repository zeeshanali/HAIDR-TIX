"""Curated YAML parser (analyst transcriptions of reports, ADR-017).

Schema (``version: 1``)::

    version: 1
    title: Microsoft research on agentic offensive frameworks (transcribed)
    publisher: Microsoft Threat Intelligence
    retrieved_at: 2026-12-22
    defaults:
      frameworks: [artex]
      confidence: 70
      tlp: clear
      valid_days: 180            # valid_until = retrieved_at + valid_days unless set per indicator
      evidence:
        - source_name: Microsoft Threat Intelligence
          url: https://www.microsoft.com/...
    indicators:
      - type: user-agent
        value: "example-agent/*"
        description: ...
        frameworks: [example]
        confidence: 70
        attack_techniques: [T1595.002]
        indicator_types: [malicious-activity]
        valid_until: 2027-06-30
        evidence: [...]            # optional, replaces defaults.evidence
        id: optional-stable-id
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from haidr_tix.domain import EvidenceRef, ObservableType, SourceAssertion
from haidr_tix.parsers.common import ParseError, ParseResult, map_type, parse_timestamp, tlp_value

MAX_INDICATORS = 50_000


class CuratedDefaults(BaseModel):
    model_config = ConfigDict(extra="forbid")

    frameworks: list[str] = Field(default_factory=list)
    confidence: int | None = Field(default=None, ge=0, le=100)
    tlp: str | None = None
    valid_days: int | None = Field(default=None, ge=1, le=3650)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    indicator_types: list[str] = Field(default_factory=lambda: ["malicious-activity"])


class CuratedIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str
    value: str
    id: str | None = None
    name: str | None = None
    description: str | None = None
    frameworks: list[str] | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    attack_techniques: list[str] = Field(default_factory=list)
    indicator_types: list[str] | None = None
    valid_from: date | datetime | None = None
    valid_until: date | datetime | None = None
    tlp: str | None = None
    evidence: list[EvidenceRef] | None = None

    @field_validator("value")
    @classmethod
    def _non_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("value is empty")
        return v.strip()


class CuratedFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    title: str
    publisher: str
    retrieved_at: date
    defaults: CuratedDefaults = Field(default_factory=CuratedDefaults)
    indicators: list[CuratedIndicator] = Field(default_factory=list, max_length=MAX_INDICATORS)
    notes: str | None = None


def parse_curated(content: bytes, *, source_id: str, options: dict[str, Any] | None = None) -> ParseResult:
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ParseError(f"curated file is not valid YAML: {exc}") from exc
    try:
        cf = CuratedFile.model_validate(doc)
    except ValidationError as exc:
        raise ParseError(f"curated file does not match the schema: {exc.errors()[:5]}") from exc
    result = ParseResult(records_seen=len(cf.indicators))
    base = datetime(cf.retrieved_at.year, cf.retrieved_at.month, cf.retrieved_at.day, tzinfo=UTC)
    for n, ind in enumerate(cf.indicators):
        try:
            otype = map_type(ind.type, ind.value)
            if otype is None:
                raise ValueError(f"unsupported type {ind.type!r}")
            valid_until = parse_timestamp(ind.valid_until)
            if valid_until is None and cf.defaults.valid_days:
                valid_until = parse_timestamp(base + timedelta(days=cf.defaults.valid_days))
            result.assertions.append(
                SourceAssertion(
                    source_id=source_id,
                    upstream_ref=ind.id or f"curated:{otype.value}|{ind.value}",
                    observable_type=otype,
                    value=ind.value,
                    pattern=ind.value if otype is ObservableType.STIX_PATTERN else None,
                    name=ind.name,
                    description=ind.description,
                    frameworks=ind.frameworks if ind.frameworks is not None else cf.defaults.frameworks,
                    attack_techniques=ind.attack_techniques,
                    indicator_types=ind.indicator_types or cf.defaults.indicator_types,
                    source_confidence=ind.confidence
                    if ind.confidence is not None
                    else cf.defaults.confidence,
                    valid_from=parse_timestamp(ind.valid_from) or parse_timestamp(cf.retrieved_at),
                    valid_until=valid_until,
                    first_seen=parse_timestamp(cf.retrieved_at),
                    tlp=tlp_value(ind.tlp or cf.defaults.tlp),
                    evidence=ind.evidence if ind.evidence is not None else cf.defaults.evidence,
                    raw=ind.model_dump(mode="json")
                    | {"_file": {"title": cf.title, "publisher": cf.publisher}},
                )
            )
        except (ValueError, TypeError) as exc:
            result.error(f"indicator {n} ({ind.value[:80]}): {exc}")
    return result

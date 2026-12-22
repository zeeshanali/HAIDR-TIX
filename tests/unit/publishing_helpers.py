"""Synthetic ExportRecord factory shared by publishing/TAXII unit tests.

Values use RFC 5737/3849 documentation ranges and RFC 2606 names only.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from haidr_tix.domain import (
    TLP,
    ApprovalStatus,
    EvidenceRef,
    ExportRecord,
    FactorContribution,
    Observable,
    ObservableType,
    Tier,
)
from haidr_tix.normalization.patterns import pattern_for
from haidr_tix.registry.identifiers import indicator_stix_id

T0 = datetime(2026, 12, 1, 12, 0, 0, 123456, tzinfo=UTC)


def make_record(
    observable_type: ObservableType = ObservableType.IPV4,
    value: str = "203.0.113.7",
    *,
    scope: str = "public",
    **overrides: Any,
) -> ExportRecord:
    pattern = overrides.pop("pattern", None)
    if pattern is None:
        pattern = (
            value
            if observable_type is ObservableType.STIX_PATTERN
            else pattern_for(Observable(type=observable_type, value=value))
        )
    data: dict[str, Any] = {
        "stix_id": indicator_stix_id(scope, observable_type.value, value),
        "indicator_id": f"ind-{value}",
        "scope": scope,
        "observable_type": observable_type,
        "value": value,
        "pattern": pattern,
        "name": f"Synthetic {observable_type.value} {value}",
        "frameworks": ["artex"],
        "labels": ["synthetic-test"],
        "attack_techniques": ["T1190", "T1110.003"],
        "confidence": 85,
        "tier": Tier.HIGH,
        "tlp": TLP.CLEAR,
        "created": T0,
        "modified": T0 + timedelta(hours=1),
        "valid_from": T0,
        "valid_until": T0 + timedelta(days=30),
        "approval_status": ApprovalStatus.APPROVED,
        "sources": ["fixture-source"],
        "attributions": ["Synthetic Fixture Feed (MIT) - test attribution"],
        "evidence": [
            EvidenceRef(source_name="Example Research", url="https://research.example.com/report-1")
        ],
        "confidence_rationale": [
            FactorContribution(factor="source_reliability", input="B", contribution=32.0, note="test"),
        ],
    }
    data.update(overrides)
    return ExportRecord(**data)


def all_type_records() -> list[ExportRecord]:
    return [
        make_record(ObservableType.IPV4, "203.0.113.7"),
        make_record(ObservableType.IPV4, "198.51.100.0/24", flags=["cidr", "cidr_requires_review"]),
        make_record(ObservableType.IPV6, "2001:db8::7"),
        make_record(ObservableType.DOMAIN, "c2.example.com"),
        make_record(ObservableType.URL, "https://c2.example.com/stage/it's?x=1"),
        make_record(ObservableType.FILE_SHA256, "a" * 64),
        make_record(ObservableType.FILE_SHA1, "b" * 40),
        make_record(ObservableType.FILE_MD5, "c" * 32),
        make_record(ObservableType.FILE_SHA512, "d" * 128),
        make_record(ObservableType.USER_AGENT, "synthetic-agent/1.0"),
        make_record(ObservableType.USER_AGENT, "synthetic-enrich/*", flags=["prefix_match"]),
        make_record(
            ObservableType.STIX_PATTERN,
            "[file:name LIKE 'synthetic-probe-%']",
            flags=["complex_pattern"],
            tier=Tier.CONTEXTUAL,
            confidence=60,
        ),
    ]

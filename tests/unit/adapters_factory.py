"""Synthetic ExportRecord factory for adapter tests (RFC 5737/3849, RFC 2606 names only)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

from haidr_tix.domain import (
    ApprovalStatus,
    EvidenceRef,
    ExportRecord,
    IndicatorStatus,
    Observable,
    ObservableType,
    Tier,
)
from haidr_tix.normalization.patterns import pattern_for
from haidr_tix.registry.identifiers import indicator_stix_id

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


def rec(value: str, otype: ObservableType | str = ObservableType.IPV4, **kw: Any) -> ExportRecord:
    otype = ObservableType(otype)
    scope = kw.pop("scope", "public")
    pattern = kw.pop("pattern", None) or (
        value if otype is ObservableType.STIX_PATTERN else pattern_for(Observable(type=otype, value=value))
    )
    base: dict[str, Any] = {
        "stix_id": indicator_stix_id(scope, otype.value, value),
        "indicator_id": "ind-" + hashlib.sha256(f"{otype.value}|{value}".encode()).hexdigest()[:12],
        "scope": scope,
        "observable_type": otype,
        "value": value,
        "pattern": pattern,
        "name": f"{otype.value}: {value}",
        "description": "Synthetic test indicator",
        "frameworks": ["artex"],
        "confidence": 90,
        "tier": Tier.HIGH,
        "created": NOW - timedelta(days=10),
        "modified": NOW - timedelta(days=1),
        "valid_from": NOW - timedelta(days=10),
        "valid_until": NOW + timedelta(days=30),
        "first_seen": NOW - timedelta(days=10),
        "last_seen": NOW - timedelta(days=1),
        "approval_status": ApprovalStatus.APPROVED,
        "status": IndicatorStatus.ACTIVE,
        "sources": ["fixture-source"],
        "attributions": ["Synthetic fixture data (not real intelligence)"],
        "evidence": [EvidenceRef(source_name="Fixture report", url="https://example.com/report")],
        "attack_techniques": ["T1595.002"],
    }
    base.update(kw)
    return ExportRecord.model_validate(base)


def mixed_records() -> list[ExportRecord]:
    """A representative mix including records every enforcement adapter must exclude."""
    return [
        rec("203.0.113.10"),
        rec("203.0.113.11"),
        rec("198.51.100.0/28"),
        rec("2001:db8::10", ObservableType.IPV6),
        rec("bad.example.com", ObservableType.DOMAIN),
        rec("https://bad.example.com/payload", ObservableType.URL),
        rec("a" * 64, ObservableType.FILE_SHA256),
        rec("b" * 40, ObservableType.FILE_SHA1),
        rec("artex-enrich/*", ObservableType.USER_AGENT, flags=["prefix_match"]),
        rec("norma/1.0", ObservableType.USER_AGENT),
        # must be excluded from enforcement:
        rec("203.0.113.20", tier=Tier.CONTEXTUAL, confidence=65),
        rec("203.0.113.21", flags=["shared_infrastructure"]),
        rec("203.0.113.22", revoked=True, status=IndicatorStatus.REVOKED),
        rec("203.0.113.23", valid_until=NOW - timedelta(days=1)),
        rec("203.0.113.24", approval_status=ApprovalStatus.PENDING),
        rec("203.0.113.25", approval_status=ApprovalStatus.FALSE_POSITIVE),
        rec("8.8.8.8", flags=["protected"]),
        rec("curl/8.5.0", ObservableType.USER_AGENT, flags=["generic_user_agent"]),
        rec("[file:name LIKE 'artex-probe-%']", ObservableType.STIX_PATTERN, flags=["complex_pattern"]),
    ]

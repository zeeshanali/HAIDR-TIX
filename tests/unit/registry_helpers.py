"""Factories for registry/governance tests. Synthetic data only (RFC 5737, example.com)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from haidr_tix.domain import EvidenceRef, ObservableType, SourceAssertion
from haidr_tix.governance.policy import Policy
from haidr_tix.registry.service import RegistryService
from haidr_tix.sources.models import SourceDefinition
from haidr_tix.validation.rules import ValidationPolicy

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


def make_policy(**confidence: Any) -> Policy:
    p = Policy(validation=ValidationPolicy(allow_reserved_for_tests=True))
    if confidence:
        p.confidence = p.confidence.model_copy(update=confidence)
    return p


def make_source(
    source_id: str = "src-a",
    *,
    scope: str = "public",
    reliability: str = "B",
    reviewed: bool = True,
    redistribution: str = "allowed",
    tlp: str = "clear",
    mode: str = "ingest",
    default_confidence: int | None = None,
    attribution: str | None = None,
) -> SourceDefinition:
    lic: dict[str, Any] = {"spdx": "MIT", "redistribution": redistribution, "reviewed": reviewed}
    if reviewed:
        lic.update(reviewed_by="analyst@example.com", reviewed_at="2026-12-01")
    if attribution:
        lic["attribution"] = attribution
    data: dict[str, Any] = {
        "id": source_id,
        "name": f"Source {source_id}",
        "owner": "Example Org",
        "adapter": "local_fixture",
        "format": "test",
        "scope": scope,
        "reliability": reliability,
        "tlp": tlp,
        "license": lic,
        "default_confidence": default_confidence,
    }
    if mode == "lead":
        data.update(adapter="web_page", url="https://example.com/post", allowed_hosts=["example.com"])
    data["mode"] = mode
    return SourceDefinition.model_validate(data)


def assertion(
    source_id: str,
    ref: str,
    value: str,
    *,
    otype: ObservableType | str = ObservableType.IPV4,
    confidence: int | None = 85,
    urls: Sequence[str] = ("https://example.com/report-1",),
    frameworks: Sequence[str] = ("artex",),
    valid_from: datetime | None = None,
    **kw: Any,
) -> SourceAssertion:
    return SourceAssertion(
        source_id=source_id,
        upstream_ref=ref,
        observable_type=ObservableType(otype),
        value=value,
        source_confidence=confidence,
        frameworks=list(frameworks),
        evidence=[EvidenceRef(source_name="Example research", url=u) for u in urls],
        valid_from=valid_from or (NOW - timedelta(days=1)),
        indicator_types=kw.pop("indicator_types", ["malicious-activity"]),
        **kw,
    )


def service(
    session: Session, policy: Policy | None = None, *, now: datetime = NOW, actor: str = "test"
) -> RegistryService:
    return RegistryService(session, policy or make_policy(), actor=actor, now=now)

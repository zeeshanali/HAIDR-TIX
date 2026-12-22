"""Publication eligibility and collection selection.

``evaluate_indicator`` is a pure function of the indicator, its contributing
sources, the policy and the collection. It returns every blocking reason, so
exports and the audit log can say *why* something was or was not published.

Public-collection gates (all must pass):

1. scope is ``public`` (checked again before returning records);
2. status active (expired only if the collection includes expired), not revoked;
3. analyst approval (no pending items, ever);
4. tier and minimum confidence of the collection;
5. TLP in ``policy.publication.public_tlps``;
6. licence: **every** contributing source is public-scoped, reviewed, and allows
   redistribution. This is the strict option: an indicator that an unreviewed
   source also asserts stays out of public collections until that source's
   licence is reviewed (or the source is disabled), because its name,
   description, framework labels and evidence may derive from that source;
7. for enforcement-only collections: no enforcement-blocking flag and no open
   reconciliation question.

Retractions propagate. A revoked indicator that was published to the collection
before (checkpoint), or that was approved and otherwise eligible, is still
emitted with ``revoked: true``. An indicator an analyst marked false positive or
rejected after it was published to the collection is re-emitted once more: the
registry has ended its ``valid_until`` at the decision time (a new version), so
consumers stop using it. Both are controlled by ``include_revoked``.

CONTRACT:
- ``evaluate_indicator(indicator, collection, *, policy, sources, now=None) -> Eligibility``
- ``select_export_records(session, collection, *, policy, sources, include_revoked=True, now=None)
  -> list[ExportRecord]`` (sorted by stix_id)
- ``select_stix_objects(session, collection, *, policy, sources) -> list[dict]`` (sorted by id)
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from haidr_tix.domain import (
    TLP,
    ApprovalStatus,
    Eligibility,
    EvidenceRef,
    ExportRecord,
    FactorContribution,
    IndicatorStatus,
    ObservableType,
    Severity,
    Tier,
)
from haidr_tix.governance.collections import CollectionDefinition
from haidr_tix.governance.licensing import attribution_notice, source_publishable
from haidr_tix.governance.policy import Policy
from haidr_tix.registry.models import Indicator, PublicationCheckpoint, StixObjectRecord
from haidr_tix.sources.models import SourceDefinition
from haidr_tix.validation.rules import ENFORCEMENT_BLOCKING_FLAGS


def _contributing_sources(indicator: Indicator) -> list[str]:
    assertions = list(indicator.assertions)
    active = [a for a in assertions if a.active] or assertions
    return sorted({a.source_id for a in active})


def _common_gates(
    reasons: list[str],
    indicator: Indicator,
    collection: CollectionDefinition,
    policy: Policy,
    sources: Mapping[str, SourceDefinition],
) -> None:
    """Gates that apply to live *and* revoked records."""
    if not collection.carries_indicators:
        reasons.append(f"collection {collection.name} carries STIX objects only")
    if indicator.scope != collection.scope:
        reasons.append(f"scope {indicator.scope} is not the collection scope {collection.scope}")
    if collection.is_public and indicator.scope != "public":
        reasons.append("non-public scope can never enter a public collection")
    if collection.observable_types is not None and indicator.observable_type not in {
        t.value for t in collection.observable_types
    }:
        reasons.append(f"observable type {indicator.observable_type} not in this collection")
    if collection.is_public:
        tlp = TLP.parse(indicator.tlp) or TLP.RED
        if tlp not in policy.publication.public_tlps:
            reasons.append(f"TLP:{tlp.value.upper()} is not allowed in public collections")
        contributing = _contributing_sources(indicator)
        if not contributing:
            reasons.append("no contributing source")
        if policy.publication.require_license_review:
            for sid in contributing:
                src = sources.get(sid)
                if src is None:
                    reasons.append(f"source {sid} is not configured (licence unknown)")
                    continue
                ok, why = source_publishable(
                    src, allow_non_commercial=policy.publication.allow_non_commercial_sources
                )
                if not ok and why:
                    reasons.append(why)


def evaluate_indicator(
    indicator: Indicator,
    collection: CollectionDefinition,
    *,
    policy: Policy,
    sources: Mapping[str, SourceDefinition],
    now: datetime | None = None,
) -> Eligibility:
    """Whether ``indicator`` may be published (live, not revoked) in ``collection``."""
    now = now or datetime.now(UTC)
    reasons: list[str] = []
    _common_gates(reasons, indicator, collection, policy, sources)

    if indicator.revoked or indicator.status == IndicatorStatus.REVOKED.value:
        reasons.append("revoked")
    expired = indicator.status == IndicatorStatus.EXPIRED.value or (
        indicator.valid_until is not None and indicator.valid_until <= now
    )
    if expired and not collection.include_expired:
        reasons.append("expired")
    if indicator.status == IndicatorStatus.QUARANTINED.value:
        reasons.append("quarantined")

    approval = indicator.approval_status
    if approval in (ApprovalStatus.REJECTED.value, ApprovalStatus.FALSE_POSITIVE.value):
        reasons.append(f"analyst decision: {approval}")
    elif approval != ApprovalStatus.APPROVED.value:
        needs_approval = collection.require_approval or (
            collection.is_public and policy.publication.require_approval
        )
        if needs_approval and not (collection.allow_pending and not collection.is_public):
            reasons.append("awaiting analyst approval")

    if indicator.tier not in {t.value for t in collection.tiers}:
        reasons.append(f"tier {indicator.tier} not in {[t.value for t in collection.tiers]}")
    if collection.min_confidence is not None and indicator.confidence < collection.min_confidence:
        reasons.append(f"confidence {indicator.confidence} below {collection.min_confidence}")
    if collection.max_age_days is not None:
        first = indicator.first_seen or indicator.created_at
        if first is None or first < now - timedelta(days=collection.max_age_days):
            reasons.append(f"first seen more than {collection.max_age_days} days ago")
    if collection.enforcement_only:
        blocking = sorted(set(indicator.flags or []) & ENFORCEMENT_BLOCKING_FLAGS)
        if blocking:
            reasons.append(f"enforcement-blocking flags: {', '.join(blocking)}")
        if indicator.needs_reconciliation:
            reasons.append("open reconciliation question")
    return Eligibility(eligible=not reasons, reasons=reasons)


_WITHDRAWN = (ApprovalStatus.FALSE_POSITIVE.value, ApprovalStatus.REJECTED.value)


def _retraction_eligible(
    indicator: Indicator,
    collection: CollectionDefinition,
    *,
    policy: Policy,
    sources: Mapping[str, SourceDefinition],
    published_before: bool,
) -> bool:
    """Whether a *retraction* (revocation or analyst withdrawal) must be emitted.

    Consumers that received an earlier version must learn that it is no longer
    valid, so a revoked indicator, or one an analyst marked false positive /
    rejected (the registry then ends its ``valid_until``), is re-emitted to every
    collection that published it. Scope, TLP and licence gates still apply.
    """
    withdrawn = indicator.approval_status in _WITHDRAWN
    if not (indicator.revoked or withdrawn):
        return False
    reasons: list[str] = []
    _common_gates(reasons, indicator, collection, policy, sources)
    if reasons:
        return False
    if published_before:
        return True
    if not indicator.revoked:
        return False  # nothing to withdraw: this collection never carried it
    # Never published here: only emit the revocation if it had been approved, so a
    # pending (never reviewed) value is not disclosed through its revocation.
    reviewed_ok = indicator.approval_status == ApprovalStatus.APPROVED.value
    pending_ok = collection.allow_pending and not collection.is_public
    return reviewed_ok or pending_ok


def to_export_record(indicator: Indicator, sources: Mapping[str, SourceDefinition]) -> ExportRecord:
    """Flatten an indicator into an :class:`ExportRecord` (no eligibility check)."""
    assertions = list(indicator.assertions)
    active = [a for a in assertions if a.active] or assertions
    contributing = sorted({a.source_id for a in active})
    evidence: dict[str, EvidenceRef] = {}
    for a in sorted(active, key=lambda x: (x.source_id, x.upstream_ref)):
        for e in a.evidence or []:
            try:
                ref = EvidenceRef.model_validate(e)
            except ValueError:
                continue
            evidence.setdefault(ref.model_dump_json(), ref)
    attributions = sorted({attribution_notice(sources[sid]) for sid in contributing if sid in sources})
    try:
        tlp = TLP.parse(indicator.tlp) or TLP.CLEAR
    except ValueError:
        tlp = TLP.RED
    return ExportRecord(
        stix_id=indicator.stix_id,
        indicator_id=indicator.id,
        scope=indicator.scope,
        observable_type=ObservableType(indicator.observable_type),
        value=indicator.value,
        pattern=indicator.pattern,
        name=indicator.name,
        description=indicator.description,
        frameworks=list(indicator.frameworks or []),
        labels=list(indicator.labels or []),
        attack_techniques=list(indicator.attack_techniques or []),
        confidence=indicator.confidence,
        tier=Tier(indicator.tier),
        severity=Severity(indicator.severity) if indicator.severity else None,
        flags=sorted(indicator.flags or []),
        tlp=tlp,
        created=indicator.stix_created,
        modified=indicator.stix_modified,
        valid_from=indicator.valid_from,
        valid_until=indicator.valid_until,
        first_seen=indicator.first_seen,
        last_seen=indicator.last_seen,
        revoked=bool(indicator.revoked),
        status=IndicatorStatus(indicator.status),
        approval_status=ApprovalStatus(indicator.approval_status),
        sources=contributing,
        attributions=attributions,
        evidence=[evidence[k] for k in sorted(evidence)],
        confidence_rationale=[
            FactorContribution.model_validate(r) for r in indicator.confidence_rationale or []
        ],
    )


def _published_ids(session: Session, collection: CollectionDefinition) -> set[str]:
    rows = session.execute(
        select(PublicationCheckpoint.stix_id).where(
            PublicationCheckpoint.collection == collection.name, PublicationCheckpoint.status == "success"
        )
    ).scalars()
    return set(rows)


def select_export_records(
    session: Session,
    collection: CollectionDefinition,
    *,
    policy: Policy,
    sources: Mapping[str, SourceDefinition],
    include_revoked: bool = True,
    now: datetime | None = None,
) -> list[ExportRecord]:
    """Eligible indicators of ``collection`` as export records, sorted by ``stix_id``.

    With ``include_revoked`` (the default) retractions are included as well: see
    the module docstring.
    """
    if not collection.carries_indicators:
        return []
    now = now or datetime.now(UTC)
    published = _published_ids(session, collection) if include_revoked else set()
    stmt = (
        select(Indicator)
        .where(Indicator.scope == collection.scope)
        .options(selectinload(Indicator.assertions))
        .order_by(Indicator.stix_id)
        .execution_options(yield_per=1000)
    )
    if collection.is_public:
        stmt = stmt.where(Indicator.scope == "public")
    records: list[ExportRecord] = []
    for ind in session.execute(stmt).scalars():
        if evaluate_indicator(ind, collection, policy=policy, sources=sources, now=now).eligible or (
            include_revoked
            and _retraction_eligible(
                ind, collection, policy=policy, sources=sources, published_before=ind.stix_id in published
            )
        ):
            records.append(to_export_record(ind, sources))
    # Defence in depth: the scope invariant is re-checked on the output.
    if collection.is_public and any(r.scope != "public" for r in records):  # pragma: no cover
        raise RuntimeError("refusing to export non-public intelligence to a public collection")
    records.sort(key=lambda r: r.stix_id)
    return records


def select_stix_objects(
    session: Session,
    collection: CollectionDefinition,
    *,
    policy: Policy,
    sources: Mapping[str, SourceDefinition],
) -> list[dict[str, Any]]:
    """Approved standard STIX SDO/SRO dicts for a behavioural collection, sorted by id.

    When several sources assert the same STIX id, the newest ``modified`` wins.
    Relationships are kept only when both endpoints are in the selection, so the
    collection stays referentially complete. Identity objects pass the same gates
    as every other object (approval, TLP, licence).
    """
    if not collection.carries_objects:
        return []
    allowed_types = set(collection.object_types)
    rows: Sequence[StixObjectRecord] = (
        session.execute(
            select(StixObjectRecord)
            .where(StixObjectRecord.scope == collection.scope)
            .order_by(StixObjectRecord.stix_id, StixObjectRecord.source_id)
        )
        .scalars()
        .all()
    )
    chosen: dict[str, StixObjectRecord] = {}
    for row in rows:
        if collection.is_public and row.scope != "public":
            continue
        if row.stix_type not in allowed_types:
            continue
        approved = row.approval_status == ApprovalStatus.APPROVED.value
        pending_ok = (
            collection.allow_pending
            and not collection.is_public
            and row.approval_status == ApprovalStatus.PENDING.value
        )
        if not (approved or pending_ok):
            continue
        if collection.is_public:
            tlp = TLP.parse(row.tlp) or TLP.RED
            if tlp not in policy.publication.public_tlps:
                continue
            src = sources.get(row.source_id)
            if src is None:
                continue
            ok, _ = source_publishable(
                src, allow_non_commercial=policy.publication.allow_non_commercial_sources
            )
            if not ok:
                continue
        current = chosen.get(row.stix_id)
        if current is None or (row.stix_modified or datetime.min.replace(tzinfo=UTC)) > (
            current.stix_modified or datetime.min.replace(tzinfo=UTC)
        ):
            chosen[row.stix_id] = row
    ids = set(chosen)
    out = []
    for sid in sorted(ids):
        obj = chosen[sid].object
        if obj.get("type") == "relationship" and not (
            obj.get("source_ref") in ids and obj.get("target_ref") in ids
        ):
            continue
        out.append(dict(obj))
    return out

"""Policy-based approval, so a deployment publishes a populated feed on its own.

Analysts stay in charge:

- Only ``pending`` items are considered. Rejected and false-positive indicators
  are never re-approved.
- An approval made by this policy is reverted to ``pending`` when its conditions
  stop holding (a blocking flag appears, the tier drops, a source loses its
  licence review). An approval made by a person is never touched.
- Each decision goes through :meth:`RegistryService.review`, so it gets the same
  review record and hash-chained audit entry as a human decision, with the actor
  ``policy:auto-approve``.
- Flood guard: if more candidates than ``max_per_run`` appear at once (for
  example a compromised source suddenly emitting thousands of values), nothing is
  approved and the run reports ``capped`` so an operator looks first.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from haidr_tix.domain import TLP, ApprovalStatus, IndicatorStatus
from haidr_tix.governance.licensing import source_publishable
from haidr_tix.governance.policy import AutoApprovePolicy, Policy
from haidr_tix.registry.models import Indicator, Review, StixObjectRecord
from haidr_tix.sources.models import SourceDefinition

AUTO_APPROVE_ACTOR = "policy:auto-approve"

_INACTIVE = (IndicatorStatus.REVOKED.value, IndicatorStatus.EXPIRED.value, IndicatorStatus.QUARANTINED.value)


@dataclass
class AutoApproveReport:
    enabled: bool
    dry_run: bool = False
    approved: int = 0
    reverted: int = 0
    objects_approved: int = 0
    candidates: int = 0
    capped: bool = False
    held: Counter[str] = field(default_factory=Counter)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "dry_run": self.dry_run,
            "approved": self.approved,
            "reverted": self.reverted,
            "objects_approved": self.objects_approved,
            "candidates": self.candidates,
            "capped": self.capped,
            "held": dict(self.held.most_common()),
        }


def _source_reasons(
    source_id: str,
    scope: str,
    auto: AutoApprovePolicy,
    policy: Policy,
    sources: Mapping[str, SourceDefinition],
) -> list[str]:
    src = sources.get(source_id)
    if src is None:
        return [f"source {source_id} is not configured"]
    reasons: list[str] = []
    if src.reliability not in auto.source_reliability:
        reasons.append(f"source reliability {src.reliability} not in {auto.source_reliability}")
    if scope == "public":
        ok, why = source_publishable(
            src, allow_non_commercial=policy.publication.allow_non_commercial_sources
        )
        if not ok and why:
            reasons.append(why)
    return reasons


def indicator_hold_reasons(
    ind: Indicator,
    *,
    policy: Policy,
    sources: Mapping[str, SourceDefinition],
    now: datetime,
) -> list[str]:
    """Why ``ind`` may not be approved by policy (empty list: it may)."""
    auto = policy.publication.auto_approve
    reasons: list[str] = []
    if ind.revoked or ind.status in _INACTIVE:
        reasons.append(f"status {ind.status}")
    valid_until = ind.valid_until
    if valid_until is not None and valid_until.tzinfo is None:
        valid_until = valid_until.replace(tzinfo=UTC)
    if valid_until is not None and valid_until <= now:
        reasons.append("expired")
    if ind.tier not in auto.tiers:
        reasons.append(f"tier {ind.tier}")
    blocking = sorted(set(ind.flags or []) & set(auto.blocking_flags))
    if blocking:
        reasons.append(f"flags: {', '.join(blocking)}")
    if ind.needs_reconciliation:
        reasons.append("open reconciliation question")
    if ind.scope == "public":
        tlp = TLP.parse(ind.tlp) or TLP.RED
        if tlp not in policy.publication.public_tlps:
            reasons.append(f"TLP:{tlp.value.upper()}")
    assertions = list(ind.assertions)
    active = [a for a in assertions if a.active] or assertions
    contributing = sorted({a.source_id for a in active})
    if not contributing:
        reasons.append("no contributing source")
    for sid in contributing:
        reasons.extend(_source_reasons(sid, ind.scope, auto, policy, sources))
    return reasons


def _latest_reviewers(session: Any, indicator_ids: list[str]) -> dict[str, str]:
    """Map indicator id -> analyst of its most recent review.

    On a timestamp tie a person's review counts as the latest, so a human
    decision is never mistaken for a policy one (and never reverted).
    """
    out: dict[str, tuple[datetime, int, str]] = {}
    for start in range(0, len(indicator_ids), 500):
        chunk = indicator_ids[start : start + 500]
        rows = session.execute(
            select(Review.indicator_id, Review.analyst, Review.created_at).where(
                Review.indicator_id.in_(chunk)
            )
        ).all()
        for iid, analyst, created in rows:
            if iid is None or created is None:
                continue
            created = created if created.tzinfo else created.replace(tzinfo=UTC)
            rank = 0 if analyst == AUTO_APPROVE_ACTOR else 1
            if iid not in out or (created, rank) >= out[iid][:2]:
                out[iid] = (created, rank, analyst)
    return {k: v[2] for k, v in out.items()}


def run_auto_approval(
    service: Any,
    *,
    policy: Policy,
    sources: Mapping[str, SourceDefinition],
    dry_run: bool = False,
) -> AutoApproveReport:
    """Approve eligible pending items and revert policy approvals that no longer qualify.

    ``service`` is a :class:`~haidr_tix.registry.service.RegistryService` (it needs
    ``session``, ``now``, ``review`` and ``review_object``).
    """
    auto = policy.publication.auto_approve
    report = AutoApproveReport(enabled=auto.enabled, dry_run=dry_run)
    if not auto.enabled:
        return report
    session = service.session
    now = service.now

    pending = list(
        session.execute(
            select(Indicator)
            .where(Indicator.approval_status == ApprovalStatus.PENDING.value)
            .options(selectinload(Indicator.assertions))
        ).scalars()
    )
    eligible: list[Indicator] = []
    for ind in pending:
        reasons = indicator_hold_reasons(ind, policy=policy, sources=sources, now=now)
        if reasons:
            for r in reasons:
                report.held[r] += 1
        else:
            eligible.append(ind)

    objects: list[StixObjectRecord] = []
    if auto.include_objects:
        rows = session.execute(
            select(StixObjectRecord).where(StixObjectRecord.approval_status == ApprovalStatus.PENDING.value)
        ).scalars()
        for row in rows:
            if row.revoked:
                report.held["object revoked"] += 1
                continue
            reasons = _source_reasons(row.source_id, row.scope, auto, policy, sources)
            if reasons:
                for r in reasons:
                    report.held[f"object: {r}"] += 1
            else:
                objects.append(row)

    report.candidates = len(eligible) + len(objects)
    if report.candidates > auto.max_per_run:
        report.capped = True
        return report

    reason = "meets the auto-approval policy (reviewed licence, reliable source, no blocking flags)"
    for ind in sorted(eligible, key=lambda i: i.id):
        if not dry_run:
            service.review(ind.id, decision="approve", analyst=AUTO_APPROVE_ACTOR, reason=reason)
        report.approved += 1
    for row in sorted(objects, key=lambda r: r.id):
        if not dry_run:
            service.review_object(row.id, decision="approve", analyst=AUTO_APPROVE_ACTOR, reason=reason)
        report.objects_approved += 1

    # Revert policy approvals whose conditions no longer hold (never a person's approval).
    approved = list(
        session.execute(
            select(Indicator)
            .where(Indicator.approval_status == ApprovalStatus.APPROVED.value)
            .options(selectinload(Indicator.assertions))
        ).scalars()
    )
    reviewers = _latest_reviewers(session, [i.id for i in approved])
    for ind in sorted(approved, key=lambda i: i.id):
        if reviewers.get(ind.id) != AUTO_APPROVE_ACTOR or ind.revoked:
            continue
        reasons = indicator_hold_reasons(ind, policy=policy, sources=sources, now=now)
        reasons = [r for r in reasons if r not in ("expired",) and not r.startswith("status ")]
        if reasons:
            if not dry_run:
                service.review(
                    ind.id,
                    decision="reset",
                    analyst=AUTO_APPROVE_ACTOR,
                    reason="auto-approval conditions no longer met: " + "; ".join(reasons),
                )
            report.reverted += 1
    return report


__all__ = ["AUTO_APPROVE_ACTOR", "AutoApproveReport", "indicator_hold_reasons", "run_auto_approval"]

"""Confidence scoring.

``score_indicator`` combines, in this order:

1. **Base score**: weighted mean of source reliability (Admiralty A-F of the
   strongest contributing source), evidence strength (upstream confidence) and
   recency (exponential decay per observable type, rounded to the nearest
   ``recency_step`` so scores, and therefore STIX versions, change rarely).
2. **Corroboration**: a bonus per *additional independent original report*.
   Independence is measured by distinct evidence keys (ADR-007), so ten feeds
   repeating one report count once.
3. **Indicator type** adjustment.
4. **Penalties** for validation flags (shared infrastructure, generic user
   agent, protected, ...), sources labelling the observable benign, and
   imminent expiry.
5. **Analyst decisions**: approval bonus; caps for rejected / false positive.

The result is clamped to 0-100 and mapped to a tier. Every step is recorded in
the rationale with its input and contribution. Scores are inputs to analyst
review, never proof of malice.

CONTRACT: ``score_indicator(indicator, assertions, policy, *, sources, reviews=(), now=None)
-> ConfidenceResult``.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Protocol

from haidr_tix.domain import ApprovalStatus, ConfidenceResult, FactorContribution, Tier

if TYPE_CHECKING:
    from haidr_tix.governance.policy import Policy
    from haidr_tix.registry.models import Assertion, Indicator, Review

UNKNOWN_RELIABILITY = 50  # Admiralty "F": reliability cannot be judged


class SourceLike(Protocol):
    """What scoring needs from a source (``SourceDefinition`` satisfies it)."""

    @property
    def reliability_score(self) -> int: ...

    @property
    def default_confidence(self) -> int | None: ...


def tier_for(score: int, policy: Policy) -> Tier:
    c = policy.confidence
    if score >= c.high_threshold:
        return Tier.HIGH
    if score >= c.contextual_threshold:
        return Tier.CONTEXTUAL
    return Tier.QUARANTINE


def recency_factor(age_days: float, half_life_days: float, step: float) -> float:
    """``0.5 ** (age / half_life)`` rounded to the nearest ``step`` (clamped to 0..1).

    Quantizing means the score (and therefore the published STIX version) changes
    only when the decay crosses a step boundary, not on every run.
    """
    raw = 0.5 ** (max(age_days, 0.0) / half_life_days)
    stepped = math.floor(raw / step + 0.5 + 1e-9) * step
    return round(min(1.0, max(0.0, stepped)), 6)


_DECIDED = ("approved", "rejected", "false_positive")
_DECISION_STATUS = {"approve": "approved", "reject": "rejected", "false_positive": "false_positive"}


def _latest_decision(indicator: Indicator, reviews: Sequence[Review]) -> str | None:
    """The analyst decision in force, or ``None`` when undecided.

    ``indicator.approval_status`` is authoritative whenever it is set (the registry
    updates it atomically with each review). ``reviews`` is only consulted for a
    transient indicator without a status; ties on ``created_at`` resolve to the
    later item in the given sequence, never to a random identifier.
    """
    status = indicator.approval_status
    if status:
        return status if status in _DECIDED else None
    latest: Review | None = None
    for review in reviews:
        if review.decision not in (*_DECISION_STATUS, "reset"):
            continue
        if latest is None or (review.created_at or datetime.min.replace(tzinfo=UTC)) >= (
            latest.created_at or datetime.min.replace(tzinfo=UTC)
        ):
            latest = review
    return _DECISION_STATUS.get(latest.decision) if latest is not None else None


def score_indicator(
    indicator: Indicator,
    assertions: Sequence[Assertion],
    policy: Policy,
    *,
    sources: Mapping[str, SourceLike] | None = None,
    reviews: Sequence[Review] = (),
    now: datetime | None = None,
) -> ConfidenceResult:
    """Score one indicator from its source assertions. Pure: no database access."""
    cp = policy.confidence
    sources = sources or {}
    now = now or datetime.now(UTC)
    rationale: list[FactorContribution] = []

    active = [a for a in assertions if a.active]
    considered = active or list(assertions)

    # 1. base components -------------------------------------------------------
    best_rel, best_rel_src = UNKNOWN_RELIABILITY, "unknown"
    best_ev, best_ev_src = cp.default_evidence_confidence, "policy default"
    for a in considered:
        src = sources.get(a.source_id)
        rel = src.reliability_score if src is not None else UNKNOWN_RELIABILITY
        if rel > best_rel or best_rel_src == "unknown":
            best_rel, best_rel_src = rel, a.source_id
        if a.source_confidence is not None:
            ev, ev_src = a.source_confidence, f"{a.source_id} stated {a.source_confidence}"
        elif src is not None and src.default_confidence is not None:
            ev, ev_src = src.default_confidence, f"{a.source_id} default {src.default_confidence}"
        else:
            continue
        if best_ev_src == "policy default" or ev > best_ev:
            best_ev, best_ev_src = ev, ev_src

    half_life = cp.recency_half_life_days.get(indicator.observable_type, cp.default_half_life_days)
    ref = indicator.last_seen or indicator.first_seen
    age_days = (now - ref).total_seconds() / 86400 if ref else 0.0
    rec = recency_factor(age_days, half_life, cp.recency_step) * 100

    w = cp.weights
    total_w = w.reliability + w.evidence + w.recency
    c_rel = round(w.reliability / total_w * best_rel, 1)
    c_ev = round(w.evidence / total_w * best_ev, 1)
    c_rec = round(w.recency / total_w * rec, 1)
    rationale.append(
        FactorContribution(
            factor="source_reliability", input=f"{best_rel} ({best_rel_src})", contribution=c_rel
        )
    )
    rationale.append(
        FactorContribution(factor="evidence_strength", input=f"{best_ev} ({best_ev_src})", contribution=c_ev)
    )
    rationale.append(
        FactorContribution(
            factor="recency",
            input=f"{rec:.0f}% (half-life {half_life}d)",
            note="stepped so the score does not change on every run",
            contribution=c_rec,
        )
    )
    score = c_rel + c_ev + c_rec

    # 2. corroboration by distinct original reports ---------------------------
    keys: set[str] = set()
    for a in active:
        keys.update(a.evidence_keys or [f"source:{a.source_id}"])
    independent = max(len(keys), 1)
    bonus = round(min((independent - 1) * cp.corroboration_bonus_per_report, cp.corroboration_bonus_max), 1)
    rationale.append(
        FactorContribution(
            factor="corroboration",
            input=f"{independent} independent report(s) from {len({a.source_id for a in active})} source(s)",
            contribution=bonus,
            note="repeated citations of the same report count once",
        )
    )
    score += bonus

    # 3. indicator type ---------------------------------------------------------
    adj = round(cp.type_adjustments.get(indicator.observable_type, 0.0), 1)
    if adj:
        rationale.append(
            FactorContribution(factor="indicator_type", input=indicator.observable_type, contribution=adj)
        )
        score += adj

    # 4. penalties ----------------------------------------------------------------
    for flag in sorted(set(indicator.flags or [])):
        pen = cp.flag_penalties.get(flag)
        if pen:
            rationale.append(
                FactorContribution(factor="flag_penalty", input=flag, contribution=-round(pen, 1))
            )
            score -= pen
    if any("benign" in (a.indicator_types or []) for a in active):
        rationale.append(
            FactorContribution(
                factor="benign_label",
                input="a source labels this observable benign",
                contribution=-round(cp.benign_type_penalty, 1),
            )
        )
        score -= cp.benign_type_penalty
    if indicator.valid_until is not None:
        remaining = (indicator.valid_until - now).total_seconds() / 86400
        if remaining <= cp.near_expiry_days:
            rationale.append(
                FactorContribution(
                    factor="expiry",
                    input="expired" if remaining <= 0 else f"within {cp.near_expiry_days}d of expiry",
                    contribution=-round(cp.near_expiry_penalty, 1),
                )
            )
            score -= cp.near_expiry_penalty

    # 5. analyst decisions ----------------------------------------------------------
    decision = _latest_decision(indicator, reviews)
    if decision == ApprovalStatus.APPROVED.value and cp.approved_bonus:
        rationale.append(
            FactorContribution(
                factor="analyst_decision", input="approved", contribution=round(cp.approved_bonus, 1)
            )
        )
        score += cp.approved_bonus
    final = max(0, min(100, round(score)))
    cap: int | None = None
    if decision == ApprovalStatus.FALSE_POSITIVE.value:
        cap = cp.false_positive_cap
    elif decision == ApprovalStatus.REJECTED.value:
        cap = cp.rejected_cap
    if cap is not None and final > cap:
        rationale.append(
            FactorContribution(
                factor="analyst_decision",
                input=decision or "",
                contribution=float(cap - final),
                note=f"capped at {cap}",
            )
        )
        final = cap
    return ConfidenceResult(score=final, tier=tier_for(final, policy), rationale=rationale)

"""Confidence scoring: the documented model, corroboration, penalties and caps.

``score_indicator`` is pure, so these tests use transient ORM objects only.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from haidr_tix.confidence.scoring import UNKNOWN_RELIABILITY, recency_factor, score_indicator, tier_for
from haidr_tix.domain import ConfidenceResult, Tier
from haidr_tix.governance.policy import ConfidencePolicy, Policy
from haidr_tix.registry.models import Assertion, Indicator, Review
from tests.unit.registry_helpers import NOW, make_policy, make_source


def _indicator(otype: str = "ipv4-addr", *, age_days: float = 14, **kw: Any) -> Indicator:
    fields: dict[str, Any] = {
        "observable_type": otype,
        "value": "203.0.113.10",
        "first_seen": NOW - timedelta(days=age_days),
        "last_seen": NOW - timedelta(days=age_days),
        "valid_until": NOW + timedelta(days=60),
        "flags": [],
        "approval_status": "pending",
    }
    fields.update(kw)
    return Indicator(**fields)


def _assertion(source_id: str = "src-a", *, keys: list[str] | None = None, **kw: Any) -> Assertion:
    fields: dict[str, Any] = {
        "source_id": source_id,
        "active": True,
        "source_confidence": 85,
        "evidence_keys": ["https://example.com/report-1"] if keys is None else keys,
        "indicator_types": ["malicious-activity"],
        "asserted_revoked": False,
    }
    fields.update(kw)
    return Assertion(**fields)


SOURCES = {sid: make_source(sid) for sid in ("src-a", "src-b", "src-c")}


def _score(
    ind: Indicator, assertions: list[Assertion], policy: Policy | None = None, **kw: Any
) -> ConfidenceResult:
    return score_indicator(ind, assertions, policy or make_policy(), sources=SOURCES, now=NOW, **kw)


def _factor(result: ConfidenceResult, name: str) -> list[float]:
    return [r.contribution for r in result.rationale if r.factor == name]


def test_documented_worked_example() -> None:
    # Reliability B (80), stated confidence 85, last seen 14 days ago (ipv4 half-life
    # 30 days: 0.72 -> 0.7 step), one report, ipv4 type adjustment -5:
    # 32 + 34 + 14 + 0 - 5 = 75 -> contextual.
    result = _score(_indicator(), [_assertion()])
    assert _factor(result, "source_reliability") == [32.0]
    assert _factor(result, "evidence_strength") == [34.0]
    assert _factor(result, "recency") == [14.0]
    assert _factor(result, "corroboration") == [0.0]
    assert _factor(result, "indicator_type") == [-5.0]
    assert result.score == 75
    assert result.tier is Tier.CONTEXTUAL


def test_echo_chamber_counts_one_report() -> None:
    """Three sources citing the same report are one piece of evidence, not three."""
    same = "https://example.com/report-1"
    one = _score(_indicator(), [_assertion("src-a", keys=[same])])
    echo = _score(_indicator(), [_assertion(s, keys=[same]) for s in ("src-a", "src-b", "src-c")])
    assert _factor(echo, "corroboration") == [0.0]
    corroboration = next(r for r in echo.rationale if r.factor == "corroboration")
    assert corroboration.input.startswith("1 independent report(s) from 3 source(s)")
    assert echo.score == one.score


def test_independent_reports_raise_the_score() -> None:
    echo = _score(_indicator(), [_assertion(s, keys=["https://example.com/r"]) for s in ("src-a", "src-b")])
    independent = _score(
        _indicator(),
        [
            _assertion("src-a", keys=["https://example.com/r1"]),
            _assertion("src-b", keys=["https://example.net/r2"]),
        ],
    )
    assert _factor(independent, "corroboration") == [5.0]
    assert independent.score == echo.score + 5


def test_corroboration_bonus_is_capped() -> None:
    many = [_assertion("src-a", upstream_ref=str(i), keys=[f"https://example.com/r{i}"]) for i in range(10)]
    result = _score(_indicator(), many)
    assert _factor(result, "corroboration") == [make_policy().confidence.corroboration_bonus_max]


def test_assertions_without_evidence_count_per_source() -> None:
    result = _score(_indicator(), [_assertion("src-a", keys=[]), _assertion("src-b", keys=[])])
    assert _factor(result, "corroboration") == [5.0]


def test_inactive_assertions_do_not_corroborate() -> None:
    result = _score(
        _indicator(),
        [
            _assertion("src-a", keys=["https://example.com/r1"]),
            _assertion("src-b", keys=["k2"], active=False),
        ],
    )
    assert _factor(result, "corroboration") == [0.0]


def test_tier_thresholds_are_configurable() -> None:
    ind, assertions = _indicator(), [_assertion()]
    assert _score(ind, assertions).tier is Tier.CONTEXTUAL
    assert _score(ind, assertions, make_policy(high_threshold=75)).tier is Tier.HIGH
    assert _score(ind, assertions, make_policy(high_threshold=76)).tier is Tier.CONTEXTUAL
    assert _score(ind, assertions, make_policy(contextual_threshold=80, high_threshold=90)).tier is (
        Tier.QUARANTINE
    )
    assert tier_for(80, make_policy()) is Tier.HIGH
    assert tier_for(79, make_policy()) is Tier.CONTEXTUAL
    assert tier_for(49, make_policy()) is Tier.QUARANTINE


def test_thresholds_must_be_ordered() -> None:
    with pytest.raises(ValidationError):
        ConfidencePolicy(high_threshold=50, contextual_threshold=60)
    with pytest.raises(ValidationError):
        ConfidencePolicy(type_adjustments={"ipv5-addr": 1})


@pytest.mark.parametrize(
    ("flag", "penalty"),
    [
        ("shared_infrastructure", 25),
        ("generic_user_agent", 40),
        ("legitimate_scanner", 50),
        ("protected", 60),
    ],
)
def test_flag_penalties(flag: str, penalty: int) -> None:
    clean = _score(_indicator(), [_assertion()])
    flagged = _score(_indicator(flags=[flag]), [_assertion()])
    assert _factor(flagged, "flag_penalty") == [-float(penalty)]
    assert flagged.score == max(0, clean.score - penalty)
    assert flagged.tier is not Tier.HIGH


def test_benign_label_penalty() -> None:
    result = _score(_indicator(), [_assertion(), _assertion("src-b", indicator_types=["benign"])])
    assert _factor(result, "benign_label") == [-30.0]


def test_near_expiry_penalty_has_a_stable_input() -> None:
    a = _score(_indicator(valid_until=NOW + timedelta(days=6)), [_assertion()])
    b = _score(_indicator(valid_until=NOW + timedelta(days=2)), [_assertion()])
    assert _factor(a, "expiry") == [-10.0]
    assert [r.input for r in a.rationale] == [r.input for r in b.rationale]


def test_analyst_decisions_bonus_and_caps() -> None:
    base = _score(_indicator(), [_assertion()])
    approved = _score(_indicator(approval_status="approved"), [_assertion()])
    assert approved.score == base.score + 5
    fp = _score(_indicator(approval_status="false_positive"), [_assertion()])
    assert fp.score == make_policy().confidence.false_positive_cap
    rejected = _score(_indicator(approval_status="rejected"), [_assertion()])
    assert rejected.score == make_policy().confidence.rejected_cap
    assert fp.tier is Tier.QUARANTINE


def test_status_is_authoritative_over_review_history() -> None:
    """Reviews only matter for a transient indicator without a status; ties keep input order."""
    at = datetime(2026, 12, 1, tzinfo=NOW.tzinfo)
    history = [Review(decision="approve", created_at=at), Review(decision="false_positive", created_at=at)]
    pending = _score(_indicator(approval_status="pending"), [_assertion()], reviews=history)
    assert not _factor(pending, "analyst_decision")
    transient = _score(_indicator(approval_status=None), [_assertion()], reviews=history)
    assert transient.score == make_policy().confidence.false_positive_cap


def test_unknown_source_uses_unknown_reliability() -> None:
    result = score_indicator(_indicator(), [_assertion("src-x")], make_policy(), now=NOW)
    rel = next(r for r in result.rationale if r.factor == "source_reliability")
    assert rel.input.startswith(str(UNKNOWN_RELIABILITY))


def test_missing_confidence_falls_back_to_source_then_policy_default() -> None:
    sources = {"src-a": make_source("src-a", default_confidence=70)}
    with_default = score_indicator(
        _indicator(), [_assertion(source_confidence=None)], make_policy(), sources=sources, now=NOW
    )
    assert _factor(with_default, "evidence_strength") == [28.0]
    no_default = _score(_indicator(), [_assertion(source_confidence=None)])
    assert _factor(no_default, "evidence_strength") == [20.0]  # policy default 50


def test_recency_factor_is_stepped_and_bounded() -> None:
    assert recency_factor(0, 30, 0.1) == 1.0
    assert recency_factor(1 / 24, 30, 0.1) == 1.0  # one hour later: same step, no new version
    assert recency_factor(30, 30, 0.1) == 0.5
    assert recency_factor(-5, 30, 0.1) == 1.0  # future dates never exceed 1
    assert recency_factor(10_000, 30, 0.1) == 0.0
    values = [recency_factor(d, 30, 0.1) for d in range(0, 200, 3)]
    assert values == sorted(values, reverse=True)
    assert all(round(v * 10, 6).is_integer() for v in values)


def test_scores_are_clamped() -> None:
    flags = ["protected", "legitimate_scanner", "generic_user_agent"]
    assert _score(_indicator(flags=flags), [_assertion()]).score == 0
    high = make_policy(type_adjustments={"ipv4-addr": 40.0})
    assert _score(_indicator(approval_status="approved"), [_assertion()], high).score == 100

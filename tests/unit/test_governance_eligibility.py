"""Publication eligibility: every public-collection gate, scope isolation and retractions."""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from haidr_tix.config.settings import Settings
from haidr_tix.domain import ObservableType, SourceObject
from haidr_tix.governance.collections import CollectionDefinition, load_collections
from haidr_tix.governance.eligibility import evaluate_indicator, select_export_records, select_stix_objects
from haidr_tix.governance.policy import Policy
from haidr_tix.registry.models import Indicator, PublicationCheckpoint
from haidr_tix.registry.service import RegistryService
from haidr_tix.sources.models import SourceDefinition
from haidr_tix.validation.rules import ValidationPolicy
from tests.unit.registry_helpers import NOW, assertion, make_policy, make_source

SHA = "c" * 64


@pytest.fixture
def cols(settings: Settings) -> dict[str, CollectionDefinition]:
    return load_collections(settings)


class World:
    """A registry with configured sources and an analyst, for eligibility tests."""

    def __init__(self, session: Session, policy: Policy | None = None) -> None:
        self.session = session
        self.policy = policy or make_policy()
        self.sources: dict[str, SourceDefinition] = {}

    def svc(self, now: datetime = NOW) -> RegistryService:
        return RegistryService(self.session, self.policy, actor="test-analyst", now=now)

    def ingest(self, src: SourceDefinition, *assertions: Any, now: datetime = NOW) -> None:
        self.sources[src.id] = src
        self.svc(now).ingest_assertions(src, list(assertions))
        self.session.commit()

    def ind(self, value: str, scope: str = "public") -> Indicator:
        return self.session.execute(
            select(Indicator).where(Indicator.value == value, Indicator.scope == scope)
        ).scalar_one()

    def decide(self, value: str, decision: str, *, scope: str = "public", now: datetime = NOW) -> Indicator:
        ind = self.ind(value, scope)
        self.svc(now).review(ind.id, decision=decision, analyst="test-analyst", reason="test decision")
        self.session.commit()
        self.session.refresh(ind)
        return ind

    def eligible(
        self, value: str, col: CollectionDefinition, *, scope: str = "public", now: datetime = NOW
    ) -> Any:
        return evaluate_indicator(
            self.ind(value, scope), col, policy=self.policy, sources=self.sources, now=now
        )

    def select(self, col: CollectionDefinition, now: datetime = NOW) -> list[Any]:
        return select_export_records(self.session, col, policy=self.policy, sources=self.sources, now=now)

    def mark_published(self, value: str, col: CollectionDefinition) -> None:
        ind = self.ind(value)
        self.session.add(
            PublicationCheckpoint(
                target="test", collection=col.name, stix_id=ind.stix_id, stix_modified="x", status="success"
            )
        )
        self.session.commit()


def _strong(source_id: str = "src-a", **kw: Any) -> SourceDefinition:
    return make_source(source_id, reliability="A", **kw)


def _sha(ref: str = "a", value: str = SHA, source_id: str = "src-a", **kw: Any) -> Any:
    return assertion(
        source_id, ref, value, otype=ObservableType.FILE_SHA256, confidence=95, valid_from=NOW, **kw
    )


def test_approved_high_tier_indicator_is_eligible(
    session: Session, cols: dict[str, CollectionDefinition]
) -> None:
    w = World(session)
    w.ingest(_strong(), _sha())
    assert w.ind(SHA).tier == "high"
    assert not w.eligible(SHA, cols["haidr-curated-high-confidence"]).eligible  # pending
    w.decide(SHA, "approve")
    for name in (
        "haidr-curated-high-confidence",
        "haidr-agentic-indicators",
        "haidr-emerging-hunting",
        "staging",
    ):
        result = w.eligible(SHA, cols[name])
        assert result.eligible, (name, result.reasons)
    records = w.select(cols["haidr-curated-high-confidence"])
    assert [r.value for r in records] == [SHA]
    assert records[0].attributions and records[0].sources == ["src-a"]
    assert w.select(cols["haidr-behavioral"]) == []  # objects-only collection


def test_pending_is_never_public_but_allowed_in_staging(
    session: Session, cols: dict[str, CollectionDefinition]
) -> None:
    w = World(session)
    w.ingest(_strong(), _sha())
    for name in ("haidr-curated-high-confidence", "haidr-agentic-indicators", "haidr-emerging-hunting"):
        result = w.eligible(SHA, cols[name])
        assert not result.eligible and "awaiting analyst approval" in result.reasons
    assert w.eligible(SHA, cols["staging"]).eligible
    assert [r.value for r in w.select(cols["staging"])] == [SHA]


@pytest.mark.parametrize("decision", ["reject", "false_positive"])
def test_negative_decisions_block_everywhere(
    session: Session, cols: dict[str, CollectionDefinition], decision: str
) -> None:
    w = World(session)
    w.ingest(_strong(), _sha())
    w.decide(SHA, decision)
    for col in cols.values():
        assert not w.eligible(SHA, col).eligible


def _protected_policy() -> Policy:
    # Penalties off so the gate under test is the enforcement-only flag check, not the score.
    policy = Policy(
        validation=ValidationPolicy(allow_reserved_for_tests=True, protected_networks=["198.51.100.0/24"])
    )
    policy.confidence = policy.confidence.model_copy(update={"flag_penalties": {}})
    return policy


@pytest.mark.parametrize(("value", "flag"), [("198.51.100.20", "protected"), ("10.20.30.40", "non_routable")])
def test_protected_and_non_routable_never_curated(
    session: Session, cols: dict[str, CollectionDefinition], value: str, flag: str
) -> None:
    w = World(session, _protected_policy())
    w.ingest(_strong(), assertion("src-a", "a", value, confidence=95, valid_from=NOW))
    ind = w.decide(value, "approve")
    assert flag in ind.flags and ind.tier == "high"
    curated = w.eligible(value, cols["haidr-curated-high-confidence"])
    assert not curated.eligible
    assert any(flag in r for r in curated.reasons)
    assert w.select(cols["haidr-curated-high-confidence"]) == []


def test_flags_with_default_penalties_keep_indicator_out_of_high_tier(session: Session) -> None:
    policy = Policy(
        validation=ValidationPolicy(allow_reserved_for_tests=True, protected_networks=["198.51.100.0/24"])
    )
    w = World(session, policy)
    w.ingest(_strong(), assertion("src-a", "a", "198.51.100.21", confidence=95, valid_from=NOW))
    assert w.ind("198.51.100.21").tier != "high"


def test_reconciliation_question_blocks_enforcement(
    session: Session, cols: dict[str, CollectionDefinition]
) -> None:
    w = World(session)
    src = _strong()
    w.ingest(src, _sha("a"), _sha("b", "d" * 64))
    w.decide(SHA, "approve")
    w.svc(NOW + timedelta(hours=1)).ingest_assertions(src, [_sha("b", "d" * 64)], complete_snapshot=True)
    session.commit()
    assert w.ind(SHA).needs_reconciliation and not w.ind(SHA).revoked
    result = w.eligible(SHA, cols["haidr-curated-high-confidence"], now=NOW + timedelta(hours=1))
    assert "open reconciliation question" in result.reasons
    assert w.eligible(SHA, cols["haidr-agentic-indicators"], now=NOW + timedelta(hours=1)).eligible


def test_licence_gate_requires_every_source_reviewed(
    session: Session, cols: dict[str, CollectionDefinition]
) -> None:
    w = World(session)
    w.ingest(_strong("src-a"), _sha("a"))
    w.ingest(_strong("src-b", reviewed=False), _sha("b", source_id="src-b"))
    w.decide(SHA, "approve")
    result = w.eligible(SHA, cols["haidr-agentic-indicators"])
    assert not result.eligible
    assert "licence of source src-b has not been reviewed" in result.reasons
    assert w.select(cols["haidr-agentic-indicators"]) == []
    assert w.eligible(SHA, cols["staging"]).eligible  # private collections are not redistribution


@pytest.mark.parametrize(
    ("kw", "reason"),
    [
        ({"redistribution": "prohibited"}, "prohibits redistribution"),
        ({"redistribution": "unknown"}, "unknown"),
        ({"redistribution": "non_commercial"}, "non-commercial"),
    ],
)
def test_licence_terms_block_public(
    session: Session, cols: dict[str, CollectionDefinition], kw: dict[str, Any], reason: str
) -> None:
    w = World(session)
    w.ingest(_strong(**kw), _sha())
    w.decide(SHA, "approve")
    result = w.eligible(SHA, cols["haidr-agentic-indicators"])
    assert not result.eligible and any(reason in r for r in result.reasons)


def test_unconfigured_source_blocks_public(session: Session, cols: dict[str, CollectionDefinition]) -> None:
    w = World(session)
    w.ingest(_strong(), _sha())
    w.decide(SHA, "approve")
    w.sources.clear()
    assert (
        "source src-a is not configured (licence unknown)"
        in w.eligible(SHA, cols["haidr-agentic-indicators"]).reasons
    )


@pytest.mark.parametrize("tlp", ["amber", "amber+strict", "red"])
def test_restricted_tlp_never_public(
    session: Session, cols: dict[str, CollectionDefinition], tlp: str
) -> None:
    w = World(session)
    w.ingest(_strong(tlp=tlp), _sha())
    w.decide(SHA, "approve")
    result = w.eligible(SHA, cols["haidr-agentic-indicators"])
    assert not result.eligible and any("is not allowed in public collections" in r for r in result.reasons)
    assert w.eligible(SHA, cols["staging"]).eligible


def test_amber_assertion_from_clear_source_blocks_public(
    session: Session, cols: dict[str, CollectionDefinition]
) -> None:
    w = World(session)
    w.ingest(_strong(), _sha("a"), _sha("b", "d" * 64, tlp="amber"))
    w.decide("d" * 64, "approve")
    assert not w.eligible("d" * 64, cols["haidr-agentic-indicators"]).eligible


def test_expiry_and_age_gates(session: Session, cols: dict[str, CollectionDefinition]) -> None:
    w = World(session)
    old = NOW - timedelta(days=40)
    w.ingest(
        _strong(),
        assertion(
            "src-a",
            "a",
            SHA,
            otype=ObservableType.FILE_SHA256,
            confidence=95,
            valid_from=old,
            first_seen=old,
            last_seen=NOW,
        ),
    )
    w.decide(SHA, "approve")
    emerging = w.eligible(SHA, cols["haidr-emerging-hunting"])
    assert not emerging.eligible and "first seen more than 30 days ago" in emerging.reasons
    assert w.eligible(SHA, cols["haidr-agentic-indicators"]).eligible
    later = w.ind(SHA).valid_until + timedelta(seconds=1)
    assert "expired" in w.eligible(SHA, cols["haidr-agentic-indicators"], now=later).reasons
    keep = cols["staging"].model_copy(update={"include_expired": True})
    assert "expired" not in w.eligible(SHA, keep, now=later).reasons


def test_tier_and_min_confidence(session: Session, cols: dict[str, CollectionDefinition]) -> None:
    w = World(session)
    w.ingest(make_source("src-c", reliability="C"), assertion("src-c", "a", "203.0.113.30", confidence=60))
    ind = w.decide("203.0.113.30", "approve")
    assert ind.tier == "contextual"
    assert (
        "tier contextual not in ['high']"
        in w.eligible("203.0.113.30", cols["haidr-curated-high-confidence"]).reasons
    )
    assert w.eligible("203.0.113.30", cols["haidr-agentic-indicators"]).eligible
    strict = cols["haidr-agentic-indicators"].model_copy(update={"min_confidence": ind.confidence + 1})
    assert not w.eligible("203.0.113.30", strict).eligible


# ------------------------------------------------------------------ retractions
def test_revocation_of_approved_indicator_is_emitted(
    session: Session, cols: dict[str, CollectionDefinition]
) -> None:
    w = World(session)
    w.ingest(_strong(), _sha())
    w.decide(SHA, "approve")
    w.svc(NOW + timedelta(hours=1)).revoke(w.ind(SHA).id, analyst="test-analyst", reason="sinkholed")
    session.commit()
    col = cols["haidr-curated-high-confidence"]
    assert not w.eligible(SHA, col, now=NOW + timedelta(hours=1)).eligible
    records = w.select(col, now=NOW + timedelta(hours=1))
    assert [(r.value, r.revoked) for r in records] == [(SHA, True)]
    no_retractions = select_export_records(
        session, col, policy=w.policy, sources=w.sources, include_revoked=False, now=NOW + timedelta(hours=1)
    )
    assert no_retractions == []


def test_revocation_of_never_reviewed_indicator_is_not_disclosed(
    session: Session, cols: dict[str, CollectionDefinition]
) -> None:
    w = World(session)
    w.ingest(_strong(), _sha())
    w.svc().revoke(w.ind(SHA).id, analyst="test-analyst", reason="bad")
    session.commit()
    assert w.select(cols["haidr-agentic-indicators"]) == []
    assert [r.revoked for r in w.select(cols["staging"])] == [True]


def test_revocation_after_publication_is_emitted_even_if_reset(
    session: Session, cols: dict[str, CollectionDefinition]
) -> None:
    w = World(session)
    col = cols["haidr-agentic-indicators"]
    w.ingest(_strong(), _sha())
    w.decide(SHA, "approve")
    w.mark_published(SHA, col)
    w.decide(SHA, "reset", now=NOW + timedelta(minutes=1))
    w.svc(NOW + timedelta(minutes=2)).revoke(w.ind(SHA).id, analyst="test-analyst", reason="bad")
    session.commit()
    assert [r.revoked for r in w.select(col, now=NOW + timedelta(minutes=2))] == [True]


def test_false_positive_after_publication_is_withdrawn(
    session: Session, cols: dict[str, CollectionDefinition]
) -> None:
    w = World(session)
    published, other = cols["haidr-curated-high-confidence"], cols["haidr-agentic-indicators"]
    w.ingest(_strong(), _sha())
    approved_version = w.decide(SHA, "approve").version
    w.mark_published(SHA, published)
    at = NOW + timedelta(minutes=30)
    ind = w.decide(SHA, "false_positive", now=at)
    assert ind.version == approved_version + 1 and ind.valid_until == at
    records = w.select(published, now=at)
    assert len(records) == 1
    assert records[0].valid_until == at and records[0].approval_status.value == "false_positive"
    assert w.select(other, now=at) == []  # never published there: nothing to withdraw


# -------------------------------------------------------------- scope isolation
def test_private_scope_never_reaches_public_collections(
    session: Session, cols: dict[str, CollectionDefinition]
) -> None:
    """Property-style: random mixes of scopes, TLPs, licences and decisions."""
    rng = random.Random(20261222)
    w = World(session)
    sources = [
        _strong("pub-ok"),
        _strong("pub-unreviewed", reviewed=False),
        _strong("pub-amber", tlp="amber"),
        _strong("priv-acme", scope="private:acme"),
        _strong("priv-beta", scope="private:beta"),
    ]
    values = [f"203.0.113.{i}" for i in range(1, 40)] + [f"198.51.100.{i}" for i in range(1, 40)]
    for src in sources:
        picked = rng.sample(values, 30)
        w.ingest(
            src, *[assertion(src.id, v, v, confidence=rng.randint(40, 100), valid_from=NOW) for v in picked]
        )
    all_inds = session.execute(select(Indicator)).scalars().all()
    for ind in all_inds:
        decision = rng.choice(["approve", "approve", "reject", None])
        if decision:
            w.svc().review(ind.id, decision=decision, analyst="test-analyst", reason="random")
    session.commit()
    assert {i.scope for i in all_inds} == {"public", "private:acme", "private:beta"}

    private_acme = CollectionDefinition(
        name="private-acme", title="Acme", visibility="private", scope="private:acme", allow_pending=True
    )
    public_cols = [c for c in cols.values() if c.is_public]
    seen_public = 0
    for ind in all_inds:
        for col in public_cols:
            result = evaluate_indicator(ind, col, policy=w.policy, sources=w.sources, now=NOW)
            if ind.scope != "public":
                assert not result.eligible
            if result.eligible:
                contributing = {a.source_id for a in ind.assertions if a.active}
                assert contributing <= {"pub-ok"}
    for col in public_cols:
        records = w.select(col)
        seen_public += len(records)
        assert all(r.scope == "public" for r in records)
        assert all(set(r.sources) <= {"pub-ok"} for r in records)
        assert all(r.tlp.value in ("clear", "green") for r in records)
    assert seen_public > 0  # the property was exercised
    acme = w.select(private_acme)
    assert acme and all(r.scope == "private:acme" for r in acme)
    staging = w.select(cols["staging"])
    assert all(r.scope == "public" for r in staging)


# ------------------------------------------------------------- STIX objects
def _obj(kind: str, n: int, **extra: Any) -> dict[str, Any]:
    obj = {
        "type": kind,
        "spec_version": "2.1",
        "id": f"{kind}--{n:08d}-1111-4111-8111-111111111111",
        "created": "2026-11-21T00:00:00.000Z",
        "modified": "2026-11-21T00:00:00.000Z",
    }
    if kind != "relationship":
        obj["name"] = f"Example {kind} {n}"
    obj.update(extra)
    return obj


def _ingest_objects(w: World, src: SourceDefinition, objs: list[dict[str, Any]], now: datetime = NOW) -> None:
    w.sources[src.id] = src
    stats = w.svc(now).ingest_objects(
        src, [SourceObject(source_id=src.id, stix_type=o["type"], stix_id=o["id"], object=o) for o in objs]
    )
    assert stats.rejected == 0
    w.session.commit()


def _review_object(w: World, stix_id: str, decision: str = "approve") -> None:
    w.svc().review_object(stix_id, decision=decision, analyst="test-analyst", reason="reviewed")
    w.session.commit()


def test_stix_object_selection(session: Session, cols: dict[str, CollectionDefinition]) -> None:
    w = World(session)
    tool, ap = _obj("tool", 1), _obj("attack-pattern", 2)
    rel = _obj("relationship", 3, relationship_type="uses", source_ref=tool["id"], target_ref=ap["id"])
    _ingest_objects(w, _strong(), [tool, ap, rel])
    behavioral = cols["haidr-behavioral"]

    def ids(col: CollectionDefinition) -> list[str]:
        return [o["id"] for o in select_stix_objects(session, col, policy=w.policy, sources=w.sources)]

    assert ids(behavioral) == []  # nothing approved yet
    assert ids(cols["staging"]) == sorted([tool["id"], ap["id"], rel["id"]])  # pending allowed privately
    _review_object(w, tool["id"])
    _review_object(w, rel["id"])
    assert ids(behavioral) == [tool["id"]]  # relationship needs both endpoints
    _review_object(w, ap["id"])
    assert ids(behavioral) == sorted([tool["id"], ap["id"], rel["id"]])
    assert (
        select_stix_objects(session, cols["haidr-agentic-indicators"], policy=w.policy, sources=w.sources)
        == []
    )

    # changed upstream content returns to review; an upstream revocation keeps its approval
    changed = dict(tool, modified="2026-11-22T00:00:00.000Z", description="edited upstream")
    _ingest_objects(w, _strong(), [changed, ap, rel], now=NOW + timedelta(hours=1))
    assert ids(behavioral) == [ap["id"]]
    revoked = dict(ap, modified="2026-11-23T00:00:00.000Z", revoked=True)
    _ingest_objects(w, _strong(), [changed, revoked, rel], now=NOW + timedelta(hours=2))
    out = select_stix_objects(session, behavioral, policy=w.policy, sources=w.sources)
    assert [(o["id"], o.get("revoked")) for o in out] == [(ap["id"], True)]


@pytest.mark.parametrize("kw", [{"reviewed": False}, {"tlp": "amber"}])
def test_stix_objects_respect_licence_and_tlp(
    session: Session, cols: dict[str, CollectionDefinition], kw: dict[str, Any]
) -> None:
    w = World(session)
    tool = _obj("tool", 7)
    _ingest_objects(w, _strong(**kw), [tool])
    _review_object(w, tool["id"])
    assert select_stix_objects(session, cols["haidr-behavioral"], policy=w.policy, sources=w.sources) == []
    assert len(select_stix_objects(session, cols["staging"], policy=w.policy, sources=w.sources)) == 1


def test_newest_object_version_wins(session: Session, cols: dict[str, CollectionDefinition]) -> None:
    w = World(session)
    old, new = _obj("tool", 9), _obj("tool", 9, modified="2026-12-01T00:00:00.000Z", description="newer")
    _ingest_objects(w, _strong("src-a"), [old])
    _ingest_objects(w, _strong("src-b"), [new])
    _review_object(w, old["id"])  # a STIX id applies to every source's copy
    out = select_stix_objects(session, cols["haidr-behavioral"], policy=w.policy, sources=w.sources)
    assert [o.get("description") for o in out] == ["newer"]


def test_object_review_validation(session: Session) -> None:
    w = World(session)
    tool = _obj("tool", 11)
    _ingest_objects(w, _strong("src-a"), [tool])
    _ingest_objects(w, _strong("priv-a", scope="private:acme"), [tool])
    with pytest.raises(ValueError, match="several scopes"):
        w.svc().review_object(tool["id"], decision="approve", analyst="test-analyst", reason="r")
    with pytest.raises(LookupError):
        w.svc().review_object("tool--missing", decision="approve", analyst="test-analyst", reason="r")
    with pytest.raises(ValueError):
        w.svc().review_object(tool["id"], decision="maybe", analyst="test-analyst", reason="r")

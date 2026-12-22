from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from haidr_tix.domain import ObservableType, SourceObject
from haidr_tix.governance import audit
from haidr_tix.registry.identifiers import indicator_stix_id
from haidr_tix.registry.models import (
    Assertion,
    AuditLog,
    Conflict,
    EvidenceLink,
    Indicator,
    IndicatorVersion,
    Review,
    StixObjectRecord,
)
from tests.unit.registry_helpers import NOW, assertion, make_policy, make_source, service


def _ind(session: Session, value: str) -> Indicator:
    return session.execute(select(Indicator).where(Indicator.value == value)).scalar_one()


def test_ingest_creates_indicator_with_deterministic_id(session: Session) -> None:
    src = make_source()
    stats = service(session).ingest_assertions(src, [assertion("src-a", "r1", "203.0.113.10")])
    session.commit()
    assert stats.indicators_new == 1 and stats.assertions_new == 1 and stats.rejected == 0
    ind = _ind(session, "203.0.113.10")
    assert ind.stix_id == indicator_stix_id("public", "ipv4-addr", "203.0.113.10")
    assert ind.version == 1 and ind.pattern == "[ipv4-addr:value = '203.0.113.10']"
    assert ind.approval_status == "pending" and ind.scope == "public"
    assert ind.valid_until is not None and ind.valid_until > ind.valid_from
    assert session.execute(select(func.count()).select_from(EvidenceLink)).scalar_one() == 1


def test_malformed_and_broad_rejected_without_aborting(session: Session) -> None:
    src = make_source()
    stats = service(session).ingest_assertions(
        src,
        [
            assertion("src-a", "bad1", "300.1.1.1"),
            assertion("src-a", "bad2", "198.51.0.0/16"),
            assertion("src-a", "ok", "203.0.113.11"),
            assertion("other-source", "spoof", "203.0.113.12"),
        ],
    )
    assert stats.rejected == 3 and stats.indicators_new == 1
    assert len(stats.rejections) == 3
    assert any("overly broad" in r for r in stats.rejections)
    assert any("does not match source" in r for r in stats.rejections)


def test_monitor_and_lead_sources_cannot_ingest(session: Session) -> None:
    with pytest.raises(ValueError, match="lead mode"):
        service(session).ingest_assertions(make_source("lead", mode="lead"), [])


def test_exact_duplicate_only_bumps_last_seen(session: Session) -> None:
    src = make_source()
    a = assertion("src-a", "r1", "203.0.113.20")
    service(session).ingest_assertions(src, [a])
    session.commit()
    ind = _ind(session, "203.0.113.20")
    modified, version = ind.stix_modified, ind.version
    stats = service(session, now=NOW + timedelta(hours=4)).ingest_assertions(src, [a, a])
    session.commit()
    assert stats.assertions_unchanged == 2 and stats.assertions_new == 0 and stats.indicators_new == 0
    session.refresh(ind)
    assert ind.version == version and ind.stix_modified == modified  # byte-identical re-export
    asr = session.execute(select(Assertion)).scalar_one()
    assert asr.last_seen_at == NOW + timedelta(hours=4)


def test_changed_content_creates_history_version(session: Session) -> None:
    src = make_source()
    service(session).ingest_assertions(src, [assertion("src-a", "r1", "203.0.113.21", confidence=60)])
    session.commit()
    stats = service(session, now=NOW + timedelta(hours=1)).ingest_assertions(
        src, [assertion("src-a", "r1", "203.0.113.21", confidence=90, description="updated")]
    )
    session.commit()
    assert stats.assertions_updated == 1
    ind = _ind(session, "203.0.113.21")
    assert ind.version == 2 and ind.description == "updated"
    versions = (
        session.execute(
            select(IndicatorVersion)
            .where(IndicatorVersion.indicator_id == ind.id)
            .order_by(IndicatorVersion.version)
        )
        .scalars()
        .all()
    )
    assert [v.version for v in versions] == [1, 2]
    assert versions[1].stix_modified > versions[0].stix_modified
    assert versions[1].snapshot["confidence"] != versions[0].snapshot["confidence"]


def test_same_observable_from_two_sources_is_one_indicator(session: Session) -> None:
    svc = service(session)
    svc.ingest_assertions(
        make_source("src-a"), [assertion("src-a", "x", "bad.example.com", otype="domain-name")]
    )
    svc.ingest_assertions(
        make_source("src-b"), [assertion("src-b", "y", "BAD.example.com.", otype="domain-name")]
    )
    session.commit()
    assert session.execute(select(func.count()).select_from(Indicator)).scalar_one() == 1
    assert session.execute(select(func.count()).select_from(Assertion)).scalar_one() == 2


def test_private_scope_is_a_separate_indicator(session: Session) -> None:
    svc = service(session)
    svc.ingest_assertions(make_source("pub"), [assertion("pub", "a", "203.0.113.30")])
    svc.ingest_assertions(
        make_source("cli", scope="private:client-a"), [assertion("cli", "a", "203.0.113.30")]
    )
    session.commit()
    rows = session.execute(select(Indicator).order_by(Indicator.scope)).scalars().all()
    assert [r.scope for r in rows] == ["private:client-a", "public"]
    assert rows[0].stix_id != rows[1].stix_id
    assert rows[0].tlp == "amber"  # private sources default to AMBER


def test_scope_change_of_existing_source_is_refused(session: Session) -> None:
    svc = service(session)
    svc.upsert_source(make_source("s9"))
    with pytest.raises(ValueError, match="scope change"):
        svc.upsert_source(make_source("s9", scope="private:x"))


@pytest.mark.parametrize(
    ("kind", "a_kw", "b_kw"),
    [
        ("revoked_vs_active", {"revoked": True}, {}),
        ("benign_vs_malicious", {"indicator_types": ["benign"]}, {}),
        ("confidence_spread", {"confidence": 20}, {"confidence": 95}),
        ("framework_disagreement", {"frameworks": ["artex"]}, {"frameworks": ["cyberstrikeai"]}),
    ],
)
def test_conflict_kinds(session: Session, kind: str, a_kw: dict, b_kw: dict) -> None:
    svc = service(session)
    svc.ingest_assertions(make_source("s1"), [assertion("s1", "a", "203.0.113.40", **a_kw)])
    stats = svc.ingest_assertions(make_source("s2"), [assertion("s2", "b", "203.0.113.40", **b_kw)])
    session.commit()
    kinds = set(session.execute(select(Conflict.kind).where(Conflict.status == "open")).scalars())
    assert kind in kinds
    assert stats.conflicts_opened >= 1
    # re-ingesting does not duplicate the open conflict
    service(session, now=NOW + timedelta(hours=1)).ingest_assertions(
        make_source("s2"), [assertion("s2", "b", "203.0.113.40", **b_kw)]
    )
    session.commit()
    n = session.execute(select(func.count()).select_from(Conflict).where(Conflict.kind == kind)).scalar_one()
    assert n == 1


def test_upstream_revocation_requires_all_sources(session: Session) -> None:
    svc = service(session)
    svc.ingest_assertions(make_source("s1"), [assertion("s1", "a", "203.0.113.50")])
    svc.ingest_assertions(make_source("s2"), [assertion("s2", "b", "203.0.113.50")])
    session.commit()
    service(session, now=NOW + timedelta(hours=1)).ingest_assertions(
        make_source("s1"), [assertion("s1", "a", "203.0.113.50", revoked=True)]
    )
    session.commit()
    ind = _ind(session, "203.0.113.50")
    assert not ind.revoked  # one source still asserts it
    service(session, now=NOW + timedelta(hours=2)).ingest_assertions(
        make_source("s2"), [assertion("s2", "b", "203.0.113.50", revoked=True)]
    )
    session.commit()
    session.refresh(ind)
    assert ind.revoked and ind.status == "revoked"


def test_revocation_is_a_new_version_and_final(session: Session) -> None:
    svc = service(session)
    svc.ingest_assertions(make_source(), [assertion("src-a", "a", "203.0.113.51")])
    session.commit()
    ind = _ind(session, "203.0.113.51")
    v1 = ind.stix_modified
    service(session, now=NOW + timedelta(hours=1)).revoke(ind.id, analyst="test-analyst", reason="sinkholed")
    session.commit()
    session.refresh(ind)
    assert ind.revoked and ind.version == 2 and ind.stix_modified > v1
    assert ind.status == "revoked"
    with pytest.raises(ValueError, match="revoked"):
        service(session).review(ind.id, decision="approve", analyst="test-analyst", reason="x")
    # idempotent
    service(session).revoke(ind.id, analyst="test-analyst", reason="again")
    session.commit()
    session.refresh(ind)
    assert ind.version == 2


def test_disappearance_flags_reconciliation_never_revokes(session: Session) -> None:
    src = make_source()
    service(session).ingest_assertions(
        src,
        [assertion("src-a", "a", "203.0.113.60"), assertion("src-a", "b", "203.0.113.61")],
        complete_snapshot=True,
    )
    session.commit()
    stats = service(session, now=NOW + timedelta(hours=4)).ingest_assertions(
        src, [assertion("src-a", "a", "203.0.113.60")], complete_snapshot=True
    )
    session.commit()
    assert stats.reconciliation_flagged == 1
    gone = _ind(session, "203.0.113.61")
    assert gone.needs_reconciliation and not gone.revoked and gone.status != "revoked"
    assert not _ind(session, "203.0.113.60").needs_reconciliation
    # partial (non-snapshot) fetches never flag anything
    stats = service(session, now=NOW + timedelta(hours=8)).ingest_assertions(src, [])
    assert stats.reconciliation_flagged == 0
    # reappearance clears the flag on the next refresh
    service(session, now=NOW + timedelta(hours=12)).ingest_assertions(
        src, [assertion("src-a", "b", "203.0.113.61")], complete_snapshot=False
    )
    session.commit()
    session.refresh(gone)
    assert not gone.needs_reconciliation


def test_resolve_reconciliation_withdraw(session: Session) -> None:
    src = make_source()
    service(session).ingest_assertions(src, [assertion("src-a", "a", "203.0.113.62")], complete_snapshot=True)
    session.commit()
    service(session, now=NOW + timedelta(hours=1)).ingest_assertions(src, [], complete_snapshot=True)
    session.commit()
    ind = _ind(session, "203.0.113.62")
    assert ind.needs_reconciliation
    service(session).resolve_reconciliation(
        ind.id, action="withdraw", analyst="test-analyst", reason="gone upstream"
    )
    session.commit()
    session.refresh(ind)
    assert not ind.needs_reconciliation and not ind.revoked
    with pytest.raises(ValueError):
        service(session).resolve_reconciliation(ind.id, action="delete", analyst="test-analyst", reason="x")


def test_expire_job(session: Session) -> None:
    service(session).ingest_assertions(
        make_source(), [assertion("src-a", "a", "203.0.113.70", valid_until=NOW + timedelta(days=1))]
    )
    session.commit()
    assert service(session).expire() == 0
    assert service(session, now=NOW + timedelta(days=2)).expire() == 1
    session.commit()
    assert _ind(session, "203.0.113.70").status == "expired"


def test_default_validity_from_policy(session: Session) -> None:
    service(session).ingest_assertions(
        make_source(), [assertion("src-a", "h", "a" * 64, otype=ObservableType.FILE_SHA256, valid_from=NOW)]
    )
    session.commit()
    ind = _ind(session, "a" * 64)
    assert ind.valid_until == NOW + timedelta(days=365)


def test_review_workflow_and_audit_chain(session: Session) -> None:
    service(session).ingest_assertions(make_source(), [assertion("src-a", "a", "203.0.113.80")])
    session.commit()
    ind = _ind(session, "203.0.113.80")
    svc = service(session, now=NOW + timedelta(minutes=5), actor="test-analyst")
    svc.review(ind.id, decision="approve", analyst="test-analyst", reason="confirmed in report")
    session.commit()
    session.refresh(ind)
    assert ind.approval_status == "approved"
    svc.review(ind.stix_id, decision="false-positive", analyst="test-analyst", reason="shared host")
    session.commit()
    session.refresh(ind)
    assert ind.approval_status == "false_positive"
    assert ind.confidence <= make_policy().confidence.false_positive_cap
    # a false positive is withdrawn as a new version: validity ends at the decision
    assert ind.status == "expired"
    assert ind.valid_until == NOW + timedelta(minutes=5)
    withdrawn_version = ind.version
    reviews = session.execute(select(Review).where(Review.indicator_id == ind.id)).scalars().all()
    assert [r.decision for r in reviews] == ["approve", "false_positive"]
    assert reviews[1].previous_state["approval_status"] == "approved"
    actions = set(session.execute(select(AuditLog.action)).scalars())
    assert {"indicator.created", "indicator.review.approve", "indicator.review.false_positive"} <= actions
    assert audit.verify_chain(session)[0]
    # reset restores the computed validity, again as a new version
    service(session, now=NOW + timedelta(minutes=10)).review(
        ind.id, decision="reset", analyst="test-analyst", reason="re-open"
    )
    session.commit()
    session.refresh(ind)
    assert ind.approval_status == "pending"
    assert ind.valid_until > NOW + timedelta(days=1)
    assert ind.status != "expired" and ind.version == withdrawn_version + 1
    for bad in ({"decision": "maybe"}, {"analyst": " "}, {"reason": ""}):
        kw = {"decision": "approve", "analyst": "test-analyst", "reason": "r"} | bad
        with pytest.raises(ValueError):
            svc.review(ind.id, **kw)
    with pytest.raises(LookupError):
        svc.review("missing", decision="approve", analyst="a", reason="r")


def test_rescore_all_applies_recency_without_churn(session: Session) -> None:
    service(session).ingest_assertions(
        make_source(), [assertion("src-a", "a", "203.0.113.90", valid_from=NOW)]
    )
    session.commit()
    ind = _ind(session, "203.0.113.90")
    c0, v0 = ind.confidence, ind.version
    assert service(session, now=NOW + timedelta(hours=1)).rescore_all() == 0  # same recency step
    session.commit()
    session.refresh(ind)
    assert ind.version == v0
    assert service(session, now=NOW + timedelta(days=25)).rescore_all() == 1
    session.commit()
    session.refresh(ind)
    assert ind.confidence < c0 and ind.version == v0 + 1


def test_ingest_objects(session: Session) -> None:
    src = make_source()
    tool = {
        "type": "tool",
        "spec_version": "2.1",
        "id": "tool--11111111-1111-4111-8111-111111111111",
        "created": "2026-11-21T00:00:00.000Z",
        "modified": "2026-11-21T00:00:00.000Z",
        "name": "ExampleTool",
    }
    custom = {"type": "x-custom", "id": "x-custom--11111111-1111-4111-8111-111111111111"}
    stats = service(session).ingest_objects(
        src,
        [
            SourceObject(source_id="src-a", stix_type="tool", stix_id=tool["id"], object=tool),
            SourceObject(source_id="src-a", stix_type="x-custom", stix_id=custom["id"], object=custom),
            SourceObject(source_id="src-a", stix_type="tool", stix_id="tool--bad", object=tool),
        ],
        complete_snapshot=True,
    )
    session.commit()
    assert stats.objects_seen == 3 and stats.rejected == 2 and stats.assertions_new == 1
    stats = service(session, now=NOW + timedelta(hours=1)).ingest_objects(src, [], complete_snapshot=True)
    session.commit()
    assert stats.reconciliation_flagged == 1
    row = session.execute(select(StixObjectRecord)).scalar_one()
    assert row.missing_since is not None and row.approval_status == "pending"


def test_tlp_takes_most_restrictive(session: Session) -> None:
    service(session).ingest_assertions(
        make_source(tlp="green"), [assertion("src-a", "a", "203.0.113.95", tlp="amber")]
    )
    session.commit()
    assert _ind(session, "203.0.113.95").tlp == "amber"

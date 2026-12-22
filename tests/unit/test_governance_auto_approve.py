"""Policy-based approval and the scheduled publish job."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from haidr_tix.config.settings import Settings
from haidr_tix.domain import ApprovalStatus, ObservableType, SourceObject
from haidr_tix.governance.audit import verify_chain
from haidr_tix.governance.auto_approve import AUTO_APPROVE_ACTOR, run_auto_approval
from haidr_tix.governance.policy import Policy
from haidr_tix.registry.models import AuditLog, Indicator, Review, StixObjectRecord
from haidr_tix.scheduler.jobs import JobDeps, get_job
from haidr_tix.sources.models import SourceDefinition, SourcesFile
from haidr_tix.sources.registry import SourceRegistry
from haidr_tix.taxii.collections import default_collection_id
from tests.unit.registry_helpers import NOW, assertion, make_policy, make_source, service
from tests.unit.taxii_fakes import FakeTaxiiServer


def _sha(ref: str, ch: str, source: str = "src-a", confidence: int = 90) -> Any:
    return assertion(source, ref, ch * 64, otype=ObservableType.FILE_SHA256, confidence=confidence)


def _policy(**auto: Any) -> Policy:
    p = make_policy()
    p.publication.auto_approve = p.publication.auto_approve.model_copy(update={"enabled": True, **auto})
    return p


def _ingest(session: Session, src: SourceDefinition, *assertions: Any, policy: Policy | None = None) -> None:
    service(session, policy or _policy()).ingest_assertions(src, list(assertions))
    session.flush()


def _ind(session: Session, ch: str) -> Indicator:
    return session.execute(select(Indicator).where(Indicator.value == ch * 64)).scalar_one()


def _run(session: Session, policy: Policy, *sources: SourceDefinition, now: Any = NOW, **kw: Any) -> Any:
    return run_auto_approval(
        service(session, policy, now=now), policy=policy, sources={s.id: s for s in sources}, **kw
    )


def test_disabled_by_default_in_code(session: Session) -> None:
    src = make_source()
    _ingest(session, src, _sha("1", "a"))
    policy = make_policy()  # code default: off
    report = _run(session, policy, src)
    assert not report.enabled and report.approved == 0
    assert _ind(session, "a").approval_status == ApprovalStatus.PENDING.value


def test_packaged_policy_enables_it(settings: Settings) -> None:
    from haidr_tix.governance.policy import load_policy

    assert load_policy(settings).publication.auto_approve.enabled


def test_eligible_indicator_is_approved_with_review_and_audit(session: Session) -> None:
    src = make_source()
    _ingest(session, src, _sha("1", "a"))
    policy = _policy()
    report = _run(session, policy, src)
    assert report.approved == 1 and not report.capped
    ind = _ind(session, "a")
    assert ind.approval_status == ApprovalStatus.APPROVED.value
    review = session.execute(select(Review).where(Review.indicator_id == ind.id)).scalar_one()
    assert review.analyst == AUTO_APPROVE_ACTOR and review.decision == "approve"
    actions = [a.action for a in session.execute(select(AuditLog)).scalars()]
    assert "indicator.review.approve" in actions
    assert verify_chain(session)[0]


@pytest.mark.parametrize(
    ("source_kw", "reason_part"),
    [
        ({"reviewed": False}, "licence"),
        ({"redistribution": "unknown"}, "redistribution"),
        ({"reliability": "C"}, "reliability"),
        ({"tlp": "amber"}, "TLP"),
    ],
)
def test_gates_hold_indicators(session: Session, source_kw: dict[str, Any], reason_part: str) -> None:
    src = make_source(**source_kw)
    _ingest(session, src, _sha("1", "a"))
    report = _run(session, _policy(), src)
    assert report.approved == 0
    assert _ind(session, "a").approval_status == ApprovalStatus.PENDING.value
    assert any(reason_part in r for r in report.held), report.held


def test_low_tier_and_blocking_flags_are_held(session: Session) -> None:
    src = make_source()
    _ingest(session, src, _sha("1", "a"), _sha("2", "b"))
    _ind(session, "a").flags = ["protected"]
    _ind(session, "b").tier = "quarantine"
    report = _run(session, _policy(), src)
    assert report.approved == 0
    assert any("flags: protected" in r for r in report.held)
    assert any(r.startswith("tier") for r in report.held)


def test_analyst_decisions_always_win(session: Session) -> None:
    src = make_source()
    _ingest(session, src, _sha("1", "a"), _sha("2", "b"))
    policy = _policy()
    svc = service(session, policy)
    svc.review(_ind(session, "a").id, decision="reject", analyst="test-analyst", reason="not relevant")
    svc.review(_ind(session, "b").id, decision="approve", analyst="test-analyst", reason="checked")
    _ind(session, "b").flags = ["protected"]  # would block policy approval
    report = _run(session, policy, src)
    assert _ind(session, "a").approval_status == ApprovalStatus.REJECTED.value
    assert _ind(session, "b").approval_status == ApprovalStatus.APPROVED.value  # a person's approval stays
    assert report.approved == 0 and report.reverted == 0


def test_policy_approval_is_reverted_when_conditions_stop_holding(session: Session) -> None:
    src = make_source()
    _ingest(session, src, _sha("1", "a"))
    policy = _policy()
    assert _run(session, policy, src).approved == 1
    _ind(session, "a").flags = ["shared_infrastructure"]
    report = _run(session, policy, src, now=NOW + timedelta(hours=1))
    assert report.reverted == 1
    ind = _ind(session, "a")
    assert ind.approval_status == ApprovalStatus.PENDING.value
    last = (
        session.execute(
            select(Review).where(Review.indicator_id == ind.id).order_by(Review.created_at.desc())
        )
        .scalars()
        .first()
    )
    assert last is not None and last.decision == "reset" and "no longer met" in last.reason
    # And it is not re-approved while the flag is present (flags normally come from
    # validation; the test sets it again because a review re-validates the value).
    _ind(session, "a").flags = ["shared_infrastructure"]
    assert _run(session, policy, src, now=NOW + timedelta(hours=2)).approved == 0


def test_human_approval_wins_a_timestamp_tie(session: Session) -> None:
    src = make_source()
    _ingest(session, src, _sha("1", "a"))
    policy = _policy()
    assert _run(session, policy, src).approved == 1  # policy review at NOW
    ind = _ind(session, "a")
    service(session, policy).review(ind.id, decision="approve", analyst="test-analyst", reason="checked")
    ind.flags = ["protected"]
    assert _run(session, policy, src).reverted == 0  # same timestamp: the person's approval stands
    assert _ind(session, "a").approval_status == ApprovalStatus.APPROVED.value


def test_flood_guard_approves_nothing(session: Session) -> None:
    src = make_source()
    _ingest(session, src, _sha("1", "a"), _sha("2", "b"), _sha("3", "c"))
    report = _run(session, _policy(max_per_run=2), src)
    assert report.capped and report.candidates == 3 and report.approved == 0
    assert _ind(session, "a").approval_status == ApprovalStatus.PENDING.value


def test_dry_run_changes_nothing(session: Session) -> None:
    src = make_source()
    _ingest(session, src, _sha("1", "a"))
    report = _run(session, _policy(), src, dry_run=True)
    assert report.approved == 1 and report.dry_run
    assert _ind(session, "a").approval_status == ApprovalStatus.PENDING.value


def test_behavioural_objects_follow_the_source_gates(session: Session) -> None:
    good, unreviewed = make_source("src-a"), make_source("src-b", reviewed=False)
    policy = _policy()
    svc = service(session, policy)

    def tool(sid: str, n: int) -> SourceObject:
        stix_id = f"tool--00000000-0000-4000-8000-00000000000{n}"
        obj = {
            "type": "tool",
            "spec_version": "2.1",
            "id": stix_id,
            "created": "2026-11-01T00:00:00.000Z",
            "modified": "2026-11-02T00:00:00.000Z",
            "name": f"synthetic-tool-{n}",
        }
        return SourceObject(source_id=sid, stix_type="tool", stix_id=stix_id, object=obj, modified=NOW)

    svc.ingest_objects(good, [tool("src-a", 1)])
    svc.ingest_objects(unreviewed, [tool("src-b", 2)])
    session.flush()
    report = _run(session, policy, good, unreviewed)
    status = {r.source_id: r.approval_status for r in session.execute(select(StixObjectRecord)).scalars()}
    assert status == {"src-a": ApprovalStatus.APPROVED.value, "src-b": ApprovalStatus.PENDING.value}
    assert report.objects_approved == 1


# ------------------------------------------------------------------ the publish job
def _job_setup(
    settings: Settings, session_factory: sessionmaker[Session], src: SourceDefinition
) -> tuple[Settings, Policy, JobDeps, FakeTaxiiServer]:
    policy = _policy()
    with session_factory() as s:
        _ingest(s, src, _sha("1", "a"), _sha("2", "b"), policy=policy)
        s.commit()
    server = FakeTaxiiServer()
    cid = default_collection_id("haidr-agentic-indicators")
    server.collections[cid] = {
        "id": cid,
        "title": "Agentic",
        "alias": "haidr-agentic-indicators",
        "can_read": True,
        "can_write": True,
    }
    server.store[cid] = {}
    server.added_order[cid] = []
    cfg = settings.model_copy(
        update={
            "taxii_api_root_url": server.api_root_url,
            "publish_collections": ["haidr-agentic-indicators"],
        }
    )
    deps = JobDeps(
        registry=SourceRegistry(SourcesFile(sources=[src])),
        policy=policy,
        transport_factory=lambda _s: server,
    )
    return cfg, policy, deps, server


def test_publish_job_approves_then_publishes(
    settings: Settings, engine: Any, session_factory: sessionmaker[Session]
) -> None:
    src = make_source()
    cfg, _, deps, server = _job_setup(settings, session_factory, src)
    deps.engine = engine
    outcome = get_job("publish").run(cfg, deps)
    assert outcome.status == "success", outcome
    assert outcome.details["auto_approve"]["approved"] == 2
    pub = outcome.details["publish"]["haidr-agentic-indicators"]
    assert pub["outcome"] == "success" and pub["published"] > 0
    cid = default_collection_id("haidr-agentic-indicators")
    stored_types = {key[0].split("--")[0] for key in server.store[cid]}
    assert "indicator" in stored_types
    # Idempotent: the second run sends nothing new.
    again = get_job("publish").run(cfg, deps)
    assert again.status == "success"
    assert again.details["publish"]["haidr-agentic-indicators"]["published"] == 0


def test_publish_job_without_taxii_target_only_approves(
    settings: Settings, engine: Any, session_factory: sessionmaker[Session]
) -> None:
    src = make_source()
    cfg, _, deps, _server = _job_setup(settings, session_factory, src)
    cfg = cfg.model_copy(update={"taxii_api_root_url": None})
    deps.engine = engine
    outcome = get_job("publish").run(cfg, deps)
    assert outcome.status == "success"
    assert outcome.details["auto_approve"]["approved"] == 2
    assert "no TAXII target" in outcome.details["publish"]


def test_rescore_and_audit_verify_jobs(settings: Settings, engine: Any, session_factory: Any) -> None:
    src = make_source()
    with session_factory() as s:
        _ingest(s, src, _sha("1", "a"))
        s.commit()
    deps = JobDeps(policy=_policy(), engine=engine)
    assert get_job("rescore").run(settings, deps).status == "success"
    verify = get_job("audit-verify").run(settings, deps)
    assert verify.status == "success" and verify.details["entries_checked"] > 0


def test_hyphenated_job_interval_env_var() -> None:
    from haidr_tix.scheduler.jobs import interval_for

    assert interval_for(get_job("audit-verify"), {"HAIDR_TIX_SCHEDULE_AUDIT_VERIFY_SECONDS": "7200"}) == 7200

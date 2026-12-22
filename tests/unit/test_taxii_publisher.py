from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from haidr_tix.domain import TLP, ObservableType
from haidr_tix.publishing.serialization import canonical_dumps
from haidr_tix.publishing.stix import PublicationIntegrityError, build_bundle
from haidr_tix.registry.models import AuditLog, Publication, PublicationCheckpoint
from haidr_tix.taxii.checkpoints import CheckpointStore
from haidr_tix.taxii.collections import HAIDR_COLLECTIONS, default_api_root_id, default_collection_id
from haidr_tix.taxii.publisher import Taxii2ClientPublisher, chunk_objects, object_key
from haidr_tix.taxii.transport import TaxiiError
from haidr_tix.taxii.workflow import (
    PublicationRefused,
    publish_collection,
    reconcile_collection,
    resolve_collection_id,
)
from tests.unit.publishing_helpers import T0, all_type_records, make_record
from tests.unit.taxii_fakes import COLLECTION_ID, FakeClock, FakeTaxiiServer

STAGING = SimpleNamespace(
    name="staging", visibility="private", content="indicators", taxii_collection_id=None
)
PUBLIC = SimpleNamespace(name="haidr-agentic-indicators", visibility="public", content="indicators")


def _objects(n: int = 12) -> list[dict[str, Any]]:
    bundle = build_bundle(all_type_records()[:n], collection=STAGING)
    return list(bundle["objects"])


def _publisher(
    server: FakeTaxiiServer, session: Session | None = None, clock: FakeClock | None = None, **kw: Any
) -> Taxii2ClientPublisher:
    clock = clock or FakeClock()
    store = CheckpointStore(session, target="taxii:staging", collection="staging") if session else None
    return Taxii2ClientPublisher(
        server, checkpoints=store, sleep=clock.sleep, clock=clock, poll_interval=1.0, timeout=5.0, **kw
    )


def _checkpoints(session: Session) -> dict[tuple[str, str], str]:
    rows = session.execute(select(PublicationCheckpoint)).scalars()
    return {(r.stix_id, r.stix_modified): r.status for r in rows}


# --------------------------------------------------------------------- chunking
def test_chunk_objects_respects_limits() -> None:
    objs = _objects()
    sizes = [len(canonical_dumps(o)) for o in objs]
    limit = max(sizes) + 200
    chunks, oversized = chunk_objects(objs, max_bytes=limit, max_objects=500)
    assert oversized == [] and len(chunks) > 1
    assert [o for c in chunks for o in c] == objs  # order preserved, nothing lost
    for c in chunks:
        assert len(canonical_dumps({"objects": list(c)})) <= limit
    chunks, _ = chunk_objects(objs, max_bytes=10_000_000, max_objects=4)
    assert [len(c) for c in chunks] == [4, 4, 4, 3]
    chunks, oversized = chunk_objects(objs, max_bytes=min(sizes) + 20, max_objects=500)
    assert len(oversized) == len(objs) - sum(len(c) for c in chunks) and oversized


# --------------------------------------------------------------------- publish
def test_publish_then_republish_is_idempotent(session: Session) -> None:
    server = FakeTaxiiServer()
    objs = _objects()
    result = _publisher(server, session).publish(objs, COLLECTION_ID)
    assert result.outcome == "success" and result.published == len(objs) == result.total
    assert set(_checkpoints(session).values()) == {"success"}
    again = _publisher(server, session).publish(objs + objs[:3], COLLECTION_ID)  # duplicates collapse
    assert again.outcome == "noop" and again.skipped == len(objs) and again.attempted == 0
    assert server.calls.count("add_objects") == 1


def test_envelopes_stay_under_max_content_length(session: Session) -> None:
    objs = _objects()
    limit = max(len(canonical_dumps(o)) for o in objs) + 400
    server = FakeTaxiiServer(max_content_length=limit)
    result = _publisher(server, session).publish(objs, COLLECTION_ID)
    assert result.outcome == "success" and result.chunks == len(server.envelope_sizes) > 1
    assert max(server.envelope_sizes) <= limit
    assert len(server.store[COLLECTION_ID]) == len(objs)


def test_rejections_are_partial_and_reconciled_by_republishing(session: Session) -> None:
    server = FakeTaxiiServer()
    objs = _objects()
    bad = {o["id"] for o in objs if o["type"] == "indicator"}
    bad = set(sorted(bad)[:2])
    server.reject = lambda o: "schema rejected" if o["id"] in bad else None
    first = _publisher(server, session).publish(objs, COLLECTION_ID)
    assert first.outcome == "partial" and first.failed == 2 and first.published == len(objs) - 2
    assert {f["id"] for f in first.failures} == bad
    assert sorted(v for v in _checkpoints(session).values() if v != "success") == ["failed", "failed"]

    server.reject = lambda o: None
    second = _publisher(server, session).publish(objs, COLLECTION_ID)
    assert second.outcome == "success" and second.attempted == 2 and second.skipped == len(objs) - 2
    assert set(_checkpoints(session).values()) == {"success"}


def test_pending_status_times_out_and_is_settled_later(session: Session) -> None:
    server = FakeTaxiiServer()
    server.pending_polls = None  # never completes during publish
    clock = FakeClock()
    objs = _objects(3)
    result = _publisher(server, session, clock).publish(objs, COLLECTION_ID)
    assert result.outcome == "pending" and result.pending == len(objs) and result.published == 0
    assert clock.now >= 5.0 and all(s == 1.0 for s in clock.sleeps)
    rows = session.execute(select(PublicationCheckpoint)).scalars().all()
    assert {r.status for r in rows} == {"pending"} and {r.status_id for r in rows} == {"status-1"}

    server.finish_pending()
    settled = _publisher(server, session).settle_pending()
    assert settled == {"settled": len(objs), "still_pending": 0}
    assert set(_checkpoints(session).values()) == {"success"}


def test_status_completing_after_polls(session: Session) -> None:
    server = FakeTaxiiServer()
    server.pending_polls = 2
    clock = FakeClock()
    result = _publisher(server, session, clock).publish(_objects(2), COLLECTION_ID)
    assert result.outcome == "success" and clock.sleeps == [1.0, 1.0]


def test_oversized_object_fails_alone(session: Session) -> None:
    objs = _objects(4)
    huge = dict(objs[-1], description="x" * 5000)
    server = FakeTaxiiServer(max_content_length=4000)
    result = _publisher(server, session).publish([*objs[:-1], huge], COLLECTION_ID)
    assert result.outcome == "partial" and result.failed == 1
    assert "exceeds max_content_length" in result.failures[0]["message"]
    assert _checkpoints(session)[object_key(huge)] == "failed"


def test_chunk_transport_error_does_not_stop_other_chunks(session: Session) -> None:
    objs = _objects()
    server = FakeTaxiiServer()
    server.fail_add_on = {1}
    result = _publisher(server, session, max_objects_per_request=5).publish(objs, COLLECTION_ID)
    assert result.outcome == "partial" and result.chunks == 3
    assert result.failed == 5 and result.published == len(objs) - 5
    assert result.errors and "503" in result.errors[0]


def test_counts_only_status(session: Session) -> None:
    server = FakeTaxiiServer()
    server.counts_only = True
    assert _publisher(server, session).publish(_objects(3), COLLECTION_ID).outcome == "success"

    server2 = FakeTaxiiServer()
    server2.counts_only = True
    server2.reject = lambda o: "nope" if o["type"] == "indicator" else None
    result = _publisher(server2).publish(_objects(3), COLLECTION_ID)
    # counts alone cannot say which objects failed: none is assumed published (retry is safe,
    # TAXII servers ignore an (id, version) they already hold)
    assert result.outcome == "failed" and result.failed == 6
    assert all(f["message"] == "not acknowledged in completed status" for f in result.failures)


def test_unusable_max_content_length_is_an_error() -> None:
    server = FakeTaxiiServer(max_content_length=0)
    with pytest.raises(TaxiiError, match="max_content_length"):
        _publisher(server).publish(_objects(1), COLLECTION_ID)


def test_dry_run_sends_nothing(session: Session) -> None:
    server = FakeTaxiiServer()
    result = _publisher(server, session).publish(_objects(), COLLECTION_ID, dry_run=True)
    assert result.outcome == "dry_run" and result.chunks == 1 and result.attempted == len(_objects())
    assert server.calls == [] and _checkpoints(session) == {}


def test_success_is_never_downgraded(session: Session) -> None:
    store = CheckpointStore(session, target="taxii:staging", collection="staging")
    key = ("indicator--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0001", "2026-12-01T00:00:00.000Z")
    store.mark_success([key])
    store.mark_failed([key], "late failure")
    store.mark_pending([key])
    assert _checkpoints(session)[key] == "success"
    assert store.published([key]) == {key}


def test_read_back_paginates(session: Session) -> None:
    server = FakeTaxiiServer()
    objs = _objects()
    pub = _publisher(server, session)
    pub.publish(objs, COLLECTION_ID)
    got = pub.read_back(COLLECTION_ID, page_size=4)
    assert sorted(o["id"] for o in got) == sorted(o["id"] for o in objs)
    assert server.calls.count("get_objects") == 4
    assert len(pub.read_back(COLLECTION_ID, added_after="10", page_size=2)) == len(objs) - 10

    server.get_objects = lambda cid, **p: {"objects": [], "more": True}  # type: ignore[method-assign]
    with pytest.raises(TaxiiError, match="without a next token"):
        pub.read_back(COLLECTION_ID)


# --------------------------------------------------------------------- workflow
@pytest.fixture
def governed(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    from haidr_tix.governance import eligibility

    records: list[Any] = [make_record(), make_record(ObservableType.DOMAIN, "c2.example.net")]
    monkeypatch.setattr(eligibility, "select_export_records", lambda s, d, **kw: list(records), raising=False)
    monkeypatch.setattr(eligibility, "select_stix_objects", lambda s, d, **kw: [], raising=False)
    return records


def _run(session: Session, server: FakeTaxiiServer, **kw: Any) -> Any:
    kw.setdefault("definition", STAGING)
    return publish_collection(
        session,
        name="staging",
        policy=None,
        sources={},
        transport=server,
        timeout=0.0,
        poll_interval=0.0,
        **kw,
    )


def test_publish_collection_records_and_is_idempotent(session: Session, governed: list[Any]) -> None:
    server = FakeTaxiiServer()
    out = _run(session, server, actor="tester")
    assert out.collection_id == COLLECTION_ID  # resolved by alias "staging"
    assert out.result.outcome == "success" and out.result.published == 5  # identity, ext, marking, 2 ind.
    pub = session.get(Publication, out.publication_id)
    assert pub is not None and pub.status == "success" and pub.target == "taxii:staging"
    assert pub.published_count == 5 and pub.details["collection_id"] == COLLECTION_ID

    again = _run(session, server)
    assert again.result.outcome == "noop" and again.result.skipped == 5

    # a revocation is a new version of the same indicator: exactly one object is sent
    governed[0] = make_record(revoked=True, modified=T0 + timedelta(days=3))
    third = _run(session, server)
    assert third.result.published == 1 and third.result.skipped == 4
    versions = [k for k in server.store[COLLECTION_ID] if k[0] == governed[0].stix_id]
    assert len(versions) == 2
    latest = server.get_objects(COLLECTION_ID)["objects"]
    assert next(o for o in latest if o["id"] == governed[0].stix_id)["revoked"] is True

    actions = session.execute(select(AuditLog.action)).scalars().all()
    assert actions.count("taxii.publish") == 3


def test_publish_collection_dry_run(session: Session, governed: list[Any]) -> None:
    server = FakeTaxiiServer()
    out = _run(session, server, dry_run=True)
    assert out.result.outcome == "dry_run" and server.calls == []
    assert out.collection_id == default_collection_id("staging")
    assert "taxii.publish.dry_run" in session.execute(select(AuditLog.action)).scalars().all()


def test_publish_collection_refuses_bad_content(
    session: Session, governed: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    server = FakeTaxiiServer()
    governed.append(make_record(tlp=TLP.AMBER, value="203.0.113.99"))
    with pytest.raises(PublicationIntegrityError):
        _run(session, server, definition=PUBLIC)
    governed.pop()

    from haidr_tix.publishing.validation import ValidationReport
    from haidr_tix.taxii import workflow

    monkeypatch.setattr(
        workflow, "validate_stix_bundle", lambda *a, **k: ValidationReport(ok=False, errors=["x"])
    )
    with pytest.raises(PublicationRefused):
        _run(session, server)
    assert server.calls == [] and session.execute(select(Publication)).first() is None


def test_publish_collection_records_aborted_runs(session: Session, governed: list[Any]) -> None:
    server = FakeTaxiiServer(max_content_length=0)
    with pytest.raises(TaxiiError):
        _run(session, server)
    pub = session.execute(select(Publication)).scalar_one()
    assert pub.status == "failed" and "max_content_length" in (pub.error or "")
    audit = session.execute(select(AuditLog).where(AuditLog.action == "taxii.publish")).scalar_one()
    assert audit.details["outcome"] == "error"


def test_reconcile_settles_supersedes_and_republishes(session: Session, governed: list[Any]) -> None:
    server = FakeTaxiiServer()
    target_id = governed[1].stix_id
    server.reject = lambda o: "rejected" if o["id"] == target_id else None
    first = _run(session, server)
    assert first.result.outcome == "partial"

    # the failing indicator gets a newer version; the old failure is superseded
    governed[1] = make_record(ObservableType.DOMAIN, "c2.example.net", modified=T0 + timedelta(days=5))
    server.reject = lambda o: None
    settled, outcome = reconcile_collection(
        session,
        name="staging",
        definition=STAGING,
        policy=None,
        sources={},
        transport=server,
        timeout=0.0,
        poll_interval=0.0,
    )
    assert settled["superseded"] == 1
    assert outcome.result.outcome == "success" and outcome.result.published == 1
    states = _checkpoints(session)
    assert sorted(states.values()).count("superseded") == 1
    assert "failed" not in states.values()


def test_resolve_collection_id_precedence() -> None:
    server = FakeTaxiiServer()
    pub = Taxii2ClientPublisher(server)
    assert resolve_collection_id(pub, "staging", STAGING, COLLECTION_ID) == COLLECTION_ID
    configured = SimpleNamespace(taxii_collection_id=COLLECTION_ID)
    assert resolve_collection_id(pub, "other", configured, None) == COLLECTION_ID
    assert resolve_collection_id(pub, "staging", STAGING, None) == COLLECTION_ID  # alias
    default = default_collection_id("haidr-behavioral")
    server.collections[default] = {"id": default, "title": "B", "can_read": True, "can_write": True}
    assert resolve_collection_id(pub, "haidr-behavioral", STAGING, None) == default
    aliased = SimpleNamespace(taxii_collection_id=None, taxii_alias="staging")
    assert resolve_collection_id(pub, "renamed", aliased, None) == COLLECTION_ID
    with pytest.raises(TaxiiError, match="not found"):
        resolve_collection_id(pub, "haidr-emerging-hunting", STAGING, None)
    with pytest.raises(TaxiiError, match="not found"):
        resolve_collection_id(pub, "staging", STAGING, "00000000-0000-4000-8000-000000000000")


def test_default_identifiers_are_stable() -> None:
    assert default_api_root_id() == default_api_root_id()
    ids = {default_collection_id(n) for n in HAIDR_COLLECTIONS}
    assert len(ids) == len(HAIDR_COLLECTIONS)
    assert all(i.count("-") == 4 and i[14] == "5" for i in ids)  # RFC 4122 version 5

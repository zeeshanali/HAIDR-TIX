"""Read-side queries for the CLI and dashboard, including scope isolation of counts."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy.orm import Session

from haidr_tix.domain import SourceObject
from haidr_tix.registry import queries
from haidr_tix.registry.models import FetchRun, JobRun, Publication
from tests.unit.registry_helpers import NOW, assertion, make_source, service


@pytest.fixture
def seeded(session: Session) -> Session:
    pub, priv = make_source("src-a"), make_source("src-p", scope="private:acme")
    priv_q = make_source("src-q", scope="private:acme")
    svc = service(session)
    svc.ingest_assertions(
        pub,
        [
            assertion("src-a", "1", "203.0.113.1", frameworks=["artex"]),
            assertion("src-a", "2", "203.0.113.2", frameworks=[]),
            assertion("src-a", "3", "203.0.113.3", confidence=20, indicator_types=["benign"]),
        ],
    )
    svc.ingest_assertions(
        priv,
        [assertion("src-p", "1", "198.51.100.1"), assertion("src-p", "2", "198.51.100.2", revoked=False)],
    )
    tool = {
        "type": "tool",
        "spec_version": "2.1",
        "id": "tool--33333333-1111-4111-8111-111111111111",
        "created": "2026-11-21T00:00:00.000Z",
        "modified": "2026-11-21T00:00:00.000Z",
        "name": "ExampleTool",
    }
    svc.ingest_objects(
        priv, [SourceObject(source_id="src-p", stix_type="tool", stix_id=tool["id"], object=tool)]
    )
    # private conflict (benign vs malicious) + private reconciliation question
    svc.ingest_assertions(priv_q, [assertion("src-q", "1", "198.51.100.1", indicator_types=["benign"])])
    service(session, now=NOW + timedelta(hours=1)).ingest_assertions(
        priv, [assertion("src-p", "1", "198.51.100.1")], complete_snapshot=True
    )
    session.add(FetchRun(source_id="src-a", status="success", started_at=NOW))
    session.add(JobRun(job="expire", status="success", started_at=NOW))
    session.add(Publication(collection="staging", target="file", status="success", started_at=NOW))
    session.commit()
    return session


def test_counts_and_histogram(seeded: Session) -> None:
    assert sum(queries.counts_by_status(seeded).values()) == 5
    assert sum(queries.counts_by_tier(seeded, "public").values()) == 3
    assert queries.counts_by_type(seeded, "public") == {"ipv4-addr": 3}
    assert queries.counts_by_approval(seeded, "private:acme") == {"pending": 2}
    assert queries.counts_by_framework(seeded, "public") == {"(none)": 1, "artex": 2}
    hist = queries.confidence_histogram(seeded, bins=4, scope="public")
    assert [h["from"] for h in hist] == [0, 25, 50, 75] and hist[-1]["to"] == 100
    assert sum(h["count"] for h in hist) == 3
    with pytest.raises(ValueError):
        queries.confidence_histogram(seeded, bins=0)


def test_public_summary_never_counts_private_data(seeded: Session) -> None:
    public = queries.registry_summary(seeded, scope="public")
    assert public["indicators_total"] == 3
    assert public["objects_total"] == 0
    assert public["open_conflicts"] == 0
    assert public["needs_reconciliation"] == 0
    private = queries.registry_summary(seeded, scope="private:acme")
    assert private["indicators_total"] == 2 and private["objects_total"] == 1
    assert private["open_conflicts"] >= 1 and private["needs_reconciliation"] == 1
    everything = queries.registry_summary(seeded)
    assert everything["indicators_total"] == 5 and everything["pending_review"] == 5


def test_queues(seeded: Session) -> None:
    queue = queries.review_queue(seeded, scope="public")
    assert [r["confidence"] for r in queue] == sorted((r["confidence"] for r in queue), reverse=True)
    assert len(queries.review_queue(seeded, limit=2)) == 2
    recon = queries.reconciliation_queue(seeded)
    assert [r["value"] for r in recon] == ["198.51.100.2"] and recon[0]["missing"][0]["source_id"] == "src-p"
    assert queries.reconciliation_queue(seeded, scope="public") == []
    conflicts = queries.open_conflicts(seeded)
    assert conflicts and all(c["status"] == "open" for c in conflicts)
    assert queries.open_conflicts(seeded, scope="public") == []
    assert queries.open_conflicts(seeded, status="resolved") == []


def test_detail_freshness_and_runs(seeded: Session) -> None:
    ind_id = queries.review_queue(seeded, scope="public")[0]["id"]
    detail = queries.indicator_detail(seeded, ind_id)
    assert detail is not None and detail["assertions"] and detail["history"]
    assert detail["reviews"] == [] and detail["conflicts"] == []
    assert queries.indicator_detail(seeded, "missing") is None
    fresh = queries.source_freshness(seeded, now=NOW)
    assert [s["id"] for s in fresh] == ["src-a", "src-p", "src-q"]
    assert queries.recent_publications(seeded)[0]["collection"] == "staging"
    runs = queries.recent_runs(seeded)
    assert len(runs["fetch_runs"]) == 1 and len(runs["job_runs"]) == 1

"""Registry throughput: 2,000 source assertions end to end on SQLite.

Run with ``-s`` to see the timings. The bounds are deliberately generous (shared
CI runners vary); they catch accidental quadratic behaviour, not micro-regressions.
"""

from __future__ import annotations

import hashlib
import time

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from haidr_tix.config.settings import Settings
from haidr_tix.domain import ObservableType
from haidr_tix.governance.collections import load_collections
from haidr_tix.governance.eligibility import select_export_records
from haidr_tix.registry.models import Assertion, Indicator, IndicatorVersion
from tests.unit.registry_helpers import NOW, assertion, make_source, service

TOTAL_BOUND_SECONDS = 60.0


def _values(n: int) -> list[tuple[ObservableType, str]]:
    out: list[tuple[ObservableType, str]] = []
    for i in range(n):
        kind = i % 4
        if kind == 0:
            out.append((ObservableType.IPV6, f"2001:db8::{i:x}"))
        elif kind == 1:
            out.append((ObservableType.DOMAIN, f"host-{i}.example.com"))
        elif kind == 2:
            out.append((ObservableType.FILE_SHA256, hashlib.sha256(str(i).encode()).hexdigest()))
        else:
            out.append((ObservableType.URL, f"https://files.example.net/p/{i}"))
    return out


def test_two_thousand_assertions(session: Session, settings: Settings) -> None:
    src_a, src_b = make_source("src-a"), make_source("src-b", reliability="C")
    values = _values(1_500)
    batch_a = [
        assertion("src-a", f"a-{i}", v, otype=t, urls=[f"https://example.com/a/{i % 50}"])
        for i, (t, v) in enumerate(values)
    ]
    batch_b = [
        assertion("src-b", f"b-{i}", v, otype=t, urls=[f"https://example.org/b/{i}"])
        for i, (t, v) in enumerate(values[:500])
    ]
    timings: dict[str, float] = {}

    t0 = time.perf_counter()
    stats_a = service(session).ingest_assertions(src_a, batch_a)
    stats_b = service(session).ingest_assertions(src_b, batch_b)
    session.commit()
    timings["ingest 2,000 new"] = time.perf_counter() - t0
    assert stats_a.rejected == stats_b.rejected == 0
    assert stats_a.assertions_new + stats_b.assertions_new == 2_000
    assert session.execute(select(func.count()).select_from(Indicator)).scalar_one() == 1_500
    assert session.execute(select(func.count()).select_from(Assertion)).scalar_one() == 2_000
    versions_before = session.execute(select(func.count()).select_from(IndicatorVersion)).scalar_one()

    t0 = time.perf_counter()
    again = service(session).ingest_assertions(src_a, batch_a)
    again_b = service(session).ingest_assertions(src_b, batch_b)
    session.commit()
    timings["re-ingest 2,000 unchanged"] = time.perf_counter() - t0
    assert again.assertions_unchanged + again_b.assertions_unchanged == 2_000
    versions_after = session.execute(select(func.count()).select_from(IndicatorVersion)).scalar_one()
    assert versions_after == versions_before  # nothing publishable changed: no new versions

    t0 = time.perf_counter()
    service(session).rescore_all()
    session.commit()
    timings["rescore 1,500"] = time.perf_counter() - t0

    staging = load_collections(settings)["staging"]
    t0 = time.perf_counter()
    records = select_export_records(session, staging, policy=service(session).policy, sources={}, now=NOW)
    timings["select staging"] = time.perf_counter() - t0
    assert records  # pending items are visible in the private staging collection

    total = sum(timings.values())
    print("\nregistry performance (SQLite):")
    for name, seconds in timings.items():
        print(f"  {name:<28} {seconds:7.2f}s")
    print(f"  {'total':<28} {total:7.2f}s")
    assert total < TOTAL_BOUND_SECONDS

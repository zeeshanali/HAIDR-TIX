"""Read-only query helpers for the API, dashboard and ``status`` command.

Every function takes a session and returns plain dicts/lists, so callers never
depend on ORM internals. Aggregations over JSON arrays (frameworks) are done in
Python for portability between SQLite and PostgreSQL; they stream rows and are
fine for registries up to a few million indicators.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from haidr_tix.registry.models import (
    Assertion,
    Conflict,
    EvidenceLink,
    FetchRun,
    Indicator,
    IndicatorVersion,
    JobRun,
    Publication,
    Review,
    Source,
    StixObjectRecord,
)


def _group(session: Session, column: Any, scope: str | None) -> dict[str, int]:
    stmt = select(column, func.count()).group_by(column)
    if scope is not None:
        stmt = stmt.where(Indicator.scope == scope)
    return {str(k): int(n) for k, n in session.execute(stmt).all()}


def counts_by_status(session: Session, scope: str | None = None) -> dict[str, int]:
    return _group(session, Indicator.status, scope)


def counts_by_tier(session: Session, scope: str | None = None) -> dict[str, int]:
    return _group(session, Indicator.tier, scope)


def counts_by_type(session: Session, scope: str | None = None) -> dict[str, int]:
    return _group(session, Indicator.observable_type, scope)


def counts_by_approval(session: Session, scope: str | None = None) -> dict[str, int]:
    return _group(session, Indicator.approval_status, scope)


def counts_by_framework(session: Session, scope: str | None = None) -> dict[str, int]:
    stmt = select(Indicator.frameworks)
    if scope is not None:
        stmt = stmt.where(Indicator.scope == scope)
    c: Counter[str] = Counter()
    for (fws,) in session.execute(stmt.execution_options(yield_per=5000)):
        c.update(fws or ["(none)"])
    return dict(sorted(c.items(), key=lambda kv: (-kv[1], kv[0])))


def confidence_histogram(
    session: Session, *, bins: int = 10, scope: str | None = None
) -> list[dict[str, int]]:
    """Counts per confidence bucket: ``[{"from": 0, "to": 9, "count": n}, ...]``."""
    if bins < 1 or bins > 100:
        raise ValueError("bins must be 1..100")
    width = 100 / bins
    stmt = select(Indicator.confidence)
    if scope is not None:
        stmt = stmt.where(Indicator.scope == scope)
    counts = [0] * bins
    for (conf,) in session.execute(stmt.execution_options(yield_per=5000)):
        idx = min(int((conf or 0) / width), bins - 1)
        counts[idx] += 1
    return [
        {"from": int(i * width), "to": int((i + 1) * width) - (1 if i < bins - 1 else 0), "count": n}
        for i, n in enumerate(counts)
    ]


def _indicator_summary(ind: Indicator) -> dict[str, Any]:
    return {
        "id": ind.id,
        "stix_id": ind.stix_id,
        "scope": ind.scope,
        "observable_type": ind.observable_type,
        "value": ind.value,
        "name": ind.name,
        "frameworks": list(ind.frameworks or []),
        "confidence": ind.confidence,
        "tier": ind.tier,
        "status": ind.status,
        "approval_status": ind.approval_status,
        "flags": list(ind.flags or []),
        "tlp": ind.tlp,
        "valid_until": ind.valid_until,
        "review_due_at": ind.review_due_at,
        "needs_reconciliation": ind.needs_reconciliation,
        "version": ind.version,
        "stix_modified": ind.stix_modified,
    }


def review_queue(
    session: Session, *, scope: str | None = None, limit: int = 50, offset: int = 0
) -> list[dict[str, Any]]:
    """Pending, non-revoked indicators; highest confidence first (most impactful decisions)."""
    stmt = (
        select(Indicator)
        .where(Indicator.approval_status == "pending", Indicator.revoked.is_(False))
        .order_by(Indicator.confidence.desc(), Indicator.stix_id)
        .limit(limit)
        .offset(offset)
    )
    if scope is not None:
        stmt = stmt.where(Indicator.scope == scope)
    return [_indicator_summary(i) for i in session.execute(stmt).scalars()]


def reconciliation_queue(
    session: Session, *, limit: int = 100, scope: str | None = None
) -> list[dict[str, Any]]:
    """Indicators with claims that vanished from a complete upstream snapshot."""
    stmt = (
        select(Indicator)
        .where(Indicator.needs_reconciliation.is_(True), Indicator.revoked.is_(False))
        .options(selectinload(Indicator.assertions))
        .order_by(Indicator.stix_id)
        .limit(limit)
    )
    if scope is not None:
        stmt = stmt.where(Indicator.scope == scope)
    out = []
    for ind in session.execute(stmt).scalars():
        d = _indicator_summary(ind)
        d["missing"] = [
            {"source_id": a.source_id, "upstream_ref": a.upstream_ref, "missing_since": a.missing_since}
            for a in ind.assertions
            if a.missing_since is not None and a.active
        ]
        out.append(d)
    return out


def open_conflicts(
    session: Session, *, limit: int = 100, status: str = "open", scope: str | None = None
) -> list[dict[str, Any]]:
    """Source disagreements (``status`` open or resolved), newest first."""
    stmt = (
        select(Conflict, Indicator.value, Indicator.observable_type)
        .join(Indicator, Indicator.id == Conflict.indicator_id)
        .where(Conflict.status == status)
        .order_by(Conflict.created_at.desc(), Conflict.id)
        .limit(limit)
    )
    if scope is not None:
        stmt = stmt.where(Indicator.scope == scope)
    rows = session.execute(stmt).all()
    return [
        {
            "id": c.id,
            "indicator_id": c.indicator_id,
            "value": value,
            "observable_type": otype,
            "kind": c.kind,
            "details": c.details,
            "status": c.status,
            "created_at": c.created_at,
            "resolved_by": c.resolved_by,
            "resolution": c.resolution,
        }
        for c, value, otype in rows
    ]


def source_freshness(session: Session, *, now: datetime | None = None) -> list[dict[str, Any]]:
    now = now or datetime.now(UTC)
    out = []
    for s in session.execute(select(Source).order_by(Source.id)).scalars():
        age = (now - s.last_success_at).total_seconds() / 3600 if s.last_success_at else None
        out.append(
            {
                "id": s.id,
                "name": s.name,
                "adapter": s.adapter,
                "mode": s.mode,
                "scope": s.scope,
                "enabled": s.enabled,
                "reliability": s.reliability,
                "license_spdx": s.license_spdx,
                "redistribution": s.redistribution,
                "license_reviewed": s.license_reviewed,
                "last_success_at": s.last_success_at,
                "last_attempt_at": s.last_attempt_at,
                "hours_since_success": round(age, 1) if age is not None else None,
                "consecutive_failures": s.consecutive_failures,
                "last_error": s.last_error,
                "last_upstream_version": s.last_upstream_version,
            }
        )
    return out


def indicator_detail(session: Session, indicator_id: str) -> dict[str, Any] | None:
    """Everything an analyst needs to judge one indicator: provenance, history, decisions."""
    ind = (
        session.get(Indicator, indicator_id)
        or session.execute(select(Indicator).where(Indicator.stix_id == indicator_id)).scalar_one_or_none()
    )
    if ind is None:
        return None
    d = _indicator_summary(ind)
    d.update(
        {
            "pattern": ind.pattern,
            "description": ind.description,
            "labels": list(ind.labels or []),
            "attack_techniques": list(ind.attack_techniques or []),
            "severity": ind.severity,
            "confidence_rationale": list(ind.confidence_rationale or []),
            "first_seen": ind.first_seen,
            "last_seen": ind.last_seen,
            "valid_from": ind.valid_from,
            "revoked": ind.revoked,
            "revoked_at": ind.revoked_at,
            "revocation_reason": ind.revocation_reason,
            "redistribution": ind.redistribution,
        }
    )
    links: dict[str, list[str]] = {}
    for aid, key in session.execute(
        select(EvidenceLink.assertion_id, EvidenceLink.evidence_key)
        .join(Assertion, Assertion.id == EvidenceLink.assertion_id)
        .where(Assertion.indicator_id == ind.id)
    ).all():
        links.setdefault(aid, []).append(key)
    d["assertions"] = [
        {
            "id": a.id,
            "source_id": a.source_id,
            "upstream_ref": a.upstream_ref,
            "source_confidence": a.source_confidence,
            "frameworks": list(a.frameworks or []),
            "indicator_types": list(a.indicator_types or []),
            "evidence": list(a.evidence or []),
            "evidence_keys": sorted(links.get(a.id, [])),
            "asserted_revoked": a.asserted_revoked,
            "active": a.active,
            "first_seen_at": a.first_seen_at,
            "last_seen_at": a.last_seen_at,
            "missing_since": a.missing_since,
            "raw": a.raw,
        }
        for a in sorted(ind.assertions, key=lambda x: (x.source_id, x.upstream_ref))
    ]
    d["history"] = [
        {
            "version": v.version,
            "stix_modified": v.stix_modified,
            "change_reason": v.change_reason,
            "actor": v.actor,
        }
        for v in session.execute(
            select(IndicatorVersion)
            .where(IndicatorVersion.indicator_id == ind.id)
            .order_by(IndicatorVersion.version)
        ).scalars()
    ]
    d["reviews"] = [
        {"decision": r.decision, "analyst": r.analyst, "reason": r.reason, "created_at": r.created_at}
        for r in session.execute(
            select(Review).where(Review.indicator_id == ind.id).order_by(Review.created_at)
        ).scalars()
    ]
    d["conflicts"] = [
        {"id": c.id, "kind": c.kind, "status": c.status, "details": c.details}
        for c in session.execute(select(Conflict).where(Conflict.indicator_id == ind.id)).scalars()
    ]
    return d


def recent_publications(session: Session, *, limit: int = 20) -> list[dict[str, Any]]:
    rows = session.execute(select(Publication).order_by(Publication.started_at.desc()).limit(limit)).scalars()
    return [
        {
            "id": p.id,
            "release_id": p.release_id,
            "collection": p.collection,
            "target": p.target,
            "status": p.status,
            "dry_run": p.dry_run,
            "object_count": p.object_count,
            "published_count": p.published_count,
            "failed_count": p.failed_count,
            "started_at": p.started_at,
            "finished_at": p.finished_at,
            "error": p.error,
        }
        for p in rows
    ]


def recent_runs(session: Session, *, limit: int = 20) -> dict[str, list[dict[str, Any]]]:
    fetches = session.execute(select(FetchRun).order_by(FetchRun.started_at.desc()).limit(limit)).scalars()
    jobs = session.execute(select(JobRun).order_by(JobRun.started_at.desc()).limit(limit)).scalars()
    return {
        "fetch_runs": [
            {
                "id": r.id,
                "source_id": r.source_id,
                "status": r.status,
                "dry_run": r.dry_run,
                "started_at": r.started_at,
                "finished_at": r.finished_at,
                "error": r.error,
                "assertions_seen": r.assertions_seen,
                "indicators_new": r.indicators_new,
                "rejected": r.rejected,
            }
            for r in fetches
        ],
        "job_runs": [
            {
                "id": j.id,
                "job": j.job,
                "status": j.status,
                "started_at": j.started_at,
                "finished_at": j.finished_at,
                "error": j.error,
            }
            for j in jobs
        ],
    }


def registry_summary(session: Session, *, scope: str | None = None) -> dict[str, Any]:
    """One-call overview for ``status`` and the dashboard home page.

    Every figure honours ``scope``: a public view never counts private intelligence.
    """
    in_scope = [Indicator.scope == scope] if scope is not None else []

    def count(stmt: Any) -> int:
        return int(session.execute(stmt).scalar_one())

    conflicts = (
        select(func.count())
        .select_from(Conflict)
        .join(Indicator, Indicator.id == Conflict.indicator_id)
        .where(Conflict.status == "open", *in_scope)
    )
    objects = select(func.count()).select_from(StixObjectRecord)
    if scope is not None:
        objects = objects.where(StixObjectRecord.scope == scope)
    return {
        "indicators_total": count(select(func.count()).select_from(Indicator).where(*in_scope)),
        "by_status": counts_by_status(session, scope),
        "by_tier": counts_by_tier(session, scope),
        "by_type": counts_by_type(session, scope),
        "by_approval": counts_by_approval(session, scope),
        "objects_total": count(objects),
        "open_conflicts": count(conflicts),
        "needs_reconciliation": count(
            select(func.count())
            .select_from(Indicator)
            .where(Indicator.needs_reconciliation.is_(True), Indicator.revoked.is_(False), *in_scope)
        ),
        "pending_review": count(
            select(func.count())
            .select_from(Indicator)
            .where(Indicator.approval_status == "pending", Indicator.revoked.is_(False), *in_scope)
        ),
    }

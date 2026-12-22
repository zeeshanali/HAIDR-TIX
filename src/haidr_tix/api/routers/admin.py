"""Administrative REST API (authenticated; never part of the public feed)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Path, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from haidr_tix.api import data
from haidr_tix.api.auth import Principal
from haidr_tix.api.deps import (
    AppState,
    DbSession,
    Paging,
    RequireAdmin,
    RequireAnalyst,
    RequireReader,
    State,
)
from haidr_tix.governance import audit
from haidr_tix.registry.models import Indicator

router = APIRouter(prefix="/api/v1")

IndicatorId = Annotated[str, Path(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.:-]+$")]


class ReviewRequest(BaseModel):
    decision: Literal["approve", "reject", "false_positive", "reset"]
    reason: str = Field(min_length=3, max_length=2000)
    review_due_at: datetime | None = None


class RevokeRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=2000)


class ServiceUnavailable(RuntimeError):
    """The registry service is not available in this deployment."""


def apply_review(
    state: AppState,
    session: Session,
    principal: Principal,
    indicator_id: str,
    *,
    decision: str,
    reason: str,
    review_due_at: datetime | None = None,
) -> dict[str, Any]:
    """Shared by the API and the dashboard: run a review decision through the registry service."""
    if session.get(Indicator, indicator_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "indicator not found")
    try:
        service = state.service_factory(session, state.settings, principal.name)
        service.review(
            indicator_id,
            decision=decision,
            analyst=principal.name,
            reason=reason,
            review_due_at=review_due_at,
        )
    except (NotImplementedError, ImportError, ServiceUnavailable) as exc:
        session.rollback()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "registry service unavailable") from exc
    except (LookupError, KeyError) as exc:
        session.rollback()
        raise HTTPException(status.HTTP_404_NOT_FOUND, "indicator not found") from exc
    except ValueError as exc:
        session.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)[:500]) from exc
    session.flush()
    ind = session.get(Indicator, indicator_id)
    return data.indicator_summary(ind) if ind else {"id": indicator_id}


def apply_revoke(
    state: AppState, session: Session, principal: Principal, indicator_id: str, *, reason: str
) -> dict[str, Any]:
    if session.get(Indicator, indicator_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "indicator not found")
    try:
        service = state.service_factory(session, state.settings, principal.name)
        service.revoke(indicator_id, analyst=principal.name, reason=reason)
    except (NotImplementedError, ImportError, ServiceUnavailable) as exc:
        session.rollback()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "registry service unavailable") from exc
    except (LookupError, KeyError) as exc:
        session.rollback()
        raise HTTPException(status.HTTP_404_NOT_FOUND, "indicator not found") from exc
    except ValueError as exc:
        session.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)[:500]) from exc
    session.flush()
    ind = session.get(Indicator, indicator_id)
    return data.indicator_summary(ind) if ind else {"id": indicator_id}


# ------------------------------------------------------------------- identity
@router.get("/whoami", tags=["system"], summary="The authenticated principal")
def whoami(principal: RequireReader) -> dict[str, str]:
    return {"name": principal.name, "role": principal.role.label}


# -------------------------------------------------------------------- sources
@router.get("/sources", tags=["sources"], summary="Configured sources with health, licence and schedule")
def sources(_: RequireReader, state: State, session: DbSession) -> dict[str, Any]:
    items = data.list_sources(session, state.settings)
    return {"items": items, "total": len(items)}


@router.get("/sources/{source_id}", tags=["sources"], summary="One source")
def source(
    _: RequireReader,
    state: State,
    session: DbSession,
    source_id: Annotated[str, Path(pattern=r"^[a-z0-9][a-z0-9_.-]{1,99}$")],
) -> dict[str, Any]:
    for item in data.list_sources(session, state.settings):
        if item["id"] == source_id:
            return item
    raise HTTPException(status.HTTP_404_NOT_FOUND, "source not found")


# ----------------------------------------------------------------- indicators
@router.get("/indicators", tags=["intelligence"], summary="Search indicators (all scopes; authenticated)")
def indicators(
    _: RequireReader,
    session: DbSession,
    page: Paging,
    scope: Annotated[str | None, Query(max_length=120)] = None,
    status_: Annotated[
        Literal["active", "expired", "revoked", "quarantined"] | None, Query(alias="status")
    ] = None,
    tier: Annotated[Literal["high", "contextual", "quarantine"] | None, Query()] = None,
    type_: Annotated[str | None, Query(alias="type", max_length=30)] = None,
    framework: Annotated[str | None, Query(max_length=100)] = None,
    approval: Annotated[Literal["pending", "approved", "rejected", "false_positive"] | None, Query()] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    min_confidence: Annotated[int | None, Query(ge=0, le=100)] = None,
) -> dict[str, Any]:
    f = data.IndicatorFilter(
        scope=scope,
        status=status_,
        tier=tier,
        observable_type=type_,
        framework=framework,
        approval_status=approval,
        q=q,
        min_confidence=min_confidence,
    )
    items, total = data.list_indicators(session, f, limit=page.limit, offset=page.offset)
    return {"items": items, "total": total, "limit": page.limit, "offset": page.offset}


@router.get("/indicators/stats", tags=["intelligence"], summary="Counts by status, tier, type, framework")
def indicator_stats(_: RequireReader, session: DbSession) -> dict[str, Any]:
    return data.stats(session)


@router.get(
    "/indicators/{indicator_id}",
    tags=["intelligence"],
    summary="Indicator detail: assertions, evidence, provenance, history, conflicts",
)
def indicator(principal: RequireReader, session: DbSession, indicator_id: IndicatorId) -> dict[str, Any]:
    from haidr_tix.api.auth import Role

    detail = data.indicator_detail(session, indicator_id, include_raw=principal.has(Role.ANALYST))
    if detail is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "indicator not found")
    return detail


@router.post("/indicators/{indicator_id}/review", tags=["review"], summary="Record an analyst decision")
def review(
    principal: RequireAnalyst,
    state: State,
    session: DbSession,
    indicator_id: IndicatorId,
    body: ReviewRequest,
) -> dict[str, Any]:
    return apply_review(
        state,
        session,
        principal,
        indicator_id,
        decision=body.decision,
        reason=body.reason,
        review_due_at=body.review_due_at,
    )


@router.post("/indicators/{indicator_id}/revoke", tags=["review"], summary="Explicitly revoke an indicator")
def revoke(
    principal: RequireAnalyst,
    state: State,
    session: DbSession,
    indicator_id: IndicatorId,
    body: RevokeRequest,
) -> dict[str, Any]:
    return apply_revoke(state, session, principal, indicator_id, reason=body.reason)


@router.get("/review/queue", tags=["review"], summary="Pending reviews, open conflicts, reconciliation")
def queue(_: RequireReader, session: DbSession, page: Paging) -> dict[str, Any]:
    return data.review_queue(session, limit=page.limit)


# ------------------------------------------------------------------ detections
@router.get("/rules", tags=["signatures"], summary="Detection rules: versions, changes, validation status")
def rules(
    _: RequireReader, session: DbSession, platform: Annotated[str | None, Query(max_length=50)] = None
) -> dict[str, Any]:
    items = data.list_rules(session, platform=platform)
    return {
        "items": items,
        "total": len(items),
        "platforms": sorted({r["platform"] for r in items}),
        "new": sum(1 for r in items if r["change"] == "new"),
        "changed": sum(1 for r in items if r["change"] == "changed"),
    }


# ---------------------------------------------------------------- publication
@router.get("/publications", tags=["publication"], summary="Collections, history, failures, compatibility")
def publications(_: RequireReader, state: State, session: DbSession, page: Paging) -> dict[str, Any]:
    return data.publications_view(session, state.settings, limit=page.limit)


# --------------------------------------------------------------------- system
@router.get("/system/health", tags=["system"], summary="Database, migrations, queue and storage")
def system_health(_: RequireReader, state: State, session: DbSession) -> dict[str, Any]:
    return {
        "database": data.db_health(state.engine),
        "queue": data.queue_counts(session),
        "storage": data.storage_usage(state.settings),
        "environment": state.settings.environment,
    }


@router.get("/system/jobs", tags=["system"], summary="Worker execution log (job and fetch runs)")
def system_jobs(_: RequireReader, session: DbSession, page: Paging) -> dict[str, Any]:
    return data.job_runs(session, limit=page.limit)


@router.get("/system/freshness", tags=["system"], summary="Source freshness")
def system_freshness(_: RequireReader, state: State, session: DbSession) -> dict[str, Any]:
    return {"items": data.freshness(data.list_sources(session, state.settings))}


@router.get("/system/audit", tags=["system"], summary="Audit trail (most recent first)")
def system_audit(_: RequireAdmin, session: DbSession, page: Paging) -> dict[str, Any]:
    return {"items": data.audit_tail(session, limit=page.limit)}


@router.get("/system/audit/verify", tags=["system"], summary="Verify the audit hash chain")
def system_audit_verify(_: RequireAdmin, session: DbSession) -> dict[str, Any]:
    ok, first_bad, checked = audit.verify_chain(session)
    return {"ok": ok, "first_bad_id": first_bad, "entries_checked": checked}

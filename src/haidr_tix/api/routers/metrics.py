"""Prometheus metrics endpoint."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from haidr_tix.api import data
from haidr_tix.api.auth import Principal, Role
from haidr_tix.api.deps import DbSession, State, optional_principal
from haidr_tix.monitoring import metrics

router = APIRouter(tags=["health"])


@router.get("/metrics", summary="Prometheus metrics (reader role unless metrics_anonymous)")
def metrics_endpoint(
    state: State,
    session: DbSession,
    principal: Annotated[Principal | None, Depends(optional_principal)],
) -> Response:
    if not state.api_settings.metrics_anonymous:
        if principal is None:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not principal.has(Role.READER):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "requires role 'reader'")
    metrics.INDICATORS.clear()
    for scope, st, tier, n in data.indicator_gauges(session):
        metrics.INDICATORS.labels(scope=scope, status=st, tier=tier).set(n)
    for src in data.list_sources(session, state.settings):
        if src["last_success_at"] is not None:
            metrics.SOURCE_LAST_SUCCESS.labels(source=src["id"]).set(src["last_success_at"].timestamp())
        metrics.SOURCE_CONSECUTIVE_FAILURES.labels(source=src["id"]).set(src["consecutive_failures"])
    return Response(generate_latest(metrics.REGISTRY), media_type=CONTENT_TYPE_LATEST)

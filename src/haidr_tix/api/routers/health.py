"""Liveness and readiness probes (unauthenticated, minimal output)."""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from haidr_tix import __version__
from haidr_tix.api import data
from haidr_tix.api.deps import State

router = APIRouter(tags=["health"])


@router.get("/healthz", summary="Liveness probe")
def healthz() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@router.get("/readyz", summary="Readiness probe: database reachable and schema current")
def readyz(state: State) -> JSONResponse:
    db = data.db_health(state.engine)
    mig = db.get("migrations") or {}
    production = state.settings.environment == "production"
    ready = bool(db["ok"]) and (
        mig.get("state") in ("current", "unknown") or (not production and mig.get("state") == "unmanaged")
    )
    body = {
        "status": "ready" if ready else "not_ready",
        "database": "ok" if db["ok"] else "unavailable",
        "migrations": mig.get("state", "unknown"),
    }
    return JSONResponse(body, status_code=200 if ready else 503)

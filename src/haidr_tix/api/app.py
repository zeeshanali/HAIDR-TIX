"""FastAPI application factory.

``create_app()`` builds the REST API, the ``/admin`` dashboard and the health and
metrics endpoints. The public feed (``/api/v1/public``) is kept apart from the
administrative API and the dashboard, which always require authentication.
"""

from __future__ import annotations

import logging
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from haidr_tix import __version__
from haidr_tix.api import dashboard
from haidr_tix.api.auth import ApiKeyStore
from haidr_tix.api.config import ApiSettings
from haidr_tix.api.deps import AppState, ServiceFactory
from haidr_tix.api.routers import admin, health, metrics, public
from haidr_tix.api.security import LoginThrottle, SecurityHeadersMiddleware
from haidr_tix.api.session import SessionSigner
from haidr_tix.config.settings import Settings, get_settings
from haidr_tix.registry.db import engine_from_settings, make_session_factory

log = logging.getLogger(__name__)

DESCRIPTION = """
HAIDR-TIX REST API: part of the HAIDR ecosystem (https://haidr.net).

* **Public feed** (`/api/v1/public`): approved, public-scope, licence-cleared intelligence only.
  Anonymous access only when `HAIDR_TIX_API_PUBLIC_READ=true`.
* **Administration** (`/api/v1/...`): authenticated with API keys (`Authorization: Bearer <key>` or
  `X-API-Key`). Roles: `reader` < `analyst` < `admin`. Review actions need `analyst`.
* TAXII 2.1 consumers (e.g. Microsoft Sentinel) read from the separate TAXII server, not from this API.
"""

TAGS = [
    {"name": "public feed", "description": "Publication-eligible intelligence for consumers."},
    {"name": "sources", "description": "Configured intelligence sources, health and licensing."},
    {"name": "intelligence", "description": "Indicators, provenance, history and statistics."},
    {"name": "review", "description": "Analyst decisions and revocation (role: analyst)."},
    {"name": "signatures", "description": "Detection rules and their validation status."},
    {"name": "publication", "description": "Collections, publication history and failures."},
    {"name": "system", "description": "Worker runs, database health, storage, audit."},
    {"name": "health", "description": "Liveness, readiness and Prometheus metrics."},
]


def default_service_factory(session: Session, settings: Settings, actor: str) -> Any:
    """Build the registry service used for review actions (imported lazily)."""
    from haidr_tix.governance.policy import load_policy
    from haidr_tix.registry.service import RegistryService

    return RegistryService(session, load_policy(settings), actor=actor)


def _make_signer(settings: Settings, api: ApiSettings) -> SessionSigner | None:
    if not api.dashboard_enabled:
        return None
    secret = api.session_secret.get_secret_value() if api.session_secret else None
    if not secret:
        if settings.environment == "production":
            log.error("dashboard disabled: HAIDR_TIX_SESSION_SECRET is required in production")
            return None
        log.warning("HAIDR_TIX_SESSION_SECRET not set: using an ephemeral secret (sessions reset on restart)")
        secret = secrets.token_urlsafe(48)
    try:
        return SessionSigner(secret, api.session_ttl_seconds)
    except ValueError as exc:
        log.error("dashboard disabled: %s", exc)
        return None


def create_app(
    settings: Settings | None = None,
    *,
    api_settings: ApiSettings | None = None,
    engine: Engine | None = None,
    service_factory: ServiceFactory | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    api = api_settings or ApiSettings()
    own_engine = engine is None
    engine = engine or engine_from_settings(settings)
    signer = _make_signer(settings, api)
    docs_enabled = api.api_docs if api.api_docs is not None else settings.environment != "production"

    state = AppState(
        settings=settings,
        api_settings=api,
        engine=engine,
        session_factory=make_session_factory(engine),
        keys=ApiKeyStore.from_file(settings.api_keys_file),
        signer=signer,
        service_factory=service_factory or default_service_factory,
        throttle=LoginThrottle(api.login_max_failures, api.login_window_seconds),
        dashboard_enabled=signer is not None,
    )
    if len(state.keys) == 0:
        log.warning("no API keys configured: administrative endpoints will reject every request")

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        if own_engine:
            engine.dispose()

    app = FastAPI(
        title="HAIDR-TIX",
        version=__version__,
        description=DESCRIPTION,
        openapi_tags=TAGS,
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )
    app.state.haidr = state
    app.add_middleware(SecurityHeadersMiddleware)

    app.include_router(health.router)
    app.include_router(metrics.router)
    app.include_router(public.router)
    app.include_router(admin.router)

    if state.dashboard_enabled:
        app.mount("/admin/static", StaticFiles(directory=str(dashboard.STATIC_DIR)), name="admin_static")
        app.include_router(dashboard.router)

        @app.exception_handler(dashboard.LoginRequired)
        async def _login_redirect(request: Request, _: dashboard.LoginRequired) -> RedirectResponse:
            return RedirectResponse("/admin/login", status_code=303)

    return app

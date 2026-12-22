"""FastAPI dependencies: database sessions, authentication, role checks."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, Header, HTTPException, Query, Request, status
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from haidr_tix.api.auth import ApiKeyStore, Principal, Role, extract_key
from haidr_tix.api.config import ApiSettings
from haidr_tix.api.security import LoginThrottle
from haidr_tix.api.session import SessionSigner
from haidr_tix.config.settings import Settings

#: (session, settings, actor) -> object implementing RegistryService.review/revoke
ServiceFactory = Callable[[Session, Settings, str], Any]


@dataclass
class AppState:
    settings: Settings
    api_settings: ApiSettings
    engine: Engine
    session_factory: sessionmaker[Session]
    keys: ApiKeyStore
    signer: SessionSigner | None
    service_factory: ServiceFactory
    throttle: LoginThrottle
    dashboard_enabled: bool


def get_state(request: Request) -> AppState:
    state: AppState = request.app.state.haidr
    return state


def get_session(state: Annotated[AppState, Depends(get_state)]) -> Iterator[Session]:
    session = state.session_factory()
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()


def optional_principal(
    state: Annotated[AppState, Depends(get_state)],
    authorization: Annotated[str | None, Header()] = None,
    x_api_key: Annotated[str | None, Header()] = None,
) -> Principal | None:
    raw = extract_key(authorization, x_api_key)
    if raw is None:
        return None
    principal = state.keys.authenticate(raw)
    if principal is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "invalid API key", headers={"WWW-Authenticate": "Bearer"}
        )
    return principal


def require(role: Role) -> Callable[..., Principal]:
    def dependency(principal: Annotated[Principal | None, Depends(optional_principal)]) -> Principal:
        if principal is None:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not principal.has(role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"requires role '{role.label}'")
        return principal

    dependency.__name__ = f"require_{role.label}"
    return dependency


RequireReader = Annotated[Principal, Depends(require(Role.READER))]
RequireAnalyst = Annotated[Principal, Depends(require(Role.ANALYST))]
RequireAdmin = Annotated[Principal, Depends(require(Role.ADMIN))]
DbSession = Annotated[Session, Depends(get_session)]
State = Annotated[AppState, Depends(get_state)]


@dataclass(frozen=True)
class Page:
    limit: int
    offset: int


def page_params(
    state: State,
    limit: Annotated[int, Query(ge=1, le=500, description="Page size (max 500)")] = 100,
    offset: Annotated[int, Query(ge=0, le=10_000_000)] = 0,
) -> Page:
    return Page(limit=min(limit, state.api_settings.max_page_size), offset=offset)


Paging = Annotated[Page, Depends(page_params)]

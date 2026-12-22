"""Public feed: approved, public-scope, publication-eligible intelligence only.

This router never touches assertions, raw upstream content, analyst data or any
private scope. Anonymous access requires ``HAIDR_TIX_API_PUBLIC_READ=true``.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status

from haidr_tix.api import data
from haidr_tix.api.auth import Principal, Role
from haidr_tix.api.deps import DbSession, Paging, State, optional_principal

router = APIRouter(prefix="/api/v1/public", tags=["public feed"])


def public_access(
    state: State, principal: Annotated[Principal | None, Depends(optional_principal)]
) -> Principal | None:
    if principal is not None:
        if not principal.has(Role.READER):  # pragma: no cover - every role is >= reader
            raise HTTPException(status.HTTP_403_FORBIDDEN, "forbidden")
        return principal
    if state.settings.api_public_read:
        return None
    raise HTTPException(
        status.HTTP_401_UNAUTHORIZED, "authentication required", headers={"WWW-Authenticate": "Bearer"}
    )


@router.get(
    "/indicators",
    summary="Published indicators (public scope, approved, licence-cleared)",
    dependencies=[Depends(public_access)],
)
def public_indicators(state: State, session: DbSession, page: Paging) -> dict[str, Any]:
    items, total = data.public_feed(session, state.settings, limit=page.limit, offset=page.offset)
    return {"items": items, "total": total, "limit": page.limit, "offset": page.offset}

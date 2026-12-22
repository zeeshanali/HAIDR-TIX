"""Server-rendered administration dashboard (``/admin``).

Login exchanges an API key for an HMAC-signed session cookie. Every state-changing
form carries the session's CSRF token. No JavaScript frameworks or external assets.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from haidr_tix import __version__
from haidr_tix.api import data
from haidr_tix.api.auth import Role
from haidr_tix.api.deps import AppState, get_session, get_state
from haidr_tix.api.routers.admin import apply_review
from haidr_tix.api.session import LOGIN_CSRF_COOKIE, SESSION_COOKIE, DashboardSession, csrf_matches

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"
PAGE_SIZE = 50

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def _fmt_dt(value: Any) -> str:
    if not isinstance(value, datetime):
        return "—" if value in (None, "") else str(value)
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _fmt_bytes(value: Any) -> str:
    n = float(value or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(value)  # pragma: no cover


templates.env.filters["dt"] = _fmt_dt
templates.env.filters["bytes"] = _fmt_bytes

router = APIRouter(prefix="/admin", include_in_schema=False)
StateDep = Annotated[AppState, Depends(get_state)]
SessionDep = Annotated[Session, Depends(get_session)]


class LoginRequired(Exception):
    """Raised to redirect an unauthenticated browser to the login page."""


def _secure(request: Request, state: AppState) -> bool:
    return state.settings.environment != "development" or request.url.scheme == "https"


def current_session(request: Request, state: StateDep) -> DashboardSession:
    if state.signer is None:  # pragma: no cover - router is not mounted without a signer
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "dashboard disabled")
    sess = state.signer.load(request.cookies.get(SESSION_COOKIE))
    # A valid signature is not enough: the key that opened the session must still be
    # registered with the same role, so removing or rotating a key ends its sessions.
    if sess is None or not state.keys.session_still_valid(sess.principal, sess.key_fingerprint):
        raise LoginRequired
    return sess


Current = Annotated[DashboardSession, Depends(current_session)]


def _render(request: Request, template: str, sess: DashboardSession | None, **ctx: Any) -> HTMLResponse:
    msg = request.query_params.get("msg")
    context = {
        "request": request,
        "user": sess.principal if sess else None,
        "csrf": sess.csrf if sess else None,
        "can_review": bool(sess and sess.principal.has(Role.ANALYST)),
        "is_admin": bool(sess and sess.principal.has(Role.ADMIN)),
        "version": __version__,
        "msg": msg[:200] if msg else None,
        **ctx,
    }
    return templates.TemplateResponse(request, template, context)


# -------------------------------------------------------------------- auth
@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, state: StateDep) -> HTMLResponse:
    assert state.signer is not None
    nonce, cookie = state.signer.issue_login_csrf()
    resp = _render(request, "login.html", None, login_csrf=nonce, error=request.query_params.get("error"))
    resp.set_cookie(
        LOGIN_CSRF_COOKIE, cookie, max_age=900, httponly=True, samesite="strict",
        secure=_secure(request, state), path="/admin",
    )  # fmt: skip
    return resp


@router.post("/login")
def login(
    request: Request,
    state: StateDep,
    api_key: Annotated[str, Form(max_length=512)],
    csrf_token: Annotated[str, Form(max_length=200)],
) -> Response:
    assert state.signer is not None
    client = request.client.host if request.client else "unknown"
    if state.throttle.blocked(client):
        return RedirectResponse("/admin/login?error=throttled", status.HTTP_303_SEE_OTHER)
    if not state.signer.check_login_csrf(request.cookies.get(LOGIN_CSRF_COOKIE), csrf_token):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "invalid CSRF token")
    principal = state.keys.authenticate(api_key)
    if principal is None:
        state.throttle.record_failure(client)
        return RedirectResponse("/admin/login?error=invalid", status.HTTP_303_SEE_OTHER)
    state.throttle.reset(client)
    token, _ = state.signer.issue(principal, key_fingerprint=state.keys.fingerprint(principal.name) or "")
    resp = RedirectResponse("/admin/", status.HTTP_303_SEE_OTHER)
    resp.set_cookie(
        SESSION_COOKIE, token, max_age=state.signer.ttl_seconds, httponly=True, samesite="strict",
        secure=_secure(request, state), path="/admin",
    )  # fmt: skip
    resp.delete_cookie(LOGIN_CSRF_COOKIE, path="/admin")
    return resp


@router.post("/logout")
def logout(sess: Current, csrf_token: Annotated[str, Form(max_length=200)]) -> Response:
    if not csrf_matches(sess, csrf_token):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "invalid CSRF token")
    resp = RedirectResponse("/admin/login", status.HTTP_303_SEE_OTHER)
    resp.delete_cookie(SESSION_COOKIE, path="/admin")
    return resp


# ------------------------------------------------------------------- pages
@router.get("/", response_class=HTMLResponse)
def overview(request: Request, sess: Current, state: StateDep, session: SessionDep) -> HTMLResponse:
    srcs = data.list_sources(session, state.settings)
    return _render(
        request,
        "overview.html",
        sess,
        stats=data.stats(session),
        queue=data.queue_counts(session),
        sources=srcs,
        source_health={
            h: sum(1 for s in srcs if s["health"] == h) for h in sorted({s["health"] for s in srcs})
        },
        db=data.db_health(state.engine),
        publications=data.publications_view(session, state.settings, limit=5)["history"],
    )


@router.get("/sources", response_class=HTMLResponse)
def sources_page(request: Request, sess: Current, state: StateDep, session: SessionDep) -> HTMLResponse:
    return _render(request, "sources.html", sess, sources=data.list_sources(session, state.settings))


@router.get("/intelligence", response_class=HTMLResponse)
def intelligence(
    request: Request,
    sess: Current,
    session: SessionDep,
    status_: Annotated[str | None, Query(alias="status", max_length=20)] = None,
    tier: Annotated[str | None, Query(max_length=20)] = None,
    type_: Annotated[str | None, Query(alias="type", max_length=30)] = None,
    framework: Annotated[str | None, Query(max_length=100)] = None,
    approval: Annotated[str | None, Query(max_length=20)] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
) -> HTMLResponse:
    f = data.IndicatorFilter(
        status=status_ or None, tier=tier or None, observable_type=type_ or None,
        framework=framework or None, approval_status=approval or None, q=q or None,
    )  # fmt: skip
    items, total = data.list_indicators(session, f, limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE)
    st = data.stats(session)
    max_bucket = max([b["count"] for b in st["confidence_histogram"]] + [1])
    filters = {
        "status": status_,
        "tier": tier,
        "type": type_,
        "framework": framework,
        "approval": approval,
        "q": q,
    }
    query = "&".join(f"{k}={quote(str(v))}" for k, v in filters.items() if v)
    return _render(
        request,
        "intelligence.html",
        sess,
        items=items,
        total=total,
        page=page,
        pages=max(1, -(-total // PAGE_SIZE)),
        stats=st,
        max_bucket=max_bucket,
        filters=filters,
        query=query,
        queue=data.review_queue(session, limit=20),
    )


@router.get("/indicators/{indicator_id}", response_class=HTMLResponse)
def indicator_page(request: Request, sess: Current, session: SessionDep, indicator_id: str) -> HTMLResponse:
    if len(indicator_id) > 100:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "indicator not found")
    detail = data.indicator_detail(session, indicator_id, include_raw=sess.principal.has(Role.ANALYST))
    if detail is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "indicator not found")
    return _render(request, "indicator.html", sess, ind=detail)


@router.post("/indicators/{indicator_id}/review")
def indicator_review(
    sess: Current,
    state: StateDep,
    session: SessionDep,
    indicator_id: str,
    decision: Annotated[str, Form(max_length=20)],
    reason: Annotated[str, Form(min_length=3, max_length=2000)],
    csrf_token: Annotated[str, Form(max_length=200)],
) -> Response:
    if not csrf_matches(sess, csrf_token):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "invalid CSRF token")
    if not sess.principal.has(Role.ANALYST):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "requires role 'analyst'")
    if decision not in ("approve", "reject", "false_positive", "reset"):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "invalid decision")
    apply_review(state, session, sess.principal, indicator_id, decision=decision, reason=reason)
    return RedirectResponse(
        f"/admin/indicators/{quote(indicator_id)}?msg={quote('Decision recorded: ' + decision)}",
        status.HTTP_303_SEE_OTHER,
    )


@router.get("/signatures", response_class=HTMLResponse)
def signatures(request: Request, sess: Current, session: SessionDep) -> HTMLResponse:
    rules = data.list_rules(session)
    return _render(
        request,
        "signatures.html",
        sess,
        rules=rules,
        platforms=sorted({r["platform"] for r in rules}),
        new=[r for r in rules if r["change"] == "new"],
        changed=[r for r in rules if r["change"] == "changed"],
    )


@router.get("/publication", response_class=HTMLResponse)
def publication(request: Request, sess: Current, state: StateDep, session: SessionDep) -> HTMLResponse:
    return _render(
        request, "publication.html", sess, pub=data.publications_view(session, state.settings, limit=50)
    )


@router.get("/system", response_class=HTMLResponse)
def system(request: Request, sess: Current, state: StateDep, session: SessionDep) -> HTMLResponse:
    srcs = data.list_sources(session, state.settings)
    return _render(
        request,
        "system.html",
        sess,
        db=data.db_health(state.engine),
        queue=data.queue_counts(session),
        storage=data.storage_usage(state.settings),
        runs=data.job_runs(session, limit=50),
        freshness=data.freshness(srcs),
        audit=data.audit_tail(session, limit=50) if sess.principal.has(Role.ADMIN) else None,
    )

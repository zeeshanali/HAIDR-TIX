from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from haidr_tix.api.app import create_app
from haidr_tix.api.auth import ApiKeyStore, Principal, Role, hash_key
from haidr_tix.api.config import ApiSettings
from haidr_tix.api.session import SESSION_COOKIE, SessionSigner
from haidr_tix.config.settings import Settings
from haidr_tix.registry.models import Indicator
from tests.unit._api_support import SESSION_SECRET, ApiEnv, api_env, build_env, csrf_from, login  # noqa: F401

PAGES = [
    "/admin/",
    "/admin/sources",
    "/admin/intelligence",
    "/admin/signatures",
    "/admin/publication",
    "/admin/system",
]


@pytest.mark.parametrize("page", PAGES)
def test_pages_require_login(env: ApiEnv, page: str) -> None:
    r = env.client.get(page, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/login"


@pytest.mark.parametrize("page", PAGES)
def test_pages_render_after_login(env: ApiEnv, page: str) -> None:
    login(env.client, env.keys["reader"])
    r = env.client.get(page)
    assert r.status_code == 200
    assert "HAIDR-TIX" in r.text
    # no external assets: every script/stylesheet is same-origin
    assert not re.search(r'<(script|link)[^>]+(src|href)="https?://', r.text)
    assert "<script" not in r.text


def test_intelligence_and_indicator_detail(env: ApiEnv) -> None:
    login(env.client, env.keys["analyst"])
    r = env.client.get("/admin/intelligence?status=active&framework=artex&q=approved")
    assert "approved.example.com" in r.text and "client-only" not in r.text
    r = env.client.get(f"/admin/indicators/{env.seeded.public_approved}")
    assert r.status_code == 200 and "Analyst decision" in r.text and "research.example.com" in r.text
    assert env.client.get("/admin/indicators/nope").status_code == 404


def test_login_rejects_bad_key_and_missing_csrf(env: ApiEnv) -> None:
    page = env.client.get("/admin/login")
    token = csrf_from(page.text)
    r = env.client.post(
        "/admin/login", data={"api_key": "wrong", "csrf_token": token}, follow_redirects=False
    )
    assert r.headers["location"] == "/admin/login?error=invalid"
    r = env.client.post("/admin/login", data={"api_key": env.keys["admin"], "csrf_token": "forged"},
                        follow_redirects=False)  # fmt: skip
    assert r.status_code == 403


def test_login_throttle(tmp_path: Path, settings: Settings, engine: Engine,
                        session_factory: sessionmaker[Session]) -> None:  # fmt: skip
    e = build_env(tmp_path, settings, engine, session_factory, login_max_failures=2)
    for _ in range(2):
        token = csrf_from(e.client.get("/admin/login").text)
        e.client.post("/admin/login", data={"api_key": "bad", "csrf_token": token}, follow_redirects=False)
    token = csrf_from(e.client.get("/admin/login").text)
    r = e.client.post(
        "/admin/login", data={"api_key": e.keys["admin"], "csrf_token": token}, follow_redirects=False
    )
    assert r.headers["location"] == "/admin/login?error=throttled"


def test_review_form_csrf_and_role(env: ApiEnv) -> None:
    target = env.seeded.public_pending
    url = f"/admin/indicators/{target}/review"
    login(env.client, env.keys["analyst"])
    page = env.client.get(f"/admin/indicators/{target}")
    token = csrf_from(page.text)
    form = {"decision": "approve", "reason": "checked original report"}
    assert env.client.post(url, data=form, follow_redirects=False).status_code == 422  # token missing
    assert (
        env.client.post(url, data={**form, "csrf_token": "forged"}, follow_redirects=False).status_code == 403
    )
    r = env.client.post(url, data={**form, "csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303 and "Decision%20recorded" in r.headers["location"]
    with env.session_factory() as s:
        assert s.get(Indicator, target).approval_status == "approved"


def test_reader_cannot_review_from_dashboard(env: ApiEnv) -> None:
    login(env.client, env.keys["reader"])
    page = env.client.get(f"/admin/indicators/{env.seeded.public_pending}")
    assert "Analyst decision" not in page.text
    token = csrf_from(page.text)  # logout form token
    r = env.client.post(f"/admin/indicators/{env.seeded.public_pending}/review",
                        data={"decision": "approve", "reason": "nope nope", "csrf_token": token},
                        follow_redirects=False)  # fmt: skip
    assert r.status_code == 403


def test_tampered_and_expired_sessions_rejected(env: ApiEnv) -> None:
    login(env.client, env.keys["reader"])
    cookie = env.client.cookies.get(SESSION_COOKIE)
    assert cookie
    _, _, sig = cookie.rpartition(".")
    # escalate role in the payload but keep the old signature
    signer = SessionSigner(SESSION_SECRET, 3600)
    forged_body = signer.issue(Principal(name="reader-key", role=Role.ADMIN))[0].rpartition(".")[0]
    env.client.cookies.clear()
    env.client.cookies.set(SESSION_COOKIE, f"{forged_body}.{sig}")
    assert env.client.get("/admin/", follow_redirects=False).status_code == 303
    other = SessionSigner("another-secret-0123456789-abcdefghijklmnopqrst", 3600)
    env.client.cookies.clear()
    env.client.cookies.set(SESSION_COOKIE, other.issue(Principal(name="x", role=Role.ADMIN))[0])
    assert env.client.get("/admin/", follow_redirects=False).status_code == 303
    expired = signer.issue(Principal(name="x", role=Role.ADMIN), now=0)[0]
    env.client.cookies.clear()
    env.client.cookies.set(SESSION_COOKIE, expired)
    assert env.client.get("/admin/", follow_redirects=False).status_code == 303
    # a correctly signed session is still refused unless it is bound to a current key
    env.client.cookies.clear()
    env.client.cookies.set(SESSION_COOKIE, signer.issue(Principal(name="ok", role=Role.READER))[0])
    assert env.client.get("/admin/", follow_redirects=False).status_code == 303
    reader = Principal(name="reader-key", role=Role.READER)
    current = hash_key(env.keys["reader"])[:16]
    env.client.cookies.clear()
    env.client.cookies.set(SESSION_COOKIE, signer.issue(reader, key_fingerprint="0" * 16)[0])
    assert env.client.get("/admin/", follow_redirects=False).status_code == 303
    env.client.cookies.clear()
    env.client.cookies.set(SESSION_COOKIE, signer.issue(reader, key_fingerprint=current)[0])
    assert env.client.get("/admin/", follow_redirects=False).status_code == 200


def test_removing_a_key_ends_its_dashboard_sessions(env: ApiEnv) -> None:
    login(env.client, env.keys["analyst"])
    assert env.client.get("/admin/", follow_redirects=False).status_code == 200
    state = env.client.app.state.haidr  # type: ignore[attr-defined]
    remaining = [e for e in state.keys._entries if e.name != "analyst-key"]
    state.keys = ApiKeyStore(remaining)
    assert env.client.get("/admin/", follow_redirects=False).status_code == 303


def test_audit_history_admin_only(env: ApiEnv) -> None:
    login(env.client, env.keys["analyst"])
    assert "visible to administrators only" in env.client.get("/admin/system").text
    env.client.cookies.clear()
    login(env.client, env.keys["admin"])
    assert "seed" in env.client.get("/admin/system").text


def test_logout_requires_csrf(env: ApiEnv) -> None:
    login(env.client, env.keys["reader"])
    page = env.client.get("/admin/")
    assert (
        env.client.post("/admin/logout", data={"csrf_token": "x"}, follow_redirects=False).status_code == 403
    )
    r = env.client.post("/admin/logout", data={"csrf_token": csrf_from(page.text)}, follow_redirects=False)
    assert r.status_code == 303
    assert env.client.get("/admin/", follow_redirects=False).status_code == 303


def test_cookie_flags(env: ApiEnv) -> None:
    page = env.client.get("/admin/login")
    r = env.client.post(
        "/admin/login",
        data={"api_key": env.keys["reader"], "csrf_token": csrf_from(page.text)},
        follow_redirects=False,
    )
    set_cookie = next(
        v for k, v in r.headers.multi_items() if k == "set-cookie" and SESSION_COOKIE in v
    ).lower()
    assert "httponly" in set_cookie and "samesite=strict" in set_cookie and "path=/admin" in set_cookie


def test_secure_cookie_outside_development(tmp_path: Path, settings: Settings, engine: Engine,
                                           session_factory: sessionmaker[Session]) -> None:  # fmt: skip
    e = build_env(tmp_path, settings.model_copy(update={"environment": "staging"}), engine, session_factory)
    r = e.client.get("/admin/login")
    assert "secure" in r.headers["set-cookie"].lower()


def test_dashboard_disabled_in_production_without_secret(settings: Settings, engine: Engine) -> None:
    prod = settings.model_copy(update={"environment": "production", "test_mode_allow_reserved": False})
    app = create_app(prod, api_settings=ApiSettings(session_secret=None), engine=engine)
    with TestClient(app) as c:
        assert c.get("/admin/login").status_code == 404
        assert c.get("/healthz").status_code == 200


def test_short_secret_disables_dashboard(settings: Settings, engine: Engine) -> None:
    app = create_app(settings, api_settings=ApiSettings(session_secret="short"), engine=engine)
    with TestClient(app) as c:
        assert c.get("/admin/login").status_code == 404


def test_dashboard_security_headers(env: ApiEnv) -> None:
    r = env.client.get("/admin/login")
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "http" not in csp
    assert r.headers["x-frame-options"] == "DENY"
    css = env.client.get("/admin/static/style.css")
    assert css.status_code == 200 and "cache-control" not in css.headers


def test_templates_autoescape(env: ApiEnv) -> None:
    with env.session_factory() as s:
        ind = s.get(Indicator, env.seeded.public_pending)
        ind.name = "<script>alert(1)</script>"
        s.commit()
    login(env.client, env.keys["reader"])
    html = env.client.get(f"/admin/indicators/{env.seeded.public_pending}").text
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    msg = env.client.get("/admin/?msg=%3Cb%3Ehi%3C/b%3E").text
    assert "<b>hi</b>" not in msg

"""Signed dashboard sessions and CSRF tokens.

The session cookie is ``base64url(json payload) + "." + base64url(HMAC-SHA256)``.
The payload carries the principal, an expiry and a random CSRF token. Forms must
echo that token: an attacker on another origin can neither read the cookie nor
forge the signature, and ``SameSite=Strict`` stops the cookie being sent
cross-site in the first place.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from haidr_tix.api.auth import Principal, Role

SESSION_COOKIE = "haidr_tix_session"
LOGIN_CSRF_COOKIE = "haidr_tix_login_csrf"
MIN_SECRET_LENGTH = 32


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass(frozen=True)
class DashboardSession:
    principal: Principal
    csrf: str
    expires_at: int
    key_fingerprint: str = ""


class SessionSigner:
    def __init__(self, secret: str, ttl_seconds: int) -> None:
        if len(secret) < MIN_SECRET_LENGTH:
            raise ValueError(f"session secret must be at least {MIN_SECRET_LENGTH} characters")
        self._key = hashlib.sha256(b"haidr-tix-session|" + secret.encode()).digest()
        self.ttl_seconds = ttl_seconds

    def _sign(self, body: str) -> str:
        return _b64e(hmac.new(self._key, body.encode("ascii"), hashlib.sha256).digest())

    def sign_value(self, payload: dict[str, object]) -> str:
        body = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
        return f"{body}.{self._sign(body)}"

    def unsign_value(self, token: str | None) -> dict[str, object] | None:
        if not token or len(token) > 4096 or "." not in token:
            return None
        body, _, sig = token.rpartition(".")
        if not hmac.compare_digest(self._sign(body), sig):
            return None
        try:
            data = json.loads(_b64d(body))
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def issue(
        self, principal: Principal, now: float | None = None, *, key_fingerprint: str = ""
    ) -> tuple[str, DashboardSession]:
        now_i = int(now if now is not None else time.time())
        session = DashboardSession(
            principal=principal,
            csrf=secrets.token_urlsafe(32),
            expires_at=now_i + self.ttl_seconds,
            key_fingerprint=key_fingerprint,
        )
        token = self.sign_value(
            {
                "n": principal.name,
                "r": principal.role.label,
                "c": session.csrf,
                "e": session.expires_at,
                "k": key_fingerprint,
            }
        )
        return token, session

    def load(self, token: str | None, now: float | None = None) -> DashboardSession | None:
        data = self.unsign_value(token)
        if data is None:
            return None
        try:
            expires = int(data["e"])  # type: ignore[call-overload]
            principal = Principal(name=str(data["n"]), role=Role.parse(str(data["r"])))
            csrf = str(data["c"])
            fingerprint = str(data.get("k", ""))
        except (KeyError, ValueError, TypeError, AttributeError):
            return None
        if expires < int(now if now is not None else time.time()):
            return None
        return DashboardSession(
            principal=principal, csrf=csrf, expires_at=expires, key_fingerprint=fingerprint
        )

    # login-form CSRF (before a session exists): signed random nonce in a cookie
    def issue_login_csrf(self) -> tuple[str, str]:
        nonce = secrets.token_urlsafe(32)
        return nonce, self.sign_value({"l": nonce, "e": int(time.time()) + 900})

    def check_login_csrf(self, cookie: str | None, submitted: str | None) -> bool:
        data = self.unsign_value(cookie)
        if not data or not submitted:
            return False
        try:
            if int(data["e"]) < int(time.time()):  # type: ignore[call-overload]
                return False
        except (KeyError, ValueError, TypeError):
            return False
        return hmac.compare_digest(str(data.get("l", "")), submitted)


def csrf_matches(session: DashboardSession, submitted: str | None) -> bool:
    return bool(submitted) and hmac.compare_digest(session.csrf, submitted or "")

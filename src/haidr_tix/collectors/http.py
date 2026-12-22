"""Hardened outbound HTTP client for source adapters (SR-02, THREAT_MODEL T3/T4).

Every request made on behalf of a source goes through :class:`SafeHttpClient`,
which enforces:

- HTTPS only (plain HTTP only for localhost, and only when a source opts in);
- the source's host allow-list on the first request **and every redirect hop**
  (redirects are followed manually; credentials are dropped on cross-host hops);
- refusal of hosts that resolve to private, loopback, link-local or otherwise
  non-public addresses (unless a source is explicitly marked internal);
- TLS verification that cannot be switched off (an extra CA bundle may be added);
- connect/read timeouts and an overall deadline;
- a streaming byte cap (applied to *decoded* bytes, so compression bombs are capped);
- retries with exponential backoff and full jitter on connection errors, 429 and
  5xx, honouring ``Retry-After``;
- a per-host token-bucket rate limit;
- conditional requests (``If-None-Match`` / ``If-Modified-Since``).

Residual risk (documented): the resolution check and the connection each resolve
DNS, so a hostile DNS server could still race them (rebinding). Allow-listing
hosts we trust is the primary control.
"""

from __future__ import annotations

import ipaddress
import os
import random
import socket
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from haidr_tix.config.settings import Settings
from haidr_tix.monitoring.logging import get_logger, redact
from haidr_tix.sources.models import AuthConfig, SourceDefinition

log = get_logger(__name__)

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

Resolver = Callable[..., list[tuple[Any, ...]]]


# ----------------------------------------------------------------------- errors
class HttpError(Exception):
    """Base class for all outbound HTTP failures. ``kind`` is a stable label."""

    kind = "http_error"
    retryable = False

    def __init__(self, message: str, *, url: str | None = None, status_code: int | None = None) -> None:
        super().__init__(redact(message))
        self.url = redact(url) if url else None
        self.status_code = status_code


class HostNotAllowed(HttpError):
    kind = "host_not_allowed"


class InsecureScheme(HttpError):
    kind = "insecure_scheme"


class InternalAddressRefused(HttpError):
    kind = "internal_address"


class ResponseTooLarge(HttpError):
    kind = "response_too_large"


class TooManyRedirects(HttpError):
    kind = "too_many_redirects"


class DeadlineExceeded(HttpError):
    kind = "deadline_exceeded"


class AuthFailed(HttpError):
    kind = "auth_failed"


class StatusError(HttpError):
    kind = "status_error"


class TransportFailed(HttpError):
    kind = "transport_error"
    retryable = True


# --------------------------------------------------------------------- response
@dataclass
class HttpResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    content: bytes = b""
    not_modified: bool = False
    elapsed_ms: int = 0

    @property
    def etag(self) -> str | None:
        return self.headers.get("etag")

    @property
    def last_modified(self) -> str | None:
        return self.headers.get("last-modified")

    def json(self) -> Any:
        import json

        return json.loads(self.content)


# ------------------------------------------------------------------ rate limit
@dataclass
class _Bucket:
    capacity: float
    tokens: float
    refill_per_second: float
    updated: float


@dataclass
class TokenBucketLimiter:
    """Per-host token bucket. ``rate_per_minute <= 0`` disables limiting."""

    rate_per_minute: int
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    _buckets: dict[str, _Bucket] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def acquire(self, host: str) -> float:
        """Take one token for ``host``; sleeps if needed. Returns seconds waited."""
        if self.rate_per_minute <= 0:
            return 0.0
        with self._lock:
            now = self.clock()
            b = self._buckets.get(host)
            if b is None:
                cap = float(max(1, self.rate_per_minute))
                b = _Bucket(cap, cap, self.rate_per_minute / 60.0, now)
                self._buckets[host] = b
            b.tokens = min(b.capacity, b.tokens + (now - b.updated) * b.refill_per_second)
            b.updated = now
            wait = 0.0
            if b.tokens < 1.0:
                wait = (1.0 - b.tokens) / b.refill_per_second
                b.tokens = 0.0
                b.updated = now + wait
            else:
                b.tokens -= 1.0
        if wait > 0:
            self.sleep(wait)
        return wait


# --------------------------------------------------------------- host checks
def host_allowed(host: str, allowed_hosts: list[str] | tuple[str, ...]) -> bool:
    """Exact match, or ``*.example.com`` entries matching strict subdomains."""
    h = host.lower().rstrip(".")
    for entry in allowed_hosts:
        e = entry.lower().rstrip(".")
        if e.startswith("*."):
            if h.endswith(e[1:]) and h != e[2:]:
                return True
        elif h == e:
            return True
    return False


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_global
        and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast)
        and not (ip.is_reserved or ip.is_unspecified)
    )


def check_host_resolution(
    host: str, *, allow_internal: bool, resolver: Resolver = socket.getaddrinfo
) -> None:
    """Refuse hosts that are, or resolve to, non-public addresses (SSRF guard)."""
    if allow_internal:
        return
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    if literal is not None:
        if not _is_public_ip(literal):
            raise InternalAddressRefused(f"refusing non-public address {host}")
        return
    try:
        infos = resolver(host, 443, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise TransportFailed(f"cannot resolve {host}: {exc}") from exc
    if not infos:
        raise TransportFailed(f"{host} did not resolve to any address")
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr.split("%", 1)[0])
        except ValueError:
            raise InternalAddressRefused(f"{host} resolved to unparseable address {addr!r}") from None
        if not _is_public_ip(ip):
            raise InternalAddressRefused(f"{host} resolves to non-public address {ip}")


def parse_retry_after(value: str | None, *, now: float | None = None) -> float | None:
    """``Retry-After`` as seconds (delta-seconds or HTTP-date); ``None`` if absent/invalid."""
    if not value:
        return None
    v = value.strip()
    if v.isdigit():
        return float(v)
    try:
        dt = parsedate_to_datetime(v)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    current = now if now is not None else time.time()
    return max(0.0, dt.timestamp() - current)


def auth_headers(auth: AuthConfig, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Build auth headers from environment variable *names* (never literal secrets)."""
    env = os.environ if environ is None else environ

    def _get(name: str | None) -> str:
        if not name:
            raise AuthFailed("authentication is configured but no environment variable name is set")
        val = env.get(name)
        if not val:
            raise AuthFailed(f"environment variable {name} is not set")
        return val

    if auth.type == "none":
        return {}
    if auth.type in ("bearer", "github_token"):
        if auth.type == "github_token" and not env.get(auth.token_env or "GITHUB_TOKEN"):
            return {}  # GitHub token is optional (higher rate limits only)
        return {"Authorization": f"Bearer {_get(auth.token_env or 'GITHUB_TOKEN')}"}
    if auth.type == "basic":
        import base64

        raw = f"{_get(auth.username_env)}:{_get(auth.password_env)}".encode()
        return {"Authorization": "Basic " + base64.b64encode(raw).decode()}
    if auth.type == "header":
        if not auth.header_name:
            raise AuthFailed("auth type 'header' needs header_name")
        return {auth.header_name: _get(auth.token_env)}
    raise AuthFailed(f"unsupported auth type {auth.type!r}")


# --------------------------------------------------------------------- client
class SafeHttpClient:
    """See module docstring. Not thread-safe per instance; create one per source run."""

    def __init__(
        self,
        *,
        allowed_hosts: list[str] | tuple[str, ...],
        user_agent: str,
        connect_timeout: float = 10.0,
        read_timeout: float = 30.0,
        total_deadline: float = 300.0,
        max_bytes: int = 64 * 1024 * 1024,
        max_retries: int = 4,
        backoff_base: float = 1.0,
        backoff_max: float = 60.0,
        max_redirects: int = 5,
        rate_limit_per_minute: int = 60,
        ca_bundle: str | None = None,
        allow_insecure_localhost: bool = False,
        allow_internal: bool = False,
        default_headers: Mapping[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        resolver: Resolver = socket.getaddrinfo,
        rand: Callable[[], float] = random.random,
    ) -> None:
        if not allowed_hosts:
            raise HostNotAllowed("no allowed hosts configured")
        self.allowed_hosts = [h.lower() for h in allowed_hosts]
        self.user_agent = user_agent
        self.total_deadline = total_deadline
        self.max_bytes = max_bytes
        self.max_retries = max(0, max_retries)
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self.max_redirects = max_redirects
        self.allow_insecure_localhost = allow_insecure_localhost
        self.allow_internal = allow_internal
        self.default_headers = dict(default_headers or {})
        self._sleep = sleep
        self._clock = clock
        self._resolver = resolver
        self._rand = rand
        self._limiter = TokenBucketLimiter(rate_limit_per_minute, clock=clock, sleep=sleep)
        self._timeout = httpx.Timeout(read_timeout, connect=connect_timeout)
        # verify is never False: either the system store or an *additional* CA bundle.
        verify: Any = ca_bundle if ca_bundle else True
        self._client = httpx.Client(
            timeout=self._timeout,
            follow_redirects=False,
            verify=verify,
            transport=transport,
            trust_env=False,  # ignore ambient proxy/netrc settings; explicit config only
            headers={"User-Agent": user_agent},
        )

    # ------------------------------------------------------------- factories
    @classmethod
    def for_source(
        cls,
        settings: Settings,
        source: SourceDefinition,
        *,
        transport: httpx.BaseTransport | None = None,
        resolver: Resolver | None = None,
        sleep: Callable[[float], None] | None = None,
        extra_allowed_hosts: list[str] | None = None,
    ) -> SafeHttpClient:
        lim = source.limits
        opts = source.options
        kwargs: dict[str, Any] = {}
        if resolver is not None:
            kwargs["resolver"] = resolver
        if sleep is not None:
            kwargs["sleep"] = sleep
        return cls(
            allowed_hosts=[*source.allowed_hosts, *(extra_allowed_hosts or [])],
            user_agent=settings.http_user_agent,
            connect_timeout=settings.http_connect_timeout_seconds,
            read_timeout=lim.timeout_seconds or settings.http_read_timeout_seconds,
            total_deadline=settings.http_total_deadline_seconds,
            max_bytes=lim.max_bytes or settings.http_max_bytes,
            max_retries=settings.http_max_retries if lim.max_retries is None else lim.max_retries,
            backoff_base=settings.http_backoff_base_seconds,
            backoff_max=settings.http_backoff_max_seconds,
            max_redirects=settings.http_max_redirects,
            rate_limit_per_minute=lim.rate_limit_per_minute or settings.http_rate_limit_per_minute,
            ca_bundle=str(settings.http_ca_bundle) if settings.http_ca_bundle else None,
            allow_insecure_localhost=bool(opts.get("allow_insecure_localhost", False))
            and settings.environment != "production",
            allow_internal=bool(opts.get("allow_internal", False)),
            default_headers=auth_headers(source.auth),
            transport=transport,
            **kwargs,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> SafeHttpClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -------------------------------------------------------------- checks
    def _check_url(self, url: str) -> httpx.URL:
        try:
            u = httpx.URL(url)
        except httpx.InvalidURL as exc:
            raise HttpError(f"invalid URL: {exc}", url=url) from exc
        host = (u.host or "").lower()
        if not host:
            raise HttpError("URL has no host", url=url)
        if u.userinfo:
            raise HttpError("credentials in URLs are not allowed", url=url)
        if u.scheme == "http":
            if not (self.allow_insecure_localhost and host in LOCAL_HOSTS):
                raise InsecureScheme("plain HTTP is not allowed", url=url)
        elif u.scheme != "https":
            raise InsecureScheme(f"scheme {u.scheme!r} is not allowed", url=url)
        if not host_allowed(host, self.allowed_hosts):
            raise HostNotAllowed(f"host {host} is not in the source allow-list", url=url)
        is_local_optin = self.allow_insecure_localhost and host in LOCAL_HOSTS
        check_host_resolution(
            host, allow_internal=self.allow_internal or is_local_optin, resolver=self._resolver
        )
        return u

    # ----------------------------------------------------------------- GET
    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        etag: str | None = None,
        last_modified: str | None = None,
        max_bytes: int | None = None,
    ) -> HttpResponse:
        """GET with all controls applied. Raises :class:`HttpError` subclasses."""
        start = self._clock()
        deadline = start + self.total_deadline
        cap = min(max_bytes or self.max_bytes, self.max_bytes)
        req_headers = {**self.default_headers, **(headers or {})}
        if etag:
            req_headers["If-None-Match"] = etag
        if last_modified:
            req_headers["If-Modified-Since"] = last_modified

        attempt = 0
        while True:
            try:
                resp = self._get_following_redirects(url, req_headers, params, cap, deadline)
            except HttpError as exc:
                if not exc.retryable or attempt >= self.max_retries:
                    raise
                delay = self._backoff(attempt, None)
                self._wait(delay, deadline, exc)
                attempt += 1
                continue
            if resp.status_code in RETRY_STATUSES and attempt < self.max_retries:
                retry_after = parse_retry_after(resp.headers.get("retry-after"))
                delay = self._backoff(attempt, retry_after)
                log.info(
                    "retrying after status",
                    extra={"url": redact(url), "status": resp.status_code, "delay": round(delay, 3)},
                )
                self._wait(delay, deadline, StatusError(f"HTTP {resp.status_code}", url=url))
                attempt += 1
                continue
            resp.elapsed_ms = int((self._clock() - start) * 1000)
            return self._finalise(resp, url)

    def _finalise(self, resp: HttpResponse, url: str) -> HttpResponse:
        if resp.status_code == 304:
            resp.not_modified = True
            return resp
        if resp.status_code in (401, 403):
            raise AuthFailed(
                f"HTTP {resp.status_code} (authentication/authorisation)",
                url=url,
                status_code=resp.status_code,
            )
        if resp.status_code >= 400:
            raise StatusError(f"HTTP {resp.status_code}", url=url, status_code=resp.status_code)
        return resp

    def _backoff(self, attempt: int, retry_after: float | None) -> float:
        jitter = self._rand() * min(self.backoff_max, self.backoff_base * (2**attempt))
        if retry_after is not None:
            return max(retry_after, jitter)
        return jitter

    def _wait(self, delay: float, deadline: float, cause: HttpError) -> None:
        if self._clock() + delay > deadline:
            raise DeadlineExceeded(f"deadline exceeded while retrying ({cause})", url=cause.url) from cause
        self._sleep(delay)

    def _get_following_redirects(
        self,
        url: str,
        headers: dict[str, str],
        params: Mapping[str, Any] | None,
        cap: int,
        deadline: float,
    ) -> HttpResponse:
        current = url
        first_host = (httpx.URL(url).host or "").lower() if url else ""
        hdrs = dict(headers)
        for hop in range(self.max_redirects + 1):
            u = self._check_url(current)
            host = (u.host or "").lower()
            if host != first_host:
                # never forward credentials or conditional headers to another host
                hdrs = {
                    k: v
                    for k, v in hdrs.items()
                    if k.lower() not in ("authorization", "cookie", "if-none-match", "if-modified-since")
                    and k not in self.default_headers
                }
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise DeadlineExceeded("total deadline exceeded", url=current)
            self._limiter.acquire(host)
            timeout = httpx.Timeout(
                min(self._timeout.read or remaining, remaining),
                connect=min(self._timeout.connect or remaining, remaining),
            )
            try:
                with self._client.stream(
                    "GET", u, headers=hdrs, params=params if hop == 0 else None, timeout=timeout
                ) as r:
                    if r.status_code in REDIRECT_STATUSES:
                        location = r.headers.get("location")
                        if not location:
                            raise StatusError(
                                "redirect without Location", url=current, status_code=r.status_code
                            )
                        current = urljoin(str(r.url), location)
                        continue
                    body = self._read_capped(r, cap, current)
                    return HttpResponse(
                        url=str(r.url),
                        status_code=r.status_code,
                        headers={k.lower(): v for k, v in r.headers.items()},
                        content=body,
                    )
            except httpx.TransportError as exc:
                raise TransportFailed(f"{type(exc).__name__}: {exc}", url=current) from exc
            except httpx.DecodingError as exc:
                raise StatusError(f"content decoding failed: {exc}", url=current) from exc
        raise TooManyRedirects(f"more than {self.max_redirects} redirects", url=url)

    @staticmethod
    def _read_capped(r: httpx.Response, cap: int, url: str) -> bytes:
        if r.status_code in (304,) or r.status_code >= 400:
            # error bodies are small diagnostics at most; never read large ones
            cap = min(cap, 64 * 1024)
        declared = r.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > cap and r.status_code < 400:
            raise ResponseTooLarge(f"declared size {declared} exceeds cap {cap}", url=url)
        buf = bytearray()
        for chunk in r.iter_bytes():
            buf.extend(chunk)
            if len(buf) > cap:
                if r.status_code >= 400:
                    break
                raise ResponseTooLarge(f"response exceeds cap of {cap} bytes", url=url)
        return bytes(buf[: cap if r.status_code >= 400 else len(buf)])


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()

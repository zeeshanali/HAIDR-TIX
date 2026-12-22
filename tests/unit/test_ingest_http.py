"""SafeHttpClient: allow-lists, SSRF guard, size caps, retries, conditional requests."""

from __future__ import annotations

import httpx
import pytest

from haidr_tix.collectors.http import (
    AuthFailed,
    DeadlineExceeded,
    HostNotAllowed,
    HttpError,
    InsecureScheme,
    InternalAddressRefused,
    ResponseTooLarge,
    StatusError,
    TooManyRedirects,
    auth_headers,
    check_host_resolution,
    host_allowed,
    parse_retry_after,
)
from haidr_tix.sources.models import AuthConfig
from tests.unit.ingest_helpers import FakeSleep, client, resolver_to

URL = "https://feed.example.com/feed.json"


# ------------------------------------------------------------------ allow-list
def test_host_allowed_exact_and_wildcard() -> None:
    assert host_allowed("feed.example.com", ["feed.example.com"])
    assert host_allowed("FEED.example.com", ["feed.example.com"])
    assert not host_allowed("evil-feed.example.com", ["feed.example.com"])
    assert host_allowed("a.cdn.example.com", ["*.cdn.example.com"])
    assert not host_allowed("cdn.example.com", ["*.cdn.example.com"])  # wildcard = subdomains only
    assert not host_allowed("cdn.example.com.evil.test", ["*.cdn.example.com"])


def test_host_not_in_allow_list_is_refused_before_any_request() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200)

    with pytest.raises(HostNotAllowed):
        client(handler).get("https://other.example.org/x")
    assert calls == []


def test_redirect_to_non_allowed_host_is_blocked() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.host == "feed.example.com":
            return httpx.Response(302, headers={"Location": "https://attacker.example.net/steal"})
        return httpx.Response(200, content=b"should never be fetched")

    with pytest.raises(HostNotAllowed):
        client(handler).get(URL)
    assert seen == [URL]


def test_redirect_within_allow_list_is_followed_and_strips_credentials() -> None:
    captured: dict[str, httpx.Request] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured[request.url.host] = request
        if request.url.host == "feed.example.com":
            return httpx.Response(302, headers={"Location": "https://cdn.example.com/blob"})
        return httpx.Response(200, content=b"payload")

    c = client(
        handler,
        allowed_hosts=["feed.example.com", "cdn.example.com"],
        default_headers={"Authorization": "Bearer secret-token"},
    )
    resp = c.get(URL, etag='"v1"')
    assert resp.content == b"payload"
    assert resp.url == "https://cdn.example.com/blob"
    assert captured["feed.example.com"].headers["Authorization"] == "Bearer secret-token"
    assert "Authorization" not in captured["cdn.example.com"].headers
    assert "If-None-Match" not in captured["cdn.example.com"].headers


def test_redirect_loop_is_bounded() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": URL})

    with pytest.raises(TooManyRedirects):
        client(handler, max_redirects=3).get(URL)


def test_redirect_to_plain_http_is_refused() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://feed.example.com/feed.json"})

    with pytest.raises(InsecureScheme):
        client(handler).get(URL)


@pytest.mark.parametrize(
    "url", ["http://feed.example.com/x", "ftp://feed.example.com/x", "file:///etc/passwd"]
)
def test_non_https_schemes_are_refused(url: str) -> None:
    with pytest.raises((InsecureScheme, HttpError)):
        client(lambda r: httpx.Response(200)).get(url)


def test_credentials_in_url_are_refused() -> None:
    with pytest.raises(HttpError, match="credentials"):
        client(lambda r: httpx.Response(200)).get("https://user:pw@feed.example.com/x")


# ------------------------------------------------------------------ SSRF guard
@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",
        "127.0.0.1",
        "169.254.169.254",
        "192.168.1.1",
        "::1",
        "fd00::1",
        "::ffff:10.0.0.1",
        "192.0.2.1",
    ],
)
def test_private_ip_resolution_is_refused(address: str) -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200)

    with pytest.raises(InternalAddressRefused):
        client(handler, resolver=resolver_to(address)).get(URL)
    assert calls == []


def test_ip_literal_hosts_are_checked() -> None:
    with pytest.raises(InternalAddressRefused):
        check_host_resolution("10.1.2.3", allow_internal=False)
    with pytest.raises(InternalAddressRefused):
        check_host_resolution("[::1]", allow_internal=False)
    check_host_resolution("10.1.2.3", allow_internal=True)  # explicit opt-in (private TAXII)


def test_redirect_target_is_resolution_checked() -> None:
    resolved: list[str] = []

    def resolver(host: str, port: int, *a: object, **k: object) -> list[tuple[object, ...]]:
        resolved.append(host)
        ip = "10.0.0.9" if host == "cdn.example.com" else "93.184.216.34"
        return [(2, 1, 6, "", (ip, port))]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://cdn.example.com/x"})

    with pytest.raises(InternalAddressRefused):
        client(handler, allowed_hosts=["feed.example.com", "cdn.example.com"], resolver=resolver).get(URL)
    assert resolved == ["feed.example.com", "cdn.example.com"]


# ------------------------------------------------------------------ size caps
def test_declared_content_length_over_cap_is_refused() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Length": "5000"}, content=b"x" * 5000)

    with pytest.raises(ResponseTooLarge):
        client(handler, max_bytes=1000).get(URL)


class _ChunkStream(httpx.SyncByteStream):
    def __init__(self) -> None:
        self.chunks_served = 0

    def __iter__(self):  # type: ignore[no-untyped-def]
        for _ in range(100):
            self.chunks_served += 1
            yield b"y" * 100


def test_streamed_body_over_cap_is_refused_without_content_length() -> None:
    stream = _ChunkStream()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=stream)

    with pytest.raises(ResponseTooLarge):
        client(handler, max_bytes=1000).get(URL)
    assert stream.chunks_served < 100  # reading stopped at the cap


def test_per_call_cap_cannot_raise_the_client_cap() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"z" * 2000)

    with pytest.raises(ResponseTooLarge):
        client(handler, max_bytes=1000).get(URL, max_bytes=10_000)


# ------------------------------------------------------------------ retries
def test_retry_after_is_honoured_with_fake_sleep() -> None:
    attempts: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        if len(attempts) < 3:
            return httpx.Response(429, headers={"Retry-After": "7"})
        return httpx.Response(200, content=b"ok")

    sleep = FakeSleep()
    resp = client(handler, sleep=sleep, max_retries=4).get(URL)
    assert resp.content == b"ok"
    assert len(attempts) == 3
    retry_sleeps = [s for s in sleep.calls if s >= 7]
    assert len(retry_sleeps) == 2  # one wait per retry, each at least Retry-After


def test_5xx_retries_are_bounded_then_fail() -> None:
    attempts: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        return httpx.Response(503)

    with pytest.raises(StatusError) as err:
        client(handler, max_retries=2).get(URL)
    assert err.value.status_code == 503
    assert len(attempts) == 3


def test_retry_after_beyond_deadline_fails_fast() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, headers={"Retry-After": "3600"})

    sleep = FakeSleep()
    with pytest.raises(DeadlineExceeded):
        client(handler, sleep=sleep, total_deadline=60).get(URL)
    assert all(s < 3600 for s in sleep.calls)


def test_transport_errors_are_retried() -> None:
    attempts: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        if len(attempts) == 1:
            raise httpx.ConnectError("connection reset", request=request)
        return httpx.Response(200, content=b"ok")

    assert client(handler).get(URL).content == b"ok"
    assert len(attempts) == 2


def test_404_is_not_retried() -> None:
    attempts: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        return httpx.Response(404)

    with pytest.raises(StatusError):
        client(handler).get(URL)
    assert len(attempts) == 1


@pytest.mark.parametrize("status", [401, 403])
def test_auth_failures_keep_their_status(status: int) -> None:
    with pytest.raises(AuthFailed) as err:
        client(lambda r: httpx.Response(status)).get(URL)
    assert err.value.status_code == status


def test_parse_retry_after() -> None:
    assert parse_retry_after("12") == 12
    assert parse_retry_after(None) is None
    assert parse_retry_after("soon") is None
    assert parse_retry_after("-5") in (None, 0)
    delay = parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", now=1445412480.0 - 30)
    assert delay is not None and 29 <= delay <= 31


# ------------------------------------------------------------------ conditional
def test_304_not_modified_path_sends_validators() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(request.headers)
        return httpx.Response(304, headers={"ETag": '"v1"'})

    resp = client(handler).get(URL, etag='"v1"', last_modified="Tue, 01 Dec 2026 00:00:00 GMT")
    assert resp.not_modified
    assert seen["if-none-match"] == '"v1"'
    assert seen["if-modified-since"] == "Tue, 01 Dec 2026 00:00:00 GMT"
    assert seen["user-agent"] == "haidr-tix-tests"


# ------------------------------------------------------------------ auth
def test_auth_headers_read_env_names_only() -> None:
    env = {"FEED_TOKEN": "abc123"}
    assert auth_headers(AuthConfig(type="bearer", token_env="FEED_TOKEN"), env) == {
        "Authorization": "Bearer abc123"
    }
    assert auth_headers(AuthConfig(type="github_token", token_env="GITHUB_TOKEN"), {}) == {}
    with pytest.raises(HttpError):
        auth_headers(AuthConfig(type="bearer", token_env="MISSING_TOKEN"), {})

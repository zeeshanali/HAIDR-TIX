"""Shared helpers for the ingestion tests (no network: every transport is mocked)."""

from __future__ import annotations

import socket
from collections.abc import Callable
from typing import Any

import httpx

from haidr_tix.collectors.base import FetchContext
from haidr_tix.collectors.http import SafeHttpClient
from haidr_tix.config.settings import Settings
from haidr_tix.sources.models import SourceDefinition

#: A public address used only as a *fake DNS answer* (no connection is ever made).
FAKE_PUBLIC_IP = "93.184.216.34"


def public_resolver(host: str, port: int, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (FAKE_PUBLIC_IP, port))]


def resolver_to(address: str) -> Callable[..., list[tuple[Any, ...]]]:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET

    def resolve(host: str, port: int, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        return [(family, socket.SOCK_STREAM, 6, "", (address, port))]

    return resolve


class FakeSleep:
    """Records requested sleeps and advances a fake monotonic clock."""

    def __init__(self) -> None:
        self.calls: list[float] = []
        self.now = 1000.0

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)
        self.now += seconds

    def clock(self) -> float:
        return self.now


def make_source(**overrides: Any) -> SourceDefinition:
    data: dict[str, Any] = {
        "id": "test-source",
        "name": "Test source",
        "owner": "Example Owner",
        "adapter": "https_feed",
        "format": "json",
        "url": "https://feed.example.com/feed.json",
        "allowed_hosts": ["feed.example.com"],
        "license": {"spdx": "MIT", "redistribution": "allowed"},
    }
    data.update(overrides)
    return SourceDefinition.model_validate(data)


def client(
    handler: Callable[[httpx.Request], httpx.Response] | httpx.BaseTransport,
    *,
    allowed_hosts: list[str] | None = None,
    sleep: FakeSleep | None = None,
    resolver: Callable[..., Any] = public_resolver,
    **kwargs: Any,
) -> SafeHttpClient:
    transport = handler if isinstance(handler, httpx.BaseTransport) else httpx.MockTransport(handler)
    fake = sleep or FakeSleep()
    return SafeHttpClient(
        allowed_hosts=allowed_hosts or ["feed.example.com"],
        user_agent="haidr-tix-tests",
        transport=transport,
        sleep=fake,
        clock=fake.clock,
        resolver=resolver,
        rand=lambda: 0.5,
        **kwargs,
    )


def http_factory(
    transport: httpx.BaseTransport, *, sleep: FakeSleep | None = None
) -> Callable[[Settings, SourceDefinition], SafeHttpClient]:
    fake = sleep or FakeSleep()

    def factory(settings: Settings, source: SourceDefinition) -> SafeHttpClient:
        return SafeHttpClient.for_source(
            settings, source, transport=transport, resolver=public_resolver, sleep=fake
        )

    return factory


def context(
    settings: Settings,
    source: SourceDefinition,
    transport: httpx.BaseTransport | None = None,
    *,
    state: dict[str, Any] | None = None,
) -> FetchContext:
    def refuse(_s: Settings, _src: SourceDefinition) -> SafeHttpClient:
        raise AssertionError("this test must not use HTTP")

    factory = http_factory(transport) if transport is not None else refuse
    return FetchContext(settings=settings, source=source, state=state or {}, http_factory=factory)

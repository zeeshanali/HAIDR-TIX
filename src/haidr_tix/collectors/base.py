"""Source adapter interface and registry.

Adapters only *fetch*: they return raw, untrusted bytes plus metadata. They never
parse into the registry and never execute anything they download.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, ClassVar, Protocol, runtime_checkable

from haidr_tix.collectors.http import SafeHttpClient
from haidr_tix.config.settings import Settings
from haidr_tix.domain import FetchResult, IntegrityReport, RawArtifact, SourceHealth
from haidr_tix.monitoring.logging import redact
from haidr_tix.sources.models import SourceDefinition

HttpFactory = Callable[[Settings, SourceDefinition], SafeHttpClient]


class AdapterError(RuntimeError):
    """A source could not be fetched or its content was rejected."""

    kind = "adapter_error"

    def __init__(self, message: str, *, kind: str | None = None) -> None:
        super().__init__(message)
        if kind:
            self.kind = kind


def default_http_factory(settings: Settings, source: SourceDefinition) -> SafeHttpClient:
    return SafeHttpClient.for_source(settings, source)


@dataclass
class FetchContext:
    """Everything an adapter needs for one run of one source."""

    settings: Settings
    source: SourceDefinition
    state: dict[str, Any] = field(default_factory=dict)
    http_factory: HttpFactory = default_http_factory
    dry_run: bool = False
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    _http: SafeHttpClient | None = None

    @property
    def http(self) -> SafeHttpClient:
        if self._http is None:
            self._http = self.http_factory(self.settings, self.source)
        return self._http

    def close(self) -> None:
        if self._http is not None:
            self._http.close()
            self._http = None

    def option(self, name: str, default: Any = None) -> Any:
        return self.source.options.get(name, default)


@runtime_checkable
class SourceAdapter(Protocol):
    kind: ClassVar[str]

    def check(self, ctx: FetchContext) -> SourceHealth:
        """Cheap reachability/auth/version probe. Must not download full datasets."""
        ...

    def fetch(self, ctx: FetchContext) -> FetchResult:
        """Fetch new content (incrementally where possible)."""
        ...


_BUILTIN: dict[str, str] = {
    "github_release": "haidr_tix.collectors.github_release:GitHubReleaseAdapter",
    "github_repo": "haidr_tix.collectors.github_repo:GitHubRepoAdapter",
    "taxii21": "haidr_tix.collectors.taxii21:Taxii21Adapter",
    "stix_bundle": "haidr_tix.collectors.stix_bundle:StixBundleAdapter",
    "https_feed": "haidr_tix.collectors.https_feed:HttpsFeedAdapter",
    "csv_feed": "haidr_tix.collectors.csv_feed:CsvFeedAdapter",
    "vendor_api": "haidr_tix.collectors.vendor_api:VendorApiAdapter",
    "local_fixture": "haidr_tix.collectors.local_fixture:LocalFixtureAdapter",
    "curated_file": "haidr_tix.collectors.curated_file:CuratedFileAdapter",
    "web_page": "haidr_tix.collectors.web_page:WebPageAdapter",
}
_EXTRA: dict[str, type[Any]] = {}


def register_adapter(kind: str, cls: type[Any]) -> None:
    """Register a third-party adapter class (must satisfy :class:`SourceAdapter`)."""
    _EXTRA[kind] = cls


def get_adapter(kind: str) -> SourceAdapter:
    if kind in _EXTRA:
        return _EXTRA[kind]()
    target = _BUILTIN.get(kind)
    if target is None:
        raise AdapterError(f"unknown adapter kind {kind!r}", kind="misconfigured")
    module_name, cls_name = target.split(":")
    cls = getattr(importlib.import_module(module_name), cls_name)
    return cls()


def adapter_kinds() -> list[str]:
    return sorted({*_BUILTIN, *_EXTRA})


def health_from_exception(source_id: str, exc: Exception) -> SourceHealth:
    kind = getattr(exc, "kind", "error")
    status = {
        "auth_failed": "auth_failed",
        "misconfigured": "misconfigured",
        "host_not_allowed": "misconfigured",
        "insecure_scheme": "misconfigured",
        "internal_address": "misconfigured",
    }.get(kind, "unreachable")
    return SourceHealth(source_id=source_id, ok=False, status=status, detail=redact(f"{kind}: {exc}")[:500])


def artifact(
    name: str,
    content: bytes,
    *,
    media_type: str,
    url: str | None = None,
    version: str | None = None,
    integrity: IntegrityReport | None = None,
) -> RawArtifact:
    return RawArtifact(
        name=name,
        content=content,
        media_type=media_type,
        url=url,
        upstream_version=version,
        integrity=integrity or IntegrityReport(verified=False),
    )

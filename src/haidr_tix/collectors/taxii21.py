"""TAXII 2.1 ingestion adapter built on the OASIS ``taxii2-client`` library.

``taxii2-client`` uses ``requests``; we give it a hardened session:

- redirects are refused (``max_redirects = 0``; TAXII servers have no reason to redirect);
- a response hook checks every response URL against the allow-list, enforces the
  byte cap while streaming the body, and records ``X-TAXII-Date-Added-Last``;
- TLS verification is always on (optional extra CA bundle);
- the configured host is checked for non-public resolution before any request.

Incremental retrieval uses ``added_after`` (checkpoint = the largest
``X-TAXII-Date-Added-Last`` seen). Pages are fetched with ``as_pages`` and merged
into one bundle artifact. ``complete_snapshot`` is only true for a full fetch
(no ``added_after``) that read every page.

Options: ``collection_url`` (or ``url``), ``per_request`` (page size, default 500),
``added_after`` (initial checkpoint), ``max_pages`` (``limits.max_pages``).
Auth: ``basic`` (username/password env names) or ``bearer``.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar

import requests

from haidr_tix.collectors.base import AdapterError, FetchContext, artifact, health_from_exception
from haidr_tix.collectors.http import (
    HostNotAllowed,
    ResponseTooLarge,
    check_host_resolution,
    host_allowed,
    host_of,
)
from haidr_tix.domain import FetchResult, IntegrityReport, SourceHealth
from haidr_tix.monitoring.logging import redact


class _BearerAuth(requests.auth.AuthBase):
    def __init__(self, token: str) -> None:
        self._token = token

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        r.headers["Authorization"] = f"Bearer {self._token}"
        return r


@dataclass
class _Guard:
    allowed_hosts: list[str]
    max_bytes: int
    date_added_last: list[str] = field(default_factory=list)

    def hook(self, r: requests.Response, *args: Any, **kwargs: Any) -> requests.Response:
        host = host_of(r.url)
        if not host_allowed(host, self.allowed_hosts):
            r.close()
            raise HostNotAllowed(f"TAXII response from non-allowed host {host}", url=r.url)
        declared = r.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > self.max_bytes:
            r.close()
            raise ResponseTooLarge(
                f"TAXII response declares {declared} bytes (cap {self.max_bytes})", url=r.url
            )
        buf = bytearray()
        for chunk in r.raw.stream(65536, decode_content=True):
            buf.extend(chunk)
            if len(buf) > self.max_bytes:
                r.close()
                raise ResponseTooLarge(f"TAXII response exceeds {self.max_bytes} bytes", url=r.url)
        r._content = bytes(buf)
        r._content_consumed = True
        stamp = r.headers.get("X-TAXII-Date-Added-Last")
        if stamp:
            self.date_added_last.append(stamp)
        return r


SessionFactory = Callable[[], requests.Session]


class Taxii21Adapter:
    kind: ClassVar[str] = "taxii21"
    #: tests inject a factory that mounts a fake transport adapter
    session_factory: SessionFactory = requests.Session
    #: DNS resolver used by the SSRF guard (tests inject a fake)
    resolver: Callable[..., Any] | None = None

    def _collection_url(self, ctx: FetchContext) -> str:
        url = ctx.option("collection_url") or ctx.source.url
        if not url:
            raise AdapterError(f"source {ctx.source.id}: collection_url is required", kind="misconfigured")
        url = str(url)
        if not url.startswith("https://"):
            raise AdapterError("TAXII sources must use HTTPS", kind="insecure_scheme")
        return url

    def _collection(self, ctx: FetchContext) -> tuple[Any, _Guard]:
        from taxii2client.common import _HTTPConnection
        from taxii2client.v21 import Collection

        url = self._collection_url(ctx)
        host = host_of(url)
        if not host_allowed(host, ctx.source.allowed_hosts):
            raise HostNotAllowed(f"host {host} is not in the source allow-list", url=url)
        resolver_kw: dict[str, Any] = {"resolver": self.resolver} if self.resolver is not None else {}
        check_host_resolution(host, allow_internal=bool(ctx.option("allow_internal", False)), **resolver_kw)
        auth: requests.auth.AuthBase | None = None
        a = ctx.source.auth
        if a.type == "basic":
            user, pw = os.environ.get(a.username_env or ""), os.environ.get(a.password_env or "")
            if not (user and pw):
                raise AdapterError("TAXII basic-auth environment variables are not set", kind="auth_failed")
            auth = requests.auth.HTTPBasicAuth(user, pw)
        elif a.type == "bearer":
            token = os.environ.get(a.token_env or "")
            if not token:
                raise AdapterError("TAXII bearer token environment variable is not set", kind="auth_failed")
            auth = _BearerAuth(token)
        verify: Any = str(ctx.settings.http_ca_bundle) if ctx.settings.http_ca_bundle else True
        conn = _HTTPConnection(
            verify=verify, user_agent=ctx.settings.http_user_agent, version="2.1", auth=auth
        )
        session = self.session_factory()
        session.verify = verify
        session.auth = auth
        session.trust_env = False
        session.max_redirects = 0
        guard = _Guard(
            allowed_hosts=list(ctx.source.allowed_hosts),
            max_bytes=ctx.source.limits.max_bytes or ctx.settings.http_max_bytes,
        )
        session.hooks["response"].append(guard.hook)
        conn.session = session
        return Collection(url, conn=conn), guard

    def check(self, ctx: FetchContext) -> SourceHealth:
        try:
            collection, _ = self._collection(ctx)
            with collection:
                collection.refresh()
                title, can_read = collection.title, collection.can_read
        except Exception as exc:  # noqa: BLE001 - taxii2-client raises many exception types
            return health_from_exception(ctx.source.id, exc)
        if not can_read:
            return SourceHealth(
                source_id=ctx.source.id, ok=False, status="auth_failed", detail="collection not readable"
            )
        return SourceHealth(
            source_id=ctx.source.id, ok=True, status="ok", detail=f"collection {title!r} readable"
        )

    def fetch(self, ctx: FetchContext) -> FetchResult:
        from taxii2client.v21 import as_pages

        added_after = ctx.state.get("added_after") or ctx.option("added_after")
        per_request = int(ctx.option("per_request", 500))
        max_pages = ctx.source.limits.max_pages
        collection, guard = self._collection(ctx)
        objects: list[dict[str, Any]] = []
        pages = 0
        complete = True
        try:
            with collection:
                kwargs: dict[str, Any] = {}
                if added_after:
                    kwargs["added_after"] = added_after
                for envelope in as_pages(collection.get_objects, per_request=per_request, **kwargs):
                    pages += 1
                    if not isinstance(envelope, dict):
                        raise AdapterError("TAXII server returned a non-object envelope", kind="parse_error")
                    batch = envelope.get("objects") or []
                    objects.extend(o for o in batch if isinstance(o, dict))
                    if pages >= max_pages and envelope.get("more"):
                        complete = False
                        break
        except (HostNotAllowed, ResponseTooLarge):
            raise
        except requests.exceptions.TooManyRedirects as exc:
            raise AdapterError(
                "TAXII server attempted a redirect (refused)", kind="host_not_allowed"
            ) from exc
        except Exception as exc:
            raise AdapterError(f"TAXII fetch failed: {redact(str(exc))}", kind="transport_error") from exc

        new_state = dict(ctx.state)
        if guard.date_added_last:
            new_state["added_after"] = max(guard.date_added_last)
        if not objects:
            return FetchResult(
                source_id=ctx.source.id,
                not_modified=True,
                state=new_state,
                upstream_version=new_state.get("added_after"),
            )
        bundle = {"type": "bundle", "id": f"bundle--taxii-{ctx.source.id}", "objects": objects}
        body = json.dumps(bundle, sort_keys=True).encode()
        art = artifact(
            f"taxii-{ctx.source.id}.json",
            body,
            media_type="application/json",
            url=self._collection_url(ctx),
            version=new_state.get("added_after"),
            integrity=IntegrityReport(verified=False, method="none", detail="TLS transport only"),
        )
        return FetchResult(
            source_id=ctx.source.id,
            artifacts=[art],
            state=new_state,
            upstream_version=new_state.get("added_after"),
            complete_snapshot=complete and not added_after,
        )

"""Generic paginated JSON vendor API adapter.

The API response is walked with simple dot paths (no code execution, no JSONPath
expressions). Items from all pages are merged into one ``{"items": [...]}``
artifact, which :mod:`haidr_tix.parsers.json_feed` maps into assertions.

Options:
- ``items_path``: dot path to the list of items in each response (e.g. ``data.indicators``)
- ``next_cursor_path``: dot path to the next cursor (cursor pagination), and
  ``cursor_param`` (query parameter name for it)
- ``page_param`` + ``page_size_param`` + ``page_size`` (page-number pagination)
- ``since_param``: query parameter for incremental fetching; the checkpoint is
  ``options.since_state_path`` from the last response or the run start time
- ``params``: extra fixed query parameters
"""

from __future__ import annotations

import json
from typing import Any, ClassVar

from haidr_tix.collectors.base import AdapterError, FetchContext, artifact, health_from_exception
from haidr_tix.collectors.feeds import verify_with_config
from haidr_tix.collectors.http import HttpError
from haidr_tix.domain import FetchResult, SourceHealth
from haidr_tix.parsers.json_path import get_path


class VendorApiAdapter:
    kind: ClassVar[str] = "vendor_api"

    def _url(self, ctx: FetchContext) -> str:
        if not ctx.source.url:
            raise AdapterError(f"source {ctx.source.id} has no url", kind="misconfigured")
        return ctx.source.url

    def check(self, ctx: FetchContext) -> SourceHealth:
        params = dict(ctx.option("params") or {})
        if ctx.option("page_size_param"):
            params[str(ctx.option("page_size_param"))] = 1
        try:
            resp = ctx.http.get(self._url(ctx), params=params, max_bytes=1024 * 1024)
            resp.json()
        except (HttpError, AdapterError, ValueError) as exc:
            return health_from_exception(ctx.source.id, exc)
        return SourceHealth(
            source_id=ctx.source.id, ok=True, status="ok", detail="API reachable", latency_ms=resp.elapsed_ms
        )

    def fetch(self, ctx: FetchContext) -> FetchResult:
        url = self._url(ctx)
        base_params: dict[str, Any] = dict(ctx.option("params") or {})
        since_param = ctx.option("since_param")
        since = ctx.state.get("since")
        if since_param and since:
            base_params[str(since_param)] = since
        items_path = ctx.option("items_path")
        cursor_path = ctx.option("next_cursor_path")
        cursor_param = ctx.option("cursor_param", "cursor")
        page_param = ctx.option("page_param")
        size_param = ctx.option("page_size_param")
        page_size = int(ctx.option("page_size", 100))
        max_pages = ctx.source.limits.max_pages

        items: list[Any] = []
        cursor: Any = None
        page = int(ctx.option("first_page", 1))
        complete = False
        last_doc: Any = None
        for _ in range(max_pages):
            params = dict(base_params)
            if size_param:
                params[str(size_param)] = page_size
            if cursor_path and cursor:
                params[str(cursor_param)] = cursor
            if page_param:
                params[str(page_param)] = page
            resp = ctx.http.get(url, params=params, headers={"Accept": "application/json"})
            try:
                doc = resp.json()
            except ValueError as exc:
                raise AdapterError("vendor API returned invalid JSON", kind="parse_error") from exc
            last_doc = doc
            batch = get_path(doc, items_path)
            if not isinstance(batch, list):
                raise AdapterError(f"items_path {items_path!r} did not resolve to a list", kind="parse_error")
            items.extend(batch)
            if cursor_path:
                cursor = get_path(doc, cursor_path)
                if not cursor:
                    complete = True
                    break
            elif page_param:
                if len(batch) < page_size or not batch:
                    complete = True
                    break
                page += 1
            else:
                complete = True
                break
        new_state = dict(ctx.state)
        since_state_path = ctx.option("since_state_path")
        if since_param and complete:  # never advance the checkpoint past unread pages
            new_state["since"] = (
                get_path(last_doc, since_state_path) if since_state_path else None
            ) or ctx.now.strftime("%Y-%m-%dT%H:%M:%SZ")
        if not items:
            return FetchResult(source_id=ctx.source.id, not_modified=True, state=new_state)
        body = json.dumps({"items": items}, sort_keys=True).encode()
        name = str(ctx.option("artifact_name", f"{ctx.source.id}.json"))
        report = verify_with_config(ctx, name, body)
        return FetchResult(
            source_id=ctx.source.id,
            artifacts=[artifact(name, body, media_type="application/json", url=url, integrity=report)],
            state=new_state,
            complete_snapshot=complete and not (since_param and since),
        )

"""Web page monitor / lead recorder (never parsed into intelligence).

``mode: monitor`` fetches the page, extracts visible text (scripts, styles and
markup removed so rotating nonces don't cause false alarms), and hashes it. A
changed hash produces an artifact so the pipeline can alert an analyst.

``mode: lead`` sources (e.g. social-media posts) are leads that need human
verification. When enabled they are monitored the same way; their content is
never parsed.
"""

from __future__ import annotations

import hashlib
import re
from html.parser import HTMLParser
from typing import ClassVar

from haidr_tix.collectors.base import AdapterError, FetchContext, artifact, health_from_exception
from haidr_tix.collectors.http import HttpError
from haidr_tix.domain import FetchResult, SourceHealth


class _TextExtractor(HTMLParser):
    _SKIP = frozenset({"script", "style", "noscript", "svg", "template", "iframe"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self._SKIP:
            self._skip += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in self._SKIP and self._skip:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.parts.append(data)


def visible_text(html: str) -> str:
    p = _TextExtractor()
    p.feed(html)
    p.close()
    return re.sub(r"\s+", " ", " ".join(p.parts)).strip()


class WebPageAdapter:
    kind: ClassVar[str] = "web_page"

    def _url(self, ctx: FetchContext) -> str:
        if not ctx.source.url:
            raise AdapterError(f"source {ctx.source.id} has no url", kind="misconfigured")
        return ctx.source.url

    def check(self, ctx: FetchContext) -> SourceHealth:
        try:
            resp = ctx.http.get(self._url(ctx), headers={"Accept": "text/html"}, max_bytes=8 * 1024 * 1024)
        except (HttpError, AdapterError) as exc:
            return health_from_exception(ctx.source.id, exc)
        return SourceHealth(
            source_id=ctx.source.id, ok=True, status="ok", detail="page reachable", latency_ms=resp.elapsed_ms
        )

    def fetch(self, ctx: FetchContext) -> FetchResult:
        url = self._url(ctx)
        resp = ctx.http.get(
            url,
            headers={"Accept": "text/html"},
            etag=ctx.state.get("etag"),
            last_modified=ctx.state.get("last_modified"),
        )
        if resp.not_modified:
            return FetchResult(
                source_id=ctx.source.id,
                not_modified=True,
                state=dict(ctx.state),
                upstream_version=ctx.state.get("text_sha256"),
            )
        text = visible_text(resp.content.decode("utf-8", errors="replace"))
        text_hash = hashlib.sha256(text.encode()).hexdigest()
        state = {
            "etag": resp.etag,
            "last_modified": resp.last_modified,
            "text_sha256": text_hash,
            "text_length": len(text),
        }
        if text_hash == ctx.state.get("text_sha256"):
            return FetchResult(
                source_id=ctx.source.id, not_modified=True, state=state, upstream_version=text_hash[:16]
            )
        return FetchResult(
            source_id=ctx.source.id,
            artifacts=[
                artifact(
                    "page.html", resp.content, media_type="text/html", url=resp.url, version=text_hash[:16]
                )
            ],
            state=state,
            upstream_version=text_hash[:16],
        )

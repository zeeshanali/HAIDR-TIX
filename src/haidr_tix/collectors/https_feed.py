"""Structured HTTPS feed (JSON, NDJSON, text) over one URL."""

from __future__ import annotations

from typing import ClassVar

from haidr_tix.collectors.feeds import SingleUrlFeedAdapter


class HttpsFeedAdapter(SingleUrlFeedAdapter):
    kind: ClassVar[str] = "https_feed"
    media_type: ClassVar[str] = "application/json"

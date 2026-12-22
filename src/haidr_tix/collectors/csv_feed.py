"""CSV feed over one URL. Column mapping is applied by :mod:`haidr_tix.parsers.csv`."""

from __future__ import annotations

from typing import ClassVar

from haidr_tix.collectors.feeds import SingleUrlFeedAdapter


class CsvFeedAdapter(SingleUrlFeedAdapter):
    kind: ClassVar[str] = "csv_feed"
    media_type: ClassVar[str] = "text/csv"

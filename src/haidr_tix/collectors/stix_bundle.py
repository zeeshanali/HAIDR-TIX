"""STIX 2.1 bundle over HTTPS (see :mod:`haidr_tix.collectors.feeds`)."""

from __future__ import annotations

from typing import ClassVar

from haidr_tix.collectors.feeds import SingleUrlFeedAdapter


class StixBundleAdapter(SingleUrlFeedAdapter):
    kind: ClassVar[str] = "stix_bundle"
    media_type: ClassVar[str] = "application/json"

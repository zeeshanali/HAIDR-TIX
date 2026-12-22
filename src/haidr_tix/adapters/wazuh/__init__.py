"""Wazuh adapter (review-only, detection)."""

from haidr_tix.adapters.wazuh.adapter import (
    WazuhAdapter,
    WazuhConfig,
    parse_access_log,
    parse_cdb,
    render_cdb,
    simulate,
)

__all__ = ["WazuhAdapter", "WazuhConfig", "parse_access_log", "parse_cdb", "render_cdb", "simulate"]

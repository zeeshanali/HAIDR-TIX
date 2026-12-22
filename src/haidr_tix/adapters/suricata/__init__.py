"""Suricata adapter (alert rules, datasets, hash lists)."""

from haidr_tix.adapters.suricata.adapter import (
    SuricataAdapter,
    SuricataConfig,
    allocate_sids,
    check_rules_text,
    content_escape,
)

__all__ = ["SuricataAdapter", "SuricataConfig", "allocate_sids", "check_rules_text", "content_escape"]

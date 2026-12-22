"""Generic JSON feed parser (also used for :mod:`haidr_tix.collectors.vendor_api` output).

Options: ``items_path`` (dot path to the list; default: the document itself if it is a
list, else ``items``), ``mapping`` (see :func:`haidr_tix.parsers.common.row_to_assertion`),
``max_items``.
"""

from __future__ import annotations

import json
from typing import Any

from haidr_tix.parsers.common import ParseError, ParseResult, row_to_assertion
from haidr_tix.parsers.json_path import get_path

DEFAULT_MAX_ITEMS = 1_000_000


def parse_json_feed(content: bytes, *, source_id: str, options: dict[str, Any] | None = None) -> ParseResult:
    opts = options or {}
    try:
        doc = json.loads(content)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ParseError(f"not valid JSON: {exc}") from exc
    items_path = opts.get("items_path")
    items = (
        get_path(doc, items_path)
        if items_path
        else (doc if isinstance(doc, list) else get_path(doc, "items"))
    )
    if not isinstance(items, list):
        raise ParseError(f"items path {items_path or 'items'!r} is not a list")
    if len(items) > int(opts.get("max_items", DEFAULT_MAX_ITEMS)):
        raise ParseError("too many items")
    mapping = dict(opts.get("mapping") or {"value": "value", "type": "type"})
    result = ParseResult(records_seen=len(items))
    for n, item in enumerate(items):
        if not isinstance(item, dict):
            result.error(f"item {n}: not an object")
            continue
        try:
            result.assertions.append(
                row_to_assertion(item, source_id=source_id, mapping=mapping, ref_prefix="json:")
            )
        except (ValueError, TypeError) as exc:
            result.error(f"item {n}: {exc}")
    return result

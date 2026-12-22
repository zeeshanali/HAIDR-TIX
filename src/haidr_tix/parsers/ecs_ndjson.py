"""Elastic Common Schema threat-indicator NDJSON parser.

Handles bulk-API style files (``{"create": {}}`` action lines interleaved with
documents) and both flat dotted keys (``"threat.indicator.ip"``) and nested objects.
"""

from __future__ import annotations

import json
from typing import Any

from haidr_tix.domain import EvidenceRef, ObservableType, SourceAssertion
from haidr_tix.parsers.common import ParseError, ParseResult, as_list, confidence_value, parse_timestamp
from haidr_tix.parsers.json_path import get_path

_ACTIONS = frozenset({"create", "index", "update", "delete"})
DEFAULT_MAX_LINES = 1_000_000


def _value(doc: dict[str, Any], itype: str) -> tuple[ObservableType, str] | None:
    p = "threat.indicator."
    if itype in ("ipv4-addr", "ipv6-addr"):
        v = get_path(doc, p + "ip")
        if v:
            return (ObservableType.IPV6 if ":" in str(v) else ObservableType.IPV4), str(v)
    elif itype == "domain-name":
        v = get_path(doc, p + "url.domain") or get_path(doc, p + "domain")
        if v:
            return ObservableType.DOMAIN, str(v)
    elif itype == "url":
        v = get_path(doc, p + "url.full") or get_path(doc, p + "url.original")
        if v:
            return ObservableType.URL, str(v)
    elif itype == "file":
        for algo, otype in (
            ("sha256", ObservableType.FILE_SHA256),
            ("sha1", ObservableType.FILE_SHA1),
            ("md5", ObservableType.FILE_MD5),
            ("sha512", ObservableType.FILE_SHA512),
        ):
            v = get_path(doc, f"{p}file.hash.{algo}")
            if v:
                return otype, str(v)
    elif itype in ("user-agent", "user_agent"):
        v = get_path(doc, "user_agent.original") or get_path(doc, p + "user_agent")
        if v:
            return ObservableType.USER_AGENT, str(v)
    return None


def parse_ecs_ndjson(content: bytes, *, source_id: str, options: dict[str, Any] | None = None) -> ParseResult:
    opts = options or {}
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ParseError(f"NDJSON is not UTF-8: {exc}") from exc
    result = ParseResult()
    max_lines = int(opts.get("max_lines", DEFAULT_MAX_LINES))
    for n, line in enumerate(text.splitlines(), 1):
        if n > max_lines:
            raise ParseError(f"more than {max_lines} lines")
        if not line.strip():
            continue
        try:
            doc = json.loads(line)
        except ValueError as exc:
            result.records_seen += 1
            result.error(f"line {n}: invalid JSON ({exc})")
            continue
        if not isinstance(doc, dict):
            result.records_seen += 1
            result.error(f"line {n}: not an object")
            continue
        if len(doc) == 1 and next(iter(doc)) in _ACTIONS:
            continue
        result.records_seen += 1
        itype = str(get_path(doc, "threat.indicator.type") or "").lower()
        found = _value(doc, itype)
        if found is None:
            result.error(f"line {n}: unsupported or empty threat.indicator.type {itype!r}")
            continue
        otype, value = found
        ref = get_path(doc, "threat.indicator.reference")
        provider = (
            get_path(doc, "threat.indicator.provider") or get_path(doc, "threat.feed.name") or source_id
        )
        evidence = (
            [EvidenceRef(source_name=str(provider), url=str(ref))] if isinstance(ref, str) and ref else []
        )
        frameworks = as_list(doc.get("tags")) + as_list(opts.get("fixed_frameworks"))
        try:
            result.assertions.append(
                SourceAssertion(
                    source_id=source_id,
                    upstream_ref=str(get_path(doc, "threat.indicator.id") or f"ecs:{otype.value}|{value}"),
                    upstream_modified=parse_timestamp(get_path(doc, "threat.indicator.modified")),
                    observable_type=otype,
                    value=value,
                    description=str(get_path(doc, "threat.indicator.description") or "") or None,
                    frameworks=frameworks,
                    source_confidence=confidence_value(get_path(doc, "threat.indicator.confidence")),
                    first_seen=parse_timestamp(get_path(doc, "threat.indicator.first_seen")),
                    last_seen=parse_timestamp(get_path(doc, "threat.indicator.last_seen")),
                    evidence=evidence,
                    raw=doc,
                )
            )
        except (ValueError, TypeError) as exc:
            result.error(f"line {n}: {exc}")
    return result

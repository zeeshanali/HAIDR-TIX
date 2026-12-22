"""Shared parser helpers: result container, timestamps, type mapping, row mapping."""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

from haidr_tix.domain import TLP, EvidenceRef, ObservableType, Severity, SourceAssertion, SourceObject

MAX_ERRORS_KEPT = 200

#: Upstream type names -> HAIDR observable types (case-insensitive).
TYPE_ALIASES: dict[str, ObservableType] = {
    "ipv4-addr": ObservableType.IPV4,
    "ipv4": ObservableType.IPV4,
    "ip-dst": ObservableType.IPV4,
    "ip-src": ObservableType.IPV4,
    "ipv6-addr": ObservableType.IPV6,
    "ipv6": ObservableType.IPV6,
    "domain-name": ObservableType.DOMAIN,
    "domain": ObservableType.DOMAIN,
    "hostname": ObservableType.DOMAIN,
    "fqdn": ObservableType.DOMAIN,
    "url": ObservableType.URL,
    "uri": ObservableType.URL,
    "sha256": ObservableType.FILE_SHA256,
    "file:sha256": ObservableType.FILE_SHA256,
    "sha1": ObservableType.FILE_SHA1,
    "file:sha1": ObservableType.FILE_SHA1,
    "md5": ObservableType.FILE_MD5,
    "file:md5": ObservableType.FILE_MD5,
    "sha512": ObservableType.FILE_SHA512,
    "file:sha512": ObservableType.FILE_SHA512,
    "user-agent": ObservableType.USER_AGENT,
    "user_agent": ObservableType.USER_AGENT,
    "useragent": ObservableType.USER_AGENT,
    "stix-pattern": ObservableType.STIX_PATTERN,
}

CONFIDENCE_WORDS: dict[str, int] = {
    "high": 85,
    "medium": 60,
    "moderate": 60,
    "low": 30,
    "none": 0,
    "info": 20,
    "informational": 20,
}
SEVERITY_WORDS = {s.value for s in Severity}


class ParseError(ValueError):
    """The whole artifact is unusable (not just one record)."""

    kind = "parse_error"


@dataclass
class ParseResult:
    assertions: list[SourceAssertion] = field(default_factory=list)
    objects: list[SourceObject] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    skipped: int = 0
    records_seen: int = 0

    def error(self, msg: str) -> None:
        if len(self.errors) < MAX_ERRORS_KEPT:
            self.errors.append(msg[:500])
        elif len(self.errors) == MAX_ERRORS_KEPT:
            self.errors.append("… further errors suppressed")

    @property
    def error_count(self) -> int:
        return len(self.errors)


def parse_timestamp(value: Any) -> datetime | None:
    """ISO 8601 / date / epoch seconds -> aware UTC datetime; ``None`` if absent or invalid."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=UTC)
    if isinstance(value, int | float) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), UTC)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        v = value.strip()
        if v.endswith("Z"):
            v = v[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(v)
        except ValueError:
            return None
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    return None


def map_type(name: Any, value: str | None = None) -> ObservableType | None:
    """Map an upstream type label to an observable type; ``ip`` is resolved by value."""
    if not isinstance(name, str):
        return None
    key = name.strip().lower()
    if key in ("ip", "ip-addr", "ipaddress", "ip_address"):
        if value is None:
            return None
        try:
            return (
                ObservableType.IPV6
                if ipaddress.ip_network(value.strip(), strict=False).version == 6
                else ObservableType.IPV4
            )
        except ValueError:
            return ObservableType.IPV4  # validation rejects it later with a clear error
    return TYPE_ALIASES.get(key)


def confidence_value(value: Any) -> int | None:
    """0-100 integer or a confidence word; anything else (out of range, NaN, bool) is unknown."""
    if value is None or value == "" or isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        if not math.isfinite(value) or not 0 <= value <= 100:
            return None
        return int(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v.isdigit():
            n = int(v)
            return n if n <= 100 else None
        return CONFIDENCE_WORDS.get(v)
    return None


def severity_value(value: Any) -> Severity | None:
    if isinstance(value, str) and value.strip().lower() in SEVERITY_WORDS:
        return Severity(value.strip().lower())
    return None


def as_list(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, list | tuple):
        return [str(v).strip() for v in value if str(v).strip()]
    return [p.strip() for p in str(value).replace(";", ",").split(",") if p.strip()]


def tlp_value(value: Any) -> TLP | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return TLP.parse(value)
    except ValueError:
        return None


def row_to_assertion(
    row: dict[str, Any], *, source_id: str, mapping: dict[str, Any], ref_prefix: str
) -> SourceAssertion:
    """Map a flat record (CSV row / JSON item) onto a :class:`SourceAssertion`.

    ``mapping`` keys: ``value`` (required column), ``type`` (column) or ``observable_type``
    (fixed), ``confidence``, ``severity``, ``frameworks`` (column) / ``fixed_frameworks``,
    ``description``, ``name``, ``reference_url``, ``reference_name``, ``first_seen``,
    ``last_seen``, ``valid_until``, ``id``, ``attack_techniques``, ``labels``, ``tlp``,
    ``type_map`` ({upstream label: observable type}).
    """
    from haidr_tix.parsers.json_path import get_path

    value = get_path(row, mapping.get("value", "value"))
    if value is None or str(value).strip() == "":
        raise ValueError("record has no value")
    value = str(value).strip()
    fixed = mapping.get("observable_type")
    if fixed:
        otype = ObservableType(fixed)
    else:
        raw_type = get_path(row, mapping.get("type", "type"))
        custom = {str(k).lower(): v for k, v in (mapping.get("type_map") or {}).items()}
        if isinstance(raw_type, str) and raw_type.strip().lower() in custom:
            otype = ObservableType(custom[raw_type.strip().lower()])
        else:
            mapped = map_type(raw_type, value)
            if mapped is None:
                raise ValueError(f"unsupported indicator type {raw_type!r}")
            otype = mapped
    frameworks = as_list(get_path(row, mapping["frameworks"])) if mapping.get("frameworks") else []
    frameworks += as_list(mapping.get("fixed_frameworks"))
    evidence: list[EvidenceRef] = []
    ref_url = get_path(row, mapping["reference_url"]) if mapping.get("reference_url") else None
    if isinstance(ref_url, str) and ref_url.strip():
        ref_name = get_path(row, mapping["reference_name"]) if mapping.get("reference_name") else None
        evidence.append(
            EvidenceRef(
                source_name=str(ref_name or mapping.get("default_reference_name") or source_id),
                url=ref_url.strip(),
            )
        )
    explicit_id = get_path(row, mapping["id"]) if mapping.get("id") else None
    upstream_ref = str(explicit_id) if explicit_id else f"{ref_prefix}{otype.value}|{value}"
    return SourceAssertion(
        source_id=source_id,
        upstream_ref=upstream_ref,
        observable_type=otype,
        value=value,
        pattern=value if otype is ObservableType.STIX_PATTERN else None,
        name=str(get_path(row, mapping["name"]))
        if mapping.get("name") and get_path(row, mapping["name"])
        else None,
        description=(
            str(get_path(row, mapping["description"]))
            if mapping.get("description") and get_path(row, mapping["description"])
            else None
        ),
        frameworks=frameworks,
        labels=as_list(get_path(row, mapping["labels"])) if mapping.get("labels") else [],
        attack_techniques=as_list(get_path(row, mapping["attack_techniques"]))
        if mapping.get("attack_techniques")
        else [],
        source_confidence=confidence_value(get_path(row, mapping["confidence"]))
        if mapping.get("confidence")
        else mapping.get("default_confidence"),
        severity=severity_value(get_path(row, mapping["severity"])) if mapping.get("severity") else None,
        first_seen=parse_timestamp(get_path(row, mapping["first_seen"]))
        if mapping.get("first_seen")
        else None,
        last_seen=parse_timestamp(get_path(row, mapping["last_seen"])) if mapping.get("last_seen") else None,
        valid_until=parse_timestamp(get_path(row, mapping["valid_until"]))
        if mapping.get("valid_until")
        else None,
        tlp=tlp_value(get_path(row, mapping["tlp"])) if mapping.get("tlp") else None,
        evidence=evidence,
        raw=dict(row) if isinstance(row, dict) else {"value": row},
    )

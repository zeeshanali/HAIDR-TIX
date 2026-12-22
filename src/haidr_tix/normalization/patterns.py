"""STIX 2.1 pattern construction and recognition.

``pattern_for`` builds the canonical pattern for an observable. ``observable_from_pattern``
recognises the simple single-comparison patterns that map one-to-one onto an
observable; anything else stays a ``stix-pattern`` (hunting context, never enforcement).
"""

from __future__ import annotations

import re

from haidr_tix.domain import Observable, ObservableType

UA_PATH = "network-traffic:extensions.'http-request-ext'.request_header.'User-Agent'"

_HASH_NAMES = {
    ObservableType.FILE_MD5: "MD5",
    ObservableType.FILE_SHA1: "SHA-1",
    ObservableType.FILE_SHA256: "SHA-256",
    ObservableType.FILE_SHA512: "SHA-512",
}
_HASH_BY_NAME = {v.replace("-", "").upper(): k for k, v in _HASH_NAMES.items()}
_STR = r"'((?:[^'\\]|\\.)*)'"
_SIMPLE = re.compile(r"^\[\s*(ipv4-addr|ipv6-addr|domain-name|url):value\s*=\s*" + _STR + r"\s*\]$")
_HASH = re.compile(r"^\[\s*file:hashes\.(?:'([A-Za-z0-9-]+)'|([A-Za-z0-9-]+))\s*=\s*" + _STR + r"\s*\]$")
_UA = re.compile(
    r"^\[\s*network-traffic:extensions\.'http-request-ext'\.request_header\.'User-Agent'\s*(=|LIKE)\s*"
    + _STR
    + r"\s*\]$"
)


def escape_stix_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def unescape_stix_string(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def pattern_for(observable: Observable) -> str:
    """Canonical STIX 2.1 pattern for a canonical observable."""
    t, v = observable.type, observable.value
    if t in (ObservableType.IPV4, ObservableType.IPV6, ObservableType.DOMAIN, ObservableType.URL):
        return f"[{t.value}:value = '{escape_stix_string(v)}']"
    if t.is_hash:
        return f"[file:hashes.'{_HASH_NAMES[t]}' = '{v}']"
    if t is ObservableType.USER_AGENT:
        if v.endswith("*"):
            # STIX string literals only escape \\ and \'; '%' is rejected at normalization and
            # '_' (single-character wildcard in LIKE) can only make the match marginally broader.
            return f"[{UA_PATH} LIKE '{escape_stix_string(v[:-1])}%']"
        return f"[{UA_PATH} = '{escape_stix_string(v)}']"
    return v


def observable_from_pattern(pattern: str) -> Observable | None:
    """Map a simple equality pattern back to an observable; ``None`` if not simple."""
    p = pattern.strip()
    m = _SIMPLE.match(p)
    if m:
        return Observable(type=ObservableType(m.group(1)), value=unescape_stix_string(m.group(2)))
    m = _HASH.match(p)
    if m:
        name = (m.group(1) or m.group(2)).replace("-", "").upper()
        kind = _HASH_BY_NAME.get(name)
        if kind is None:
            return None
        return Observable(type=kind, value=unescape_stix_string(m.group(3)))
    m = _UA.match(p)
    if m:
        op, raw = m.group(1), unescape_stix_string(m.group(2))
        if op == "=":
            return Observable(type=ObservableType.USER_AGENT, value=raw)
        # LIKE 'prefix%' with no other wildcard -> prefix match
        if raw.endswith("%") and "%" not in raw[:-1]:
            return Observable(type=ObservableType.USER_AGENT, value=raw[:-1] + "*")
    return None


def validate_pattern(pattern: str) -> list[str]:
    """Validate a STIX 2.1 pattern with the official ``stix2-patterns`` library."""
    from stix2patterns.validator import run_validator

    try:
        errors = run_validator(pattern, stix_version="2.1")
    except Exception as exc:  # noqa: BLE001 - the validator raises a variety of parser errors
        return [f"pattern validator error: {exc}"]
    return [str(e) for e in errors]

"""Canonicalisation of observables.

``normalize_observable`` either returns a canonical :class:`Observable` or raises
:class:`NormalizationError`. It never guesses: ambiguous input such as wildcard
domains or CIDRs with host bits set is rejected.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from haidr_tix.domain import Observable, ObservableType


class NormalizationError(ValueError):
    """The value cannot be canonicalised for the requested type."""


_HASH_LENGTHS = {
    ObservableType.FILE_MD5: 32,
    ObservableType.FILE_SHA1: 40,
    ObservableType.FILE_SHA256: 64,
    ObservableType.FILE_SHA512: 128,
}
_HEX = re.compile(r"^[0-9a-f]+$")
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
MAX_URL_LENGTH = 4096
MAX_USER_AGENT_LENGTH = 1024


def refang(value: str) -> str:
    """Undo common defanging: ``hxxp``, ``[.]``, ``(.)``, ``[:]``, ``[at]``."""
    v = value.strip()
    v = re.sub(r"^hxxp", "http", v, flags=re.IGNORECASE)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("[:]", ":"), ("[://]", "://")):
        v = v.replace(a, b)
    return v


def _normalize_ip(value: str, version: int) -> str:
    v = refang(value)
    try:
        if "/" in v:
            net = ipaddress.ip_network(v, strict=True)
            if net.version != version:
                raise NormalizationError(f"expected IPv{version}, got IPv{net.version}")
            if net.prefixlen == net.max_prefixlen:
                return str(net.network_address)
            return str(net)
        addr = ipaddress.ip_address(v)
    except NormalizationError:
        raise
    except ValueError as exc:
        raise NormalizationError(f"invalid IPv{version} value {value!r}: {exc}") from exc
    if addr.version != version:
        raise NormalizationError(f"expected IPv{version}, got IPv{addr.version}")
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        raise NormalizationError("IPv4-mapped IPv6 addresses are ambiguous; use the IPv4 form")
    return str(addr)


def normalize_domain(value: str) -> str:
    v = refang(value).lower().rstrip(".")
    if not v or len(v) > 253:
        raise NormalizationError("domain is empty or longer than 253 characters")
    if any(c in v for c in "/:@ ?#*\\"):
        raise NormalizationError(
            f"not a bare domain name (wildcards, ports and paths are rejected): {value!r}"
        )
    try:
        ascii_v = v.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise NormalizationError(f"invalid internationalised domain {value!r}: {exc}") from exc
    labels = ascii_v.split(".")
    if len(labels) < 2:
        raise NormalizationError(f"single-label names are ambiguous: {value!r}")
    if not all(_LABEL.match(label) for label in labels):
        raise NormalizationError(f"invalid domain label in {value!r}")
    tld = labels[-1]
    if not (tld.isalpha() or tld.startswith("xn--")):
        raise NormalizationError(f"invalid top-level domain in {value!r}")
    return ascii_v


def normalize_url(value: str) -> str:
    v = refang(value)
    if len(v) > MAX_URL_LENGTH or _CONTROL.search(v):
        raise NormalizationError("URL too long or contains control characters")
    parts = urlsplit(v)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https", "ftp"}:
        raise NormalizationError(f"unsupported URL scheme {parts.scheme!r}")
    if not parts.hostname:
        raise NormalizationError("URL has no host")
    host = parts.hostname
    try:
        ip = ipaddress.ip_address(host)
        host_c = f"[{ip}]" if ip.version == 6 else str(ip)
    except ValueError:
        host_c = normalize_domain(host)
    try:
        port = parts.port
    except ValueError as exc:
        raise NormalizationError(f"invalid port in URL: {exc}") from exc
    default_port = {"http": 80, "https": 443, "ftp": 21}[scheme]
    netloc = host_c if port in (None, default_port) else f"{host_c}:{port}"
    if parts.username or parts.password:
        raise NormalizationError("URLs with embedded credentials are rejected")
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def normalize_hash(kind: ObservableType, value: str) -> str:
    v = value.strip().lower()
    expected = _HASH_LENGTHS[kind]
    if len(v) != expected or not _HEX.match(v):
        raise NormalizationError(f"{kind.value} must be {expected} hex characters")
    return v


def normalize_user_agent(value: str) -> str:
    v = value.strip()
    if not v:
        raise NormalizationError("empty user agent")
    if len(v) > MAX_USER_AGENT_LENGTH or _CONTROL.search(v):
        raise NormalizationError("user agent too long or contains control characters")
    if "*" in v[:-1]:
        raise NormalizationError("only a single trailing '*' (prefix match) is supported in user agents")
    if v == "*":
        raise NormalizationError("a bare '*' user agent matches everything")
    if v.endswith("*") and "%" in v:
        raise NormalizationError("'%' cannot be expressed in a STIX LIKE prefix pattern")
    return v


def normalize_stix_pattern(value: str) -> str:
    from haidr_tix.normalization.patterns import validate_pattern

    v = value.strip()
    errors = validate_pattern(v)
    if errors:
        raise NormalizationError("invalid STIX pattern: " + "; ".join(errors))
    return v


def normalize_observable(observable_type: ObservableType | str, value: str) -> Observable:
    """Return the canonical form of ``value`` for ``observable_type``."""
    try:
        t = ObservableType(observable_type)
    except ValueError as exc:
        raise NormalizationError(f"unsupported observable type {observable_type!r}") from exc
    if not isinstance(value, str):
        raise NormalizationError("value must be a string")
    if t is ObservableType.IPV4:
        v = _normalize_ip(value, 4)
    elif t is ObservableType.IPV6:
        v = _normalize_ip(value, 6)
    elif t is ObservableType.DOMAIN:
        v = normalize_domain(value)
    elif t is ObservableType.URL:
        v = normalize_url(value)
    elif t.is_hash:
        v = normalize_hash(t, value)
    elif t is ObservableType.USER_AGENT:
        v = normalize_user_agent(value)
    else:
        v = normalize_stix_pattern(value)
    return Observable(type=t, value=v)

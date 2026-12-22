from __future__ import annotations

import pytest

from haidr_tix.domain import ObservableType
from haidr_tix.validation.rules import ENFORCEMENT_BLOCKING_FLAGS, ValidationPolicy, validate_observable

T = ObservableType


@pytest.mark.parametrize(
    ("kind", "value", "flag"),
    [
        (T.IPV4, "10.1.2.3", "non_routable"),
        (T.IPV4, "127.0.0.1", "non_routable"),
        (T.IPV4, "169.254.10.10", "non_routable"),
        (T.IPV4, "224.0.0.1", "non_routable"),
        (T.IPV4, "100.64.1.1", "non_routable"),  # CGNAT
        (T.IPV6, "fe80::1", "non_routable"),
        (T.IPV4, "203.0.113.5", "documentation_address"),
        (T.IPV4, "8.8.8.8", "protected"),
        (T.IPV4, "168.63.129.16", "protected"),
        (T.DOMAIN, "login.microsoftonline.com", "protected"),
        (T.DOMAIN, "x.webhook.site", "shared_infrastructure"),
        (T.DOMAIN, "evil.trycloudflare.com", "shared_infrastructure"),
        (T.DOMAIN, "bad.example.com", "reserved_name"),
        (T.URL, "https://webhook.site/abc", "shared_infrastructure"),
        (T.URL, "http://10.0.0.5/x", "non_routable"),
        (T.USER_AGENT, "curl/8.5.0", "generic_user_agent"),
        (T.USER_AGENT, "python-requests/2.32", "generic_user_agent"),
        (T.USER_AGENT, "Mozilla/5.0 zgrab/0.x", "legitimate_scanner"),
        (T.USER_AGENT, "artex-enrich/*", "prefix_match"),
        (T.STIX_PATTERN, "[file:name LIKE 'artex-probe-%']", "complex_pattern"),
        (T.IPV4, "198.51.100.0/24", "cidr_requires_review"),
    ],
)
def test_flags(kind: ObservableType, value: str, flag: str) -> None:
    res = validate_observable(kind, value)
    assert res.ok, res.errors
    assert flag in res.flags


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        (T.IPV4, "203.0.0.0/16"),
        (T.IPV6, "2001:db8::/32"),
        (T.IPV4, "not-an-ip"),
        (T.FILE_SHA256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ],
)
def test_rejections(kind: ObservableType, value: str) -> None:
    res = validate_observable(kind, value)
    assert not res.ok
    assert res.errors


def test_unknown_specific_ua_is_clean() -> None:
    res = validate_observable(T.USER_AGENT, "norma/1.0")
    assert res.ok and res.flags == []


def test_test_mode_allows_documentation_ranges() -> None:
    policy = ValidationPolicy(allow_reserved_for_tests=True)
    assert validate_observable(T.IPV4, "203.0.113.5", policy).flags == []
    assert validate_observable(T.DOMAIN, "bad.example.com", policy).flags == []


def test_configurable_cidr_threshold() -> None:
    policy = ValidationPolicy(min_ipv4_prefix=16, allow_reserved_for_tests=True)
    assert validate_observable(T.IPV4, "198.51.0.0/16", policy).ok


def test_blocking_flags_cover_safety_cases() -> None:
    for f in (
        "protected",
        "non_routable",
        "shared_infrastructure",
        "generic_user_agent",
        "legitimate_scanner",
    ):
        assert f in ENFORCEMENT_BLOCKING_FLAGS

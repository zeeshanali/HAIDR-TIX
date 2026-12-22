from __future__ import annotations

import pytest

from haidr_tix.domain import EvidenceRef, Observable, ObservableType
from haidr_tix.normalization.observables import NormalizationError, normalize_observable, refang
from haidr_tix.normalization.patterns import observable_from_pattern, pattern_for, validate_pattern

T = ObservableType


@pytest.mark.parametrize(
    ("kind", "raw", "expected"),
    [
        (T.IPV4, " 203.0.113.7 ", "203.0.113.7"),
        (T.IPV4, "203[.]0[.]113[.]7", "203.0.113.7"),
        (T.IPV4, "203.0.113.0/24", "203.0.113.0/24"),
        (T.IPV4, "203.0.113.9/32", "203.0.113.9"),
        (T.IPV6, "2001:DB8:0:0::1", "2001:db8::1"),
        (T.DOMAIN, "Bad.Example.COM.", "bad.example.com"),
        (T.DOMAIN, "bad[.]example[.]org", "bad.example.org"),
        (T.DOMAIN, "bücher.example", "xn--bcher-kva.example"),
        (T.URL, "hxxps://Bad.Example.com:443/a/b?x=1#frag", "https://bad.example.com/a/b?x=1"),
        (T.URL, "http://203.0.113.5:8080", "http://203.0.113.5:8080/"),
        (T.FILE_SHA256, "A" * 64, "a" * 64),
        (T.FILE_MD5, "0123456789ABCDEF0123456789abcdef", "0123456789abcdef0123456789abcdef"),
        (T.USER_AGENT, " artex-enrich/* ", "artex-enrich/*"),
    ],
)
def test_normalize_ok(kind: ObservableType, raw: str, expected: str) -> None:
    assert normalize_observable(kind, raw).value == expected


@pytest.mark.parametrize(
    ("kind", "raw"),
    [
        (T.IPV4, "203.0.113.300"),
        (T.IPV4, "203.0.113.1/24"),  # host bits set: ambiguous
        (T.IPV4, "2001:db8::1"),
        (T.IPV6, "203.0.113.1"),
        (T.IPV6, "::ffff:203.0.113.1"),
        (T.DOMAIN, "*.example.com"),
        (T.DOMAIN, "localhost"),
        (T.DOMAIN, "example.com/path"),
        (T.DOMAIN, "-bad.example.com"),
        (T.URL, "javascript:alert(1)"),
        (T.URL, "https://user:pass@example.com/"),
        (T.URL, "https:///nohost"),
        (T.FILE_SHA256, "abc"),
        (T.FILE_SHA1, "z" * 40),
        (T.USER_AGENT, "*"),
        (T.USER_AGENT, "a*b"),
        (T.USER_AGENT, "bad\x00ua"),
        (T.USER_AGENT, "100%/*"),
        (T.STIX_PATTERN, "[ipv4-addr:value = '1.2.3.4'"),
    ],
)
def test_normalize_rejects(kind: ObservableType, raw: str) -> None:
    with pytest.raises(NormalizationError):
        normalize_observable(kind, raw)


def test_unsupported_type() -> None:
    with pytest.raises(NormalizationError):
        normalize_observable("email-addr", "a@example.com")


def test_refang() -> None:
    assert refang("hxxp://a[.]b(.)c[:]80") == "http://a.b.c:80"


@pytest.mark.parametrize(
    "obs",
    [
        Observable(type=T.IPV4, value="203.0.113.7"),
        Observable(type=T.IPV6, value="2001:db8::1"),
        Observable(type=T.DOMAIN, value="bad.example.com"),
        Observable(type=T.URL, value="https://bad.example.com/it's"),
        Observable(type=T.FILE_SHA256, value="a" * 64),
        Observable(type=T.FILE_SHA1, value="b" * 40),
        Observable(type=T.USER_AGENT, value="norma/1.0"),
        Observable(type=T.USER_AGENT, value="artex-enrich/*"),
        Observable(type=T.USER_AGENT, value="odd_ua/2.0 (x'y)*"),
    ],
)
def test_pattern_round_trip_and_valid(obs: Observable) -> None:
    pattern = pattern_for(obs)
    assert validate_pattern(pattern) == []
    assert observable_from_pattern(pattern) == obs


def test_complex_pattern_is_not_simple() -> None:
    p = "[file:name LIKE 'artex-probe-%']"
    assert validate_pattern(p) == []
    assert observable_from_pattern(p) is None
    assert observable_from_pattern("[url:value LIKE '%/zzz%']") is None


def test_evidence_key_dedupes_same_report() -> None:
    a = EvidenceRef(source_name="Vendor", url="https://www.Example.com/report/")
    b = EvidenceRef(source_name="Other feed citing it", url="http://example.com/report?utm=x")
    assert a.evidence_key == b.evidence_key

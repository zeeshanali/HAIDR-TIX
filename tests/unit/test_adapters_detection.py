"""Wazuh, Splunk, Elastic, Suricata, Defender XDR, MISP, OpenCTI and generic adapters."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
from typing import Any

import pytest

from haidr_tix.adapters.base import AdapterError, get_adapter, load_records
from haidr_tix.adapters.defender_xdr import CSV_HEADER, DefenderXdrAdapter
from haidr_tix.adapters.suricata import allocate_sids, check_rules_text, content_escape
from haidr_tix.adapters.wazuh import parse_access_log, parse_cdb, render_cdb, simulate
from haidr_tix.domain import ObservableType, Tier
from tests.unit.adapters_factory import NOW, mixed_records, rec


def _art(proposal: Any, path: str) -> str:
    return next(a.content for a in proposal.artifacts if a.path == path)


# ------------------------------------------------------------------ Wazuh
def test_wazuh_cdb_lists_and_rule_ids() -> None:
    p = get_adapter("wazuh")(now=NOW).transform(mixed_records())
    ips = parse_cdb(_art(p, "etc/lists/haidr-tix-ip"))
    assert "203.0.113.10" in ips and "2001:db8::10" in ips
    assert len([k for k in ips if k.startswith("198.51.100.")]) == 16  # /28 expanded
    assert '"2001:db8::10":' in _art(p, "etc/lists/haidr-tix-ip")  # IPv6 keys quoted
    rules = _art(p, "etc/rules/haidr_tix_rules.xml")
    ids = [int(x.split('"')[0]) for x in rules.split('rule id="')[1:]]
    assert ids == list(range(100500, 100507)) and all(100000 <= i <= 120000 for i in ids)
    assert "active-response" not in rules.lower()
    assert "<rule_include>" not in _art(p, "ossec.conf.snippet.xml").replace("separate <rule_include>", "")


def test_wazuh_simulation_with_synthetic_logs() -> None:
    p = get_adapter("wazuh")(now=NOW).transform(mixed_records())
    lines = [
        '203.0.113.10 - - [22/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "x"',
        '198.51.100.7 - - [22/Dec/2026:12:00:01 +0000] "GET /a HTTP/1.1" 404 0 "-" "x"',
        '192.0.2.44 - - [22/Dec/2026:12:00:02 +0000] "GET / HTTP/1.1" 200 512 "-" "x"',
        "not an access log line",
    ]
    events = [e for e in (parse_access_log(line) for line in lines) if e]
    events += [
        {"groups": ["firewall"], "fields": {"srcip": "192.0.2.1", "dstip": "2001:db8::10"}},
        {"groups": ["syscheck"], "fields": {"sha256_after": "a" * 64}},
        {"groups": ["sysmon_event_22"], "fields": {"win.eventdata.queryName": "bad.example.com"}},
        {"groups": ["sysmon_event_22"], "fields": {"win.eventdata.queryName": "good.example.com"}},
        {"groups": ["web"], "fields": {"srcip": "8.8.8.8"}},  # protected: excluded from the lists
    ]
    assert len(events) == 8
    hits = simulate(p, events)
    assert hits == [(0, 100500), (1, 100500), (3, 100502), (4, 100503), (5, 100506)]


def test_wazuh_cdb_roundtrip_and_rejects_bad_keys() -> None:
    mapping = {"2001:db8::1": "v", "203.0.113.1": "v"}
    assert parse_cdb(render_cdb(mapping)) == mapping
    with pytest.raises(AdapterError):
        render_cdb({'bad"key': "v"})
    with pytest.raises(AdapterError):
        simulate(get_adapter("splunk")(now=NOW).transform([]), [])


def test_wazuh_large_cidr_excluded() -> None:
    p = get_adapter("wazuh")(now=NOW).transform([rec("198.51.100.0/23")])
    assert not p.entries and "max_cidr_expand" in p.excluded[0].reason


# ------------------------------------------------------------------ Splunk
def test_splunk_lookups_and_disabled_searches() -> None:
    p = get_adapter("splunk")(now=NOW).transform(mixed_records())
    ip_rows = list(csv.DictReader(io.StringIO(_art(p, "haidr_tix_ti/lookups/haidr_tix_ip.csv"))))
    assert {r["ip"] for r in ip_rows} >= {"203.0.113.10/32", "198.51.100.0/28", "2001:db8::10/128"}
    assert all(int(r["expires"]) > NOW.timestamp() for r in ip_rows)
    ua = list(csv.DictReader(io.StringIO(_art(p, "haidr_tix_ti/lookups/haidr_tix_useragent.csv"))))
    assert {r["http_user_agent"] for r in ua} == {"artex-enrich/*", "norma/1.0"}
    transforms = _art(p, "haidr_tix_ti/default/transforms.conf")
    assert "match_type = CIDR(ip)" in transforms and "match_type = WILDCARD(http_user_agent)" in transforms
    searches = _art(p, "haidr_tix_ti/default/savedsearches.conf")
    stanzas = searches.count("\n[")
    assert stanzas == 5 and searches.count("disabled = 1") == stanzas
    assert "datamodel=Network_Traffic" in searches and "`haidr_tix_active(src)`" in searches


def test_splunk_lookup_values_not_formula_mangled() -> None:
    p = get_adapter("splunk")(now=NOW).transform([rec("-probe/2", ObservableType.USER_AGENT)])
    assert "\n-probe/2," in _art(p, "haidr_tix_ti/lookups/haidr_tix_useragent.csv")


def test_splunk_excludes_inner_wildcard_user_agent() -> None:
    p = get_adapter("splunk")(now=NOW).transform([rec("a*b", ObservableType.USER_AGENT)])
    assert not p.entries and "WILDCARD" in p.excluded[0].reason


# ------------------------------------------------------------------ Elastic
def test_elastic_ecs_documents() -> None:
    p = get_adapter("elastic")(now=NOW).transform(mixed_records())
    docs = [json.loads(line) for line in _art(p, "indicators.ndjson").splitlines()]
    by_type = {d["threat"]["indicator"]["type"] for d in docs}
    assert by_type == {"ipv4-addr", "ipv6-addr", "domain-name", "url", "file"}
    ip = next(d for d in docs if d["threat"]["indicator"].get("ip") == "203.0.113.10")
    assert ip["threat"]["indicator"]["confidence"] == "High"
    assert ip["threat"]["indicator"]["marking"]["tlp"] == "CLEAR"
    assert ip["haidr_tix"]["valid_until"].startswith("2027-01-21")
    ctx = next(d for d in docs if d["threat"]["indicator"].get("ip") == "203.0.113.20")
    assert ctx["threat"]["indicator"]["confidence"] == "Medium"
    bulk = _art(p, "indicators.bulk.ndjson").splitlines()
    assert len(bulk) == 2 * len(docs) and json.loads(bulk[0]) == {
        "create": {"_index": "logs-ti_haidr_tix.indicator-default"}
    }
    rules = [json.loads(line) for line in _art(p, "rules/indicator-match.ndjson").splitlines()]
    assert rules and all(r["enabled"] is False and r["type"] == "threat_match" for r in rules)
    assert all('haidr_tix.valid_until >= "now"' in r["threat_query"] for r in rules)


# ------------------------------------------------------------------ Suricata
def test_suricata_rules_pass_checker_and_sid_range() -> None:
    records = [
        *mixed_records(),
        rec("http://bad.example.com/x?a=1", ObservableType.URL),
        rec("c" * 32, "file:md5"),
    ]
    p = get_adapter("suricata")(now=NOW).transform(records)
    rules = _art(p, "haidr-tix.rules")
    assert check_rules_text(rules) == []
    sids = [int(x.split(";")[0]) for x in rules.split("sid:")[1:]]
    assert sids and all(9_200_000 <= s <= 9_299_999 for s in sids) and len(sids) == len(set(sids))
    assert all(line.startswith("alert ") for line in rules.splitlines() if line and not line.startswith("#"))
    assert [base64.b64decode(x).decode() for x in _art(p, "haidr-tix-domains.lst").split()] == [
        "bad.example.com"
    ]
    assert _art(p, "haidr-tix-md5.txt") == "c" * 32 + "\n"
    https = {e.value: e.reason for e in p.excluded}["https://bad.example.com/payload"]
    assert "http://" in https


def test_suricata_is_deterministic() -> None:
    a = _art(get_adapter("suricata")(now=NOW).transform(mixed_records()), "haidr-tix.rules")
    b = _art(get_adapter("suricata")(now=NOW).transform(list(reversed(mixed_records()))), "haidr-tix.rules")
    assert a == b
    assert allocate_sids(["x", "y"]) == allocate_sids(["y", "x"])


def test_suricata_content_escaping_and_checker() -> None:
    assert content_escape('a"b;c\\d|e') == "a|22|b|3B|c|5C|d|7C|e"
    assert content_escape("x\té") == "x|09 C3 A9|"
    p = get_adapter("suricata")(now=NOW).transform([rec('evil";|\\ua*', ObservableType.USER_AGENT)])
    assert check_rules_text(_art(p, "haidr-tix.rules")) == []
    bad = [
        'alert http any any -> any any (msg:"x"; content:"a;b"; sid:9200001; rev:1;)',
        'drop ip any any -> any any (msg:"x"; sid:9200002; rev:1;)',
        'alert ip any any -> any any (msg:"x"; sid:1; rev:1;)',
        'alert ip 999.1.1.1 any -> any any (msg:"x"; sid:9200003; rev:1;)',
        'alert ip any any -> any any (msg:"x; sid:9200004; rev:1;)',
    ]
    for line in bad:
        assert check_rules_text(line), line


# ------------------------------------------------------------------ Defender XDR
def _defender_with_public_ips(monkeypatch: pytest.MonkeyPatch) -> DefenderXdrAdapter:
    """Synthetic tests use documentation ranges, which Defender rightly refuses: lift that one check."""
    monkeypatch.setattr(DefenderXdrAdapter, "_extra_exclusion", lambda self, r: None)
    return DefenderXdrAdapter(now=NOW)


def test_defender_csv_columns_audit_default(monkeypatch: pytest.MonkeyPatch) -> None:
    p = _defender_with_public_ips(monkeypatch).transform([*mixed_records(), rec("d" * 32, "file:md5")])
    rows = list(csv.DictReader(io.StringIO(_art(p, "indicators-audit-001.csv"))))
    assert tuple(rows[0].keys()) == CSV_HEADER
    assert {r["Action"] for r in rows} == {"Audit"}
    assert {r["IndicatorType"] for r in rows} == {"IpAddress", "DomainName", "Url", "FileSha1", "FileSha256"}
    assert all(r["ExpirationTime"].endswith(".0Z") for r in rows)
    assert all(r["Title"].startswith("HAIDR-TIX") for r in rows)
    block = list(csv.DictReader(io.StringIO(_art(p, "block-candidates-001.csv"))))
    assert {r["Action"] for r in block} == {"Block"}
    assert "203.0.113.20" not in {r["IndicatorValue"] for r in block}  # contextual tier
    reasons = {e.value: e.reason for e in p.excluded}
    assert "not supported" in reasons["d" * 32]  # no MD5 in Defender indicators


def test_defender_refuses_cidr_and_non_public() -> None:
    p = DefenderXdrAdapter(now=NOW).transform([rec("198.51.100.0/28"), rec("203.0.113.10")])
    reasons = sorted(e.reason for e in p.excluded)
    assert reasons == [
        "Defender IP indicators do not support CIDR ranges",
        "Defender IP indicators must be public addresses",
    ]


def test_defender_chunks_and_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(DefenderXdrAdapter, "_extra_exclusion", lambda self, r: None)
    records = [rec(f"198.51.100.{i}") for i in range(1, 8)]
    p = DefenderXdrAdapter({"batch_size": 3, "tenant_budget": 5}, now=NOW).transform(records)
    audits = sorted(a.path for a in p.artifacts if a.path.startswith("indicators-audit"))
    assert audits == ["indicators-audit-001.csv", "indicators-audit-002.csv", "indicators-audit-003.csv"]
    assert any(w.startswith("LIMIT EXCEEDED") for w in p.warnings)


def test_defender_diff_ignores_unmanaged(monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = _defender_with_public_ips(monkeypatch)
    p = adapter.transform(mixed_records())
    state = adapter.parse_current_state(
        {
            "value": [
                {
                    "id": "1",
                    "indicatorType": "DomainName",
                    "indicatorValue": "old.example.com",
                    "title": "HAIDR-TIX: x",
                },
                {
                    "id": "2",
                    "indicatorType": "DomainName",
                    "indicatorValue": "mine.example.org",
                    "title": "Ops",
                },
            ]
        }
    )
    assert state.metadata["unmanaged_ignored"] == 1
    cs = adapter.diff(p, state)
    assert cs.targets["DomainName"].remove == ["old.example.com"]
    removals = _art(cs, "removals.csv")
    assert "old.example.com,1" in removals and "mine.example.org" not in removals


# ------------------------------------------------------------------ MISP
def test_misp_event_and_feed() -> None:
    p = get_adapter("misp")(now=NOW).transform(mixed_records())
    event = json.loads(_art(p, "event.json"))["Event"]
    assert event["distribution"] == "0" and event["published"] is False
    attrs = {a["value"]: a for a in event["Attribute"]}
    assert attrs["203.0.113.10"]["to_ids"] is True and attrs["203.0.113.10"]["type"] == "ip-src"
    assert attrs["203.0.113.20"]["to_ids"] is False  # contextual tier
    assert attrs["203.0.113.21"]["to_ids"] is False  # shared infrastructure
    assert attrs["artex-enrich/*"]["to_ids"] is False  # prefix match
    assert attrs["a" * 64]["type"] == "sha256"
    manifest = json.loads(_art(p, "feed/manifest.json"))
    assert list(manifest) == [event["uuid"]]
    assert _art(p, f"feed/{event['uuid']}.json") == _art(p, "event.json")
    first = _art(p, "feed/hashes.csv").splitlines()[0].split(",")
    assert first[1] == event["uuid"] and len(first[0]) == 32
    expected = {hashlib.md5(v.encode(), usedforsecurity=False).hexdigest() for v in attrs}
    assert {line.split(",")[0] for line in _art(p, "feed/hashes.csv").splitlines()} == expected
    again = get_adapter("misp")(now=NOW).transform(mixed_records())
    assert json.loads(_art(again, "event.json"))["Event"]["uuid"] == event["uuid"]


# ------------------------------------------------------------------ OpenCTI
def test_opencti_package_uses_placeholders_and_stix() -> None:
    p = get_adapter("opencti")(now=NOW).transform(mixed_records())
    ingestion = json.loads(_art(p, "opencti-taxii-ingestion.json"))
    assert ingestion["ingestion_running"] is False and ingestion["version"] == "v21"
    assert ingestion["authentication_value"].startswith("<")
    bundle = json.loads(_art(p, "bundle.json"))
    assert bundle["type"] == "bundle"
    assert {o["type"] for o in bundle["objects"]} >= {"indicator", "identity", "marking-definition"}
    assert any("placeholders" in w for w in p.warnings)
    assert get_adapter("opencti").validate_config({"taxii_api_root": "ftp://example.com/"})


# ------------------------------------------------------------------ generic
def test_generic_roundtrip_and_enforcement_lists() -> None:
    p = get_adapter("generic")(now=NOW).transform(mixed_records())
    records = load_records(json.loads(_art(p, "indicators.json")))
    assert {r.stix_id for r in records} == {e.stix_id for e in p.entries}
    assert _art(p, "lists/ipv4.txt").split() == ["198.51.100.0/28", "203.0.113.10", "203.0.113.11"]
    assert _art(p, "lists/ipv6.txt").split() == ["2001:db8::10"]
    assert _art(p, "lists/domains.txt").split() == ["bad.example.com"]
    assert "8.8.8.8" not in _art(p, "lists/ipv4.txt")
    consume = _art(p, "CONSUME.md")
    assert "https://tix.haidr.net" in consume and "https://haidr.net" in consume and "proposed" in consume
    rows = list(csv.DictReader(io.StringIO(_art(p, "indicators.csv"))))
    assert len(rows) == len(p.entries)


def test_contextual_record_reaches_detection_not_enforcement() -> None:
    r = rec("203.0.113.60", tier=Tier.CONTEXTUAL, confidence=70)
    assert get_adapter("splunk")(now=NOW).transform([r]).entries
    assert not get_adapter("cloud_armor")(now=NOW).transform([r]).entries

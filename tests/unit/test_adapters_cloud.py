"""AWS WAF, Cloud Armor, Azure Firewall and Azure WAF adapters (synthetic data, no cloud calls)."""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

import pytest

from haidr_tix.adapters.azure_firewall import assess_firewall_policy
from haidr_tix.adapters.azure_firewall.adapter import _QUERIES, _TI_LET
from haidr_tix.adapters.base import AdapterError, get_adapter
from haidr_tix.domain import ObservableType
from tests.unit.adapters_factory import NOW, mixed_records, rec


def _art(proposal: Any, path: str) -> str:
    return next(a.content for a in proposal.artifacts if a.path == path)


# ------------------------------------------------------------------ AWS WAF
def test_aws_separates_ipv4_ipv6_and_chunks() -> None:
    p = get_adapter("aws_waf")({"max_addresses_per_set": 2}, now=NOW).transform(mixed_records())
    assert p.desired == {
        "haidr-tix-ipv4": ["198.51.100.0/28", "203.0.113.10/32"],
        "haidr-tix-ipv4-02": ["203.0.113.11/32"],
        "haidr-tix-ipv6": ["2001:db8::10/128"],
    }
    body = json.loads(_art(p, "ipsets/haidr-tix-ipv6.create.json"))
    assert body["IPAddressVersion"] == "IPV6" and body["Addresses"] == ["2001:db8::10/128"]
    count_rule = json.loads(_art(p, "rules/count-mode-rule.json"))
    assert "Count" in count_rule["Action"]
    assert len(count_rule["Statement"]["OrStatement"]["Statements"]) == 3


def test_aws_commands_guarded_and_no_real_ids() -> None:
    p = get_adapter("aws_waf")(now=NOW).transform(mixed_records())
    script = _art(p, "commands.sh")
    assert "HAIDR_TIX_REVIEWED" in script
    rule = _art(p, "rules/block-mode-rule.json")
    assert "REPLACE_WITH_ACCOUNT_ID" in rule


def _get_ip_set(name: str, addresses: list[str], lock: str | None = "lock-1") -> dict[str, Any]:
    out: dict[str, Any] = {
        "IPSet": {"Name": name, "Id": "ipset-id-1", "ARN": "arn:example", "Addresses": addresses},
    }
    if lock:
        out["LockToken"] = lock
    return out


def test_aws_update_requires_lock_token() -> None:
    adapter = get_adapter("aws_waf")(now=NOW)
    p = adapter.transform(mixed_records())
    no_lock = adapter.parse_current_state(_get_ip_set("haidr-tix-ipv4", ["203.0.113.10/32"], lock=None))
    with pytest.raises(AdapterError, match="LockToken"):
        adapter.diff(p, no_lock)
    state = adapter.parse_current_state([_get_ip_set("haidr-tix-ipv4", ["203.0.113.10/32", "192.0.2.5/32"])])
    cs = adapter.diff(p, state)
    update = json.loads(next(a.content for a in cs.artifacts if a.path == "haidr-tix-ipv4.update.json"))
    assert update["LockToken"] == "lock-1"
    assert update["Addresses"] == ["198.51.100.0/28", "203.0.113.10/32", "203.0.113.11/32"]
    plan = adapter.plan_rollback(cs, state)
    restore = json.loads(
        next(a.content for a in plan.artifacts if a.path.endswith("haidr-tix-ipv4.update.json"))
    )
    assert restore["Addresses"] == ["192.0.2.5/32", "203.0.113.10/32"]
    assert any(a.path.endswith("haidr-tix-ipv6.delete.txt") for a in plan.artifacts)


def test_aws_limit_exceeded_is_an_error() -> None:
    records = [rec(f"198.51.100.{i}") for i in range(1, 102)]
    adapter = get_adapter("aws_waf")({"max_addresses_per_set": 1}, now=NOW)
    report = adapter.compatibility(records)
    assert not report.ok and "101 IP sets needed" in report.limit_errors[0]
    assert adapter.compatibility(records[:5]).ok
    proposal = adapter.transform(records)
    assert any(w.startswith("LIMIT EXCEEDED") for w in proposal.warnings)


# ------------------------------------------------------------------ Cloud Armor
def test_cloud_armor_preview_by_default() -> None:
    p = get_adapter("cloud_armor")(now=NOW).transform(mixed_records())
    preview = json.loads(_art(p, "security-policy-rule.preview.json"))
    enforce = json.loads(_art(p, "security-policy-rule.enforce.json"))
    assert preview["preview"] is True and enforce["preview"] is False
    assert "evaluateAddressGroup('haidr-tix-ipv4', origin.ip)" in preview["match"]["expr"]["expression"]
    group = json.loads(_art(p, "address-groups/haidr-tix-ipv6.json"))
    assert group["type"] == "IPV6" and group["purpose"] == ["CLOUD_ARMOR"]
    assert group["capacity"] >= len(group["items"])
    assert "--preview" in _art(p, "commands.sh")


def test_cloud_armor_basic_rules_chunk_ten_ranges() -> None:
    records = [rec(f"198.51.100.{i}") for i in range(1, 24)]
    p = get_adapter("cloud_armor")({"use_address_groups": False}, now=NOW).transform(records)
    rules = json.loads(_art(p, "security-policy-rules.basic.preview.json"))
    assert [len(r["match"]["config"]["srcIpRanges"]) for r in rules] == [10, 10, 3]
    assert all(r["preview"] is True for r in rules)
    assert len({r["priority"] for r in rules}) == 3


def test_cloud_armor_protected_networks_excluded() -> None:
    p = get_adapter("cloud_armor")({"protected_networks": ["203.0.113.0/24"]}, now=NOW).transform(
        mixed_records()
    )
    assert all(not e.value.startswith("203.0.113.") for e in p.entries)
    assert any("protected" in e.reason for e in p.excluded if e.value == "203.0.113.10")


def test_cloud_armor_shell_values_quoted() -> None:
    with pytest.raises(AdapterError):
        get_adapter("cloud_armor")({"project": "x; rm -rf /"})


# ------------------------------------------------------------------ Azure Firewall
def test_azure_firewall_artifacts() -> None:
    p = get_adapter("azure_firewall")(now=NOW).transform(mixed_records())
    assert p.desired["haidr-tix-ipgroup-01"] == ["198.51.100.0/28", "203.0.113.10", "203.0.113.11"]
    reasons = {e.value: e.reason for e in p.excluded}
    assert "2001:db8::10" in reasons  # IPv6 unsupported in IP Groups
    assert "https://bad.example.com/payload" in reasons  # needs Premium URL filtering
    arm = json.loads(_art(p, "ip-groups.json"))
    assert arm["resources"][0]["type"] == "Microsoft.Network/ipGroups"
    rcg = json.loads(_art(p, "rule-collection-group.json"))
    assert "destinationIpGroups" in json.dumps(rcg)
    premium = get_adapter("azure_firewall")({"premium_url_filtering": True}, now=NOW).transform(
        mixed_records()
    )
    assert premium.desired["application-rule-urls"] == ["bad.example.com/payload"]


def test_correlation_kql_is_standalone_and_escaped() -> None:
    p = get_adapter("azure_firewall")(now=NOW).transform(mixed_records())
    kql = _art(p, "correlation.kql")
    assert 'trim_end(@"\\.", tolower(QueryName))' in kql
    assert kql.count("let lookback") == len(_QUERIES) == 4
    assert "ThreatIntelIndicators" in _TI_LET and "Revoked == false" in _TI_LET
    for query in _QUERIES.values():
        assert query.startswith("let lookback") and "{ti}" in query
        assert query.count("(") == query.count(")")


def _fw_policy(**props: Any) -> dict[str, Any]:
    base = {
        "name": "fw-policy-example",
        "properties": {
            "sku": {"tier": "Premium"},
            "threatIntelMode": "Deny",
            "intrusionDetection": {"mode": "Deny"},
            "dnsSettings": {"enableProxy": True},
            "transportSecurity": {"certificateAuthority": {"name": "ca"}},
        },
    }
    base["properties"].update(props)
    return base


def test_assess_clean_policy_has_no_high_findings() -> None:
    report = assess_firewall_policy(_fw_policy())
    assert not [f for f in report.findings if f.severity in ("high", "medium")]
    assert "No findings" in report.to_markdown() or report.findings


def test_assess_flags_weak_settings() -> None:
    weak = _fw_policy(threatIntelMode="Off", sku={"tier": "Standard"}, dnsSettings={"enableProxy": False})
    ids = {f.id for f in assess_firewall_policy(weak).findings}
    assert {"AZFW-TI-01", "AZFW-IDPS-01", "AZFW-DNS-01"} <= ids
    alert = _fw_policy(threatIntelMode="Alert", intrusionDetection={"mode": "Alert"})
    ids = {f.id for f in assess_firewall_policy(alert).findings}
    assert {"AZFW-TI-02", "AZFW-IDPS-03"} <= ids
    with pytest.raises(AdapterError):
        assess_firewall_policy(["not", "a", "policy"])


# ------------------------------------------------------------------ Azure WAF
def _waf_policy() -> dict[str, Any]:
    return {
        "name": "waf-example",
        "properties": {
            "policySettings": {"mode": "Prevention", "state": "Enabled"},
            "managedRules": {
                "managedRuleSets": [{"ruleSetType": "OWASP", "ruleSetVersion": "3.2"}],
                "exclusions": [{"matchVariable": "RequestHeaderNames", "selector": "x-example"}],
            },
            "customRules": [
                {
                    "name": "OperatorAllowList",
                    "priority": 10,
                    "ruleType": "MatchRule",
                    "action": "Allow",
                    "matchConditions": [
                        {
                            "matchVariables": [{"variableName": "RemoteAddr"}],
                            "operator": "IPMatch",
                            "matchValues": ["192.0.2.0/24"],
                        }
                    ],
                },
                {"name": "HaidrTixIp401", "priority": 11, "action": "Block", "matchConditions": []},
            ],
        },
    }


def _strip_haidr(policy: dict[str, Any]) -> bytes:
    clone = copy.deepcopy(policy)
    clone["properties"]["customRules"] = [
        r for r in clone["properties"]["customRules"] if not r["name"].startswith("HaidrTix")
    ]
    return json.dumps(clone, sort_keys=True).encode()


def test_azure_waf_merge_preserves_everything_else() -> None:
    adapter = get_adapter("azure_waf")(now=NOW)
    p = adapter.transform(mixed_records())
    original = _waf_policy()
    merged, report = adapter.merge_into_policy(original, p.desired, "Log")
    assert hashlib.sha256(_strip_haidr(merged)).digest() == hashlib.sha256(_strip_haidr(original)).digest()
    assert merged["properties"]["managedRules"] == original["properties"]["managedRules"]
    assert report["preserved_custom_rules"] == ["OperatorAllowList"]
    assert report["replaced_haidr_rules"] == ["HaidrTixIp401"]
    priorities = [r["priority"] for r in merged["properties"]["customRules"]]
    assert len(priorities) == len(set(priorities)) and 10 in priorities
    assert all(
        r["action"] == "Log" for r in merged["properties"]["customRules"] if r["name"].startswith("Haidr")
    )
    assert original == _waf_policy()  # input untouched


def test_azure_waf_diff_produces_merged_policies() -> None:
    adapter = get_adapter("azure_waf")(now=NOW)
    p = adapter.transform(mixed_records())
    state = adapter.parse_current_state(_waf_policy())
    cs = adapter.diff(p, state)
    paths = {a.path for a in cs.artifacts}
    assert {"policy.merged.log.json", "policy.merged.block.json", "merge-report.log.json"} <= paths


def test_azure_waf_user_agent_conditions() -> None:
    p = get_adapter("azure_waf")(now=NOW).transform(mixed_records())
    rules = json.loads(_art(p, "custom-rules.log.json"))
    ua = [c for r in rules for c in r["matchConditions"] if c["operator"] in ("BeginsWith", "Equal")]
    assert {c["operator"] for c in ua} == {"BeginsWith", "Equal"}
    assert all(c["transforms"] == ["Lowercase"] for c in ua)
    assert all(r["action"] == "Log" for r in rules)


def test_azure_waf_app_gateway_priority_cap() -> None:
    with pytest.raises(AdapterError):
        get_adapter("azure_waf")({"priority_start": 101})
    records = [rec(f"198.51.100.{i}") for i in range(1, 5)] + [
        rec("probe-ua/1", ObservableType.USER_AGENT),
    ]
    adapter = get_adapter("azure_waf")({"priority_start": 99, "max_ip_values_per_condition": 1}, now=NOW)
    with pytest.raises(AdapterError):
        adapter.transform(records)

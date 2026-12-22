"""Validators (negative cases) and the subset simulators, run against the shipped rules."""

from __future__ import annotations

import copy
import json
from datetime import date
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from haidr_tix.detection_rules.loader import load_and_validate
from haidr_tix.detection_rules.schema import RuleMetadata
from haidr_tix.detection_rules.validators import azure_waf, kql, sigma, suricata, wazuh, yara, zeek
from haidr_tix.detection_rules.validators.suricata import SimulatedEvent

REPO = Path(__file__).resolve().parents[2]
DET = REPO / "detections"


def codes(findings) -> set[str]:
    return {f.code for f in findings.items}


def error_codes(findings) -> set[str]:
    return {f.code for f in findings.errors}


# ---------------------------------------------------------------------- KQL
TI_OK = """
let HaidrIdentity = "identity--eea46028-4a0c-5662-8b80-68cd56fecc09";
ThreatIntelIndicators
| summarize arg_max(TimeGenerated, *) by Id
| where IsActive == true and IsDeleted == false and Revoked == false
| where ValidUntil > now() and Confidence >= 80
| where tostring(Data.created_by_ref) == HaidrIdentity // haidr only
"""


def test_kql_good_ti_query_passes() -> None:
    assert kql.lint_query(TI_OK).items == []


@pytest.mark.parametrize(
    ("query", "code"),
    [
        ("ThreatIntelligenceIndicator | take 1", "kql-legacy-ti-table"),
        ("NotARealTable | take 1", "kql-unknown-table"),
        ('SigninLogs | where UserPrincipalName == "x', "kql-syntax"),
        ("SigninLogs | where (ResultType == 0", "kql-brackets"),
        ("SigninLogs\n|\n| take 1", "kql-empty-pipe"),
        ("", "kql-empty"),
        ("ThreatIntelIndicators | where IsActive == true", "ti-latest-version"),
    ],
)
def test_kql_linter_rejects(query: str, code: str) -> None:
    res = kql.lint_query(query)
    assert code in error_codes(res), codes(res)


def test_kql_ti_hygiene_requires_every_filter() -> None:
    for needle, code in (
        ("arg_max(TimeGenerated, *) by Id", "ti-latest-version"),
        ("IsActive == true", "ti-active"),
        ("Revoked == false", "ti-revoked"),
        ("ValidUntil > now()", "ti-expiry"),
        ("Confidence >= 80", "ti-confidence"),
    ):
        assert code in error_codes(kql.lint_query(TI_OK.replace(needle, "true"))), needle
    unscoped = TI_OK.replace("haidr only", "").replace("created_by_ref", "x").replace("HaidrIdentity", "Who")
    assert "ti-source-filter" in error_codes(kql.lint_query(unscoped))
    assert "ti-deleted" in codes(kql.lint_query(TI_OK.replace("IsDeleted == false and ", "")))


def test_kql_strings_and_comments_do_not_count_as_tables() -> None:
    q = 'SigninLogs // FakeTable here\n| where AppDisplayName == "union FakeTable"'
    tables, _ = kql.table_references(kql.strip_kql(q))
    assert tables == {"SigninLogs"}


def test_kql_table_references_follow_union_join_and_let() -> None:
    q = (
        "let X = AuditLogs | take 1;\n"
        "union isfuzzy=true (SigninLogs | take 1), AADServicePrincipalSignInLogs\n"
        "| join kind=inner X on $left.A == $right.B\n"
        "| join kind=leftouter (W3CIISLog | take 1) on A\n"
        "| lookup AppServiceHTTPLogs on A"
    )
    tables, lets = kql.table_references(kql.strip_kql(q))
    assert tables - lets == {
        "AuditLogs",
        "SigninLogs",
        "AADServicePrincipalSignInLogs",
        "W3CIISLog",
        "AppServiceHTTPLogs",
    }


def test_kql_platform_allow_lists_differ() -> None:
    assert kql.lint_query("EntraIdSpnSignInEvents | take 1", platform="defender_xdr").ok
    assert not kql.lint_query("EntraIdSpnSignInEvents | take 1", platform="sentinel").ok


def _sentinel_rule() -> dict:
    doc = yaml.safe_load((DET / "sentinel" / "HAIDR-SEN-0006-password-spray.yaml").read_text())
    doc.pop("haidr")
    return doc


def test_sentinel_rule_lint_passes_and_detects_problems() -> None:
    assert kql.lint_sentinel_rule(_sentinel_rule()).ok
    cases = {
        "id": ("not-a-guid", "sentinel-id"),
        "kind": ("NRT", "sentinel-kind"),
        "severity": ("Critical", "sentinel-severity"),
        "triggerOperator": ("GreaterThan", "sentinel-trigger"),
        "queryFrequency": ("PT1M", "sentinel-duration"),
        "queryPeriod": ("P15D", "sentinel-duration"),
        "tactics": (["NotATactic"], "sentinel-tactics"),
        "relevantTechniques": (["X1234"], "sentinel-techniques"),
        "entityMappings": ([], "sentinel-entities"),
    }
    for key, (value, code) in cases.items():
        rule = copy.deepcopy(_sentinel_rule())
        rule[key] = value
        assert code in error_codes(kql.lint_sentinel_rule(rule)), key
    rule = _sentinel_rule()
    rule["queryFrequency"], rule["queryPeriod"] = "PT2H", "PT1H"
    assert "sentinel-duration" in error_codes(kql.lint_sentinel_rule(rule))
    rule = _sentinel_rule()
    del rule["query"]
    assert "sentinel-missing-field" in error_codes(kql.lint_sentinel_rule(rule))
    rule = _sentinel_rule()
    rule["entityMappings"][0]["fieldMappings"][0]["columnName"] = "ColumnNotInQuery"
    assert "kql-entity-column" in error_codes(kql.lint_sentinel_rule(rule))


def test_loader_flags_undeclared_telemetry_and_mismatched_metadata(tmp_path: Path) -> None:
    src = (DET / "sentinel" / "HAIDR-SEN-0006-password-spray.yaml").read_text()
    (tmp_path / "sentinel").mkdir()
    doc = yaml.safe_load(src)
    doc["query"] = doc["query"] + "| join kind=inner (AuditLogs | take 1) on $left.A == $right.A\n"
    doc["version"] = "9.9.9"
    doc["relevantTechniques"] = ["T1110.003", "T1078"]
    (tmp_path / "sentinel" / "rule.yaml").write_text(yaml.safe_dump(doc, sort_keys=False))
    _, findings = load_and_validate(tmp_path)
    found = error_codes(findings)
    assert {"telemetry-undeclared", "sentinel-version", "sentinel-techniques"} <= found


def test_loader_requires_sidecar_metadata(tmp_path: Path) -> None:
    (tmp_path / "sigma").mkdir()
    (tmp_path / "sigma" / "x.yml").write_text(
        (DET / "sigma" / "haidr_aof_user_agent_prefixes.yml").read_text()
    )
    _, findings = load_and_validate(tmp_path)
    assert "metadata-missing" in error_codes(findings)


def test_schema_refuses_stable_without_telemetry_validation() -> None:
    base = {
        "rule_id": "TEST-0001",
        "title": "t",
        "platform": "sentinel",
        "format": "kql",
        "behavior": "b",
        "required_telemetry": ["SigninLogs"],
        "severity": "low",
        "false_positives": ["x"],
        "last_update": date(2026, 12, 22),
    }
    with pytest.raises(ValidationError, match="ADR-012"):
        RuleMetadata.model_validate({**base, "status": "stable"})
    with pytest.raises(ValidationError, match="validated_at"):
        RuleMetadata.model_validate(
            {**base, "status": "stable", "validation": {"method": "staging-workspace"}}
        )
    ok = RuleMetadata.model_validate(
        {
            **base,
            "status": "stable",
            "validation": {"method": "staging-workspace", "validated_at": "2027-01-10"},
        }
    )
    assert ok.status == "stable"
    with pytest.raises(ValidationError):
        RuleMetadata.model_validate({**base, "format": "sigma"})
    with pytest.raises(ValidationError):
        RuleMetadata.model_validate({**base, "attack_techniques": ["T12"]})
    with pytest.raises(ValidationError):
        RuleMetadata.model_validate({**base, "version": "1.0"})


# -------------------------------------------------------------------- Sigma
def test_sigma_rules_match_synthetic_events() -> None:
    linux = (DET / "sigma" / "haidr_web_server_shell_linux.yml").read_text()
    assert sigma.evaluate(
        linux, {"ParentImage": "/usr/sbin/php-fpm8.2", "Image": "/bin/bash", "CommandLine": "id"}
    )
    assert sigma.evaluate(
        linux, {"ParentImage": "/usr/sbin/nginx", "Image": "/usr/bin/curl", "CommandLine": "x"}
    )
    assert not sigma.evaluate(
        linux, {"ParentImage": "/usr/sbin/nginx", "Image": "/bin/sh", "CommandLine": "logrotate run"}
    )
    assert not sigma.evaluate(
        linux, {"ParentImage": "/usr/sbin/sshd", "Image": "/bin/bash", "CommandLine": "x"}
    )
    win = (DET / "sigma" / "haidr_web_server_shell_windows.yml").read_text()
    assert sigma.evaluate(
        win,
        {
            "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
            "Image": "C:\\Windows\\System32\\cmd.exe",
        },
    )
    assert not sigma.evaluate(
        win, {"ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\cmd.exe"}
    )
    ua = (DET / "sigma" / "haidr_aof_user_agent_prefixes.yml").read_text()
    assert sigma.evaluate(ua, {"cs-user-agent": "ARTEX-enrich/1.2"})
    assert sigma.evaluate(ua, {"cs-user-agent": "norma/0.9"})
    assert not sigma.evaluate(ua, {"cs-user-agent": "Mozilla/5.0 (artex-enrich/1.2)"})


def test_sigma_validator_rejects_bad_rules() -> None:
    good = yaml.safe_load((DET / "sigma" / "haidr_aof_user_agent_prefixes.yml").read_text())
    for mutate, code in (
        (lambda d: d.update(id="nope"), "sigma-id"),
        (lambda d: d.update(level="severe"), "sigma-level"),
        (lambda d: d.update(tags=["bad tag"]), "sigma-tag"),
        (lambda d: d["detection"].update(condition="selection and missing"), "sigma-condition"),
        (lambda d: d["detection"]["selection"].update({"cs-user-agent|frobnicate": "x"}), "sigma-modifier"),
        (lambda d: d.pop("logsource"), "sigma-missing-field"),
    ):
        doc = copy.deepcopy(good)
        mutate(doc)
        assert code in error_codes(sigma.validate(yaml.safe_dump(doc))), code


# ----------------------------------------------------------------- Suricata
RULES = (DET / "suricata" / "haidr-local.rules").read_text()


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        (SimulatedEvent("http", {"http.user_agent": "artex-enrich/2.0 (x)"}), [9100001]),
        (SimulatedEvent("http", {"http.user_agent": "Norma/1.0"}), [9100002]),
        (SimulatedEvent("http", {"http.user_agent": "Mozilla/5.0 artex-enrich/2.0"}), []),
        (SimulatedEvent("tls", {"tls.sni": "abc.webhook.site"}), [9100003]),
        (SimulatedEvent("tls", {"tls.sni": "webhook.site"}), [9100003]),
        (SimulatedEvent("tls", {"tls.sni": "notwebhook.site"}), []),
        (SimulatedEvent("http", {"http.host": "x.webhook.site"}), [9100004]),
        (SimulatedEvent("dns", {"dns.query": "c0ffee.interact.sh"}), [9100005]),
        (SimulatedEvent("dns", {"dns.query": "A1.OAST.FUN"}), [9100006]),
        (SimulatedEvent("dns", {"dns.query": "example.org"}), []),
    ],
)
def test_suricata_simulation(event: SimulatedEvent, expected: list[int]) -> None:
    assert suricata.simulate(RULES, event) == expected


def test_suricata_validator_rejects() -> None:
    assert "suricata-enforcement" in error_codes(
        suricata.validate(
            'drop http any any -> any any (msg:"x"; http.uri; content:"a"; sid:9100100; rev:1;)'
        )
    )
    assert "suricata-sid-range" in error_codes(
        suricata.validate('alert http any any -> any any (msg:"x"; http.uri; content:"a"; sid:1; rev:1;)')
    )
    dup = 'alert http any any -> any any (msg:"x"; http.uri; content:"a"; sid:9100100; rev:1;)\n'
    assert "suricata-sid-duplicate" in error_codes(suricata.validate(dup * 2))
    assert "suricata-rev" in error_codes(
        suricata.validate('alert http any any -> any any (msg:"x"; http.uri; content:"a"; sid:9100100;)')
    )
    assert "suricata-options" in error_codes(
        suricata.validate('alert http any any -> any any (msg:"x; sid:9100100;)')
    )
    multi = 'alert http any any -> any any (msg:"a;b"; \\\n  http.uri; content:"x\\;y"; sid:9100101; rev:1;)'
    assert suricata.validate(multi).ok


# --------------------------------------------------------------------- YARA
SAMPLES = {
    "php": b'<?php if (isset($_POST["c"])) { system($_POST["c"]); } ?>',
    "php_obf": b'<?php $x = $_REQUEST["k"]; eval(base64_decode($x)); eval(gzinflate($x)); ?>',
    "php_benign": b'<?php echo htmlspecialchars($_GET["q"]); ?>',
    "jsp": b'<% Process p = Runtime.getRuntime().exec(request.getParameter("cmd")); %>',
    "aspx": b'<%@ Page Language="C#" %><% var psi = new ProcessStartInfo("cmd.exe", Request.Form["c"]); '
    b"Process.Start(psi); %>",
}
EXPECTED = {
    "HAIDR_Webshell_PHP_Request_Eval": {"php", "php_obf"},
    "HAIDR_Webshell_JSP_Runtime_Exec": {"jsp"},
    "HAIDR_Webshell_ASPX_Process_Start": {"aspx"},
}


def test_yara_rules_hit_only_their_samples() -> None:
    rules, findings = yara.parse((DET / "yara" / "haidr-webshells.yar").read_text())
    assert findings.ok
    for rule in rules:
        hits = {name for name, data in SAMPLES.items() if yara.evaluate(rule, data)}
        assert hits == EXPECTED[rule.name], rule.name


def test_yara_size_limit() -> None:
    rules, _ = yara.parse((DET / "yara" / "haidr-webshells.yar").read_text())
    php = next(r for r in rules if r.name == "HAIDR_Webshell_PHP_Request_Eval")
    assert not yara.evaluate(php, SAMPLES["php"] + b" " * (64 * 1024))


def test_yara_parser_edge_cases_and_errors() -> None:
    text = (
        "// rule Commented { condition: true }\n"
        'rule One : tag { meta: description = "a: strings: b" strings: $a = "x } condition: y" nocase '
        "$b = /x{1,3}y/ $h = { 4D 5A ?? } condition: $a or $b or $h }\n"
    )
    rules, findings = yara.parse(text)
    assert findings.ok and [r.name for r in rules] == ["One"]
    assert len(rules[0].strings) == 3 and rules[0].condition == "$a or $b or $h"
    assert yara.rule_block(text, "Commented") is None
    assert yara.rule_block(text, "One").endswith("$h }")
    assert "yara-undefined-string" in error_codes(yara.validate('rule R { strings: $a = "x" condition: $b }'))
    assert "yara-condition" in error_codes(yara.validate('rule R { strings: $a = "x" }'))
    assert "yara-import" in error_codes(yara.validate('import "cuckoo"\nrule R { condition: true }'))
    assert "yara-duplicate" in error_codes(
        yara.validate("rule R { condition: true }\nrule R { condition: true }")
    )
    with pytest.raises(ValueError, match="not simulated"):
        yara.evaluate(yara.parse("rule R { condition: uint16(0) == 0x5A4D }")[0][0], b"MZ")


# --------------------------------------------------------------------- Zeek
def test_zeek_script_is_valid_and_forbidden_calls_are_rejected() -> None:
    assert zeek.validate_script((DET / "zeek" / "haidr-aof-user-agents.zeek").read_text()).items == []
    bad = 'module X;\nevent zeek_init() { system("rm -rf /"); NOTICE([$note=X]); }'
    assert "zeek-forbidden" in error_codes(zeek.validate_script(bad))
    assert "zeek-brackets" in error_codes(zeek.validate_script("module X;\nevent zeek_init() { NOTICE("))
    assert "zeek-syntax" in error_codes(zeek.validate_script('module X;\nprint "unterminated'))


def test_zeek_intel_validation() -> None:
    good = "#fields\tindicator\tindicator_type\tmeta.source\n192.0.2.1\tIntel::ADDR\tHAIDR-TIX\n"
    assert zeek.validate_intel(good).ok
    assert not zeek.validate_intel("#fields\tindicator\tindicator_type\n").ok
    assert not zeek.validate_intel(good + "x\tIntel::NOPE\tHAIDR-TIX\n").ok
    assert not zeek.validate_intel(good + "192.0.2.2\tIntel::ADDR\n").ok


# ---------------------------------------------------------------- Azure WAF
@pytest.mark.parametrize("name", ["appgw-aof-user-agents.json", "frontdoor-aof-user-agents.json"])
def test_waf_rules_log_matching_requests_only(name: str) -> None:
    doc = json.loads((DET / "azure_waf" / name).read_text())
    hit = {
        "client_ip": "192.0.2.5",
        "method": "GET",
        "uri": "/?u=http%3A%2F%2Fa1.OAST.fun",
        "headers": {"User-Agent": "ARTEX-ENRICH/1"},
    }
    assert azure_waf.evaluate(doc, hit) == [
        ("HaidrAofUserAgentPrefix", "Log"),
        ("HaidrOobInteractionDomainInRequest", "Log"),
    ]
    miss = {
        "client_ip": "192.0.2.5",
        "method": "GET",
        "uri": "/index.html",
        "headers": {"User-Agent": "Mozilla/5.0"},
    }
    assert azure_waf.evaluate(doc, miss) == []


def test_waf_validator_checks() -> None:
    doc = json.loads((DET / "azure_waf" / "appgw-aof-user-agents.json").read_text())
    blocked = copy.deepcopy(doc)
    blocked["customRules"][0]["action"] = "Block"
    assert "waf-block" in codes(azure_waf.validate(json.dumps(blocked)))
    assert azure_waf.validate(json.dumps(blocked)).ok  # a warning, not an error
    for mutate, code in (
        (lambda d: d["customRules"][1].update(priority=40), "waf-priority"),
        (lambda d: d["customRules"][0].update(name="bad name!"), "waf-name"),
        (
            lambda d: d["customRules"][0]["matchConditions"][0]["matchVariables"][0].pop("selector"),
            "waf-selector",
        ),
        (
            lambda d: d["customRules"][0]["matchConditions"][0].update(operator="Regex", matchValues=["("]),
            "waf-regex",
        ),
        (lambda d: d.update(format="other"), "waf-format"),
    ):
        bad = copy.deepcopy(doc)
        mutate(bad)
        assert code in error_codes(azure_waf.validate(json.dumps(bad))), code


# -------------------------------------------------------------------- Wazuh
WAZUH = (DET / "wazuh" / "haidr-aof-rules.xml").read_text()
WAZUH_RULE = (
    '<group name="x"><rule id="{id}" level="{level}"><if_sid>1</if_sid>'
    "<description>d</description></rule></group>"
)


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (
            '192.0.2.7 - - [22/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 404 1 "-" "artex-enrich/1.4"',
            [100100],
        ),
        (
            '192.0.2.7 - - [x] "GET /p?u=http://x9.oast.fun/a HTTP/1.1" 200 1 "-" "curl/8"',
            [100102],
        ),
        ('192.0.2.7 - - [x] "GET /p?u=http%3A%2F%2Fx9%2eoast%2epro HTTP/1.1" 200 1 "-" "curl/8"', [100102]),
        (
            '192.0.2.8 - - [22/Dec/2026:10:00:00 +0000] "GET /someoast.fun HTTP/1.1" 200 1 "-" "Mozilla/5.0"',
            [],
        ),
    ],
)
def test_wazuh_simulation(line: str, expected: list[int]) -> None:
    assert wazuh.simulate(WAZUH, {"full_log": line}, parent_sids={31100}) == expected


def test_wazuh_requires_parent_and_rejects_dtd() -> None:
    line = '192.0.2.7 - - [x] "GET / HTTP/1.1" 200 1 "-" "artex-enrich/1"'
    assert wazuh.simulate(WAZUH, {"full_log": line}) == []  # parent 31100 has not fired
    assert "wazuh-xml" in error_codes(
        wazuh.validate('<!DOCTYPE x [<!ENTITY a "b">]><group name="x"></group>')
    )
    assert "wazuh-id-range" in error_codes(wazuh.validate(WAZUH_RULE.format(id=5, level=3)))
    assert "wazuh-level" in error_codes(wazuh.validate(WAZUH_RULE.format(id=100150, level=20)))

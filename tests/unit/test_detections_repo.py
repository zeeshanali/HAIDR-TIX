"""The shipped detections/ tree: every rule valid, metadata honest, generated ARM up to date."""

from __future__ import annotations

import json
import re
import uuid
from collections import Counter
from pathlib import Path

import pytest
import yaml

from haidr_tix.detection_rules.builders.sentinel_arm import DEFAULT_API_VERSION, build_all, build_arm_template
from haidr_tix.detection_rules.catalog import build_catalog, sync_to_db, validation_status, write_catalog
from haidr_tix.detection_rules.loader import LoadedRule, load_and_validate
from haidr_tix.registry.identifiers import HAIDR_STIX_NAMESPACE, haidr_identity_id

REPO = Path(__file__).resolve().parents[2]
DETECTIONS = REPO / "detections"
SENTINEL_CONTENT = REPO / "deployments" / "azure" / "sentinel-content"


@pytest.fixture(scope="module")
def loaded() -> tuple[list[LoadedRule], object]:
    return load_and_validate(DETECTIONS)


def test_every_rule_is_valid_without_warnings(loaded) -> None:
    rules, findings = loaded
    assert findings.items == [], [str(f) for f in findings.items]
    assert all(r.ok for r in rules)


def test_expected_content_per_platform(loaded) -> None:
    rules, _ = loaded
    counts = Counter(r.meta.platform for r in rules)
    assert counts == {
        "sentinel": 13,
        "defender_xdr": 4,
        "sigma": 3,
        "suricata": 8,
        "zeek": 1,
        "yara": 3,
        "azure_waf": 4,
        "wazuh": 3,
    }


def test_rule_ids_unique_and_licensed(loaded) -> None:
    rules, _ = loaded
    ids = [r.meta.rule_id for r in rules]
    assert len(ids) == len(set(ids))
    for r in rules:
        assert r.meta.source == "HAIDR-TIX"
        assert r.meta.license == "Apache-2.0"
        assert r.meta.false_positives and r.meta.required_telemetry and r.meta.behavior


def test_all_rules_are_experimental_and_never_claim_live_validation(loaded) -> None:
    rules, _ = loaded
    for r in rules:
        assert r.meta.status == "experimental", r.meta.rule_id
        assert r.meta.validation.method in ("static", "synthetic"), r.meta.rule_id
        if r.meta.format == "kql":  # ADR-012: KQL is statically validated only, and says so
            assert r.meta.validation.method == "static"
            assert r.meta.validation.notes.startswith("Statically validated"), r.meta.rule_id
            assert "Not yet run against live telemetry" in r.meta.validation.notes, r.meta.rule_id


def test_sentinel_ids_are_deterministic(loaded) -> None:
    rules, _ = loaded
    for r in rules:
        if r.sentinel is None:
            continue
        expected = uuid.uuid5(HAIDR_STIX_NAMESPACE, f"sentinel-rule|{r.meta.rule_id}")
        assert r.sentinel["id"] == str(expected), r.meta.rule_id


def test_ti_rules_select_haidr_indicators_only(loaded) -> None:
    rules, _ = loaded
    ti = [r for r in rules if r.sentinel and "ThreatIntelIndicators" in r.sentinel["query"]]
    assert {r.meta.rule_id for r in ti} >= {"HAIDR-SEN-0001", "HAIDR-SEN-0002", "HAIDR-SEN-0003"}
    for r in ti:
        q = r.sentinel["query"]
        assert haidr_identity_id() in q
        assert "ThreatIntelligenceIndicator " not in q and "ThreatIntelligenceIndicator\n" not in q
        assert re.search(r"arg_max\(TimeGenerated,\s*\*\)\s+by\s+Id", q)


def test_suricata_and_wazuh_are_alert_only(loaded) -> None:
    text = (DETECTIONS / "suricata" / "haidr-local.rules").read_text()
    rule_lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    assert rule_lines and all(ln.startswith("alert ") for ln in rule_lines)
    wazuh = (DETECTIONS / "wazuh" / "haidr-aof-rules.xml").read_text()
    assert "active-response" not in wazuh


def test_waf_rules_only_log(loaded) -> None:
    for path in (DETECTIONS / "azure_waf").glob("*.json"):
        doc = json.loads(path.read_text())
        assert {r["action"] for r in doc["customRules"]} == {"Log"}


def test_sigma_ids_match_documented_uuids() -> None:
    for path, rid in (
        ("haidr_web_server_shell_linux.yml", "HAIDR-SIG-0001"),
        ("haidr_web_server_shell_windows.yml", "HAIDR-SIG-0002"),
        ("haidr_aof_user_agent_prefixes.yml", "HAIDR-SIG-0003"),
    ):
        doc = yaml.safe_load((DETECTIONS / "sigma" / path).read_text())
        assert doc["id"] == str(uuid.uuid5(HAIDR_STIX_NAMESPACE, f"sigma-rule|{rid}"))


# --------------------------------------------------------------------- ARM
def test_generated_arm_templates_are_up_to_date(loaded) -> None:
    rules, _ = loaded
    rendered = build_all(rules, SENTINEL_CONTENT, write=False)
    assert len(rendered) == 13
    for path, text in rendered.items():
        assert path.exists(), f"missing {path}; run haidr-tix detections build"
        assert path.read_text(encoding="utf-8") == text, f"{path.name} is out of date"
    on_disk = {p.name for p in (SENTINEL_CONTENT / "AnalyticsRules").glob("*.json")}
    assert on_disk == {p.name for p in rendered}, "stale generated templates"


def test_arm_templates_are_disabled_parameterised_and_tenant_free(loaded) -> None:
    rules, _ = loaded
    for r in rules:
        if r.sentinel is None:
            continue
        tpl = build_arm_template(r)
        res = tpl["resources"][0]
        assert res["apiVersion"] == DEFAULT_API_VERSION
        assert res["properties"]["enabled"] is False
        assert set(tpl["parameters"]) == {"workspace"}
        assert "parameters('workspace')" in res["name"]
        assert tpl["metadata"]["haidrTix"]["status"] == "experimental"
        assert set(res["properties"]["subTechniques"]) <= set(r.meta.attack_techniques)
    blob = "".join(p.read_text() for p in (SENTINEL_CONTENT / "AnalyticsRules").glob("*.json"))
    guids = set(re.findall(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", blob))
    known = {str(uuid.uuid5(HAIDR_STIX_NAMESPACE, f"sentinel-rule|HAIDR-SEN-{i:04d}")) for i in range(1, 14)}
    known.add(haidr_identity_id().split("--", 1)[1])
    assert guids <= known, f"unexpected identifiers in generated content: {guids - known}"
    assert "subscriptions/" not in blob.lower()


def test_build_refuses_invalid_rules(loaded) -> None:
    from haidr_tix.detection_rules.validators.base import Finding

    rules, _ = loaded
    rule = next(r for r in rules if r.sentinel)
    broken = LoadedRule(meta=rule.meta, path=rule.path, content=rule.content, sentinel=rule.sentinel)
    broken.findings = [Finding("error", "test", "forced failure", "test")]
    with pytest.raises(ValueError):
        build_arm_template(broken)
    not_sentinel = next(r for r in rules if r.sentinel is None)
    with pytest.raises(ValueError):
        build_arm_template(not_sentinel)


# ------------------------------------------------------------------ catalog
def test_catalog_entries_and_file(loaded, tmp_path: Path) -> None:
    rules, _ = loaded
    entries = build_catalog(rules, DETECTIONS)
    assert len(entries) == 39
    assert all(e["validation_status"] == "valid" for e in entries)
    assert all(not Path(e["path"]).is_absolute() for e in entries)
    assert all(len(e["sha256"]) == 64 for e in entries)
    out = tmp_path / "catalog.json"
    write_catalog(entries, out)
    assert json.loads(out.read_text())["rules"][0]["rule_id"] == entries[0]["rule_id"]
    assert validation_status(rules[0]) == "valid"


def test_catalog_sync_to_db_is_idempotent(loaded, session) -> None:
    from sqlalchemy import func, select

    from haidr_tix.registry.models import DetectionRuleRecord

    rules, _ = loaded
    entries = build_catalog(rules, DETECTIONS)
    assert sync_to_db(session, entries) == (39, 0)
    assert sync_to_db(session, entries) == (0, 0)
    changed = [dict(entries[0], sha256="0" * 64)]
    assert sync_to_db(session, changed) == (0, 1)
    assert session.execute(select(func.count()).select_from(DetectionRuleRecord)).scalar_one() == 39

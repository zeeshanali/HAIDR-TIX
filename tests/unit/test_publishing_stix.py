from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
import stix2

from haidr_tix.domain import TLP, ObservableType, Tier
from haidr_tix.publishing.serialization import canonical_dumps, stix_timestamp
from haidr_tix.publishing.stix import (
    HAIDR_EXTENSION_ID,
    PublicationIntegrityError,
    build_bundle,
    build_bundle_report,
    export_stix_bundle,
)
from haidr_tix.publishing.validation import validate_stix_bundle
from haidr_tix.registry.identifiers import haidr_identity_id
from tests.unit.publishing_helpers import T0, all_type_records, make_record

PUBLIC = SimpleNamespace(name="haidr-agentic-indicators", visibility="public", content="indicators")
PRIVATE = SimpleNamespace(name="private-client-a", visibility="private", content="indicators")


def _indicators(bundle: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {o["id"]: o for o in bundle["objects"] if o["type"] == "indicator"}


def test_every_observable_type_validates_strictly() -> None:
    records = all_type_records()
    result = build_bundle_report(records, collection=PUBLIC)
    assert result.skipped == [] and result.warnings == []
    report = validate_stix_bundle(result.bundle, public=True, strict=True)
    assert report.ok, report.errors + report.warnings
    assert report.counts["indicator"] == len(records)
    assert report.counts["identity"] == 1 and report.counts["extension-definition"] == 1


def test_bundle_is_deterministic_and_order_independent() -> None:
    records = all_type_records()
    a = canonical_dumps(build_bundle(records, collection=PUBLIC))
    b = canonical_dumps(build_bundle(list(reversed(records)), collection=PUBLIC))
    assert a == b
    other = canonical_dumps(build_bundle(records[:-1], collection=PUBLIC))
    assert other != a  # content change -> new bundle id/bytes


def test_indicator_fields_provenance_and_extension() -> None:
    rec = make_record(severity="high")
    ind = _indicators(build_bundle([rec], collection=PUBLIC))[rec.stix_id]
    assert ind["created_by_ref"] == haidr_identity_id()
    assert ind["created"] == "2026-12-01T12:00:00.123Z"
    assert ind["modified"] == "2026-12-01T13:00:00.123Z"
    assert ind["valid_from"] == stix_timestamp(T0)
    assert ind["valid_until"] == stix_timestamp(T0 + timedelta(days=30))
    assert ind["confidence"] == 85 and ind.get("revoked", False) is False
    assert ind["indicator_types"] == ["malicious-activity"]
    assert ind["labels"] == ["artex", "synthetic-test"]
    assert ind["object_marking_refs"] == [stix2.TLP_WHITE.id]
    assert ind["extensions"] == {HAIDR_EXTENSION_ID: {"extension_type": "toplevel-property-extension"}}
    assert ind["x_haidr_tier"] == "high" and ind["x_haidr_scope"] == "public"
    assert ind["x_haidr_sources"] == ["fixture-source"]
    assert ind["x_haidr_severity"] == "high"
    assert ind["x_haidr_confidence_rationale"][0]["factor"] == "source_reliability"
    refs = {(r["source_name"], r.get("external_id"), r.get("url")) for r in ind["external_references"]}
    assert ("Example Research", None, "https://research.example.com/report-1") in refs
    assert ("mitre-attack", "T1110.003", "https://attack.mitre.org/techniques/T1110/003/") in refs
    assert any(r["source_name"] == "haidr-tix-attribution" for r in ind["external_references"])


def test_invalid_attack_ids_are_ignored_and_evidence_without_url_gets_description() -> None:
    from haidr_tix.domain import EvidenceRef

    rec = make_record(
        attack_techniques=["T1190", "not-a-technique"], evidence=[EvidenceRef(source_name="Vendor X")]
    )
    ind = _indicators(build_bundle([rec], collection=PUBLIC))[rec.stix_id]
    ids = [r.get("external_id") for r in ind["external_references"] if r["source_name"] == "mitre-attack"]
    assert ids == ["T1190"]
    vendor = next(r for r in ind["external_references"] if r["source_name"] == "Vendor X")
    assert vendor["description"] == "Reported by Vendor X"


def test_hunting_only_flags_mark_anomalous_activity() -> None:
    rec = make_record(ObservableType.DOMAIN, "tunnel.example.com", flags=["shared_infrastructure"])
    ind = _indicators(build_bundle([rec], collection=PUBLIC))[rec.stix_id]
    assert ind["indicator_types"] == ["anomalous-activity"]


def test_revoked_versions() -> None:
    rec = make_record(revoked=True, modified=T0 + timedelta(days=2))
    ind = _indicators(build_bundle([rec], collection=PUBLIC))[rec.stix_id]
    assert ind["revoked"] is True
    # revoked with a collapsed interval: valid_until dropped, revocation still published
    rec2 = make_record(revoked=True, valid_until=T0 - timedelta(days=1))
    bundle = build_bundle([rec2], collection=PUBLIC)
    ind2 = _indicators(bundle)[rec2.stix_id]
    assert "valid_until" not in ind2 and ind2["revoked"] is True
    assert validate_stix_bundle(bundle, public=True, strict=True).ok


def test_invalid_interval_is_skipped_with_warning() -> None:
    bad = make_record(valid_until=T0 - timedelta(seconds=1))
    good = make_record(ObservableType.DOMAIN, "ok.example.com")
    result = build_bundle_report([bad, good], collection=PUBLIC)
    assert result.skipped == [bad.stix_id]
    assert any("valid_until" in w for w in result.warnings)
    assert result.indicator_count == 1


def test_modified_never_precedes_created() -> None:
    rec = make_record(modified=T0 - timedelta(days=1))
    ind = _indicators(build_bundle([rec], collection=PUBLIC))[rec.stix_id]
    assert ind["modified"] == ind["created"]


@pytest.mark.parametrize("tlp", [TLP.AMBER, TLP.AMBER_STRICT, TLP.RED])
def test_public_collection_refuses_restricted_tlp(tlp: TLP) -> None:
    with pytest.raises(PublicationIntegrityError):
        build_bundle([make_record(tlp=tlp)], collection=PUBLIC)


def test_public_collection_refuses_private_scope() -> None:
    rec = make_record(scope="private:client-a", tlp=TLP.AMBER)
    with pytest.raises(PublicationIntegrityError):
        build_bundle([rec], collection=PUBLIC)
    with pytest.raises(PublicationIntegrityError):
        build_bundle([make_record(scope="private:client-a")], collection="haidr-agentic-indicators")


def test_private_collection_carries_restricted_markings() -> None:
    rec = make_record(scope="private:client-a", tlp=TLP.AMBER)
    bundle = build_bundle([rec], collection=PRIVATE)
    ind = _indicators(bundle)[rec.stix_id]
    assert ind["object_marking_refs"] == [stix2.TLP_AMBER.id]
    assert any(o["id"] == stix2.TLP_AMBER.id for o in bundle["objects"])
    assert validate_stix_bundle(bundle, strict=True).ok
    assert not validate_stix_bundle(bundle, public=True).ok  # caught again by the validator


def test_green_marking() -> None:
    ind = _indicators(build_bundle([make_record(tlp=TLP.GREEN)], collection=PUBLIC))
    assert next(iter(ind.values()))["object_marking_refs"] == [stix2.TLP_GREEN.id]


def test_behavioral_objects() -> None:
    attack_pattern = {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0061",
        "created": "2026-11-01T00:00:00.000Z",
        "modified": "2026-11-02T00:00:00.000Z",
        "name": "Exploit Public-Facing Application",
        "external_references": [{"source_name": "mitre-attack", "external_id": "T1190"}],
    }
    older = dict(attack_pattern, modified="2026-11-01T00:00:00.000Z", name="old")
    custom = {"type": "x-custom-thing", "id": "x-custom-thing--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0062"}
    stray_indicator = {"type": "indicator", "id": "indicator--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0063"}
    result = build_bundle_report([], [older, attack_pattern, custom, stray_indicator], collection=PUBLIC)
    ap = [o for o in result.bundle["objects"] if o["type"] == "attack-pattern"]
    assert len(ap) == 1 and ap[0]["name"] == "Exploit Public-Facing Application"
    assert set(result.skipped) == {custom["id"], stray_indicator["id"]}
    assert validate_stix_bundle(result.bundle, public=True).ok

    private_obj = dict(attack_pattern, x_haidr_scope="private:client-a")
    with pytest.raises(PublicationIntegrityError):
        build_bundle([], [private_obj], collection=PUBLIC)
    amber_obj = dict(attack_pattern, object_marking_refs=[stix2.TLP_AMBER.id])
    with pytest.raises(PublicationIntegrityError):
        build_bundle([], [amber_obj], collection=PUBLIC)


def test_upstream_objects_with_empty_or_null_properties_are_pruned() -> None:
    """Sources ship ``aliases: []`` and nulls, which STIX 2.1 forbids; the bundle must stay valid."""
    tool = {
        "type": "tool",
        "spec_version": "2.1",
        "id": "tool--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0070",
        "created": "2026-11-01T00:00:00.000Z",
        "modified": "2026-11-02T00:00:00.000Z",
        "name": "synthetic-framework",
        "aliases": [],
        "description": None,
        "tool_types": ["exploitation"],
        "kill_chain_phases": [{}],
        "external_references": [{"source_name": "example", "url": "https://example.com/r", "hashes": {}}],
    }
    result = build_bundle_report([], [tool], collection=PUBLIC)
    (out,) = [o for o in result.bundle["objects"] if o["type"] == "tool"]
    assert "aliases" not in out and "description" not in out and "kill_chain_phases" not in out
    assert out["tool_types"] == ["exploitation"]
    assert out["external_references"] == [{"source_name": "example", "url": "https://example.com/r"}]
    report = validate_stix_bundle(result.bundle, public=True, strict=True)
    assert report.ok, report.errors


def test_validator_detects_problems() -> None:
    bundle = build_bundle([make_record()], collection=PUBLIC)
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    broken = dict(bundle, objects=[*bundle["objects"], dict(ind)])
    assert any("duplicate" in e for e in validate_stix_bundle(broken, check_official=False).errors)

    bad_pattern = dict(bundle, objects=[dict(o) for o in bundle["objects"]])
    for o in bad_pattern["objects"]:
        if o["type"] == "indicator":
            o["pattern"] = "[ipv4-addr:value = '203.0.113.7'"
    assert not validate_stix_bundle(bad_pattern).ok

    sco = dict(
        bundle,
        objects=[
            *bundle["objects"],
            {
                "type": "ipv4-addr",
                "id": "ipv4-addr--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0064",
                "value": "203.0.113.9",
            },
        ],
    )
    assert any("not allowed" in e for e in validate_stix_bundle(sco, check_official=False).errors)

    assert not validate_stix_bundle({"type": "not-a-bundle"}).ok
    assert not validate_stix_bundle({"type": "bundle", "id": "bundle--x", "objects": "nope"}).ok


def test_export_stix_bundle_uses_governance_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    from haidr_tix.governance import collections as gc
    from haidr_tix.governance import eligibility as ge

    rec = make_record()
    monkeypatch.setattr(gc, "load_collections", lambda settings: {"haidr-agentic-indicators": PUBLIC})
    monkeypatch.setattr(ge, "select_export_records", lambda session, d, **kw: [rec], raising=False)
    monkeypatch.setattr(ge, "select_stix_objects", lambda session, d, **kw: [], raising=False)
    registry = SimpleNamespace(session=None, policy=None, sources={}, settings=None)
    bundle = export_stix_bundle(registry, "haidr-agentic-indicators")
    assert rec.stix_id in _indicators(bundle)
    with pytest.raises(KeyError):
        export_stix_bundle(registry, "nope")
    with pytest.raises(TypeError):
        export_stix_bundle(object(), "haidr-agentic-indicators")


def test_tier_does_not_change_ids() -> None:
    a = make_record(tier=Tier.HIGH)
    b = make_record(tier=Tier.CONTEXTUAL)
    assert a.stix_id == b.stix_id

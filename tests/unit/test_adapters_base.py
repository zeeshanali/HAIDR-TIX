"""Platform adapter base: selection gates, packages, write refusal, audit, registry."""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from haidr_tix.adapters import limits
from haidr_tix.adapters.base import (
    BUILTIN_ADAPTERS,
    AdapterError,
    Artifact,
    CurrentState,
    WriteDisabledError,
    available_adapters,
    build_platform_packages,
    csv_text,
    enforcement_eligible,
    get_adapter,
    load_records,
)
from haidr_tix.domain import TLP, ObservableType, Tier
from tests.unit.adapters_factory import NOW, mixed_records, rec


def _aws(**cfg):
    return get_adapter("aws_waf")(cfg, now=NOW)


def _armor(**cfg):
    return get_adapter("cloud_armor")(cfg, now=NOW)


# ------------------------------------------------------------------ selection
def test_enforcement_gate_excludes_unsafe_records() -> None:
    proposal = _aws().transform(mixed_records())
    selected = {e.value for e in proposal.entries}
    assert selected == {"203.0.113.10", "203.0.113.11", "198.51.100.0/28", "2001:db8::10"}
    reasons = {e.value: e.reason for e in proposal.excluded}
    assert reasons["203.0.113.20"].startswith("confidence 65")
    assert "shared_infrastructure" in reasons["203.0.113.21"]
    assert reasons["203.0.113.22"] == "revoked"
    assert reasons["203.0.113.23"] == "expired"
    assert reasons["203.0.113.24"] == "approval status is pending"
    assert reasons["8.8.8.8"].startswith("enforcement-blocking flag(s): protected")


def test_removal_candidates_are_marked() -> None:
    proposal = _aws().transform(mixed_records())
    removal = {e.value for e in proposal.excluded if e.removal_candidate}
    assert {"203.0.113.22", "203.0.113.23", "203.0.113.25", "203.0.113.21", "8.8.8.8"} <= removal
    assert "203.0.113.24" not in removal  # pending is not a removal signal
    assert "203.0.113.20" not in removal


def test_detection_mode_keeps_contextual_but_drops_noisy_flags() -> None:
    proposal = get_adapter("wazuh")(now=NOW).transform(mixed_records())
    values = {e.value for e in proposal.entries}
    assert "203.0.113.20" in values  # contextual, confidence 65
    assert "8.8.8.8" not in values  # protected


def test_tlp_red_needs_explicit_opt_in() -> None:
    records = [rec("203.0.113.40", tlp=TLP.RED), rec("203.0.113.41", tlp=TLP.AMBER)]
    proposal = _aws().transform(records)
    assert [e.value for e in proposal.entries] == ["203.0.113.41"]
    assert "TLP:RED" in proposal.excluded[0].reason
    opted = _aws(max_tlp="red").transform(records)
    assert len(opted.entries) == 2


def test_duplicate_stix_ids_are_selected_once() -> None:
    r = rec("203.0.113.10")
    proposal = _aws().transform([r, r])
    assert len(proposal.entries) == 1


def test_expiry_upstream_capped_and_default() -> None:
    records = [
        rec("203.0.113.50"),
        rec("203.0.113.51", valid_until=NOW + timedelta(days=400)),
        rec("203.0.113.52", valid_until=None),
    ]
    entries = {e.value: e for e in _aws().transform(records).entries}
    assert entries["203.0.113.50"].expiry_source == "upstream"
    assert entries["203.0.113.51"].expiry_source == "capped"
    assert entries["203.0.113.51"].expires_at == NOW + timedelta(days=180)
    assert entries["203.0.113.52"].expiry_source == "default_ttl"
    assert entries["203.0.113.52"].expires_at == NOW + timedelta(days=30)


def test_include_types_and_min_confidence_config() -> None:
    proposal = get_adapter("splunk")(
        {"include_types": ["domain-name"], "min_confidence": 95}, now=NOW
    ).transform(mixed_records())
    assert proposal.entries == []
    reasons = {e.reason for e in proposal.excluded}
    assert "observable type excluded by configuration" in reasons
    proposal = get_adapter("splunk")({"include_types": ["domain-name"]}, now=NOW).transform(mixed_records())
    assert [e.value for e in proposal.entries] == ["bad.example.com"]


def test_enforcement_eligible_helper() -> None:
    assert enforcement_eligible(rec("203.0.113.10"))
    assert not enforcement_eligible(rec("203.0.113.10", tier=Tier.CONTEXTUAL, confidence=65))
    assert not enforcement_eligible(rec("203.0.113.10", flags=["cidr_requires_review"]))


def test_proposal_is_deterministic() -> None:
    a = _aws().transform(mixed_records())
    b = _aws().transform(list(reversed(mixed_records())))
    assert a.proposal_id == b.proposal_id
    assert a.model_dump_json() == b.model_dump_json()


# ------------------------------------------------------------------ config
def test_config_rejects_unknown_keys_and_bad_values() -> None:
    cls = get_adapter("aws_waf")
    assert cls.validate_config({"nope": 1})
    assert cls.validate_config({"region": "not a region"})
    assert cls.validate_config({"scope": "CLOUDFRONT", "region": "eu-west-1"})
    assert cls.validate_config({"scope": "CLOUDFRONT", "region": "us-east-1"}) == []
    with pytest.raises(AdapterError):
        cls({"max_addresses_per_set": 10_001})


# ------------------------------------------------------------------ write refusal
def test_apply_always_refuses() -> None:
    adapter = _aws()
    proposal = adapter.transform(mixed_records())
    with pytest.raises(WriteDisabledError, match="write mode is disabled"):
        adapter.apply(proposal)
    enabled = _aws(write_enabled=True)
    with pytest.raises(WriteDisabledError):
        enabled.apply(proposal)
    with pytest.raises(WriteDisabledError, match="not implemented"):
        enabled.apply(proposal, approval_token="reviewed")


def test_proposals_are_dry_run() -> None:
    for name in BUILTIN_ADAPTERS:
        assert get_adapter(name)(now=NOW).transform(mixed_records()).dry_run is True


# ------------------------------------------------------------------ package
def test_write_package_review_and_checksums(tmp_path: Path) -> None:
    adapter = _aws()
    proposal = adapter.transform(mixed_records())
    written = adapter.write_package(proposal, tmp_path / "pkg")
    pkg = tmp_path / "pkg"
    review = (pkg / "REVIEW.md").read_text()
    assert review.startswith("# REVIEW REQUIRED")
    assert "Nothing has been applied." in review
    assert json.loads((pkg / "proposal.json").read_text())["dry_run"] is True
    sums = (pkg / "SHA256SUMS").read_text().splitlines()
    assert len(sums) == len(written) - 1
    for line in sums:
        digest, rel = line.split("  ", 1)
        assert hashlib.sha256((pkg / rel).read_bytes()).hexdigest() == digest


@pytest.mark.parametrize("bad", ["/etc/passwd", "../escape.txt", "a/../../b", "a\\b", ".hidden"])
def test_artifact_paths_cannot_escape(bad: str) -> None:
    with pytest.raises(ValidationError):
        Artifact(path=bad, content="x")


def test_csv_formula_guard() -> None:
    text = csv_text(["a", "b"], [["=cmd()", "-5"], ["+x", "@y"]])
    assert "'=cmd()" in text and ",-5" in text and "'+x" in text and "'@y" in text
    assert "=cmd()" in csv_text(["a"], [["=cmd()"]], formula_guard=False).splitlines()[1][:6]


# ------------------------------------------------------------------ diff / rollback
def test_diff_managed_and_unmanaged() -> None:
    adapter = _armor()
    proposal = adapter.transform(mixed_records())
    current = CurrentState(
        targets={"haidr-tix-ipv4": ["203.0.113.10/32", "192.0.2.99/32", "203.0.113.22/32"]}
    )
    cs = adapter.diff(proposal, current)
    ch = cs.targets["haidr-tix-ipv4"]
    assert ch.add == ["198.51.100.0/28", "203.0.113.11/32"]
    assert ch.unchanged == ["203.0.113.10/32"]
    assert ch.expired_removals == ["203.0.113.22/32"]
    assert ch.remove == ["192.0.2.99/32"]
    keep = _armor(managed_exclusively=False).diff(proposal, current).targets["haidr-tix-ipv4"]
    assert keep.remove == [] and keep.retained_unmanaged == ["192.0.2.99/32"]
    assert keep.expired_removals == ["203.0.113.22/32"]


def test_rollback_is_inverse_of_diff() -> None:
    adapter = _armor()
    proposal = adapter.transform(mixed_records())
    current = CurrentState(targets={"haidr-tix-ipv4": ["203.0.113.10/32", "192.0.2.99/32"]})
    cs = adapter.diff(proposal, current)
    plan = adapter.plan_rollback(cs, current)
    for target, change in plan.inverse.targets.items():
        assert sorted(change.final) == sorted(current.targets.get(target, []))


def test_diff_rejects_other_platform() -> None:
    proposal = get_adapter("cloud_armor")(now=NOW).transform(mixed_records())
    with pytest.raises(AdapterError, match="not aws_waf"):
        _aws().diff(proposal, CurrentState())


# ------------------------------------------------------------------ audit
def test_audit_hook_records_transform_and_package(session, tmp_path: Path) -> None:
    from sqlalchemy import select

    from haidr_tix.governance.audit import verify_chain
    from haidr_tix.registry.models import AuditLog

    adapter = get_adapter("aws_waf")(now=NOW, session=session, actor="tester")
    proposal = adapter.transform(mixed_records())
    adapter.write_package(proposal, tmp_path / "pkg")
    session.commit()
    rows = session.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all()
    assert [r.action for r in rows] == ["adapter.aws_waf.transform", "adapter.aws_waf.write_package"]
    assert all(r.actor == "tester" and r.entity_id == proposal.proposal_id for r in rows)
    assert verify_chain(session)[0] is True


# ------------------------------------------------------------------ registry / IO
def test_registry_lists_all_builtin_adapters() -> None:
    adapters = available_adapters()
    assert set(BUILTIN_ADAPTERS) <= set(adapters)
    assert get_adapter("defender-xdr") is adapters["defender_xdr"]
    with pytest.raises(AdapterError, match="unknown platform"):
        get_adapter("nope")
    for cls in adapters.values():
        if cls.name in BUILTIN_ADAPTERS:
            assert cls.status == "mock-tested"
            assert cls.docs_path and (Path(__file__).parents[2] / cls.docs_path).is_file()


def test_load_records_shapes() -> None:
    data = [r.model_dump(mode="json") for r in mixed_records()[:2]]
    assert len(load_records(data)) == 2
    assert len(load_records({"records": data})) == 2
    with pytest.raises(AdapterError):
        load_records({"something": []})
    with pytest.raises(AdapterError, match="record 0"):
        load_records([{"value": "x"}])


def test_limits_have_verify_links() -> None:
    assert limits.ALL_LIMITS
    for lim in limits.ALL_LIMITS.values():
        assert lim.value > 0 and lim.verify.startswith("https://")


def test_build_platform_packages_hook(tmp_path: Path) -> None:
    """Called exactly as publishing.exports does: positional records and out_dir, keyword collection."""
    import haidr_tix.adapters as adapters_pkg

    out_dir = tmp_path / "platforms" / "haidr-curated-high-confidence"
    written = adapters_pkg.build_platform_packages(
        mixed_records(), out_dir, collection="haidr-curated-high-confidence"
    )
    assert written == sorted(written) and all(not Path(p).is_absolute() for p in written)
    assert {p.split("/", 1)[0] for p in written} == set(BUILTIN_ADAPTERS)
    for name in BUILTIN_ADAPTERS:
        assert f"{name}/REVIEW.md" in written and f"{name}/SHA256SUMS" in written
        assert (out_dir / name / "proposal.json").is_file()
    assert all((out_dir / p).is_file() for p in written)


def test_build_platform_packages_isolates_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from haidr_tix.adapters.aws_waf import AwsWafAdapter

    def boom(self, records):
        raise AdapterError("synthetic failure")

    monkeypatch.setattr(AwsWafAdapter, "transform", boom)
    written = build_platform_packages(
        mixed_records(), tmp_path, collection="c", platforms=["aws_waf", "wazuh"]
    )
    assert "aws_waf/BUILD_FAILED.txt" in written and "wazuh/REVIEW.md" in written
    assert "synthetic failure" in (tmp_path / "aws_waf" / "BUILD_FAILED.txt").read_text()


def test_unsupported_types_are_reported() -> None:
    report = _aws().compatibility(mixed_records())
    unsupported = {i.observable_type for i in report.unsupported}
    assert ObservableType.DOMAIN in unsupported and ObservableType.USER_AGENT in unsupported
    assert report.ok

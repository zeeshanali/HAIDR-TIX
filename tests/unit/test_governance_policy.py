"""Policy loading: packaged defaults, exclusions merge, test-mode flag, failures."""

from __future__ import annotations

from pathlib import Path

import pytest

from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings
from haidr_tix.domain import TLP, ObservableType
from haidr_tix.governance.policy import ExclusionsFile, Policy, apply_exclusions, load_policy
from haidr_tix.validation.rules import ValidationPolicy, validate_observable


def _settings(tmp_path: Path, **kw: object) -> Settings:
    return Settings(data_dir=tmp_path / "var", log_json=False, **kw)  # type: ignore[arg-type]


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_packaged_defaults_load(settings: Settings) -> None:
    policy = load_policy(settings)
    assert isinstance(policy, Policy)
    assert policy.version == 1
    assert policy.confidence.high_threshold == 80
    assert policy.confidence.contextual_threshold == 50
    assert policy.publication.public_tlps == [TLP.CLEAR, TLP.GREEN]
    assert policy.publication.require_approval and policy.publication.require_license_review
    assert policy.expiration.validity_days("ipv4-addr") > 0
    assert policy.validation.allow_reserved_for_tests is True  # fixture enables test mode


def test_test_mode_flag_follows_settings(tmp_path: Path) -> None:
    assert load_policy(_settings(tmp_path)).validation.allow_reserved_for_tests is False
    assert load_policy(_settings(tmp_path, test_mode_allow_reserved=True)).validation.allow_reserved_for_tests


def test_exclusions_extend_defaults(tmp_path: Path) -> None:
    excl = _write(
        tmp_path,
        "exclusions.yaml",
        "version: 1\nmode: extend\nprotected_domains: [Corp.Example.]\n"
        "protected_networks: [198.51.100.0/24]\n",
    )
    policy = load_policy(_settings(tmp_path, exclusions_file=excl))
    defaults = ValidationPolicy()
    assert "corp.example" in policy.validation.protected_domains
    assert set(defaults.protected_domains) <= set(policy.validation.protected_domains)
    assert "198.51.100.0/24" in policy.validation.protected_networks
    res = validate_observable(ObservableType.IPV4, "198.51.100.7", policy.validation)
    assert "protected" in res.flags


def test_exclusions_replace_defaults(tmp_path: Path) -> None:
    excl = _write(
        tmp_path, "exclusions.yaml", "version: 1\nmode: replace\nprotected_domains: [corp.example]\n"
    )
    policy = load_policy(_settings(tmp_path, exclusions_file=excl))
    assert policy.validation.protected_domains == ["corp.example"]
    assert policy.validation.generic_user_agents == []


def test_apply_exclusions_does_not_duplicate() -> None:
    base = ValidationPolicy(protected_domains=["corp.example"])
    merged = apply_exclusions(base, ExclusionsFile(protected_domains=["corp.example", "CORP.EXAMPLE."]))
    assert merged.protected_domains == ["corp.example"]
    assert base.protected_domains == ["corp.example"]  # input not mutated


@pytest.mark.parametrize(
    ("name", "text", "kind"),
    [
        ("bad-network", "version: 1\nprotected_networks: [not-a-network]\n", "exclusions"),
        ("bad-regex", "version: 1\ngeneric_user_agents: ['(unclosed']\n", "exclusions"),
        ("unknown-key", "version: 1\nprotected_hosts: [a]\n", "exclusions"),
        ("not-mapping", "- a\n- b\n", "exclusions"),
        ("policy-unknown-key", "version: 1\nconfidence:\n  high_threshold: 80\nbogus: true\n", "policy"),
        (
            "policy-order",
            "version: 1\nconfidence:\n  high_threshold: 40\n  contextual_threshold: 60\n",
            "policy",
        ),
        ("policy-type-typo", "version: 1\nconfidence:\n  type_adjustments:\n    ipv5-addr: 1\n", "policy"),
        ("policy-amber-public", "version: 1\npublication:\n  public_tlps: [clear, amber]\n", "policy"),
        ("policy-version", "version: 2\n", "policy"),
        ("policy-not-mapping", "just a string\n", "policy"),
    ],
)
def test_invalid_configuration_is_a_config_error(tmp_path: Path, name: str, text: str, kind: str) -> None:
    path = _write(tmp_path, f"{name}.yaml", text)
    key = "exclusions_file" if kind == "exclusions" else "policy_file"
    with pytest.raises(ConfigError):
        load_policy(_settings(tmp_path, **{key: path}))


def test_missing_configured_exclusions_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_policy(_settings(tmp_path, exclusions_file=tmp_path / "missing.yaml"))


def test_partial_policy_file_keeps_other_defaults(tmp_path: Path) -> None:
    path = _write(tmp_path, "policy.yaml", "version: 1\nconfidence:\n  high_threshold: 90\n")
    policy = load_policy(_settings(tmp_path, policy_file=path))
    assert policy.confidence.high_threshold == 90
    assert policy.confidence.contextual_threshold == 50
    assert policy.publication.public_tlps == [TLP.CLEAR, TLP.GREEN]

"""Source registry loading, and the contract of the shipped config/sources.yaml."""

from __future__ import annotations

from pathlib import Path

import pytest

from haidr_tix.config.loader import ConfigError
from haidr_tix.sources.registry import SourceRegistry, load_sources

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCES = REPO_ROOT / "config" / "sources.yaml"
PHASE1_FIELDS = {
    "researched_at",
    "verification",
    "api",
    "auth",
    "licence",
    "integrity_mechanism",
    "last_upstream_update",
    "last_successful_update",
    "evidence",
    "open_items",
}


@pytest.fixture(scope="module")
def registry() -> SourceRegistry:
    return SourceRegistry.from_file(SOURCES)


def test_every_source_has_a_complete_research_block(registry: SourceRegistry) -> None:
    for src in registry.all():
        missing = PHASE1_FIELDS - set(src.research)
        assert not missing, f"{src.id} research block lacks {sorted(missing)}"
        assert src.owner and src.format and src.update_frequency, src.id
        assert src.reliability_rationale, src.id


def test_no_secrets_and_no_unreviewed_publication(registry: SourceRegistry) -> None:
    text = SOURCES.read_text()
    for marker in ("ghp_", "github_pat_", "BEGIN PRIVATE KEY", "password:"):
        assert marker not in text
    for src in registry.all():
        lic = src.license
        if lic.reviewed:  # a shipped review names the maintainers (no personal data) and a date
            assert lic.reviewed_by == "HAIDR-TIX maintainers", src.id
            assert lic.reviewed_at is not None, src.id
        if src.enabled and src.mode.value == "ingest" and src.is_public:
            # Anything that feeds the public collections by default has a recorded review.
            assert lic.reviewed and lic.redistribution.value in ("allowed", "attribution_required"), src.id
        if src.auth.type != "none":
            assert src.auth.token_env == "GITHUB_TOKEN"


def test_primary_feed_contract(registry: SourceRegistry) -> None:
    td = registry.get("threatdefence-agentic-attack-detections")
    assert td.adapter == "github_release" and td.mode.value == "ingest" and td.enabled
    assert td.options["assets"] == ["agentic-attack-detections-stix2.1.json"]
    assert td.integrity.require and td.integrity.sha256sums_asset == "SHA256SUMS.txt"
    assert td.license.spdx == "MIT" and td.reliability == "B"
    assert {"api.github.com", "github.com", "release-assets.githubusercontent.com"} <= set(td.allowed_hosts)
    repo = registry.get("threatdefence-agentic-attack-detections-repo")
    assert repo.mode.value == "monitor" and repo.schedule == "rules"


def test_required_entries_and_states(registry: SourceRegistry) -> None:
    expect = {
        "microsoft-artex-blog": ("web_page", "monitor", True),
        "microsoft-cyberstrikeai-blog": ("web_page", "monitor", True),
        "microsoft-aof-curated": ("curated_file", "ingest", True),
        "mitre-attack-enterprise": ("github_repo", "ingest", False),
        "cisa-kev": ("https_feed", "monitor", False),
        "circl-misp-osint": ("https_feed", "monitor", False),
        "azure-sentinel-repo": ("github_repo", "monitor", True),
        "framework-pentagi-releases": ("github_release", "monitor", True),
        "framework-hexstrike-ai-releases": ("github_release", "monitor", True),
        "framework-strix-releases": ("github_release", "monitor", True),
        "social-media-leads": ("web_page", "lead", False),
        "fixture-source": ("local_fixture", "ingest", False),
    }
    for sid, (adapter, mode, enabled) in expect.items():
        src = registry.get(sid)
        assert (src.adapter, src.mode.value, src.enabled) == (adapter, mode, enabled), sid
    assert registry.get("fixture-source").scope == "private:fixtures"


def test_fixture_source_path_resolves(registry: SourceRegistry) -> None:
    path = SOURCES.parent / registry.get("fixture-source").options["path"]
    assert path.resolve().is_file()


def test_unknown_source_lists_known_ids(registry: SourceRegistry) -> None:
    with pytest.raises(ConfigError, match="known:"):
        registry.get("does-not-exist")


@pytest.mark.parametrize(
    ("content", "needle"),
    [
        ("version: 1\nsources:\n  - id: a\n", "sources[a]"),
        ("version: 1\nsources: []\nextra: 1\n", "extra"),
        ("- not a mapping\n", "mapping"),
        ("version: 1\nsources:\n  - {id: a1, name: n, owner: o, adapter: https_feed, format: json}\n", "url"),
    ],
)
def test_invalid_files_give_readable_errors(tmp_path: Path, content: str, needle: str) -> None:
    f = tmp_path / "sources.yaml"
    f.write_text(content)
    with pytest.raises(ConfigError) as err:
        load_sources(f)
    assert needle in str(err.value)


def test_duplicate_ids_are_rejected(tmp_path: Path) -> None:
    entry = "  - {id: dup, name: n, owner: o, adapter: local_fixture, format: json}\n"
    f = tmp_path / "sources.yaml"
    f.write_text("version: 1\nsources:\n" + entry + entry)
    with pytest.raises(ConfigError, match="dup"):
        load_sources(f)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_sources(tmp_path / "absent.yaml")

"""Drop-in source files: ``sources.d/*.yaml`` merged with the main sources file."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from haidr_tix.config.loader import ConfigError
from haidr_tix.config.settings import Settings
from haidr_tix.sources import registry as registry_mod
from haidr_tix.sources.registry import (
    SourceRegistry,
    default_sources_dir,
    dropin_files,
    load_all_sources,
    load_sources_for_settings,
)


def _src(source_id: str, **extra: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": source_id,
        "name": source_id,
        "owner": "test",
        "adapter": "stix_bundle",
        "enabled": False,
        "url": f"https://{source_id}.example.com/bundle.json",
        "allowed_hosts": [f"{source_id}.example.com"],
        "format": "stix2.1-bundle",
    }
    base.update(extra)
    return base


def _write(path: Path, doc: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    return path


@pytest.fixture
def main_file(tmp_path: Path) -> Path:
    return _write(tmp_path / "config" / "sources.yaml", {"version": 1, "sources": [_src("core-feed")]})


def test_missing_dropin_directory_is_fine(main_file: Path) -> None:
    reg = SourceRegistry.from_file(main_file)
    assert [s.id for s in reg.all()] == ["core-feed"]
    assert reg.origin("core-feed") == main_file
    assert dropin_files(main_file.parent / "sources.d") == []


def test_merge_order_and_origins(main_file: Path) -> None:
    d = default_sources_dir(main_file)
    b = _write(d / "b-feed.yaml", _src("b-feed"))
    a = _write(d / "a-feeds.yml", {"version": 1, "sources": [_src("a-one"), _src("a-two")]})
    _write(d / "ignored.yaml.example", _src("not-loaded"))
    (d / "README.md").write_text("# notes\n")
    _write(d / ".hidden.yaml", _src("hidden"))
    (d / "empty.yaml").write_text("")

    reg = SourceRegistry.from_file(main_file)
    assert [s.id for s in reg.all()] == ["core-feed", "a-one", "a-two", "b-feed"]
    assert reg.origin("a-two") == a and reg.origin("b-feed") == b and reg.origin("core-feed") == main_file
    assert len(SourceRegistry.from_file(main_file, include_dropins=False)) == 1


def test_duplicate_id_names_both_files(main_file: Path) -> None:
    d = default_sources_dir(main_file)
    dup = _write(d / "dup.yaml", _src("core-feed"))
    with pytest.raises(ConfigError) as exc:
        SourceRegistry.from_file(main_file)
    assert str(main_file) in str(exc.value) and str(dup) in str(exc.value)

    dup.unlink()
    first = _write(d / "one.yaml", _src("shared"))
    second = _write(d / "two.yaml", _src("shared"))
    with pytest.raises(ConfigError) as exc:
        load_all_sources(main_file)
    assert str(first) in str(exc.value) and str(second) in str(exc.value)


def test_symlink_outside_directory_is_refused(main_file: Path, tmp_path: Path) -> None:
    d = default_sources_dir(main_file)
    d.mkdir(parents=True)
    outside = _write(tmp_path / "elsewhere.yaml", _src("sneaky"))
    (d / "link.yaml").symlink_to(outside)
    with pytest.raises(ConfigError, match="symlinked"):
        SourceRegistry.from_file(main_file)


def test_symlink_inside_directory_is_accepted(main_file: Path) -> None:
    """Kubernetes ConfigMap mounts expose each key as a link into a hidden data directory."""
    d = default_sources_dir(main_file)
    real = _write(d / "..data" / "mounted.yaml", _src("mounted"))
    (d / "mounted.yaml").symlink_to(real)
    assert "mounted" in SourceRegistry.from_file(main_file).as_mapping()


def test_oversized_file_is_refused(main_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(default_sources_dir(main_file) / "big.yaml", _src("big-feed", notes="x" * 500))
    monkeypatch.setattr(registry_mod, "MAX_CONFIG_BYTES", 100)
    with pytest.raises(ConfigError, match="larger than"):
        SourceRegistry.from_file(main_file)


def test_invalid_dropin_names_file_and_source(main_file: Path) -> None:
    bad = _write(default_sources_dir(main_file) / "bad.yaml", _src("bad-feed", reliability="Z"))
    with pytest.raises(ConfigError) as exc:
        SourceRegistry.from_file(main_file)
    assert str(bad) in str(exc.value) and "bad-feed" in str(exc.value) and "reliability" in str(exc.value)


@pytest.mark.parametrize(
    "doc",
    [
        [_src("a-list")],
        {"version": 2, "sources": [_src("v2")]},
        {"sources": [_src("x")], "extra": True},
        {"sources": "nope"},
    ],
)
def test_bad_dropin_shapes(main_file: Path, doc: object) -> None:
    _write(default_sources_dir(main_file) / "shape.yaml", doc)
    with pytest.raises(ConfigError):
        SourceRegistry.from_file(main_file)


def test_dropin_path_that_is_a_file_is_an_error(main_file: Path) -> None:
    default_sources_dir(main_file).write_text("not a directory")
    with pytest.raises(ConfigError, match="not a directory"):
        SourceRegistry.from_file(main_file)


def test_settings_sources_dir_override(main_file: Path, tmp_path: Path) -> None:
    _write(default_sources_dir(main_file) / "sibling.yaml", _src("sibling"))
    other = tmp_path / "elsewhere.d"
    _write(other / "custom.yaml", _src("custom"))

    default = Settings(data_dir=tmp_path / "var", sources_file=main_file)
    assert {s.id for s in load_sources_for_settings(default).sources} == {"core-feed", "sibling"}

    custom = Settings(data_dir=tmp_path / "var", sources_file=main_file, sources_dir=other)
    reg = SourceRegistry.from_settings(custom)
    assert set(reg.as_mapping()) == {"core-feed", "custom"}
    assert reg.origin("custom") == other / "custom.yaml"


def test_repository_dropin_directory_loads(tmp_path: Path) -> None:
    """The shipped config/sources.d holds only documentation and *.example templates."""
    repo_config = Path(__file__).resolve().parents[2] / "config"
    assert dropin_files(repo_config / "sources.d") == []
    example = repo_config / "sources.d" / "example-taxii-feed.yaml.example"
    copy = _write(tmp_path / "config" / "sources.yaml", {"version": 1, "sources": [_src("core-feed")]})
    target = default_sources_dir(copy) / "example.yaml"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(example.read_text())
    reg = SourceRegistry.from_file(copy)
    assert len(reg) > 1 and all(not s.enabled for s in reg.all() if reg.origin(s.id) == target)

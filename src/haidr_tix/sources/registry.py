"""Source registry: load and query ``config/sources.yaml`` plus drop-in files.

Besides the main sources file, every ``*.yaml`` / ``*.yml`` file in a drop-in
directory (default: ``sources.d/`` next to the main file, or
``settings.sources_dir``) is loaded in filename order. A drop-in file holds one
source mapping or ``{version: 1, sources: [...]}``. All definitions are merged and
validated together, and source ids must be unique across every file.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from haidr_tix.config.loader import MAX_CONFIG_BYTES, ConfigError, load_yaml
from haidr_tix.sources.models import SourceDefinition, SourcesFile

if TYPE_CHECKING:
    from haidr_tix.config.settings import Settings

DROPIN_DIRNAME = "sources.d"
DROPIN_SUFFIXES = (".yaml", ".yml")


def _format_errors(exc: ValidationError, label: str) -> str:
    lines = []
    for err in exc.errors()[:20]:
        loc = ".".join(str(p) for p in err["loc"]) or "(root)"
        lines.append(f"  {loc}: {err['msg']}")
    return f"{label} is invalid:\n" + "\n".join(lines)


def load_sources(path: Path) -> SourcesFile:
    """Load and validate one sources file. Raises :class:`ConfigError` with readable messages."""
    doc = load_yaml(path)
    if not isinstance(doc, dict):
        raise ConfigError(f"{path}: expected a mapping with 'version' and 'sources'")
    try:
        return SourcesFile.model_validate(doc)
    except ValidationError as exc:
        lines = []
        for err in exc.errors()[:20]:
            loc = ".".join(str(p) for p in err["loc"])
            sources = doc.get("sources")
            if isinstance(sources, list) and err["loc"][:1] == ("sources",) and len(err["loc"]) > 1:
                idx = err["loc"][1]
                if isinstance(idx, int) and idx < len(sources) and isinstance(sources[idx], dict):
                    loc = f"sources[{sources[idx].get('id', idx)}]." + ".".join(
                        str(p) for p in err["loc"][2:]
                    )
            lines.append(f"  {loc}: {err['msg']}")
        raise ConfigError(f"{path} is invalid:\n" + "\n".join(lines)) from exc


def default_sources_dir(sources_file: Path) -> Path:
    """The drop-in directory used when none is configured: ``<dir of sources_file>/sources.d``."""
    return sources_file.parent / DROPIN_DIRNAME


def sources_dir_for(settings: Settings) -> Path:
    """The drop-in directory for these settings."""
    return settings.sources_dir or default_sources_dir(settings.sources_file)


def dropin_files(directory: Path) -> list[Path]:
    """Drop-in source files in ``directory``, sorted by name. A missing directory yields none.

    Hidden files and other suffixes (``*.example``, ``README.md``) are ignored. A
    symlink is accepted only when it resolves to a regular file inside the same
    directory (as Kubernetes ConfigMap mounts do); any other link is refused.
    """
    if not directory.exists():
        return []
    if not directory.is_dir():
        raise ConfigError(f"sources drop-in path {directory} is not a directory")
    root = directory.resolve()
    files: list[Path] = []
    for path in sorted(directory.iterdir(), key=lambda p: p.name):
        if path.name.startswith(".") or path.suffix not in DROPIN_SUFFIXES:
            continue
        if path.is_symlink():
            target = path.resolve()
            if not target.is_relative_to(root) or not target.is_file():
                raise ConfigError(f"{path}: symlinked source files must point to a file inside {directory}")
        elif not path.is_file():
            continue
        size = path.stat().st_size
        if size > MAX_CONFIG_BYTES:
            raise ConfigError(f"{path} is larger than {MAX_CONFIG_BYTES} bytes")
        files.append(path)
    return files


def _dropin_entries(path: Path) -> list[dict[str, Any]]:
    doc = load_yaml(path)
    if doc == {}:
        return []
    if isinstance(doc, dict) and "sources" in doc:
        extra = set(doc) - {"version", "sources"}
        if extra:
            raise ConfigError(f"{path}: unexpected top-level keys {sorted(extra)}")
        if doc.get("version", 1) != 1:
            raise ConfigError(f"{path}: unsupported version {doc.get('version')!r} (expected 1)")
        entries = doc["sources"]
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise ConfigError(f"{path}: 'sources' must be a list of source mappings")
        return entries
    if isinstance(doc, dict):
        return [doc]
    raise ConfigError(f"{path}: expected one source mapping or {{sources: [...]}}")


def load_dropin_file(path: Path) -> list[SourceDefinition]:
    """Validate every source in one drop-in file."""
    out: list[SourceDefinition] = []
    for index, entry in enumerate(_dropin_entries(path)):
        label = f"{path} [source {entry.get('id', index)!s}]"
        try:
            out.append(SourceDefinition.model_validate(entry))
        except ValidationError as exc:
            raise ConfigError(_format_errors(exc, label)) from exc
    return out


def load_all_sources(
    sources_file: Path, sources_dir: Path | None = None, *, include_dropins: bool = True
) -> tuple[SourcesFile, dict[str, Path]]:
    """Merge the main sources file with drop-in files.

    Returns the merged :class:`SourcesFile` and a map of source id to the file that
    defines it. Raises :class:`ConfigError` naming both files on a duplicate id.
    """
    main = load_sources(sources_file)
    origins: dict[str, Path] = {s.id: sources_file for s in main.sources}
    merged = list(main.sources)
    if include_dropins:
        for path in dropin_files(sources_dir or default_sources_dir(sources_file)):
            for src in load_dropin_file(path):
                if src.id in origins:
                    raise ConfigError(
                        f"duplicate source id {src.id!r}: defined in {origins[src.id]} and {path}"
                    )
                origins[src.id] = path
                merged.append(src)
    try:
        combined = SourcesFile(version=main.version, sources=merged)
    except ValidationError as exc:  # pragma: no cover - ids are already checked above
        raise ConfigError(_format_errors(exc, str(sources_file))) from exc
    return combined, origins


def load_sources_for_settings(settings: Settings) -> SourcesFile:
    """All configured sources (main file plus drop-ins) for these settings."""
    return load_all_sources(settings.sources_file, sources_dir_for(settings))[0]


class SourceRegistry:
    """In-memory view of the configured sources."""

    def __init__(self, sources: SourcesFile, origins: Mapping[str, Path] | None = None) -> None:
        self._sources = {s.id: s for s in sources.sources}
        self._origins = dict(origins or {})

    @classmethod
    def from_file(
        cls, path: Path, *, sources_dir: Path | None = None, include_dropins: bool = True
    ) -> SourceRegistry:
        """Load ``path`` plus the drop-in directory (default ``<dir of path>/sources.d``)."""
        sources, origins = load_all_sources(path, sources_dir, include_dropins=include_dropins)
        return cls(sources, origins)

    @classmethod
    def from_settings(cls, settings: Settings) -> SourceRegistry:
        """Load the configured sources file and drop-in directory."""
        return cls.from_file(settings.sources_file, sources_dir=sources_dir_for(settings))

    def all(self) -> list[SourceDefinition]:
        return list(self._sources.values())

    def enabled(self, *, schedule: str | None = None) -> list[SourceDefinition]:
        return [
            s for s in self._sources.values() if s.enabled and (schedule is None or s.schedule == schedule)
        ]

    def get(self, source_id: str) -> SourceDefinition:
        try:
            return self._sources[source_id]
        except KeyError as exc:
            raise ConfigError(
                f"unknown source id {source_id!r} (known: {', '.join(sorted(self._sources))})"
            ) from exc

    def origin(self, source_id: str) -> Path | None:
        """The file that defines ``source_id`` (None when built from memory)."""
        return self._origins.get(source_id)

    def as_mapping(self) -> dict[str, SourceDefinition]:
        return dict(self._sources)

    def __len__(self) -> int:
        return len(self._sources)

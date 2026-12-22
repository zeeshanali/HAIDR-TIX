"""Source registry: load and query ``config/sources.yaml``."""

from __future__ import annotations

from pathlib import Path

from pydantic import ValidationError

from haidr_tix.config.loader import ConfigError, load_yaml
from haidr_tix.sources.models import SourceDefinition, SourcesFile


def load_sources(path: Path) -> SourcesFile:
    """Load and validate a sources file. Raises :class:`ConfigError` with readable messages."""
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


class SourceRegistry:
    """In-memory view of the configured sources."""

    def __init__(self, sources: SourcesFile) -> None:
        self._sources = {s.id: s for s in sources.sources}

    @classmethod
    def from_file(cls, path: Path) -> SourceRegistry:
        return cls(load_sources(path))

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

    def as_mapping(self) -> dict[str, SourceDefinition]:
        return dict(self._sources)

    def __len__(self) -> int:
        return len(self._sources)

"""Parser registry: ``format`` (from ``sources.yaml``) -> parser function."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from haidr_tix.parsers.common import ParseError, ParseResult
from haidr_tix.parsers.csv import parse_csv
from haidr_tix.parsers.curated import parse_curated
from haidr_tix.parsers.ecs_ndjson import parse_ecs_ndjson
from haidr_tix.parsers.json_feed import parse_json_feed
from haidr_tix.parsers.stix import parse_stix

Parser = Callable[..., ParseResult]

PARSERS: dict[str, Parser] = {
    "stix2.1-bundle": parse_stix,
    "stix2.1": parse_stix,
    "stix": parse_stix,
    "taxii2.1-envelope": parse_stix,
    "csv": parse_csv,
    "ecs-ndjson": parse_ecs_ndjson,
    "json": parse_json_feed,
    "curated-yaml": parse_curated,
}

#: Formats that are recorded/hashed but never parsed into intelligence.
UNPARSED_FORMATS = frozenset({"html", "release-metadata", "commit-metadata", "binary"})


def get_parser(fmt: str) -> Parser:
    try:
        return PARSERS[fmt.strip().lower()]
    except KeyError as exc:
        raise ParseError(f"no parser for format {fmt!r} (known: {sorted(PARSERS)})") from exc


def parse_artifact(
    fmt: str, content: bytes, *, source_id: str, options: dict[str, Any] | None = None
) -> ParseResult:
    """Parse one raw artifact. Raises :class:`ParseError` only when the whole artifact is unusable."""
    return get_parser(fmt)(content, source_id=source_id, options=options or {})

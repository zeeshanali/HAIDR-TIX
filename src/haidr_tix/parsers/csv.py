"""CSV feed parser with a configurable column mapping.

Options: ``delimiter`` (default ``,``), ``has_header`` (default true), ``columns``
(list of names when there is no header), ``comment_prefix`` (default ``#``),
``mapping`` (see :func:`haidr_tix.parsers.common.row_to_assertion`), ``max_rows``.
Each row is processed in isolation.
"""

from __future__ import annotations

import csv
import io
from typing import Any

from haidr_tix.parsers.common import ParseError, ParseResult, row_to_assertion

DEFAULT_MAX_ROWS = 500_000


def parse_csv(content: bytes, *, source_id: str, options: dict[str, Any] | None = None) -> ParseResult:
    opts = options or {}
    try:
        text = content.decode(str(opts.get("encoding", "utf-8-sig")))
    except UnicodeDecodeError as exc:
        raise ParseError(f"CSV is not valid {opts.get('encoding', 'utf-8')}: {exc}") from exc
    comment = str(opts.get("comment_prefix", "#"))
    lines = [
        ln for ln in text.splitlines() if ln.strip() and not (comment and ln.lstrip().startswith(comment))
    ]
    delimiter = str(opts.get("delimiter", ","))
    if len(delimiter) != 1:
        raise ParseError("delimiter must be a single character")
    mapping = dict(opts.get("mapping") or {"value": "value", "type": "type"})
    if opts.get("has_header", True):
        reader: Any = csv.DictReader(io.StringIO("\n".join(lines)), delimiter=delimiter)
    else:
        columns = opts.get("columns")
        if not columns:
            raise ParseError("CSV without header needs options.columns")
        reader = csv.DictReader(io.StringIO("\n".join(lines)), fieldnames=list(columns), delimiter=delimiter)
    result = ParseResult()
    max_rows = int(opts.get("max_rows", DEFAULT_MAX_ROWS))
    try:
        for n, row in enumerate(reader, 1):
            if n > max_rows:
                raise ParseError(f"more than {max_rows} rows")
            result.records_seen += 1
            clean = {
                str(k).strip(): (v.strip() if isinstance(v, str) else v)
                for k, v in row.items()
                if k is not None
            }
            try:
                result.assertions.append(
                    row_to_assertion(clean, source_id=source_id, mapping=mapping, ref_prefix="csv:")
                )
            except (ValueError, TypeError) as exc:
                result.error(f"row {n}: {exc}")
    except csv.Error as exc:
        raise ParseError(f"malformed CSV: {exc}") from exc
    return result

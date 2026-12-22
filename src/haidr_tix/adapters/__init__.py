"""Platform adapters: reviewable packages for security platforms. Nothing is ever applied.

See :mod:`haidr_tix.adapters.base` for the adapter contract and COMPATIBILITY.md for the
supported platforms.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from haidr_tix.domain import ExportRecord

__all__ = ["build_platform_packages"]


def build_platform_packages(
    records: Sequence[ExportRecord],
    out_dir: Path,
    *,
    collection: str,
    platforms: Sequence[str] | None = None,
) -> list[str]:
    """Release-export hook: write review packages for ``records`` under ``out_dir/<adapter>``.

    Returns the written file paths relative to ``out_dir``. Imported lazily so that importing
    a single adapter does not load every platform module.
    """
    from haidr_tix.adapters.base import build_platform_packages as _build

    return _build(records, out_dir, collection=collection, platforms=platforms)

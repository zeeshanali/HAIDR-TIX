"""Logical collection definitions (OWNER: Agent B — registry & governance).

CONTRACT:
- ``CollectionDefinition`` with at least: ``name: str``, ``title: str``, ``description: str``,
  ``visibility: Literal["public", "private"]``, ``scope: str`` ("public" or "private:<name>"),
  ``taxii_collection_id: str | None`` (UUID on the TAXII server, from config/env),
  ``content: Literal["indicators", "objects", "mixed"]``.
- ``load_collections(settings: Settings) -> dict[str, CollectionDefinition]``.
"""

from __future__ import annotations

from haidr_tix.config.settings import Settings


def load_collections(settings: Settings) -> dict[str, object]:
    raise NotImplementedError("implemented by the registry & governance work stream")

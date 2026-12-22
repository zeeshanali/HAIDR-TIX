"""Minimal, safe dot-path lookup shared by parsers and the vendor API adapter."""

from __future__ import annotations

from typing import Any


def get_path(doc: Any, path: str | None) -> Any:
    """Resolve ``a.b.0.c`` against nested dicts/lists.

    A flat key containing dots (``"threat.indicator.ip"``, as in ECS NDJSON) is tried
    first. Returns ``None`` when any segment is missing. No expressions are evaluated.
    """
    if path is None or path == "":
        return doc
    if isinstance(doc, dict) and path in doc:
        return doc[path]
    cur = doc
    parts = path.split(".")
    i = 0
    while i < len(parts):
        if isinstance(cur, dict):
            # allow partially-flattened keys such as {"threat": {"indicator.ip": ...}}
            for j in range(len(parts), i, -1):
                key = ".".join(parts[i:j])
                if key in cur:
                    cur = cur[key]
                    i = j
                    break
            else:
                return None
        elif isinstance(cur, list) and parts[i].isdigit() and int(parts[i]) < len(cur):
            cur = cur[int(parts[i])]
            i += 1
        else:
            return None
    return cur

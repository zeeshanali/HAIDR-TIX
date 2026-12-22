"""Append-only, hash-chained audit trail.

Each entry stores ``prev_hash`` and ``entry_hash = sha256(prev_hash + canonical entry)``.
``verify_chain`` recomputes the chain and reports the first break, which detects
modification or deletion of past entries. Production deployments should also ship
the audit stream to write-once storage.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from haidr_tix.registry.models import AuditLog

GENESIS = "0" * 64


def _canonical(
    at: datetime, actor: str, action: str, entity_type: str, entity_id: str | None, details: Any
) -> str:
    return json.dumps(
        {
            "at": at.astimezone(UTC).isoformat(timespec="microseconds"),
            "actor": actor,
            "action": action,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def append(
    session: Session,
    *,
    actor: str,
    action: str,
    entity_type: str,
    entity_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append one audit entry in the caller's transaction."""
    details = json.loads(json.dumps(details or {}, default=str))
    last = session.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).scalar_one_or_none()
    prev_hash = last.entry_hash if last else GENESIS
    at = datetime.now(UTC)
    entry_hash = hashlib.sha256(
        (prev_hash + _canonical(at, actor, action, entity_type, entity_id, details)).encode()
    ).hexdigest()
    entry = AuditLog(
        at=at,
        actor=actor,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        details=details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    session.add(entry)
    session.flush()
    return entry


def verify_chain(session: Session) -> tuple[bool, int | None, int]:
    """Return ``(ok, first_bad_id, entries_checked)``."""
    prev = GENESIS
    count = 0
    for entry in session.execute(select(AuditLog).order_by(AuditLog.id)).scalars():
        count += 1
        expected = hashlib.sha256(
            (
                prev
                + _canonical(
                    entry.at, entry.actor, entry.action, entry.entity_type, entry.entity_id, entry.details
                )
            ).encode()
        ).hexdigest()
        if entry.prev_hash != prev or entry.entry_hash != expected:
            return False, entry.id, count
        prev = entry.entry_hash
    return True, None, count

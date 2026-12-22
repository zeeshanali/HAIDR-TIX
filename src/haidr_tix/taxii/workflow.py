"""Collection publication workflow: governance → bundle → validation → TAXII.

``publish_collection`` never sends an invalid bundle, never sends private-scope
content to a public collection (re-checked by the bundle builder and validator),
records a ``Publication`` row plus per-object checkpoints, and writes an audit
entry. ``reconcile_collection`` settles outstanding status resources, marks stale
failures as superseded and publishes again (idempotent: confirmed versions are
skipped).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from haidr_tix.governance import audit
from haidr_tix.monitoring.metrics import PUBLICATION_TOTAL
from haidr_tix.publishing.stix import build_bundle_report
from haidr_tix.publishing.validation import validate_stix_bundle
from haidr_tix.registry.models import Publication
from haidr_tix.taxii.checkpoints import CheckpointStore
from haidr_tix.taxii.collections import default_collection_id
from haidr_tix.taxii.publisher import PublishResult, Taxii2ClientPublisher, object_key
from haidr_tix.taxii.transport import TaxiiError, TaxiiTransport


class PublicationRefused(RuntimeError):
    """The bundle failed validation or governance checks; nothing was sent."""


@dataclass
class PublishOutcome:
    collection: str
    collection_id: str
    publication_id: str | None
    result: PublishResult
    warnings: list[str] = field(default_factory=list)


def _select(
    session: Session, definition: Any, policy: Any, sources: Mapping[str, Any]
) -> tuple[list[Any], list[dict[str, Any]]]:
    from haidr_tix.governance.eligibility import select_export_records, select_stix_objects

    records = list(select_export_records(session, definition, policy=policy, sources=sources))
    objects: list[dict[str, Any]] = []
    if getattr(definition, "content", "indicators") in ("objects", "mixed"):
        objects = list(select_stix_objects(session, definition, policy=policy, sources=sources))
    return records, objects


def resolve_collection_id(
    publisher: Taxii2ClientPublisher, name: str, definition: Any, explicit: str | None
) -> str:
    """Explicit id > configured id > server alias match > HAIDR default id (if present).

    The alias is the definition's ``taxii_alias`` when set, otherwise the collection name.
    """
    if explicit:
        return str(publisher.resolve_collection(collection_id=explicit)["id"])
    configured = getattr(definition, "taxii_collection_id", None)
    if configured:
        return str(publisher.resolve_collection(collection_id=str(configured))["id"])
    alias = getattr(definition, "taxii_alias", None) or name
    try:
        return str(publisher.resolve_collection(alias=alias)["id"])
    except TaxiiError:
        return str(publisher.resolve_collection(collection_id=default_collection_id(name))["id"])


def publish_collection(
    session: Session,
    *,
    name: str,
    definition: Any,
    policy: Any,
    sources: Mapping[str, Any],
    transport: TaxiiTransport,
    target: str = "staging",
    dry_run: bool = False,
    collection_id: str | None = None,
    actor: str = "system",
    timeout: float = 120.0,
    poll_interval: float = 1.0,
) -> PublishOutcome:
    records, objects = _select(session, definition, policy, sources)
    built = build_bundle_report(records, objects, collection=definition)
    public = str(getattr(definition, "visibility", "public")) == "public"
    report = validate_stix_bundle(built.bundle, public=public)
    if not report.ok:
        raise PublicationRefused(f"bundle for {name} failed validation: {'; '.join(report.errors[:5])}")

    target_key = f"taxii:{target}"
    store = CheckpointStore(session, target=target_key, collection=name)
    publisher = Taxii2ClientPublisher(
        transport, target=target, checkpoints=store, timeout=timeout, poll_interval=poll_interval
    )
    resolved_id = (
        collection_id or getattr(definition, "taxii_collection_id", None) or default_collection_id(name)
    )
    if not dry_run:
        resolved_id = resolve_collection_id(publisher, name, definition, collection_id)

    started = datetime.now(UTC)
    publication = Publication(
        collection=name,
        target=target_key,
        status="pending",
        dry_run=dry_run,
        object_count=len(built.bundle["objects"]),
        actor=actor,
        started_at=started,
        details={"collection_id": resolved_id, "bundle_id": built.bundle["id"]},
    )
    session.add(publication)
    session.commit()  # a crashed run stays visible as "pending"
    publication_id = publication.id

    try:
        result = publisher.publish(built.bundle["objects"], resolved_id, dry_run=dry_run)
    except Exception as exc:
        # Record the aborted run (checkpoints already committed per chunk stay valid).
        session.rollback()
        failed = session.get(Publication, publication_id)
        if failed is None:  # pragma: no cover - the row was committed above
            raise
        failed.status = "failed"
        failed.finished_at = datetime.now(UTC)
        failed.error = f"{type(exc).__name__}: {exc}"[:2000]
        audit.append(
            session,
            actor=actor,
            action="taxii.publish",
            entity_type="collection",
            entity_id=name,
            details={
                "target": target_key,
                "collection_id": resolved_id,
                "outcome": "error",
                "error": failed.error,
            },
        )
        session.commit()
        PUBLICATION_TOTAL.labels(target=target_key, collection=name, outcome="error").inc()
        raise

    publication.status = result.outcome
    publication.published_count = result.published
    publication.failed_count = result.failed
    publication.finished_at = datetime.now(UTC)
    publication.error = "; ".join(result.errors[:5]) or None
    publication.details = {
        **publication.details,
        "skipped_already_published": result.skipped,
        "pending": result.pending,
        "chunks": result.chunks,
        "status_ids": result.status_ids,
        "failures_sample": result.failures[:20],
    }
    audit.append(
        session,
        actor=actor,
        action="taxii.publish.dry_run" if dry_run else "taxii.publish",
        entity_type="collection",
        entity_id=name,
        details={
            "target": target_key,
            "collection_id": resolved_id,
            "outcome": result.outcome,
            "total": result.total,
            "skipped": result.skipped,
            "published": result.published,
            "failed": result.failed,
            "pending": result.pending,
        },
    )
    session.commit()
    PUBLICATION_TOTAL.labels(target=target_key, collection=name, outcome=result.outcome).inc()
    return PublishOutcome(
        collection=name,
        collection_id=resolved_id,
        publication_id=publication.id,
        result=result,
        warnings=built.warnings,
    )


def reconcile_collection(
    session: Session,
    *,
    name: str,
    definition: Any,
    policy: Any,
    sources: Mapping[str, Any],
    transport: TaxiiTransport,
    target: str = "staging",
    collection_id: str | None = None,
    actor: str = "system",
    timeout: float = 120.0,
    poll_interval: float = 1.0,
) -> tuple[dict[str, int], PublishOutcome]:
    """Settle pending statuses, supersede stale failures, then publish again."""
    target_key = f"taxii:{target}"
    store = CheckpointStore(session, target=target_key, collection=name)
    publisher = Taxii2ClientPublisher(
        transport, target=target, checkpoints=store, timeout=timeout, poll_interval=poll_interval
    )
    settled = publisher.settle_pending()
    records, objects = _select(session, definition, policy, sources)
    built = build_bundle_report(records, objects, collection=definition)
    current: dict[str, str] = {}
    for obj in built.bundle["objects"]:
        oid, version = object_key(obj)
        current[oid] = max(version, current.get(oid, ""))
    settled["superseded"] = store.supersede(current)
    store.commit()
    outcome = publish_collection(
        session,
        name=name,
        definition=definition,
        policy=policy,
        sources=sources,
        transport=transport,
        target=target,
        collection_id=collection_id,
        actor=actor,
        timeout=timeout,
        poll_interval=poll_interval,
    )
    return settled, outcome

"""STIX 2.1 bundle building (Phase 5).

``build_bundle`` turns governance-approved :class:`~haidr_tix.domain.ExportRecord`
objects (plus approved behavioural STIX objects) into a deterministic, validated
STIX 2.1 bundle:

- STIX objects are constructed with the official ``stix2`` library, so required
  properties, vocabularies and timestamp formats are enforced on construction.
- HAIDR provenance and governance metadata (``x_haidr_*``) is declared through a
  STIX 2.1 ``toplevel-property-extension`` (an ``extension-definition`` object is
  included), which keeps bundles clean under strict validation.
- Identifiers are deterministic (ADR-006), objects are sorted and the bundle id
  is derived from the content hash, so identical input yields identical bytes.
- Public collections are re-checked here: a non-public scope or a TLP above GREEN
  raises :class:`PublicationIntegrityError` instead of being written (ADR-005).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

import stix2
from stix2.v21 import ExtensionDefinition, Identity, Indicator

from haidr_tix.domain import TLP, ExportRecord, ObservableType
from haidr_tix.publishing.serialization import canonical_dumps, sha256_hex, stix_timestamp, truncate_ms
from haidr_tix.registry.identifiers import HAIDR_IDENTITY_NAME, haidr_identity_id, stix_id
from haidr_tix.validation.rules import ENFORCEMENT_BLOCKING_FLAGS

#: Fixed creation time of the HAIDR identity and extension definition. Never change:
#: these objects must be byte-identical across releases.
_FIXED_CREATED = "2026-12-22T00:00:00.000Z"

HAIDR_EXTENSION_ID = stix_id("extension-definition", "haidr-tix-governance-v1")
HAIDR_EXTENSION_SCHEMA_URL = (
    "https://github.com/zeeshanali/HAIDR-TIX/blob/main/schemas/stix-extension-haidr-v1.json"
)
HAIDR_EXTENSION_PROPERTIES = (
    "x_haidr_attributions",
    "x_haidr_confidence_rationale",
    "x_haidr_flags",
    "x_haidr_frameworks",
    "x_haidr_observable_type",
    "x_haidr_scope",
    "x_haidr_severity",
    "x_haidr_sources",
    "x_haidr_status",
    "x_haidr_tier",
    "x_haidr_tlp",
)

#: STIX 2.1 SDO/SRO/SMO types allowed in TAXII collections (SCOs and custom types are not).
STANDARD_STIX_TYPES = frozenset(
    {
        "attack-pattern",
        "campaign",
        "course-of-action",
        "grouping",
        "identity",
        "incident",
        "indicator",
        "infrastructure",
        "intrusion-set",
        "location",
        "malware",
        "malware-analysis",
        "note",
        "observed-data",
        "opinion",
        "report",
        "threat-actor",
        "tool",
        "vulnerability",
        "relationship",
        "sighting",
        "marking-definition",
        "extension-definition",
        "language-content",
    }
)

_TLP_MARKINGS = {
    TLP.CLEAR: stix2.TLP_WHITE,
    TLP.GREEN: stix2.TLP_GREEN,
    TLP.AMBER: stix2.TLP_AMBER,
    TLP.AMBER_STRICT: stix2.TLP_AMBER,
    TLP.RED: stix2.TLP_RED,
}
PUBLIC_TLP_MARKING_IDS = frozenset({stix2.TLP_WHITE.id, stix2.TLP_GREEN.id})
TLP_MARKING_IDS = frozenset(m.id for m in _TLP_MARKINGS.values())
_ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


class PublicationIntegrityError(RuntimeError):
    """Publication would violate a scope or handling invariant. Nothing is written."""


class CollectionLike(Protocol):
    name: str


@dataclass
class BundleBuildResult:
    bundle: dict[str, Any]
    warnings: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    @property
    def indicator_count(self) -> int:
        return sum(1 for o in self.bundle["objects"] if o["type"] == "indicator")


# --------------------------------------------------------------------- fixed objects
def haidr_identity() -> dict[str, Any]:
    obj = Identity(
        id=haidr_identity_id(),
        created=_FIXED_CREATED,
        modified=_FIXED_CREATED,
        name=HAIDR_IDENTITY_NAME,
        identity_class="system",
        description="HAIDR Threat Intelligence Exchange, part of the HAIDR ecosystem (https://haidr.net).",
        contact_information="https://tix.haidr.net",
    )
    return _to_dict(obj)


def haidr_extension_definition() -> dict[str, Any]:
    obj = ExtensionDefinition(
        id=HAIDR_EXTENSION_ID,
        created_by_ref=haidr_identity_id(),
        created=_FIXED_CREATED,
        modified=_FIXED_CREATED,
        name="HAIDR-TIX provenance and governance properties",
        description=(
            "Top-level properties carrying HAIDR-TIX provenance (contributing sources, attribution "
            "notices), governance (tier, scope, handling, flags) and the confidence rationale."
        ),
        schema=HAIDR_EXTENSION_SCHEMA_URL,
        version="1.0.0",
        extension_types=["toplevel-property-extension"],
        extension_properties=list(HAIDR_EXTENSION_PROPERTIES),
    )
    return _to_dict(obj)


# --------------------------------------------------------------------- helpers
def _to_dict(obj: Any) -> dict[str, Any]:
    result: dict[str, Any] = json.loads(obj.serialize())
    return result


def _collection_name(collection: CollectionLike | str) -> str:
    return collection if isinstance(collection, str) else str(collection.name)


def _collection_is_public(collection: CollectionLike | str) -> bool:
    if isinstance(collection, str):
        return collection != "staging" and not collection.startswith("private")
    visibility = getattr(collection, "visibility", None)
    if visibility is not None:
        return str(visibility) == "public"
    return _collection_is_public(_collection_name(collection))


def _external_references(record: ExportRecord) -> list[dict[str, str]]:
    refs: dict[tuple[str, str, str], dict[str, str]] = {}
    for ev in record.evidence:
        ref: dict[str, str] = {"source_name": ev.source_name}
        if ev.url:
            ref["url"] = ev.url
        if ev.external_id:
            ref["external_id"] = ev.external_id
        if ev.description:
            ref["description"] = ev.description
        if len(ref) == 1:  # STIX requires url, external_id or description
            ref["description"] = f"Reported by {ev.source_name}"
        refs[(ref["source_name"], ref.get("url", ""), ref.get("external_id", ""))] = ref
    for technique in record.attack_techniques:
        tid = technique.strip().upper()
        if not _ATTACK_ID.match(tid):
            continue
        path = tid.replace(".", "/")
        refs[("mitre-attack", tid, tid)] = {
            "source_name": "mitre-attack",
            "external_id": tid,
            "url": f"https://attack.mitre.org/techniques/{path}/",
        }
    for notice in record.attributions:
        if notice.strip():
            refs[("haidr-tix-attribution", notice, "")] = {
                "source_name": "haidr-tix-attribution",
                "description": notice.strip(),
            }
    return [refs[k] for k in sorted(refs)]


def _indicator_types(record: ExportRecord) -> list[str]:
    flags = set(record.flags)
    if flags & ENFORCEMENT_BLOCKING_FLAGS or record.observable_type is ObservableType.STIX_PATTERN:
        return ["anomalous-activity"]
    return ["malicious-activity"]


def _description(record: ExportRecord) -> str:
    if record.description and record.description.strip():
        return record.description.strip()
    frameworks = ", ".join(sorted(record.frameworks)) or "AI-assisted offensive framework activity"
    return (
        f"HAIDR-TIX {record.tier.value} {record.observable_type.value} indicator associated with "
        f"{frameworks}. Presence alone does not prove malicious activity; see sources and rationale."
    )


def _name(record: ExportRecord) -> str:
    if record.name and record.name.strip():
        return record.name.strip()[:500]
    return f"{record.observable_type.value}: {record.value}"[:500]


def indicator_from_record(record: ExportRecord) -> dict[str, Any]:
    """Build one STIX 2.1 indicator dict from an export record (raises on invalid data)."""
    created = truncate_ms(record.created)
    modified = max(truncate_ms(record.modified), created)
    valid_from = truncate_ms(record.valid_from)
    valid_until = truncate_ms(record.valid_until) if record.valid_until else None
    if valid_until is not None and valid_until <= valid_from:
        if not record.revoked:
            raise ValueError(f"{record.stix_id}: valid_until must be later than valid_from")
        valid_until = None  # a revoked object only needs to carry the revocation
    marking = _TLP_MARKINGS[record.tlp]
    kwargs: dict[str, Any] = {
        "id": record.stix_id,
        "created_by_ref": haidr_identity_id(),
        "created": stix_timestamp(created),
        "modified": stix_timestamp(modified),
        "name": _name(record),
        "description": _description(record),
        "indicator_types": _indicator_types(record),
        "pattern": record.pattern,
        "pattern_type": "stix",
        "pattern_version": "2.1",
        "valid_from": stix_timestamp(valid_from),
        "confidence": max(0, min(100, int(record.confidence))),
        "revoked": bool(record.revoked),
        "object_marking_refs": [marking.id],
        "extensions": {HAIDR_EXTENSION_ID: {"extension_type": "toplevel-property-extension"}},
        "x_haidr_tier": record.tier.value,
        "x_haidr_scope": record.scope,
        "x_haidr_status": record.status.value,
        "x_haidr_tlp": record.tlp.value,
        "x_haidr_observable_type": record.observable_type.value,
        "x_haidr_sources": sorted(set(record.sources)),
        "x_haidr_flags": sorted(set(record.flags)),
        "x_haidr_frameworks": sorted(set(record.frameworks)),
        "x_haidr_attributions": sorted({a.strip() for a in record.attributions if a.strip()}),
        "x_haidr_confidence_rationale": [c.model_dump(mode="json") for c in record.confidence_rationale],
    }
    if valid_until is not None:
        kwargs["valid_until"] = stix_timestamp(valid_until)
    labels = sorted({s.strip().lower() for s in (*record.frameworks, *record.labels) if s.strip()})
    if labels:
        kwargs["labels"] = labels
    refs = _external_references(record)
    if refs:
        kwargs["external_references"] = refs
    if record.severity is not None:
        kwargs["x_haidr_severity"] = record.severity.value
    return _to_dict(Indicator(allow_custom=True, **kwargs))


def _prune_empty(value: Any) -> Any:
    """Drop null, empty-list and empty-object properties, recursively.

    STIX 2.1 forbids empty lists and null values, but upstream sources ship them (for
    example ``"aliases": []``). Pruning keeps HAIDR-TIX output valid whatever a source sent.
    """
    if isinstance(value, Mapping):
        pruned = {k: _prune_empty(v) for k, v in value.items()}
        return {k: v for k, v in pruned.items() if v is not None and v != [] and v != {}}
    if isinstance(value, list):
        items = [_prune_empty(v) for v in value]
        return [v for v in items if v is not None and v != [] and v != {}]
    return value


def _object_sort_key(obj: Mapping[str, Any]) -> tuple[int, str, str, str]:
    rank = {"identity": 0, "extension-definition": 1, "marking-definition": 2, "indicator": 3}.get(
        obj["type"], 4
    )
    return (rank, obj["type"], obj["id"], str(obj.get("modified", obj.get("created", ""))))


# --------------------------------------------------------------------- bundle
def build_bundle_report(
    records: Sequence[ExportRecord],
    objects: Sequence[Mapping[str, Any]] = (),
    *,
    collection: CollectionLike | str,
) -> BundleBuildResult:
    """Build a deterministic bundle and report skipped records and warnings.

    Raises :class:`PublicationIntegrityError` if a public collection would receive
    non-public scope or a TLP above GREEN.
    """
    name = _collection_name(collection)
    public = _collection_is_public(collection)
    warnings: list[str] = []
    skipped: list[str] = []
    out: dict[str, dict[str, Any]] = {}

    identity = haidr_identity()
    out[identity["id"]] = identity
    extension = haidr_extension_definition()
    out[extension["id"]] = extension

    for record in records:
        if public and record.scope != "public":
            raise PublicationIntegrityError(
                f"{record.stix_id}: scope {record.scope!r} cannot be published to public collection {name!r}"
            )
        if public and not record.tlp.public_ok:
            raise PublicationIntegrityError(
                f"{record.stix_id}: TLP:{record.tlp.value.upper()} cannot be published "
                f"to public collection {name!r}"
            )
        try:
            ind = indicator_from_record(record)
        except (ValueError, stix2.exceptions.STIXError) as exc:
            skipped.append(record.stix_id)
            warnings.append(f"skipped {record.stix_id}: {exc}")
            continue
        if ind["id"] in out:
            warnings.append(f"duplicate indicator id {ind['id']}; keeping the later modified version")
            if out[ind["id"]]["modified"] >= ind["modified"]:
                continue
        out[ind["id"]] = ind
        marking = _TLP_MARKINGS[record.tlp]
        out[marking.id] = _to_dict(marking)

    for raw in objects:
        obj = _prune_empty(raw)
        otype = str(obj.get("type", ""))
        oid = str(obj.get("id", ""))
        if otype not in STANDARD_STIX_TYPES or not oid.startswith(f"{otype}--"):
            skipped.append(oid or "<missing id>")
            warnings.append(
                f"skipped non-standard or malformed object {oid or '<missing id>'} (type {otype!r})"
            )
            continue
        if otype == "indicator":
            skipped.append(oid)
            warnings.append(f"skipped {oid}: indicators must come from governed export records")
            continue
        if public:
            if obj.get("x_haidr_scope", "public") != "public":
                raise PublicationIntegrityError(f"{oid}: non-public scope in public collection {name!r}")
            bad = [
                m for m in obj.get("object_marking_refs", []) if m in TLP_MARKING_IDS - PUBLIC_TLP_MARKING_IDS
            ]
            if bad:
                raise PublicationIntegrityError(f"{oid}: TLP above GREEN in public collection {name!r}")
        existing = out.get(oid)
        if existing is not None and str(existing.get("modified", "")) >= str(obj.get("modified", "")):
            continue
        out[oid] = obj
        for mref in obj.get("object_marking_refs", []):
            for marking in _TLP_MARKINGS.values():
                if marking.id == mref:
                    out[marking.id] = _to_dict(marking)

    ordered = sorted(out.values(), key=_object_sort_key)
    content_hash = sha256_hex(canonical_dumps(ordered))
    bundle = {"type": "bundle", "id": stix_id("bundle", name, content_hash), "objects": ordered}
    return BundleBuildResult(bundle=bundle, warnings=warnings, skipped=skipped)


def build_bundle(
    records: Sequence[ExportRecord],
    objects: Sequence[Mapping[str, Any]] = (),
    *,
    collection: CollectionLike | str,
) -> dict[str, Any]:
    """Deterministic STIX 2.1 bundle for ``collection`` (see :func:`build_bundle_report`)."""
    return build_bundle_report(records, objects, collection=collection).bundle


# --------------------------------------------------------------------- registry entry point
def _registry_parts(registry: Any) -> tuple[Any, Any, Any, Any]:
    missing = [a for a in ("session", "policy", "sources", "settings") if not hasattr(registry, a)]
    if missing:
        raise TypeError(f"registry object lacks required attributes: {', '.join(missing)}")
    return registry.session, registry.policy, registry.sources, registry.settings


def collect_collection(
    registry: Any, collection: str
) -> tuple[Any, list[ExportRecord], list[dict[str, Any]]]:
    """Return ``(collection_definition, records, objects)`` selected by governance."""
    from haidr_tix.governance.collections import load_collections
    from haidr_tix.governance.eligibility import select_export_records, select_stix_objects

    session, policy, sources, settings = _registry_parts(registry)
    definitions = load_collections(settings)
    if collection not in definitions:
        raise KeyError(f"unknown collection {collection!r}; known: {', '.join(sorted(definitions))}")
    definition = definitions[collection]
    records = list(select_export_records(session, definition, policy=policy, sources=sources))
    content = getattr(definition, "content", "indicators")
    objects: list[dict[str, Any]] = []
    if content in ("objects", "mixed"):
        objects = list(select_stix_objects(session, definition, policy=policy, sources=sources))
    return definition, records, objects


def export_stix_bundle(registry: Any, collection: str) -> dict[str, Any]:
    """Public API: the current STIX 2.1 bundle for a logical collection.

    ``registry`` is a :class:`haidr_tix.Registry` (anything exposing ``session``,
    ``policy``, ``sources`` and ``settings``). Selection and eligibility are decided
    by the governance layer; this function only renders and re-checks invariants.
    """
    definition, records, objects = collect_collection(registry, collection)
    return build_bundle(records, objects, collection=definition)


def bundle_generated_at() -> str:
    """Wall-clock timestamp for manifests (the only non-deterministic output)."""
    return stix_timestamp(datetime.now(UTC))


__all__ = [
    "HAIDR_EXTENSION_ID",
    "STANDARD_STIX_TYPES",
    "BundleBuildResult",
    "PublicationIntegrityError",
    "build_bundle",
    "build_bundle_report",
    "collect_collection",
    "export_stix_bundle",
    "haidr_extension_definition",
    "haidr_identity",
    "indicator_from_record",
]

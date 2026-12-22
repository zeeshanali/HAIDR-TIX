"""STIX 2.1 bundle / TAXII envelope parser.

- ``indicator`` objects become :class:`SourceAssertion`. Simple equality patterns
  map to observables; any other valid pattern is kept as a ``stix-pattern``
  assertion (hunting only).
- Labels are split into *frameworks* and confidence/severity words (as used by
  community feeds such as ThreatDefence: ``["artex", "high"]``). Frameworks are
  also inferred from ``indicates`` relationships to ``tool``/``malware`` objects.
- ``external_references`` become :class:`EvidenceRef` (the original reports);
  ``mitre-attack`` references become ATT&CK technique ids.
- TLP 1.0 and 2.0 marking-definition references map to :class:`TLP`.
- Standard SDOs/SROs become :class:`SourceObject`; custom ``x-`` types, SCOs and
  marking definitions are skipped.
- Every object is processed in isolation: one bad object never fails the artifact.
"""

from __future__ import annotations

import json
import re
from typing import Any

from haidr_tix.domain import TLP, EvidenceRef, ObservableType, SourceAssertion, SourceObject
from haidr_tix.normalization.patterns import observable_from_pattern
from haidr_tix.parsers.common import (
    CONFIDENCE_WORDS,
    SEVERITY_WORDS,
    ParseError,
    ParseResult,
    parse_timestamp,
    severity_value,
)

DEFAULT_MAX_OBJECTS = 250_000
_ID = re.compile(
    r"^[a-z0-9][a-z0-9-]*--[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")

#: Standard SDO/SRO types kept as SourceObjects.
OBJECT_TYPES = frozenset(
    {
        "attack-pattern", "campaign", "course-of-action", "grouping", "identity", "infrastructure",
        "intrusion-set", "location", "malware", "malware-analysis", "note", "opinion", "report",
        "threat-actor", "tool", "vulnerability", "relationship", "sighting",
    }
)  # fmt: skip

TLP_MARKINGS: dict[str, TLP] = {
    # TLP 1.0 (STIX 2.1 spec)
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9": TLP.CLEAR,
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da": TLP.GREEN,
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": TLP.AMBER,
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": TLP.RED,
    # TLP 2.0 (OASIS extension)
    "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487": TLP.CLEAR,
    "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb": TLP.GREEN,
    "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421": TLP.AMBER,
    "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003": TLP.AMBER_STRICT,
    "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1": TLP.RED,
}
_TLP_RANK = {TLP.CLEAR: 0, TLP.GREEN: 1, TLP.AMBER: 2, TLP.AMBER_STRICT: 3, TLP.RED: 4}
_NON_FRAMEWORK_LABELS = (
    frozenset(CONFIDENCE_WORDS) | SEVERITY_WORDS | {"malicious-activity", "anomalous-activity"}
)


def load_objects(content: bytes, *, max_objects: int = DEFAULT_MAX_OBJECTS) -> list[Any]:
    try:
        doc = json.loads(content)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ParseError(f"not valid JSON: {exc}") from exc
    if isinstance(doc, dict) and (doc.get("type") == "bundle" or "objects" in doc):
        objects = doc.get("objects") or []
    elif isinstance(doc, list):
        objects = doc
    elif isinstance(doc, dict) and "type" in doc:
        objects = [doc]
    else:
        raise ParseError("JSON is not a STIX bundle, envelope, object or list of objects")
    if not isinstance(objects, list):
        raise ParseError("'objects' is not a list")
    if len(objects) > max_objects:
        raise ParseError(f"{len(objects)} objects exceeds the limit of {max_objects}")
    return objects


def _tlp(obj: dict[str, Any]) -> TLP | None:
    found = [TLP_MARKINGS[m] for m in obj.get("object_marking_refs") or [] if m in TLP_MARKINGS]
    return max(found, key=_TLP_RANK.__getitem__) if found else None


def _evidence(obj: dict[str, Any]) -> tuple[list[EvidenceRef], list[str]]:
    refs: list[EvidenceRef] = []
    techniques: list[str] = []
    for ref in obj.get("external_references") or []:
        if not isinstance(ref, dict) or not isinstance(ref.get("source_name"), str):
            continue
        ext_id = ref.get("external_id")
        if ref["source_name"].lower() in ("mitre-attack", "mitre attack") and isinstance(ext_id, str):
            if _TECHNIQUE.match(ext_id):
                techniques.append(ext_id)
            continue
        url = ref.get("url") if isinstance(ref.get("url"), str) else None
        refs.append(
            EvidenceRef(
                source_name=ref["source_name"][:300],
                url=url,
                external_id=str(ext_id)[:200] if ext_id else None,
                description=str(ref["description"])[:1000] if ref.get("description") else None,
            )
        )
    return refs, techniques


def _check_common(obj: dict[str, Any]) -> None:
    oid = obj.get("id")
    if not isinstance(oid, str) or not _ID.match(oid):
        raise ValueError(f"invalid or missing id {oid!r}")
    if not oid.startswith(f"{obj.get('type')}--"):
        raise ValueError(f"id {oid} does not match type {obj.get('type')!r}")
    sv = obj.get("spec_version")
    if sv is not None and sv != "2.1":
        raise ValueError(f"unsupported spec_version {sv!r}")


def _indicator(
    obj: dict[str, Any], source_id: str, frameworks_by_indicator: dict[str, set[str]]
) -> SourceAssertion:
    _check_common(obj)
    pattern = obj.get("pattern")
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValueError("indicator has no pattern")
    if obj.get("pattern_type", "stix") != "stix":
        raise ValueError(f"unsupported pattern_type {obj.get('pattern_type')!r}")
    obs = observable_from_pattern(pattern)
    labels = [str(lbl).strip().lower() for lbl in obj.get("labels") or [] if str(lbl).strip()]
    frameworks = [lbl for lbl in labels if lbl not in _NON_FRAMEWORK_LABELS]
    frameworks = list(dict.fromkeys([*frameworks, *sorted(frameworks_by_indicator.get(obj["id"], set()))]))
    # "high/medium/low" are confidence words in community feeds; only "critical" is unambiguous severity
    severity = severity_value("critical") if "critical" in labels else None
    evidence, techniques = _evidence(obj)
    confidence = obj.get("confidence")
    if not isinstance(confidence, int) or isinstance(confidence, bool) or not 0 <= confidence <= 100:
        confidence = next((CONFIDENCE_WORDS[lbl] for lbl in labels if lbl in CONFIDENCE_WORDS), None)
    return SourceAssertion(
        source_id=source_id,
        upstream_ref=obj["id"],
        upstream_modified=parse_timestamp(obj.get("modified")),
        observable_type=obs.type if obs else ObservableType.STIX_PATTERN,
        value=obs.value if obs else pattern.strip(),
        pattern=pattern.strip(),
        name=str(obj["name"])[:500] if obj.get("name") else None,
        description=str(obj["description"])[:5000] if obj.get("description") else None,
        frameworks=frameworks,
        labels=labels,
        indicator_types=[str(t) for t in obj.get("indicator_types") or []],
        attack_techniques=sorted(set(techniques)),
        source_confidence=confidence,
        severity=severity,
        valid_from=parse_timestamp(obj.get("valid_from")),
        valid_until=parse_timestamp(obj.get("valid_until")),
        revoked=bool(obj.get("revoked", False)),
        tlp=_tlp(obj),
        evidence=evidence,
        raw=obj,
    )


def parse_stix(content: bytes, *, source_id: str, options: dict[str, Any] | None = None) -> ParseResult:
    opts = options or {}
    result = ParseResult()
    objects = load_objects(content, max_objects=int(opts.get("max_objects", DEFAULT_MAX_OBJECTS)))
    result.records_seen = len(objects)

    # Pass 1: names of tools/malware, and indicates-relationships -> frameworks per indicator.
    names: dict[str, str] = {}
    for o in objects:
        if isinstance(o, dict) and o.get("type") in ("tool", "malware") and isinstance(o.get("name"), str):
            names[str(o.get("id"))] = o["name"].strip().lower()
    frameworks_by_indicator: dict[str, set[str]] = {}
    for o in objects:
        if (
            isinstance(o, dict)
            and o.get("type") == "relationship"
            and o.get("relationship_type") == "indicates"
            and str(o.get("source_ref", "")).startswith("indicator--")
            and o.get("target_ref") in names
        ):
            frameworks_by_indicator.setdefault(str(o["source_ref"]), set()).add(names[str(o["target_ref"])])

    for idx, obj in enumerate(objects):
        if not isinstance(obj, dict):
            result.error(f"object[{idx}] is not a JSON object")
            continue
        otype = obj.get("type")
        try:
            if otype == "indicator":
                result.assertions.append(_indicator(obj, source_id, frameworks_by_indicator))
            elif otype in OBJECT_TYPES:
                _check_common(obj)
                frameworks: list[str] = []
                if otype in ("tool", "malware") and isinstance(obj.get("name"), str):
                    frameworks = [obj["name"].strip().lower()]
                result.objects.append(
                    SourceObject(
                        source_id=source_id,
                        stix_type=str(otype),
                        stix_id=obj["id"],
                        modified=parse_timestamp(obj.get("modified")),
                        object=obj,
                        frameworks=frameworks,
                        tlp=_tlp(obj),
                    )
                )
            else:
                result.skipped += 1
        except (ValueError, TypeError, KeyError) as exc:
            result.error(f"object[{idx}] ({obj.get('id', '?')}): {exc}")
    return result

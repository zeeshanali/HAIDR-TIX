"""STIX 2.1 bundle validation (Phase 5).

``validate_stix_bundle`` combines the official OASIS ``stix2-validator`` with HAIDR
publication invariants:

- only standard STIX 2.1 SDO/SRO/SMO types (no SCOs, no custom object types);
- every indicator has ``valid_from``, ``pattern_type == "stix"`` and a pattern that
  passes ``stix2-patterns``;
- ``valid_until`` (when present) is later than ``valid_from``;
- no duplicate ``(id, modified)`` pairs;
- for public collections: no non-public ``x_haidr_scope`` and no TLP marking above GREEN.
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, Field

from haidr_tix.normalization.patterns import validate_pattern
from haidr_tix.publishing.stix import PUBLIC_TLP_MARKING_IDS, STANDARD_STIX_TYPES, TLP_MARKING_IDS

MAX_REPORTED = 200

# Two STIX 2.1 SHOULD-level checks are deliberately not run, because HAIDR-TIX departs
# from them by design (both departures are documented in docs/integrations/TAXII.md):
#
# - ``uuid-check`` (103): identifiers SHOULD be UUIDv4. HAIDR-TIX uses UUIDv5
#   (``registry.identifiers``) so the same observable always maps to the same
#   identifier across runs, mirrors and re-exports.
# - ``extref-hashes`` (302): an external reference with a ``url`` SHOULD carry
#   ``hashes``. Evidence links point at live pages (research posts, ATT&CK) whose
#   content changes; a hash would assert a snapshot that nobody can reproduce.
#
# All MUST-level checks, and every other SHOULD check under ``strict``, still apply.
DISABLED_VALIDATOR_CHECKS = ("uuid-check", "extref-hashes")


class ValidationReport(BaseModel):
    ok: bool
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    object_count: int = 0

    def summary(self) -> str:
        state = "valid" if self.ok else "INVALID"
        types = ", ".join(f"{k}={v}" for k, v in sorted(self.counts.items()))
        return (
            f"{state}: {self.object_count} objects ({types}); "
            f"{len(self.errors)} errors, {len(self.warnings)} warnings"
        )


def _official_validation(bundle: Mapping[str, Any], strict: bool) -> tuple[list[str], list[str]]:
    from stix2validator import ValidationOptions, validate_instance

    # The validator logs every finding at WARNING level; findings are returned instead.
    logger = logging.getLogger("stix2validator")
    previous = logger.level
    logger.setLevel(logging.ERROR)
    try:
        options = ValidationOptions(
            version="2.1", strict=strict, disabled=",".join(DISABLED_VALIDATOR_CHECKS)
        )
        result = validate_instance(dict(bundle), options)
    except Exception as exc:  # noqa: BLE001 - the validator raises many unrelated types
        return [f"stix2-validator failed: {exc}"], []
    finally:
        logger.setLevel(previous)
    errors: list[str] = []
    warnings: list[str] = []
    results = getattr(result, "object_results", None) or [result]
    for res in results:
        errors.extend(str(e) for e in getattr(res, "errors", []) or [])
        warnings.extend(str(w) for w in getattr(res, "warnings", []) or [])
    if not getattr(result, "is_valid", False) and not errors:
        errors.append("stix2-validator reported the bundle as invalid")
    return errors, warnings


def validate_stix_bundle(
    bundle: Mapping[str, Any],
    *,
    public: bool = False,
    strict: bool = False,
    check_official: bool = True,
) -> ValidationReport:
    """Validate a STIX 2.1 bundle. ``strict`` turns validator warnings into errors."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(bundle, Mapping) or bundle.get("type") != "bundle":
        return ValidationReport(ok=False, errors=["not a STIX bundle (type must be 'bundle')"])
    if not str(bundle.get("id", "")).startswith("bundle--"):
        errors.append("bundle id must start with 'bundle--'")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        return ValidationReport(ok=False, errors=[*errors, "bundle.objects must be a list"])

    counts: Counter[str] = Counter()
    seen: set[tuple[str, str]] = set()
    for obj in objects:
        if not isinstance(obj, Mapping):
            errors.append("bundle contains a non-object entry")
            continue
        otype, oid = str(obj.get("type", "")), str(obj.get("id", ""))
        counts[otype] += 1
        if otype not in STANDARD_STIX_TYPES:
            errors.append(f"{oid or '<no id>'}: type {otype!r} is not allowed in TAXII collections")
        if not oid.startswith(f"{otype}--"):
            errors.append(f"{oid or '<no id>'}: id does not match type {otype!r}")
        version = str(obj.get("modified", obj.get("created", "")))
        if (oid, version) in seen:
            errors.append(f"{oid}: duplicate object version {version}")
        seen.add((oid, version))
        if otype == "indicator":
            if not obj.get("valid_from"):
                errors.append(f"{oid}: indicator without valid_from")
            if obj.get("pattern_type") != "stix":
                errors.append(f"{oid}: pattern_type must be 'stix'")
            pattern = obj.get("pattern")
            if not isinstance(pattern, str) or not pattern:
                errors.append(f"{oid}: indicator without pattern")
            else:
                errors.extend(f"{oid}: {e}" for e in validate_pattern(pattern))
            vf, vu = obj.get("valid_from"), obj.get("valid_until")
            if vf and vu and str(vu) <= str(vf):
                errors.append(f"{oid}: valid_until must be later than valid_from")
        if public:
            scope = obj.get("x_haidr_scope")
            if scope is not None and scope != "public":
                errors.append(f"{oid}: non-public scope {scope!r} in a public collection")
            for mref in obj.get("object_marking_refs", []) or []:
                if mref in TLP_MARKING_IDS and mref not in PUBLIC_TLP_MARKING_IDS:
                    errors.append(f"{oid}: TLP marking above GREEN in a public collection")
            if otype == "marking-definition" and oid in TLP_MARKING_IDS - PUBLIC_TLP_MARKING_IDS:
                errors.append(f"{oid}: TLP AMBER/RED marking definition in a public collection")

    if check_official and objects:
        off_errors, off_warnings = _official_validation(bundle, strict)
        errors.extend(off_errors)
        warnings.extend(off_warnings)

    return ValidationReport(
        ok=not errors,
        errors=errors[:MAX_REPORTED],
        warnings=warnings[:MAX_REPORTED],
        counts=dict(sorted(counts.items())),
        object_count=len(objects),
    )

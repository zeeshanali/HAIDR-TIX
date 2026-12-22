"""HAIDR-TIX: HAIDR Threat Intelligence Exchange.

Website: https://tix.haidr.net. Part of the HAIDR ecosystem (https://haidr.net).

The stable public Python API is exactly the set of names in ``__all__``. Everything
else in the package is internal and may change without notice. Names are imported
lazily so that ``import haidr_tix`` stays cheap and has no side effects.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

__version__ = "0.1.0"

# public name -> "module:attribute"
_PUBLIC_API: dict[str, str] = {
    # configuration
    "Settings": "haidr_tix.config.settings:Settings",
    "get_settings": "haidr_tix.config.settings:get_settings",
    # domain types
    "Observable": "haidr_tix.domain:Observable",
    "ObservableType": "haidr_tix.domain:ObservableType",
    "EvidenceRef": "haidr_tix.domain:EvidenceRef",
    "SourceAssertion": "haidr_tix.domain:SourceAssertion",
    "SourceObject": "haidr_tix.domain:SourceObject",
    "ValidationResult": "haidr_tix.domain:ValidationResult",
    "ConfidenceResult": "haidr_tix.domain:ConfidenceResult",
    "ExportRecord": "haidr_tix.domain:ExportRecord",
    # normalization and validation
    "normalize_observable": "haidr_tix.normalization.observables:normalize_observable",
    "pattern_for": "haidr_tix.normalization.patterns:pattern_for",
    "validate_observable": "haidr_tix.validation.rules:validate_observable",
    "ValidationPolicy": "haidr_tix.validation.rules:ValidationPolicy",
    # registry, scoring, publishing
    "Registry": "haidr_tix.registry.facade:Registry",
    "score_indicator": "haidr_tix.confidence.scoring:score_indicator",
    "export_stix_bundle": "haidr_tix.publishing.stix:export_stix_bundle",
    "validate_stix_bundle": "haidr_tix.publishing.validation:validate_stix_bundle",
}

__all__ = ["__version__", *sorted(_PUBLIC_API)]


def __getattr__(name: str) -> Any:
    target = _PUBLIC_API.get(name)
    if target is None:
        raise AttributeError(f"module 'haidr_tix' has no attribute {name!r}")
    module_name, attr = target.split(":")
    value = getattr(importlib.import_module(module_name), attr)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(__all__)


if TYPE_CHECKING:  # pragma: no cover - for type checkers and IDEs only
    from haidr_tix.confidence.scoring import score_indicator
    from haidr_tix.config.settings import Settings, get_settings
    from haidr_tix.domain import (
        ConfidenceResult,
        EvidenceRef,
        ExportRecord,
        Observable,
        ObservableType,
        SourceAssertion,
        SourceObject,
        ValidationResult,
    )
    from haidr_tix.normalization.observables import normalize_observable
    from haidr_tix.normalization.patterns import pattern_for
    from haidr_tix.publishing.stix import export_stix_bundle
    from haidr_tix.publishing.validation import validate_stix_bundle
    from haidr_tix.registry.facade import Registry
    from haidr_tix.validation.rules import ValidationPolicy, validate_observable

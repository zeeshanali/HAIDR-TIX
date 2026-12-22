"""Licence, redistribution and attribution helpers (ADR-015).

A third-party source may only feed a *public* collection when its licence has
been reviewed by a person (``license.reviewed`` with reviewer and date) and its
redistribution status allows it. The gate is closed by default.
"""

from __future__ import annotations

from collections.abc import Iterable

from haidr_tix.domain import TLP, Redistribution
from haidr_tix.sources.models import SourceDefinition

#: Most permissive first. The effective status of an indicator is the most
#: restrictive status among its contributing sources.
REDISTRIBUTION_ORDER = (
    Redistribution.ALLOWED,
    Redistribution.ATTRIBUTION_REQUIRED,
    Redistribution.NON_COMMERCIAL,
    Redistribution.UNKNOWN,
    Redistribution.PROHIBITED,
)
TLP_ORDER = (TLP.CLEAR, TLP.GREEN, TLP.AMBER, TLP.AMBER_STRICT, TLP.RED)


def most_restrictive_redistribution(values: Iterable[str | Redistribution]) -> Redistribution:
    vals = [Redistribution(v) for v in values]
    if not vals:
        return Redistribution.UNKNOWN
    return max(vals, key=REDISTRIBUTION_ORDER.index)


def most_restrictive_tlp(values: Iterable[str | TLP | None]) -> TLP:
    vals = [TLP.parse(v) if isinstance(v, str) else v for v in values]
    present = [v for v in vals if v is not None]
    if not present:
        return TLP.CLEAR
    return max(present, key=TLP_ORDER.index)


def source_publishable(
    source: SourceDefinition, *, allow_non_commercial: bool = False
) -> tuple[bool, str | None]:
    """Whether ``source`` may contribute to a public collection, with the reason if not."""
    lic = source.license
    if not source.is_public:
        return False, f"source {source.id} has private scope {source.scope}"
    if not lic.reviewed:
        return False, f"licence of source {source.id} has not been reviewed"
    if lic.redistribution is Redistribution.PROHIBITED:
        return False, f"source {source.id} prohibits redistribution"
    if lic.redistribution is Redistribution.UNKNOWN:
        return False, f"redistribution rights of source {source.id} are unknown"
    if lic.redistribution is Redistribution.NON_COMMERCIAL and not allow_non_commercial:
        return False, f"source {source.id} is non-commercial only"
    return True, None


def attribution_notice(source: SourceDefinition) -> str:
    """The attribution line an export must carry for ``source``."""
    if source.license.attribution:
        return source.license.attribution.strip()
    spdx = source.license.spdx or "licence not stated"
    return f"{source.name} ({source.owner}), {spdx}"

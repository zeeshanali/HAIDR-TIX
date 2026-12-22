"""Confidence scoring (OWNER: Agent B).

CONTRACT: ``score_indicator(indicator: Indicator, assertions: Sequence[Assertion], policy: Policy,
*, sources: Mapping[str, SourceDefinition], reviews: Sequence[Review] = (), now: datetime | None = None)
-> ConfidenceResult``
"""

from __future__ import annotations

"""Optional, provider-agnostic analyst-assistant interfaces.

An assistant (for example an LLM-assisted analyst a deployment chooses to plug in)
may summarise, suggest and explain. Its output is always an :class:`AdvisoryNote`.
Advisory notes have no fields that could approve, score, classify as malicious or
change any policy; they are stored separately from the registry and shown to
analysts as suggestions. The core pipeline never calls an assistant.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from haidr_tix.domain import ApprovalStatus
from haidr_tix.registry.models import Indicator

NoteKind = Literal[
    "summary",
    "relationship_suggestion",
    "detection_proposal",
    "inconsistency",
    "false_positive_explanation",
    "behavioral_detection",
]
MAX_CONTEXT_INDICATORS = 500


class SuggestedObservable(BaseModel):
    """An observable an assistant thinks is relevant. Never a verdict."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    type: str = Field(max_length=30)
    value: str = Field(max_length=4096)
    rationale: str = Field(default="", max_length=2000)
    enforcement_blocked: bool = False
    blocked_reasons: tuple[str, ...] = ()


class AdvisoryNote(BaseModel):
    """Assistant output. ``extra="forbid"``: approval, confidence or verdict fields are rejected."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    kind: NoteKind
    subject_ids: tuple[str, ...] = ()
    text: str = Field(max_length=20_000)
    suggested_observables: tuple[SuggestedObservable, ...] = ()
    proposed_rule: str | None = Field(default=None, max_length=50_000)
    proposed_rule_platform: str | None = Field(default=None, max_length=50)
    references: tuple[str, ...] = ()
    generated_by: str = Field(default="unknown", max_length=100)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    advisory: Literal[True] = True
    guardrail_notes: tuple[str, ...] = ()


class ContextIndicator(BaseModel):
    """Read-only copy of the indicator fields an assistant may see."""

    model_config = ConfigDict(frozen=True)

    id: str
    scope: str
    type: str
    value: str
    name: str
    frameworks: tuple[str, ...]
    attack_techniques: tuple[str, ...]
    confidence: int
    tier: str
    status: str
    flags: tuple[str, ...]
    description: str | None = None


class AssistantContext(BaseModel):
    """Immutable, scope-restricted context handed to an assistant."""

    model_config = ConfigDict(frozen=True)

    scopes: tuple[str, ...]
    indicators: tuple[ContextIndicator, ...] = ()
    documents: tuple[str, ...] = Field(
        default=(), description="Report or advisory text supplied by an analyst"
    )


def build_context(
    session: Session,
    *,
    scopes: tuple[str, ...],
    indicator_ids: list[str] | None = None,
    documents: tuple[str, ...] = (),
    approved_only: bool = True,
) -> AssistantContext:
    """Copy indicators from ``scopes`` only; the assistant never sees ORM objects or a session."""
    stmt = select(Indicator).where(Indicator.scope.in_(scopes))
    if approved_only:
        stmt = stmt.where(Indicator.approval_status == ApprovalStatus.APPROVED.value)
    if indicator_ids is not None:
        stmt = stmt.where(Indicator.id.in_(indicator_ids))
    rows = session.execute(stmt.limit(MAX_CONTEXT_INDICATORS)).scalars()
    return AssistantContext(
        scopes=scopes,
        indicators=tuple(
            ContextIndicator(
                id=i.id,
                scope=i.scope,
                type=i.observable_type,
                value=i.value,
                name=i.name,
                frameworks=tuple(i.frameworks or ()),
                attack_techniques=tuple(i.attack_techniques or ()),
                confidence=i.confidence,
                tier=i.tier,
                status=i.status,
                flags=tuple(i.flags or ()),
                description=i.description,
            )
            for i in rows
        ),
        documents=documents,
    )


@runtime_checkable
class AnalystAssistant(Protocol):
    """Interface an optional assistant implements. Every method is advisory only."""

    name: str

    def summarize_report(self, context: AssistantContext, report_text: str) -> list[AdvisoryNote]: ...

    def suggest_relationships(self, context: AssistantContext) -> list[AdvisoryNote]: ...

    def propose_detection(self, context: AssistantContext, platform: str) -> list[AdvisoryNote]: ...

    def find_inconsistencies(self, context: AssistantContext) -> list[AdvisoryNote]: ...

    def explain_false_positives(self, context: AssistantContext) -> list[AdvisoryNote]: ...

    def suggest_behavioral_detections(self, context: AssistantContext) -> list[AdvisoryNote]: ...


class NullAssistant:
    """Default: no assistant configured. Returns nothing; the pipeline is unaffected."""

    name = "none"

    def summarize_report(self, context: AssistantContext, report_text: str) -> list[AdvisoryNote]:
        return []

    def suggest_relationships(self, context: AssistantContext) -> list[AdvisoryNote]:
        return []

    def propose_detection(self, context: AssistantContext, platform: str) -> list[AdvisoryNote]:
        return []

    def find_inconsistencies(self, context: AssistantContext) -> list[AdvisoryNote]:
        return []

    def explain_false_positives(self, context: AssistantContext) -> list[AdvisoryNote]:
        return []

    def suggest_behavioral_detections(self, context: AssistantContext) -> list[AdvisoryNote]:
        return []

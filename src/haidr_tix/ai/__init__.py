"""Optional analyst-assistant interfaces (advisory only; the core never depends on them)."""

from haidr_tix.ai.assistant import (
    AdvisoryNote,
    AnalystAssistant,
    AssistantContext,
    ContextIndicator,
    NullAssistant,
    SuggestedObservable,
    build_context,
)
from haidr_tix.ai.guardrails import AdvisoryStore, GuardedAssistant, GuardrailViolation

__all__ = [
    "AdvisoryNote",
    "AdvisoryStore",
    "AnalystAssistant",
    "AssistantContext",
    "ContextIndicator",
    "GuardedAssistant",
    "GuardrailViolation",
    "NullAssistant",
    "SuggestedObservable",
    "build_context",
]

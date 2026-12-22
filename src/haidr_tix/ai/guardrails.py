"""Guardrails for optional analyst assistants.

The assistant MUST-NOTs from REQUIREMENTS.md and how each is enforced in code:

=============================================  ==============================================================
An assistant must not...                       Enforcement
=============================================  ==============================================================
approve intelligence publication               Assistants receive no session or service; output is
                                               ``AdvisoryNote`` only (``extra="forbid"``: no approval field).
decide that an indicator is malicious          No verdict/confidence/tier fields exist on notes; scoring never
                                               reads notes.
modify production firewall policies            No adapter, credential or network handle is passed; notes go to
                                               an append-only advisory store, never to platform adapters.
override protected-infrastructure exclusions   Every suggested observable is re-validated; blocked ones are
                                               marked ``enforcement_blocked`` with reasons.
access unauthorised customer data              Context is built only from allowed scopes; a context containing
                                               any other scope is refused before the assistant is called.
=============================================  ==============================================================
"""

from __future__ import annotations

import json
import os
import stat
import threading
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from haidr_tix.ai.assistant import AdvisoryNote, AnalystAssistant, AssistantContext, SuggestedObservable
from haidr_tix.validation.rules import ENFORCEMENT_BLOCKING_FLAGS, ValidationPolicy, validate_observable

TASKS: dict[str, set[str]] = {
    "summarize_report": {"summary"},
    "suggest_relationships": {"relationship_suggestion"},
    "propose_detection": {"detection_proposal"},
    "find_inconsistencies": {"inconsistency"},
    "explain_false_positives": {"false_positive_explanation"},
    "suggest_behavioral_detections": {"behavioral_detection", "detection_proposal"},
}
MAX_NOTES_PER_CALL = 100


class GuardrailViolation(RuntimeError):
    """Assistant output or input broke a guardrail; nothing was stored."""


class AdvisoryStore:
    """Append-only JSON Lines store for advisory notes (separate from the registry)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def save(self, notes: Iterable[AdvisoryNote]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lines = "".join(n.model_dump_json() + "\n" for n in notes)
        if not lines:
            return
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, stat.S_IRUSR | stat.S_IWUSR)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(lines)

    def list(self, subject_id: str | None = None) -> list[AdvisoryNote]:
        if not self.path.exists():
            return []
        out = []
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                note = AdvisoryNote.model_validate(json.loads(line))
                if subject_id is None or subject_id in note.subject_ids:
                    out.append(note)
        return out


class GuardedAssistant:
    """Wraps any :class:`AnalystAssistant` and enforces the guardrails."""

    def __init__(
        self,
        assistant: AnalystAssistant,
        *,
        allowed_scopes: Iterable[str] = ("public",),
        store: AdvisoryStore | None = None,
        validation_policy: ValidationPolicy | None = None,
        audit_hook: Callable[[AdvisoryNote], None] | None = None,
    ) -> None:
        self.assistant = assistant
        self.allowed_scopes = frozenset(allowed_scopes)
        self.store = store
        self.policy = validation_policy or ValidationPolicy()
        self.audit_hook = audit_hook

    def run(self, task: str, context: AssistantContext, **kwargs: Any) -> list[AdvisoryNote]:
        if task not in TASKS:
            raise GuardrailViolation(f"unknown assistant task {task!r}")
        self._check_scopes(context)
        raw = getattr(self.assistant, task)(context, **kwargs)
        notes = [self._check_note(task, item) for item in self._as_list(raw)]
        if self.store is not None:
            self.store.save(notes)
        if self.audit_hook is not None:
            for note in notes:
                self.audit_hook(note)
        return notes

    # ------------------------------------------------------------------ checks
    def _check_scopes(self, context: AssistantContext) -> None:
        extra_scopes = set(context.scopes) - self.allowed_scopes
        leaked = {i.scope for i in context.indicators} - self.allowed_scopes
        if extra_scopes or leaked:
            raise GuardrailViolation(f"context includes unauthorised scopes: {sorted(extra_scopes | leaked)}")

    @staticmethod
    def _as_list(raw: Any) -> list[Any]:
        if raw is None:
            return []
        items = list(raw) if isinstance(raw, list | tuple) else [raw]
        if len(items) > MAX_NOTES_PER_CALL:
            raise GuardrailViolation(f"assistant returned more than {MAX_NOTES_PER_CALL} notes")
        return items

    def _check_note(self, task: str, item: Any) -> AdvisoryNote:
        # Always re-validate from plain data: a subclass or a ``model_construct``-ed instance
        # cannot smuggle extra fields (approval, verdict, score) past ``extra="forbid"``.
        if isinstance(item, BaseModel):
            item = item.model_dump()
        try:
            note = AdvisoryNote.model_validate(item)
        except ValidationError as exc:
            raise GuardrailViolation(f"assistant output is not an advisory note: {exc.errors()[:3]}") from exc
        if note.kind not in TASKS[task]:
            raise GuardrailViolation(f"note kind {note.kind!r} is not allowed for task {task!r}")
        checked: list[SuggestedObservable] = []
        notes = list(note.guardrail_notes)
        for obs in note.suggested_observables:
            res = validate_observable(obs.type, obs.value, self.policy)
            reasons = sorted(set(res.flags) & ENFORCEMENT_BLOCKING_FLAGS) + [
                f"invalid: {e}" for e in res.errors
            ]
            if reasons:
                checked.append(
                    obs.model_copy(update={"enforcement_blocked": True, "blocked_reasons": tuple(reasons)})
                )
                notes.append(
                    f"{obs.type} {obs.value[:80]!r} cannot be proposed for enforcement: {', '.join(reasons)}"
                )
            else:
                checked.append(obs)
        return note.model_copy(
            update={
                "suggested_observables": tuple(checked),
                "guardrail_notes": tuple(notes),
                "advisory": True,
            }
        )

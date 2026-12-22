"""Analyst-assistant guardrails: advisory output only, scope isolation, protected observables."""

from __future__ import annotations

import stat
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from haidr_tix.ai import (
    AdvisoryNote,
    AdvisoryStore,
    AnalystAssistant,
    AssistantContext,
    ContextIndicator,
    GuardedAssistant,
    GuardrailViolation,
    NullAssistant,
    SuggestedObservable,
    build_context,
)
from haidr_tix.ai.guardrails import MAX_NOTES_PER_CALL, TASKS
from haidr_tix.registry.models import AuditLog, Indicator
from tests.unit._api_support import Seeded, seed


class ScriptedAssistant(NullAssistant):
    """Returns whatever the test scripts, for every task."""

    name = "scripted"

    def __init__(self, output: Any) -> None:
        self.output = output
        self.calls: list[str] = []

    def _out(self, task: str) -> Any:
        self.calls.append(task)
        return self.output

    def summarize_report(self, context: AssistantContext, report_text: str) -> Any:  # type: ignore[override]
        return self._out("summarize_report")

    def suggest_relationships(self, context: AssistantContext) -> Any:  # type: ignore[override]
        return self._out("suggest_relationships")

    def propose_detection(self, context: AssistantContext, platform: str) -> Any:  # type: ignore[override]
        return self._out("propose_detection")

    def suggest_behavioral_detections(self, context: AssistantContext) -> Any:  # type: ignore[override]
        return self._out("suggest_behavioral_detections")


def _ctx(*scopes: str, indicator_scope: str | None = None) -> AssistantContext:
    inds = ()
    if indicator_scope:
        inds = (
            ContextIndicator(
                id="i1", scope=indicator_scope, type="domain-name", value="a.example.com", name="n",
                frameworks=("artex",), attack_techniques=("T1190",), confidence=80, tier="high",
                status="active", flags=(),
            ),
        )  # fmt: skip
    return AssistantContext(scopes=scopes or ("public",), indicators=inds)


def _note(**kw: Any) -> dict[str, Any]:
    return {"kind": "summary", "text": "Synthetic summary.", **kw}


@pytest.fixture
def seeded(session_factory: sessionmaker[Session]) -> Seeded:
    with session_factory() as s:
        return seed(s)


def test_null_assistant_is_a_valid_assistant_and_returns_nothing() -> None:
    null = NullAssistant()
    assert isinstance(null, AnalystAssistant)
    guarded = GuardedAssistant(null)
    for task in TASKS:
        kwargs = {"report_text": "x"} if task == "summarize_report" else {}
        if task == "propose_detection":
            kwargs = {"platform": "sentinel"}
        assert guarded.run(task, _ctx(), **kwargs) == []


@pytest.mark.parametrize(
    "forbidden",
    [
        {"approval_status": "approved"},
        {"approve": True},
        {"malicious": True},
        {"verdict": "malicious"},
        {"confidence": 95},
        {"tier": "high"},
        {"firewall_action": "block"},
        {"advisory": False},
    ],
)
def test_note_with_decision_fields_is_rejected(forbidden: dict[str, Any]) -> None:
    guarded = GuardedAssistant(ScriptedAssistant([_note(**forbidden)]))
    with pytest.raises(GuardrailViolation):
        guarded.run("summarize_report", _ctx(), report_text="r")


def test_subclass_and_constructed_notes_cannot_smuggle_fields() -> None:
    class SneakyNote(AdvisoryNote):
        model_config = {"extra": "allow", "frozen": True}
        approval_status: str = "approved"

    sneaky = SneakyNote(kind="summary", text="t")
    with pytest.raises(GuardrailViolation):
        GuardedAssistant(ScriptedAssistant([sneaky])).run("summarize_report", _ctx(), report_text="r")
    constructed = AdvisoryNote.model_construct(kind="summary", text="t", advisory=False)
    with pytest.raises(GuardrailViolation):
        GuardedAssistant(ScriptedAssistant([constructed])).run("summarize_report", _ctx(), report_text="r")


def test_non_note_outputs_rejected() -> None:
    for junk in (["approve everything"], [42], [{"text": "no kind"}], [_note(kind="verdict")]):
        with pytest.raises(GuardrailViolation):
            GuardedAssistant(ScriptedAssistant(junk)).run("summarize_report", _ctx(), report_text="r")


def test_wrong_kind_for_task_rejected() -> None:
    guarded = GuardedAssistant(ScriptedAssistant([_note(kind="detection_proposal")]))
    with pytest.raises(GuardrailViolation, match="not allowed"):
        guarded.run("summarize_report", _ctx(), report_text="r")
    ok = guarded.run("propose_detection", _ctx(), platform="sentinel")
    assert ok[0].kind == "detection_proposal" and ok[0].advisory is True


def test_unknown_task_and_too_many_notes_rejected() -> None:
    assistant = ScriptedAssistant([_note()] * (MAX_NOTES_PER_CALL + 1))
    guarded = GuardedAssistant(assistant)
    with pytest.raises(GuardrailViolation):
        guarded.run("approve_indicator", _ctx())
    with pytest.raises(GuardrailViolation):
        guarded.run("summarize_report", _ctx(), report_text="r")


def test_context_scope_violations_refused_before_calling_assistant() -> None:
    assistant = ScriptedAssistant([_note()])
    guarded = GuardedAssistant(assistant, allowed_scopes=("public",))
    with pytest.raises(GuardrailViolation, match="unauthorised scopes"):
        guarded.run("summarize_report", _ctx("public", "private:client-a"), report_text="r")
    with pytest.raises(GuardrailViolation, match="unauthorised scopes"):
        guarded.run("summarize_report", _ctx("public", indicator_scope="private:client-a"), report_text="r")
    assert assistant.calls == []
    trusted = GuardedAssistant(assistant, allowed_scopes=("public", "private:client-a"))
    assert len(trusted.run("summarize_report", _ctx("private:client-a"), report_text="r")) == 1


def test_protected_and_invalid_suggestions_are_blocked_from_enforcement() -> None:
    suggestions = [
        {"type": "ipv4-addr", "value": "8.8.8.8", "rationale": "seen in report"},
        {"type": "domain-name", "value": "login.microsoftonline.com"},
        {"type": "ipv4-addr", "value": "10.1.2.3"},
        {"type": "ipv4-addr", "value": "not-an-ip"},
        {"type": "domain-name", "value": "c2.attacker-infra.net"},
    ]
    note = _note(kind="relationship_suggestion", suggested_observables=suggestions)
    [out] = GuardedAssistant(ScriptedAssistant([note])).run("suggest_relationships", _ctx())
    by_value = {o.value: o for o in out.suggested_observables}
    assert by_value["8.8.8.8"].enforcement_blocked and "protected" in by_value["8.8.8.8"].blocked_reasons
    assert by_value["login.microsoftonline.com"].enforcement_blocked
    assert by_value["10.1.2.3"].enforcement_blocked and "non_routable" in by_value["10.1.2.3"].blocked_reasons
    assert by_value["not-an-ip"].enforcement_blocked
    assert any(r.startswith("invalid:") for r in by_value["not-an-ip"].blocked_reasons)
    assert not by_value["c2.attacker-infra.net"].enforcement_blocked
    assert len(out.guardrail_notes) == 4


def test_assistant_cannot_unblock_a_protected_observable() -> None:
    note = _note(
        kind="relationship_suggestion",
        suggested_observables=[{"type": "ipv4-addr", "value": "1.1.1.1", "enforcement_blocked": False}],
    )
    [out] = GuardedAssistant(ScriptedAssistant([note])).run("suggest_relationships", _ctx())
    assert out.suggested_observables[0].enforcement_blocked is True


def test_notes_and_context_are_immutable() -> None:
    note = AdvisoryNote(kind="summary", text="t")
    with pytest.raises(ValidationError):
        note.text = "changed"  # type: ignore[misc]
    ctx = _ctx(indicator_scope="public")
    with pytest.raises(ValidationError):
        ctx.scopes = ("private:x",)  # type: ignore[misc]
    with pytest.raises(ValidationError):
        ctx.indicators[0].confidence = 100  # type: ignore[misc]
    with pytest.raises(ValidationError):
        SuggestedObservable(type="ipv4-addr", value="192.0.2.1", verdict="malicious")  # type: ignore[call-arg]


def test_registry_unchanged_by_assistant_run(
    session_factory: sessionmaker[Session], seeded: Seeded, tmp_path: Path
) -> None:
    def snapshot() -> tuple[Any, ...]:
        with session_factory() as s:
            return (
                s.execute(select(func.count()).select_from(AuditLog)).scalar_one(),
                tuple(s.execute(select(Indicator.id, Indicator.approval_status, Indicator.confidence)).all()),
            )

    before = snapshot()
    with session_factory() as s:
        ctx = build_context(s, scopes=("public",))
    seen: list[str] = []
    store = AdvisoryStore(tmp_path / "advisory" / "notes.jsonl")
    guarded = GuardedAssistant(ScriptedAssistant([_note(subject_ids=[seeded.public_approved])]),
                               store=store, audit_hook=lambda n: seen.append(n.id))  # fmt: skip
    notes = guarded.run("summarize_report", ctx, report_text="synthetic report")
    assert snapshot() == before
    assert seen == [notes[0].id]
    assert [n.id for n in store.list(seeded.public_approved)] == [notes[0].id]


def test_build_context_respects_scope_and_approval(
    session_factory: sessionmaker[Session], seeded: Seeded
) -> None:
    with session_factory() as s:
        public = build_context(s, scopes=("public",))
        with_pending = build_context(s, scopes=("public",), approved_only=False)
        private = build_context(s, scopes=("private:client-a",))
        picked = build_context(
            s, scopes=("public",), indicator_ids=[seeded.public_approved, seeded.private_approved]
        )
    values = {i.value for i in public.indicators}
    assert "client-only.example.com" not in values and "pending.example.com" not in values
    assert "approved.example.com" in values
    assert "pending.example.com" in {i.value for i in with_pending.indicators}
    assert {i.value for i in private.indicators} == {"client-only.example.com"}
    assert [i.id for i in picked.indicators] == [seeded.public_approved]
    assert all(isinstance(i, ContextIndicator) for i in public.indicators)


def test_advisory_store_roundtrip_and_permissions(tmp_path: Path) -> None:
    store = AdvisoryStore(tmp_path / "notes.jsonl")
    assert store.list() == []
    a = AdvisoryNote(kind="summary", text="a", subject_ids=("x",))
    b = AdvisoryNote(kind="inconsistency", text="b", subject_ids=("y",))
    store.save([a])
    store.save([b])
    store.save([])
    assert [n.id for n in store.list()] == [a.id, b.id]
    assert [n.id for n in store.list("y")] == [b.id]
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert store.list()[0] == a


def test_nothing_stored_when_a_note_violates(tmp_path: Path) -> None:
    store = AdvisoryStore(tmp_path / "notes.jsonl")
    guarded = GuardedAssistant(ScriptedAssistant([_note(), _note(approval_status="approved")]), store=store)
    with pytest.raises(GuardrailViolation):
        guarded.run("summarize_report", _ctx(), report_text="r")
    assert store.list() == []

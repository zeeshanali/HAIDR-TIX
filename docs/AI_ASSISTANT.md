# Optional analyst assistant

HAIDR-TIX can host an optional analyst assistant, for example one backed by a language
model the operator chooses. The assistant helps analysts read and connect intelligence.
It never makes decisions.

The core pipeline does not use an assistant. Collection, normalisation, validation, scoring,
review, publication and detection packaging all work the same whether or not an assistant
is configured. HAIDR-TIX ships no model provider SDK and makes no network calls for this
feature. The default implementation, `NullAssistant`, returns nothing.

## What an assistant may do

| Task (`GuardedAssistant.run(task, ...)`) | Allowed output kind |
|---|---|
| `summarize_report` | `summary` |
| `suggest_relationships` | `relationship_suggestion` |
| `propose_detection` | `detection_proposal` |
| `find_inconsistencies` | `inconsistency` |
| `explain_false_positives` | `false_positive_explanation` |
| `suggest_behavioral_detections` | `behavioral_detection`, `detection_proposal` |

Every output is an `AdvisoryNote`: free text, related indicator ids, suggested observables
with a rationale, an optional proposed rule body, and references. Analysts see notes as
suggestions next to the intelligence. They then act through the normal review workflow,
under their own name.

## What an assistant must not do, and how the code prevents it

| An assistant must not... | Enforcement in `haidr_tix.ai` |
|---|---|
| Approve intelligence for publication | The assistant receives an immutable context, not a database session or the registry service. `AdvisoryNote` forbids extra fields, so a note carrying `approval_status`, `approve` or anything similar is rejected. Notes are re-validated from plain data, so subclasses and hand-built objects cannot slip fields through. |
| Decide that an indicator is malicious | Notes have no verdict, confidence, tier or severity fields, and the scoring engine never reads notes. `advisory` is fixed to `true`. |
| Modify production firewall or WAF policy | No platform adapter, credential or network client is passed to the assistant. Notes go to an append-only advisory store, never to packaging or deployment code. A proposed rule is text for an analyst, and it follows the normal detection-as-code review. |
| Override protected-infrastructure exclusions | Every suggested observable is re-validated with the same rules as ingested intelligence. Anything protected, non-routable, reserved, shared or invalid is marked `enforcement_blocked`, with the reasons recorded. The assistant cannot clear that mark. |
| Access unauthorised customer data | Contexts are built only from allowed scopes (`build_context`). `GuardedAssistant` refuses a context that names, or contains indicators from, any scope outside its allow-list, before the assistant is called. |

Violations raise `GuardrailViolation`. When that happens, nothing from that call is stored.

## Plugging in an assistant

Implement the `AnalystAssistant` protocol and wrap it:

```python
from pathlib import Path

from haidr_tix.ai import AdvisoryNote, AdvisoryStore, GuardedAssistant, build_context
from haidr_tix.registry.db import engine_from_settings, make_session_factory
from haidr_tix.config.settings import get_settings


class MyAssistant:
    name = "my-assistant"

    def summarize_report(self, context, report_text):
        text = my_model_call(context, report_text)  # your provider, your network policy
        return [AdvisoryNote(kind="summary", text=text, generated_by=self.name)]

    # ... the other five methods; return [] for tasks you do not support


settings = get_settings()
sessions = make_session_factory(engine_from_settings(settings))
guarded = GuardedAssistant(
    MyAssistant(),
    allowed_scopes=("public",),
    store=AdvisoryStore(settings.data_dir / "advisory" / "notes.jsonl"),
)
with sessions() as s:
    ctx = build_context(s, scopes=("public",), documents=("<report text supplied by an analyst>",))
notes = guarded.run("summarize_report", ctx, report_text="<report text>")
```

Operational guidance:

- Choose a provider whose data-handling terms allow the scopes you pass. Keep private scopes
  out of the allow-list unless the provider is approved for that data.
- Treat report text, upstream descriptions and indicator values as untrusted input to the
  model. They can contain instructions. The guardrails above hold even if the model follows
  injected instructions, because the model has no capability beyond returning notes.
- Use the `audit_hook` parameter to record each note (for example in your SIEM) next to the
  analyst's later decision.

## Optional retrieval (RAG) design

A deployment that wants the assistant to answer questions from its own material can add
retrieval. This is a design for implementers. HAIDR-TIX does not ship an index or an
embedding model.

**Corpus.** Only material the operator is entitled to reuse:

- approved intelligence in allowed scopes (via `build_context`, never direct table reads);
- detection-rule documentation and metadata (`detections/`), including false-positive notes
  and required telemetry;
- source documentation and licence notes (`docs/sources/`);
- previously stored advisory notes (`AdvisoryStore`), labelled as advisory;
- public advisories that analysts import as documents.

**Indexing.**

- Chunk each document with its scope, TLP, licence and source id as metadata. Store chunks
  per scope (or filter strictly on scope at query time), so retrieval cannot cross the
  allow-list.
- Re-index from the registry when an indicator is revoked or expires, and drop revoked
  content.
- Do not index raw upstream payloads or private-scope data unless that scope is
  explicitly allowed.

**Retrieval.**

- Retrieve with the same scope allow-list as the `GuardedAssistant`.
- Cite every retrieved chunk in `AdvisoryNote.references`, so analysts can check the
  evidence.
- Prefer intelligence with higher confidence and current validity. Show expired material as
  history, not as current intelligence.

**Generation.**

- The model's output is parsed into `AdvisoryNote` objects and passed through
  `GuardedAssistant`. Free-form text that does not validate is discarded, not stored.
- System instructions should state that output is advisory and must cite sources. That
  instruction is a convenience, not a control: the controls are the guardrails above.

**Evaluation.** Before enabling an assistant for analysts:

- keep a small, synthetic evaluation set (reports, expected summaries and expected citations);
- check citation accuracy and refusal on out-of-scope questions;
- check that suggested protected observables are always marked `enforcement_blocked`.

## Storage

Advisory notes are written to an append-only JSON Lines file (`AdvisoryStore`, mode
`0600`). The file is separate from the registry database, so the intelligence pipeline,
audit chain and publication state are unaffected by assistant output. Back it up with the
rest of the data directory, and apply the same retention policy as analyst notes.

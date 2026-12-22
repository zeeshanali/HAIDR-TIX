# Integrating HAIDR-TIX with the HAIDR platform

HAIDR-TIX is the threat-intelligence exchange of the HAIDR ecosystem (<https://haidr.net>).
It runs on its own, and a HAIDR deployment can use it as its intelligence layer. This page
describes the supported integration points. They are the same interfaces available to any
other consumer. HAIDR gets no private hooks.

## Dependency direction

```
HAIDR platform  ──imports / calls──▶  haidr_tix (library, REST, TAXII, MCP)
haidr_tix       ──── nothing ──────▶  HAIDR
```

- HAIDR depends on `haidr_tix`. `haidr_tix` never imports, calls or stores anything
  HAIDR-specific, so it can be installed, tested and released on its own.
- HAIDR-TIX owns its database and schema. Other systems read through the interfaces
  below, never by querying its tables directly: the schema is internal and changes with
  migrations.
- Pin a HAIDR-TIX version in the HAIDR deployment, and upgrade deliberately (see
  [CHANGELOG.md](../../CHANGELOG.md)).

## Choosing an interface

| Need | Use | Notes |
|---|---|---|
| Feed a SIEM (e.g. Microsoft Sentinel) or another TIP | TAXII 2.1 | Standard, incremental (`added_after`), revocation-aware |
| Show intelligence, review queues or source health in a HAIDR console | REST API `/api/v1` | API key with the least role that works |
| Run HAIDR-TIX logic inside a HAIDR Python service | Python library | Only the names in `haidr_tix.__all__` are stable |
| Let a HAIDR assistant or agent look things up | MCP server | Read-only; approved public scope unless explicitly widened |
| Deploy detections | Detection-as-code packages | Reviewed, versioned and staged; never auto-applied |

### Python library

```python
import haidr_tix
from haidr_tix import Registry, validate_observable, ValidationPolicy

result = validate_observable("domain-name", "c2.attacker-infra.net", ValidationPolicy())
if not result.ok or result.flags:
    ...  # do not enforce; show result.errors / result.flags to an analyst

with Registry.open(actor="haidr-console") as reg:
    for rec in reg.query_indicators(scope="public", approval_status="approved", min_confidence=70, limit=200):
        print(rec.stix_id, rec.value, rec.confidence)
```

- Treat everything outside `haidr_tix.__all__` as internal.
- `Registry.query_indicators` does not apply publication eligibility. To decide what may
  be *published* or *enforced*, use the TAXII collections or `haidr_tix.export_stix_bundle`.
  Both apply the governance rules (approval, scope, licence, protected infrastructure).
- Write operations through the library (`review`, `revoke`) are recorded in the audit trail
  under the `actor` you pass. Give each HAIDR component its own actor name.

### REST API

See [docs/API.md](../API.md). Recommended keys for a HAIDR deployment:

| Component | Role |
|---|---|
| Dashboards and read-only views | `reader` |
| Analyst workflow (review / revoke on behalf of a signed-in analyst) | `analyst`, used only server-side; record the analyst's identity in the reason or use one key per analyst |
| Platform operations (audit verification) | `admin`, held by operators only |

Keep public-feed access separate from administrative access. If HAIDR republishes
intelligence to customers, it should consume the public feed or the TAXII collections, not
the administrative indicator search. The administrative search spans every scope.

### MCP server

`haidr-tix mcp serve` exposes eight read-only tools: search, indicator lookup, frameworks,
detection coverage, detection rules, Sentinel query references, mitigation guidance and
source provenance. By default it serves approved intelligence in the `public` scope only.
An internal HAIDR agent that is allowed to see a private scope must be configured
explicitly (`HAIDR_TIX_MCP_ALLOWED_SCOPES=public,private:<name>`). Over HTTP it requires an
API key on every request.

### Analyst assistant

HAIDR may plug an assistant into HAIDR-TIX through the provider-agnostic interface in
`haidr_tix.ai` (see [docs/AI_ASSISTANT.md](../AI_ASSISTANT.md)). Wrap it in
`GuardedAssistant`. Its output is advisory only: it cannot approve, score, revoke or
publish, and the HAIDR-TIX pipeline works the same with no assistant configured.

## Data boundaries

- **Scopes.** Customer or tenant data belongs in a `private:<name>` scope. It never leaves
  that scope through the public feed, public TAXII collections or the default MCP
  configuration.
- **TLP and licences.** HAIDR must respect the `tlp`, `redistribution` and attribution fields
  on every record it shows or forwards.
- **Enforcement.** HAIDR-TIX produces reviewed platform packages and never changes firewall
  or WAF policy itself. Any HAIDR automation that applies packages must keep a human
  approval step, an expiry and a rollback plan, and must honour the protected-infrastructure
  exclusions.

## Health and monitoring

Point HAIDR health checks at `/readyz`, and scrape `/metrics` with a `reader` key. The
freshness gauges (`haidr_tix_source_last_success_timestamp_seconds`) and failure gauges
(`haidr_tix_source_consecutive_failures`) are the signals to alert on.

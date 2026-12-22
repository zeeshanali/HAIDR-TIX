# REST API, dashboard and MCP server

HAIDR-TIX serves three HTTP surfaces from one process (`haidr-tix serve`):

| Surface | Path | Who it is for |
|---|---|---|
| Public feed | `/api/v1/public/indicators` | Anyone you choose to share published intelligence with |
| Administration API | `/api/v1/...` | Operators, analysts and automation holding an API key |
| Administration dashboard | `/admin/` | Analysts and operators using a browser |
| Health and metrics | `/healthz`, `/readyz`, `/metrics` | Load balancers, orchestrators and Prometheus |

The TAXII 2.1 server is documented separately. It is the interface SIEMs such as Microsoft
Sentinel should consume. The REST API exists for operations and review work, and for
integrations that do not speak TAXII.

An optional, read-only [MCP server](#mcp-server) exposes the same approved intelligence
to authorised agents.

HAIDR-TIX is part of the HAIDR ecosystem (<https://haidr.net>).

---

## Running the service

```bash
haidr-tix serve --host 127.0.0.1 --port 8080          # one process
haidr-tix serve --host 127.0.0.1 --port 8080 --workers 4
```

The service listens on plain HTTP. In any shared or production deployment, put a TLS
reverse proxy in front of it (nginx, Caddy, Traefik or a cloud load balancer). Forward
`X-Forwarded-Proto` so that cookies are marked `Secure` and HSTS is sent. Do not expose
the port directly to the internet.

## Authentication and roles

Each API key has one role. Every role includes the permissions of the roles below it.

| Role | Can do |
|---|---|
| `reader` | Read sources, indicators, rules, publications, system health, metrics and the public feed |
| `analyst` | Everything `reader` can do, plus review decisions (approve / reject / false positive / reset), revocation, and raw source assertions in indicator detail |
| `admin` | Everything `analyst` can do, plus the audit trail and audit-chain verification |

Create a key:

```bash
export HAIDR_TIX_API_KEYS_FILE=/etc/haidr-tix/api-keys.yaml
haidr-tix api-keys create --name sentinel-ops --role reader
```

The key is printed **once**. The key file stores only a SHA-256 digest of each key and is
written with mode `0600`:

```yaml
keys:
  - name: sentinel-ops
    role: reader
    sha256: "<64-character hex digest>"
```

To rotate a key, create a new one, move clients to it, then delete the old entry from the
file and restart the service. A key file that contains plain keys, unknown roles or
duplicate names is rejected at startup.

Send the key as a bearer token (preferred: reverse proxies redact `Authorization` from
their logs by default):

```http
Authorization: Bearer <API_KEY>
```

`X-API-Key: <API_KEY>` is also accepted for clients that cannot set `Authorization`. If you
use it behind your own proxy, make sure the proxy does not log that header; the bundled
Caddy configuration strips it from access logs.

Keys are compared in constant time against every stored digest. Requests without a valid
key get `401`; requests with a key whose role is too low get `403`. If no key file is
configured, every authenticated endpoint rejects every request (deny by default).

## Configuration

All settings are environment variables. Settings shared with the rest of HAIDR-TIX are
described in [INSTALL.md](../INSTALL.md).

| Variable | Default | Meaning |
|---|---|---|
| `HAIDR_TIX_ENVIRONMENT` | `development` | `production` turns on the strict behaviour described below |
| `HAIDR_TIX_API_KEYS_FILE` | unset | Path of the key file (digests only) |
| `HAIDR_TIX_API_PUBLIC_READ` | `false` | Allow the public feed **without** a key. Nothing else becomes anonymous |
| `HAIDR_TIX_SESSION_SECRET` | unset | HMAC key for dashboard sessions, at least 32 characters. **Required in production**: without it the dashboard is disabled |
| `HAIDR_TIX_SESSION_TTL_SECONDS` | `28800` | Dashboard session lifetime (5 minutes to 7 days) |
| `HAIDR_TIX_DASHBOARD_ENABLED` | `true` | Set `false` to serve the API only |
| `HAIDR_TIX_API_DOCS` | on outside production | Serve Swagger UI at `/docs` and the schema at `/openapi.json` |
| `HAIDR_TIX_METRICS_ANONYMOUS` | `false` | Allow `/metrics` without a key. Only enable this on a network-restricted scrape path |
| `HAIDR_TIX_MAX_PAGE_SIZE` | `500` | Upper bound for `limit` (cannot exceed 500) |
| `HAIDR_TIX_LOGIN_MAX_FAILURES` | `10` | Failed dashboard logins allowed per client address... |
| `HAIDR_TIX_LOGIN_WINDOW_SECONDS` | `300` | ...within this window |
| `HAIDR_TIX_ALEMBIC_INI` | auto | Path to `alembic.ini`, used by the readiness check to compare the schema with the migration head |
| `HAIDR_TIX_MCP_ALLOWED_SCOPES` | `public` | Scopes the MCP server may read (see [MCP server](#mcp-server)) |

Generate a session secret with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Store it in your secret manager, not in a file under version control. In development, if no
secret is set, the service uses a random secret for that process and logs a warning: sessions
then end when the process restarts.

## Endpoints

All responses are JSON. List endpoints return a page envelope:

```json
{"items": [...], "total": 1234, "limit": 100, "offset": 0}
```

`limit` defaults to 100 and accepts 1 to 500. Values above 500 are rejected with `422`. If
`HAIDR_TIX_MAX_PAGE_SIZE` is set lower, larger values are reduced to that cap, and the
envelope's `limit` shows the value that was applied. `offset` must be 0 or more.

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/healthz` | none | Liveness: the process is up |
| GET | `/readyz` | none | Readiness: database reachable and schema current. Returns `503` when not ready |
| GET | `/metrics` | reader | Prometheus metrics. Anonymous if `HAIDR_TIX_METRICS_ANONYMOUS=true` |
| GET | `/api/v1/public/indicators` | reader, or none if public read is on | Published intelligence (see below) |
| GET | `/api/v1/whoami` | reader | The principal behind the key |
| GET | `/api/v1/sources` | reader | Sources: health, licence, reliability, last run, next run (estimated), failures |
| GET | `/api/v1/sources/{id}` | reader | One source |
| GET | `/api/v1/indicators` | reader | Search across all scopes. Filters: `scope`, `status`, `tier`, `type`, `framework`, `approval`, `q`, `min_confidence` |
| GET | `/api/v1/indicators/stats` | reader | Counts by status, tier, type and framework, plus a confidence histogram |
| GET | `/api/v1/indicators/{id}` | reader | Detail: assertions, evidence, provenance, version history, conflicts, reviews. Raw upstream payloads are included only for `analyst` and above |
| POST | `/api/v1/indicators/{id}/review` | analyst | Record a review decision |
| POST | `/api/v1/indicators/{id}/revoke` | analyst | Revoke an indicator (publishes a revoked STIX version) |
| GET | `/api/v1/review/queue` | reader | Pending reviews, open conflicts and the reconciliation queue |
| GET | `/api/v1/rules` | reader | Detection rules: versions, platform, validation status, recent changes. Filter: `platform` |
| GET | `/api/v1/publications` | reader | Collections, publication history, failures and consumer compatibility |
| GET | `/api/v1/system/health` | reader | Database, migrations, queue and storage |
| GET | `/api/v1/system/jobs` | reader | Job and fetch run log |
| GET | `/api/v1/system/freshness` | reader | Hours since each source last succeeded |
| GET | `/api/v1/system/audit` | admin | Audit trail, newest first |
| GET | `/api/v1/system/audit/verify` | admin | Verify the audit hash chain |

The full schema, with request and response models, is served at `/openapi.json` (and Swagger
UI at `/docs`) outside production.

### Public feed

`/api/v1/public/indicators` is built separately from the administration API and only ever
returns indicators that meet all of these conditions:

- in the `public` scope,
- approved, by an analyst or by the audited publication policy (`policy:auto-approve`),
- not revoked,
- eligible under the publication governance rules: source licence reviewed and
  redistribution allowed,
- reduced to publication-safe fields: STIX id, type, value, pattern, name, frameworks,
  labels, ATT&CK techniques, confidence, tier, severity, validity, revocation state,
  modification time, TLP, attributions and references.

The public feed never contains private-scope data, raw upstream payloads, analyst notes,
review reasons, source error messages or internal identifiers. If the governance module cannot
be loaded, the feed falls back to a conservative built-in selector that is at least as
strict (every active source must be licence-cleared, TLP must be public), rather than
failing open.

### Review actions

```http
POST /api/v1/indicators/{id}/review
Content-Type: application/json
Authorization: Bearer <API_KEY>

{"decision": "approve", "reason": "Confirmed by two independent reports", "review_due_at": "2027-03-01T00:00:00Z"}
```

- `decision` is one of `approve`, `reject`, `false_positive` or `reset`.
- `reason` is required, 3 to 2000 characters.
- `review_due_at` is optional.

Revocation takes only a reason:

```http
POST /api/v1/indicators/{id}/revoke
{"reason": "Infrastructure reassigned to a hosting customer"}
```

Both actions go through the registry service, the same code path as the CLI. The service
applies its rules (for example, a revoked indicator cannot be approved), records the decision
as a new indicator version and writes an audit entry. The analyst name recorded is the key
name, or the key name of the dashboard session.

| Status | Meaning |
|---|---|
| `200` | Applied. The body is the updated indicator summary |
| `401` / `403` | Missing or invalid key / role below `analyst` |
| `404` | Unknown indicator |
| `422` | Invalid input, or the registry refused the transition (the message says why) |
| `503` | The registry service is unavailable; nothing was changed |

### Examples

```bash
API=https://tix.example.org
KEY=<API_KEY>

# Who am I?
curl -s -H "Authorization: Bearer $KEY" "$API/api/v1/whoami"

# High-confidence, active, public indicators for one framework
curl -s -H "Authorization: Bearer $KEY" \
  "$API/api/v1/indicators?scope=public&status=active&min_confidence=70&framework=artex&limit=200"

# Everything waiting for review
curl -s -H "Authorization: Bearer $KEY" "$API/api/v1/review/queue"

# Approve an indicator (analyst key)
curl -s -X POST -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"decision":"approve","reason":"Confirmed by two independent reports"}' \
  "$API/api/v1/indicators/<INDICATOR_ID>/review"

# Page through the public feed
curl -s "$API/api/v1/public/indicators?limit=500&offset=0"     # when public read is enabled
```

## Health, readiness and metrics

- `/healthz` always returns `200` while the process runs.
- `/readyz` returns `503` if the database is unreachable. In production it also returns
  `503` if the schema is not at the Alembic head (pending migrations, or a database not
  managed by Alembic). Point orchestrator readiness probes here.
- `/metrics` exposes Prometheus metrics, including:
  - `haidr_tix_indicators{scope,status,tier}`
  - `haidr_tix_source_last_success_timestamp_seconds{source}`
  - `haidr_tix_source_consecutive_failures{source}`
  - the pipeline counters emitted by workers.

## Administration dashboard

Open `/admin/`, sign in with an API key, and use these pages:

| Page | Content |
|---|---|
| Overview | Source health, database status, indicators by tier, recent publications |
| Sources | Health, licence review, reliability, last and next run, recent errors |
| Intelligence | Search and filters, confidence histogram, framework counts, indicator detail with evidence, provenance, history and conflicts |
| Signatures | Detection rules by platform with version changes and validation status |
| Publication | Collections, publication history, failed objects and consumer compatibility |
| System | Database and migration status, queue, storage use, source freshness, worker log; audit trail (admin only) |

Review forms are shown only to `analyst` and `admin` sessions. The server checks the role
again on every submission.

Dashboard security:

- The API key is exchanged for a session cookie and is not stored in the browser. The cookie
  is HMAC-signed, carries an expiry, and is sent with `HttpOnly`, `SameSite=Strict`,
  `Path=/admin` and, except for local HTTP development, `Secure`. A tampered, expired or
  foreign cookie is treated as signed out.
- Every form, including login and logout, carries a CSRF token bound to the session (or to
  a signed login nonce). A missing token is rejected with `422`, and a wrong one with `403`.
- Repeated failed logins from one client address are throttled. The throttle is
  per-process: with several workers, or several replicas, also rate-limit `/admin/login`
  at the proxy.
- The dashboard loads no external assets. Every response carries a strict Content Security
  Policy (`default-src 'none'`, no inline scripts or styles, no external origins), plus
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy`. API and dashboard
  responses are sent with `Cache-Control: no-store`. The interactive `/docs` page is the only
  exception: it loads Swagger UI from a CDN, which is why it is disabled in production.

## MCP server

The optional MCP server lets authorised agents query approved intelligence. It has **no write
tools**: agents can search and explain, never approve, revoke, score or publish.

```bash
pip install 'haidr-tix[mcp]'
haidr-tix mcp serve                                   # stdio: the client launches the process
haidr-tix mcp serve --transport streamable-http --host 127.0.0.1 --port 8765
```

| Tool | Returns |
|---|---|
| `search_indicators` | Approved indicators matching text, framework, type and minimum confidence |
| `get_indicator` | One indicator by id, STIX id or value, with provenance and history |
| `list_frameworks` | Frameworks with indicator and detection-rule counts |
| `detection_coverage` | ATT&CK techniques with detection rules per platform, and techniques seen in intelligence without rules |
| `get_detection_rules` | Detection-rule metadata by platform and framework |
| `sentinel_query_references` | Sentinel and Defender XDR rule references and a reference KQL query for active indicators |
| `mitigation_recommendations` | Advisory defensive guidance by technique or framework |
| `source_provenance` | Source owner, licence, reliability and freshness |

- Data is limited to approved indicators in the `public` scope. To let a trusted, internal
  agent read private scopes, list them explicitly:
  `HAIDR_TIX_MCP_ALLOWED_SCOPES=public,private:soc`.
- Results are capped at 200 items per call. Raw upstream payloads are never returned.
- The HTTP transport requires an API key (`reader` or higher) on every request, and refuses
  to start when no key file is configured. Keep it on `127.0.0.1` or behind a TLS proxy.

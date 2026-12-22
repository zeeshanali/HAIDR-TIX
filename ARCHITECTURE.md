# HAIDR-TIX Architecture

HAIDR-TIX is an independent, open-source component of the HAIDR ecosystem
(<https://haidr.net>). This document describes how it is built. The reasons behind each choice are
in [DECISIONS.md](DECISIONS.md) (cited as ADR-nnn). Requirements are in
[REQUIREMENTS.md](REQUIREMENTS.md) and threats in [THREAT_MODEL.md](THREAT_MODEL.md).

## 1. Context

```
                         Threat intelligence sources
   (GitHub releases/repos, TAXII 2.1 servers, STIX bundles, HTTPS/CSV feeds,
            vendor APIs, curated analyst files, monitored leads)
                                     │  untrusted data
                                     ▼
┌───────────────────────────────── HAIDR-TIX ─────────────────────────────────┐
│ Source adapters → ingestion worker → quarantine (raw artifacts)             │
│        → parse → validate & normalize → provenance & licence check          │
│        → dedupe, confidence, expiration → central registry                  │
│        → analyst review & publication policy                                │
│                ┌──────────────────────┬──────────────────────┐              │
│                ▼                      ▼                      ▼              │
│        STIX 2.1 exports       Detection-as-code      Platform packages      │
│        + signed manifest      (KQL, ARM/Bicep)       (review files)         │
│                │                      │                      │              │
└────────────────┼──────────────────────┼──────────────────────┼──────────────┘
                 ▼                      ▼                      ▼
        TAXII 2.1 server        Sentinel Repositories   Azure FW/WAF, Cloud Armor,
       (OpenTAXII, external,    (GitHub Actions /       AWS WAF, Wazuh, Splunk,
        replaceable)             Azure DevOps)          Elastic, MISP, Suricata …
                 │
                 ▼
     Sentinel "Threat Intelligence - TAXII" connector, OpenCTI, MISP, other clients
```

The three distribution channels are independent, and indicators are never confused
with detection rules (ADR-013). Only the TAXII channel carries STIX. Firewalls and
WAFs receive platform-specific files, because most of them cannot consume TAXII.

## 2. Deployment shapes

HAIDR-TIX is one Python package, `haidr_tix`, that can be used in three ways (ADR-002):

| Shape | Entry point | Typical use |
|---|---|---|
| **Library** | `import haidr_tix` (public API, §8) | Embedded in another platform, such as the HAIDR platform |
| **CLI / worker** | `haidr-tix …` | Cron, Kubernetes CronJob, systemd timer, cloud scheduled container job |
| **Service** | `haidr-tix serve` (FastAPI + Uvicorn) | Read API, review API, health and metrics |

The TAXII 2.1 server is a **separate, replaceable service** (ADR-003). HAIDR-TIX
publishes to it as a TAXII client. Consumers poll the TAXII server, never HAIDR-TIX
itself.

```
              ┌──────────── HTTPS reverse proxy (TLS, rate limits) ───────────┐
              │                                                               │
  analysts ──►│  haidr-tix API (read/review)       OpenTAXII /taxii2/  ◄──────┼── Sentinel, OpenCTI…
              └───────────┬──────────────────────────────┬────────────────────┘     (reader identity)
                          │                              ▲ writer identity
                 ┌────────▼────────┐   lock   ┌──────────┴─────────┐
                 │   PostgreSQL    │◄────────►│  haidr-tix worker  │ (scheduled jobs)
                 │ (registry, audit)│         └──────────┬─────────┘
                 └─────────────────┘                    │
                                               artifact store (quarantine, exports)
```

## 3. Package layout

```
src/haidr_tix/
  __init__.py        Public API: the stable names in __all__ (§8)
  py.typed
  config/            Settings (env + YAML) and loaders for sources/policy/collections/exclusions
  sources/           SourceDefinition schema and source registry (sources.yaml)
  collectors/        SourceAdapter interface, adapters, SafeHttpClient, integrity, fetch state
  parsers/           Raw artifact → SourceAssertion (STIX, CSV, ECS NDJSON, generic JSON, curated YAML)
  normalization/     Observable canonicalisation and STIX pattern building and parsing
  validation/        Observable rules (malformed, private/reserved, broad CIDR, generic UA …)
  quarantine/        Content-addressed raw artifact store and quarantine records
  registry/          SQLAlchemy models, repository/service, dedupe, conflicts, history, lock
  confidence/        Scoring engine (factors and rationale) and tiers
  governance/        Licence/TLP gates, exclusions, review workflow, publication eligibility, audit
  publishing/        STIX bundle builder, exports, manifests, signing, collection selection
  taxii/             TaxiiPublisher interface, taxii2-client implementation, checkpoints
  detection_rules/   Rule schema, KQL linter, ARM generator for Sentinel Repositories
  adapters/          Platform review packages (sentinel, azure_firewall, azure_waf, cloud_armor,
                     aws_waf, wazuh, splunk, elastic, misp, opencti, suricata, generic)
  api/               FastAPI app, routers, auth (API keys and roles)
  cli/               Typer application
  monitoring/        JSON logging, Prometheus metrics, health
  scheduler/         Job definitions, intervals, run-once and loop runners
```

Each module depends only on modules below it in this order:
`config → normalization/validation → parsers → collectors/quarantine → registry →
confidence/governance → publishing/taxii/adapters/detection_rules → cli/api/scheduler`.
Adapters and the API never reach into each other.

## 4. Pipeline in detail

### 4.1 Sources and adapters
`config/sources.yaml` holds one `SourceDefinition` per source: adapter type, URLs,
allowed hosts, schedule, authentication (environment variable names only, never
secrets), licence and redistribution status, TLP, reliability (Admiralty A–F), scope
(`public` or `private:<name>`), mode (`ingest`, `monitor` or `lead`) and integrity
requirements.

Each adapter implements:

```python
class SourceAdapter(Protocol):
    kind: ClassVar[str]
    def check(self, ctx: FetchContext) -> SourceHealth: ...       # reachability, auth, version
    def fetch(self, ctx: FetchContext) -> FetchResult: ...         # incremental; may return not_modified
```

`FetchResult` contains raw artifacts (bytes plus metadata), the upstream version, the
new fetch state (ETag, `Last-Modified`, cursors, `added_after`) and an integrity
report. Adapters only fetch: they never parse into the registry and never execute
anything.

| Adapter | Incremental key | Integrity |
|---|---|---|
| `github_release` | release tag / id | `SHA256SUMS` asset and/or GitHub asset `digest` |
| `github_repo` | commit SHA of path | git blob SHA (sha1) + SHA-256 of bytes |
| `taxii21` | `added_after` checkpoint, `next` pagination | TLS + server identity |
| `stix_bundle` / `https_feed` / `csv_feed` | ETag / `Last-Modified` | optional SHA-256 or signed manifest URL |
| `vendor_api` | configurable cursor | TLS + API auth |
| `local_fixture` / `curated_file` | file SHA-256 | file SHA-256 |

`SafeHttpClient` wraps HTTPX and enforces these controls on every request:
- An allowed-host list, checked again on every redirect hop.
- HTTPS only, with TLS always verified.
- Connect and read timeouts.
- Streaming with a byte cap.
- Retries with exponential backoff and full jitter on connection errors, 429 and 5xx,
  honouring `Retry-After`.
- A per-host token-bucket rate limit.
- Conditional requests.

### 4.2 Quarantine
Each artifact is written to `var/artifacts/<source>/<sha256[:2]>/<sha256>` with
read-only permissions and recorded in `raw_artifacts` with status `quarantined`.

The parser reads from the store and moves the record to `parsed` or `rejected`, with
a reason. Archives are read in memory with limits on member count, member size,
total size and compression ratio, and only member names that pass path checks are
accepted. Nothing is extracted to disk, nothing is executed.

### 4.3 Parse → validate → normalize
Parsers produce `SourceAssertion` objects. Each one carries:
- the claim: observable type and value, or a STIX pattern;
- context: framework(s), source confidence, severity, labels, validity and revocation;
- the original upstream object, verbatim;
- evidence references (the original reports).

Normalization produces a canonical form:
- IPs are compressed, and CIDRs use their network form.
- Domains are lower-case IDNA without a trailing dot.
- URLs are normalised in scheme and host only.
- Hashes are lower-case with their length checked.
- User agents and markers are kept as given.

The STIX pattern is rebuilt from the canonical form, or validated with `stix2patterns`
when supplied. Validation rules attach `flags` (for example `private_address`,
`broad_cidr`, `generic_user_agent`, `shared_infrastructure`, `protected`) or reject
the assertion outright (`malformed`).

### 4.4 Registry, dedupe and conflicts
Four objects carry the core of the registry:

- An **indicator** is HAIDR's conclusion about one observable within one scope, unique
  on `(scope, indicator_type, value)`.
- An **assertion** is one source's claim about that indicator, unique on
  `(source_id, indicator_id, upstream_ref)`. It keeps the original upstream content.
  A source's claims never overwrite HAIDR's conclusion or another source's claims.
- An **evidence key** is a canonical identifier for the *original report* behind an
  assertion: a normalised external reference URL, or a source name if there is no
  URL. Corroboration counts distinct evidence keys, so ten feeds repeating one report
  count once (ADR-007).
- A **conflict** is opened when active assertions disagree in a way that matters: one
  marks the indicator revoked and another active; benign and malicious types
  disagree; framework attributions are incompatible; or confidence differs by more
  than a set spread.

An exact duplicate is the same `content_hash` from the same source and upstream
reference. It only updates `last_seen_at`. A changed upstream object updates the
assertion and records a history row.

When an assertion's source completes a full successful fetch that no longer contains
the assertion, the assertion gets `missing_since` and the indicator gets
`needs_reconciliation`. It is **never** revoked automatically (ADR-014). A failed
fetch changes nothing (last-known-good).

### 4.5 Confidence and governance
`confidence.score(indicator, assertions, policy)` returns a score from 0 to 100, a
tier and an ordered rationale (factor, input, contribution, note). The weights,
thresholds, per-type half-lives and penalties are in `config/policy.yaml`. Analyst
decisions act as caps or overrides and are recorded in the rationale.

Publication eligibility is a pure function of: indicator state, approval status, tier,
scope, the licence and redistribution status of its sources, TLP, flags, exclusions
and the collection's rules. It returns `eligible` plus the reasons. Every reason
appears in exports and the audit log.

### 4.6 Scopes and collections (ADR-005)
- **Scope** belongs to the data. Indicators in `private:<name>` scopes come only from
  private sources and can never be selected by a public collection. The selector
  checks this, the exporter checks it again before writing, and tests enforce it.
- **Collections** are logical views defined in `config/collections.yaml`:

| Collection | Visibility | Content |
|---|---|---|
| `haidr-agentic-indicators` | public | Approved indicators, tier ≥ contextual (≥ 50) |
| `haidr-curated-high-confidence` | public | Approved, tier high (≥ 80), enforceable observable types, no exclusion flags |
| `haidr-behavioral` | public | Approved behaviour SDOs: attack-pattern, tool, intrusion-set, and relationships |
| `haidr-emerging-hunting` | public | Approved indicators, tier ≥ contextual, recent first-seen, hunting use |
| `staging` | private | Everything eligible in any collection, plus pending items when `allow_pending` is set (local testing) |
| `private-<name>` | private | Private-scope indicators for one client or team |

### 4.7 STIX publishing
- **Identifiers** are deterministic: `indicator--uuid5(HAIDR_NS, "<scope>|<type>|<value>")`
  (ADR-006). `created` is first creation, and `modified` changes only when published
  content changes.
- **Revocation** produces a new version with `revoked: true`.
- **Validity** is explicit: `valid_from` and `valid_until` are always set.
- **Provenance**: `external_references` hold the original reports, and a HAIDR
  extension property carries `x_haidr_sources`, `x_haidr_confidence_rationale` and
  `x_haidr_tier`.
- **Markings** are TLP marking definitions (ADR-016).
- **Bundles** are reproducible: objects are sorted, JSON is canonical, and the bundle
  ID is derived from the content hash, so the same registry state gives byte-identical
  output.
- **Release layout**: `exports/<release-id>/` holds `stix/*.json`, `csv/*.csv`,
  `json/*.json`, `platforms/**`, `SHA256SUMS` and `manifest.json`, with
  `manifest.json.sig` (Ed25519, ADR-008).

### 4.8 TAXII publishing (ADR-003)
`TaxiiPublisher` is an interface. The default implementation uses `taxii2-client`:
1. Discover and resolve the API root and the collection by ID.
2. Diff against `publication_checkpoints` on `(target, collection, stix_id, modified)`.
3. Send the remaining objects in envelopes, in chunks no larger than
   `max_content_length`.
4. Poll the submission status.
5. Record successes as checkpoints and failures for reconciliation.

Publishing again is idempotent. A revocation is a new version and is published like
any other.

### 4.9 Detection-as-code
`detections/sentinel/*.yaml` hold analytics rules in the Azure-Sentinel community
schema, with HAIDR metadata: status, required tables, telemetry prerequisites,
validation evidence and test cases.

`haidr-tix detections validate` checks the schema, ATT&CK IDs, entity mappings, ISO
durations and table allow-lists. For rules that use `ThreatIntelIndicators`, it also
requires a latest-version selection (`arg_max(...) by Id`), `IsActive`, `Revoked`,
`ValidUntil` and `Confidence` filters.

`haidr-tix detections build` generates ARM templates for Sentinel Repositories.

### 4.10 Platform packages
Each adapter turns eligible observables into reviewable files with a `REVIEW.md`:
which indicators, why, limits applied and how to deploy. Adapters respect each
platform's size limits by chunking and never touch a live system.

## 5. Data model (summary)

| Table | Purpose / key columns |
|---|---|
| `sources` | registry mirror; health: `last_success_at`, `last_attempt_at`, `consecutive_failures`, `last_error`, `last_version`, `fetch_state` (JSON) |
| `fetch_runs` | each ingestion run per source: status, counts, dry_run, error |
| `raw_artifacts` | quarantine records: sha256, size, media type, storage path, upstream URL/version, integrity method and result, status |
| `indicators` | HAIDR conclusions; unique `(scope, indicator_type, value)`, `stix_id` unique; confidence, tier, rationale, severity, frameworks, first/last seen, valid from/until, review due, status, approval, revoked, flags, needs_reconciliation, version |
| `assertions` | source claims; unique `(source_id, indicator_id, upstream_ref)`; raw and normalized content, content_hash, evidence keys, source confidence, missing_since |
| `indicator_versions` | snapshot per change (history) |
| `stix_objects` | non-indicator SDOs/SROs (attack-pattern, tool, intrusion-set, relationship) with scope and approval |
| `conflicts` | open/resolved disagreements |
| `reviews` | analyst decisions (approve, reject, false-positive, revoke) with reason |
| `publications` / `publication_checkpoints` | publication history and idempotency |
| `audit_log` | append-only, hash-chained (`prev_hash`, `entry_hash`) |

Indexes cover every lookup path: `(scope, indicator_type, value)`, `status`,
`approval_status`, `tier`, `valid_until`, `last_seen`, `(source_id, upstream_ref)` and
`evidence_key`.

## 6. Concurrency and scheduling
Every job that writes takes the **single-writer lock** first:
`pg_try_advisory_lock` on PostgreSQL, or an exclusive `fcntl` lock file next to the
SQLite database. If the lock is held, the job exits with a non-zero "skipped" status.
It does not wait, so a cron overlap can never corrupt state.

| Job | Default interval | Notes |
|---|---|---|
| `indicators` | 4 h | Indicator sources |
| `rules` | 24 h | Detection-rule releases |
| `expire` | 4 h | Expiration and revocation processing |
| `health` | every run | Source health |

Schedules are configurable and run under cron, systemd timers, Kubernetes CronJobs or
`haidr-tix scheduler run` (an in-process loop).

## 7. Security architecture (summary; see THREAT_MODEL.md)
- Untrusted-input pipeline: allow-listed hosts, size caps, no execution, safe archive
  reading, schema validation and quarantine.
- Secrets come only from the environment or a secret manager. `sources.yaml` holds
  environment variable *names*.
- The API uses API keys, stored hashed, with the roles `reader`, `analyst` and
  `admin`. Write endpoints require `analyst` or `admin`. There is no anonymous write
  and no public admin interface.
- TAXII has separate reader and writer identities, collection-level permissions and
  no anonymous write.
- The audit log is hash-chained, and release manifests are signed.
- The public/private scope boundary is enforced at three points: selection, export
  and tests.

## 8. Public Python API (ADR-002)
The stable public API is exactly what `haidr_tix.__all__` exports. Everything else is
internal and may change without notice. The public API follows semantic versioning
from 1.0.

```python
import haidr_tix as tix

tix.__version__
settings = tix.Settings(database_url="postgresql+psycopg://…")    # or tix.Settings() from env
registry = tix.Registry.open(settings)                            # context manager; owns sessions

res = tix.validate_observable("ipv4-addr", "203.0.113.7")         # -> ValidationResult(ok, value, flags, errors)
obs = tix.normalize_observable("domain-name", "Example.COM.")     # -> Observable("domain-name", "example.com")
score = tix.score_indicator(indicator, assertions, policy)        # -> ConfidenceResult(score, tier, rationale)

ids = registry.ingest_assertions([tix.SourceAssertion(...)], source_id="…")   # dedupe and score
for ind in registry.query_indicators(scope="public", min_confidence=80): ...
registry.review(indicator_id, decision="approve", analyst="…", reason="…")
registry.revoke(indicator_id, analyst="…", reason="…")

bundle = tix.export_stix_bundle(registry, collection="haidr-agentic-indicators")  # -> dict (STIX 2.1)
report = tix.validate_stix_bundle(bundle)                         # -> ValidationReport
```

**Dependency boundary:** `haidr_tix` has no knowledge of any downstream consumer. It
never imports, configures for or refers to the HAIDR platform's internals. Integration
goes one way only (HAIDR imports `haidr_tix`) and uses the public API or the HTTP
API. A CI check (`scripts/check_boundaries.py`) fails the build if a forbidden import
or reference appears.

## 9. Observability
- Logs are structured JSON on stdout, one event per line, with `run_id`, `source_id`
  and `job`.
- Prometheus metrics: `/metrics` in the service; for batch jobs, a textfile-collector
  file written by the CLI.
- Health endpoints: `/healthz` (liveness) and `/readyz` (database reachable,
  migrations current).
- Grafana dashboard JSON lives in `deployments/docker/grafana/`.
- Every state change writes an audit trail entry.

## 10. Technology
Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PostgreSQL (prod),
SQLite (dev), HTTPX, `stix2`, `stix2-validator`, `stix2-patterns`, `taxii2-client`,
Typer, PyYAML, `prometheus-client`, `cryptography` (Ed25519) and pytest/respx.

The staging TAXII server is `misp-opentaxii` 1.1.0, run separately. OASIS Medallion
is used only as a development reference.

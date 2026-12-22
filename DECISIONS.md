# Architecture Decision Records

Each record states the context, the decision and its consequences. Records are
append-only: a superseded decision gets a new record that refers back to it.
Status values are *Accepted*, *Proposed* and *Superseded*.

---

## ADR-001: Licence is Apache-2.0
**Status:** Accepted (2026-12-22)

**Context.** HAIDR-TIX will be released publicly as a community resource and will
also be used inside the HAIDR ecosystem (<https://haidr.net>). Contributors and
downstream users need a permissive licence with an explicit patent grant.

**Decision.** The code is licensed under Apache License 2.0, with `LICENSE` and
`NOTICE` at the repository root.

**Consequences.**
- Third-party *intelligence* is not covered by this licence. It keeps its own licence
  and attribution, which are tracked for each source (ADR-015).
- The `NOTICE` file lists required attributions.
- Contributions are accepted under the same licence (inbound = outbound); see
  CONTRIBUTING.md.

## ADR-002: Library and service in one package, with a one-way dependency
**Status:** Accepted (2026-12-22)

**Context.** The HAIDR platform will install `haidr_tix` as a Python package. The
same code must also be deployable on its own (API, worker, CLI). Public code must not
leak or depend on HAIDR platform internals.

**Decision.**
- One distributable package, `haidr-tix` (import name `haidr_tix`).
- A small, stable public Python API: exactly the names in `haidr_tix.__all__`. It
  covers settings, the registry, validation, normalization, scoring, STIX export and
  bundle validation, and their data types. Everything else is internal.
- The FastAPI service, CLI and scheduler sit on top of the same internals.
- The dependency is one-way. HAIDR imports `haidr_tix`; `haidr_tix` never imports or
  refers to HAIDR platform internals. Nothing from the private HAIDR repository is
  copied into this repository.
- A boundary check script runs in CI and fails on forbidden imports or references.
- The package ships `py.typed`.

**Consequences.**
- Public API changes follow semantic versioning from 1.0. Before 1.0, breaking
  changes are listed in CHANGELOG.md.
- Library users get the same governance gates as service users. There is no
  "unsafe" fast path.

## ADR-003: The TAXII 2.1 server is OpenTAXII (`misp-opentaxii`), kept replaceable
**Status:** Accepted (2026-12-22)

**Context.**
- The requirements ask for a maintained, established open-source TAXII server and not a
  self-built one.
- Research on 2026-12-22 found the following:
  - The MISP project maintains the fork `MISP/OpenTAXII`. It is published on PyPI as
    `misp-opentaxii` 1.1.0 (2026-12-16), is BSD-3-Clause, and requires Python 3.11
    or later.
  - It provides TAXII 2.1 endpoints: discovery, API roots, collections, objects
    GET/POST/DELETE, versions, manifest and status, with `limit`, `next`,
    `added_after` and `match[]` filters.
  - TAXII 2 API roots and collections are created with CLI commands
    (`opentaxii-add-api-root`, `opentaxii-add-collection`), not YAML.
  - Upstream `eclecticiq/OpenTAXII` is in maintenance mode. Its last stable PyPI
    release, `opentaxii` 0.9.3, dates from 2022.
  - OASIS Medallion 3.0.0 says it is "not intended for production use".

**Decision.**
- `misp-opentaxii` is the staging and default production TAXII server. It runs as a
  separate service in its own venv or container and is bootstrapped by a script that
  creates the API root, collections and reader/writer accounts.
- HAIDR-TIX talks to it only as a standard TAXII 2.1 client (`taxii2-client`) through
  the `TaxiiPublisher` interface.
- Medallion is a development reference only.

**Consequences.**
- Any compliant TAXII 2.1 server can replace OpenTAXII without code changes.
- Server-specific bootstrap lives in `deployments/`, not in the package.
- Open items: OpenTAXII's open 2.1 issues and the 1.1.0 changelog have not been
  reviewed (OI-4).

## ADR-004: The core pipeline does not depend on any language model
**Status:** Accepted

**Decision.** Collection, validation, scoring, governance and publication are
deterministic and rule-based. An optional analysis module may later add summaries
or suggestions. Its output would be stored as advisory notes, never as confidence
inputs or publication decisions.

## ADR-005: Scopes are separated in the data model, not only by collection
**Status:** Accepted

**Context.** Client-specific or restricted intelligence must never reach a public
collection.

**Decision.**
- Every source has a `scope`: `public` or `private:<name>`. Every indicator and
  STIX object inherits the scope of the assertions that created it.
- The uniqueness key includes the scope. The same IP seen privately and publicly
  produces two separate indicators.
- Public collections can select only from `scope = public`. The exporter checks this
  again before writing.
- Private sources default to TLP:AMBER or higher.

**Consequences.**
- Private intelligence cannot raise public confidence. That is the safe trade-off.
- A test enforces that no private-scope object can appear in any public export.

## ADR-006: STIX identifiers are deterministic
**Decision.**
- `indicator--uuid5(HAIDR_NAMESPACE, "<scope>|<type>|<canonical value>")`.
- Other objects use uuid5 over their natural keys.
- `created` is fixed at first creation. `modified` changes only when published
  content changes.

**Consequences.**
- Re-running exports gives the same IDs, so TAXII publication is idempotent and
  consumers (Sentinel keys on `Id`) update in place instead of duplicating.

## ADR-007: Corroboration is counted by original report, not by feed
**Decision.**
- Each assertion carries one or more *evidence keys* derived from its external
  references: the normalised URL, or the source name when there is no URL.
- Assertions without references use `source:<id>`.
- The corroboration factor counts distinct evidence keys and gives no credit for
  repeating the same report.

**Context.** For example, the ThreatDefence aggregate feed cites reports from FBI,
Datadog, CrowdStrike, Microsoft and others. A Microsoft post seen directly and via
ThreatDefence counts once.

## ADR-008: Release manifests are signed with Ed25519
**Decision.**
- Each export release has `SHA256SUMS` and `manifest.json` (files, sizes, hashes,
  release ID, registry snapshot information).
- The manifest is signed with Ed25519 via `cryptography`, giving
  `manifest.json.sig` and a published public key.
- Inbound sources can be checked the same way: signed manifest with a pinned public
  key.

**Open.** Production key custody (KMS or HSM, rotation) is OI-12. Development keys
are generated locally and are git-ignored.

## ADR-009: The single-writer lock uses the database where possible
**Decision.**
- PostgreSQL uses `pg_try_advisory_lock(<constant>)` on a dedicated connection held
  for the duration of the job.
- SQLite uses an exclusive non-blocking `fcntl.flock` on `<db>.lock`.
- Jobs that cannot get the lock exit with status *skipped* (exit code 75,
  EX_TEMPFAIL) and do not wait.

## ADR-010: Technology choices
**Decision.**
- Typer for the CLI and FastAPI for the service.
- SQLAlchemy 2 (typed ORM) with Alembic migrations. Migrations are written to work on
  both SQLite (batch mode) and PostgreSQL.
- HTTPX for HTTP, with `respx` for tests.
- Standard-library `logging` with a JSON formatter, rather than structlog, to keep
  dependencies down.
- `prometheus-client` for metrics.

## ADR-011: The primary Sentinel integration is the native TAXII connector
**Context.** Microsoft Learn (updated 2026-12-05) says the "Threat Intelligence -
TAXII" data connector in the Threat Intelligence solution imports from TAXII 2.0 and
2.1 servers. It takes an API root URL, collection ID and optional username and
password. Indicators land in `ThreatIntelIndicators` (columns include `Id`,
`ObservableKey`, `ObservableValue`, `Pattern`, `Confidence`, `IsActive`, `IsDeleted`,
`Revoked`, `ValidFrom`, `ValidUntil`, `Modified` and `Data`).

**Decision.**
- Sentinel consumes the curated TAXII collections with a dedicated reader identity.
- KQL uses `ThreatIntelIndicators`, not the legacy `ThreatIntelligenceIndicator`
  table.
- The Microsoft upload API is an optional adapter, off by default, that needs
  explicit approval to enable.

**Consequences.** The architecture stays independent of Microsoft's proprietary APIs.

## ADR-012: Detection rules are validated statically until a staging workspace exists
**Context.** There is no live Sentinel workspace or local KQL engine in the
development environment.

**Decision.**
- Rules are validated by schema and a KQL linter: structure, tables,
  entity-to-column consistency, and the threat-intelligence hygiene filters.
- Rules ship as `status: experimental` with a `validation` block that records exactly
  what has been tested.
- A rule moves to `status: stable` only after recorded staging-workspace evidence.

**Consequences.** We do not claim a detection works before it has been run against
real telemetry.

## ADR-013: Indicators and detection rules are distributed separately
**Decision.** STIX/TAXII carries only standard STIX objects. Rules live in
`detections/`, are versioned in git and are deployed through Sentinel Repositories
or platform packages. Rules are never embedded in TAXII collections.

## ADR-014: Disappearance upstream is not revocation
**Decision.**
- When a complete, successful fetch no longer contains an assertion, it is marked
  `missing_since` and the indicator `needs_reconciliation`.
- Only an explicit upstream revocation (STIX `revoked: true`, or a feed-specific
  revocation list) or an analyst decision revokes.
- A failed or partial fetch never changes the registry (last-known-good).

## ADR-015: The licence review gate is closed by default
**Decision.**
- Every source declares `license.spdx`, `license.redistribution` (`allowed`,
  `attribution_required`, `non_commercial`, `prohibited` or `unknown`) and
  `license.reviewed` (with reviewer and date).
- Public publication requires `reviewed: true` and a redistribution value other than
  `prohibited` or `unknown`.
- New sources start with `reviewed: false`.
- Marking a third-party licence as reviewed needs an analyst's (human) sign-off.

## ADR-016: TLP is applied as standard marking definitions
**Decision.**
- Indicators carry `object_marking_refs` to the standard STIX 2.1 TLP marking
  definitions (`stix2.TLP_WHITE`, `TLP_GREEN`, `TLP_AMBER`, `TLP_RED`). Sentinel maps
  these to `AdditionalFields.TLPLevel` (white, green, amber, red).
- Public collections accept only TLP:CLEAR/WHITE and GREEN.
- TLP 2.0 labels are recorded in metadata, with CLEAR mapped to WHITE for STIX
  compatibility.

## ADR-017: Microsoft blog intelligence is curated by hand, with attribution
**Context.** Microsoft's ARTEX post (2026-11-25) and CyberStrikeAI post (2026-12-21)
are web articles, not feeds. They contain two user-agent indicators, behavioural
guidance, KQL hunting queries and ATT&CK mappings, under Microsoft's Terms of Use.

**Decision.**
- The facts (indicator values, technique IDs) are transcribed into curated source
  files that cite the article URL and retrieval date.
- HAIDR writes its own detection queries informed by Microsoft's guidance and cites
  it. Microsoft's query text is not copied wholesale.
- The posts are also registered as `monitor` sources, so a content change alerts an
  analyst. They are never auto-parsed.

## ADR-018: Repository content is code, documentation and synthetic fixtures only
**Decision.**
- The public repository never contains ingested third-party intelligence or private
  data.
- Test fixtures use documentation address ranges (RFC 5737 / RFC 3849) and reserved
  domains (`example.com`, `.test`, `.invalid`).
- Curated intelligence files for real sources are created at deployment time in a
  git-ignored data directory, or published through the governed export pipeline.

## ADR-019: Policy-based approval and scheduled publication
**Context.** A fresh install should fill its own feed. With approval only by hand, every
operator would have to review about a thousand well-sourced indicators before their
TAXII collections held anything, and those collections would go stale between reviews.

**Decision.**
- The `publish` scheduler job applies a publication policy
  (`publication.auto_approve` in `policy.yaml`) before publishing. It approves only
  indicators that meet all of these conditions:
  - from sources with reliability A or B and a reviewed licence;
  - scored high or contextual;
  - active and within validity;
  - with no protection or ambiguity flags (protected infrastructure, shared hosting,
    documentation or reserved values, broad CIDRs, generic user agents, legitimate
    scanners).
- Policy approvals are recorded under the actor `policy:auto-approve` in the
  hash-chained audit log. They are reverted to pending when their conditions stop
  holding.
- Analyst decisions always win: the policy never overrides an analyst's approval,
  rejection or revocation, and a human review wins a timestamp tie. A flood guard
  (`max_per_run`) caps approvals per run.
- Scheduled publication goes only to the TAXII server the operator configured
  (`HAIDR_TIX_TAXII_API_ROOT_URL` and writer credentials). That configuration is the
  operator's explicit approval under GR-04. With no target set, the job reports
  "skipped". Setting `HAIDR_TIX_PUBLISH_COLLECTIONS=[]` disables it, and setting
  `enabled: false` returns to analyst-only approval.

**Consequences.** Feeds are populated within the first hour of a deployment. Quarantined,
protected and ambiguous indicators still wait for an analyst. Operators who need
four-eyes approval for every indicator turn the policy off.


# HAIDR-TIX Implementation Plan

HAIDR-TIX (HAIDR Threat Intelligence Exchange) is a defensive threat-intelligence
exchange for AI-assisted offensive frameworks (AOFs) such as ARTEX, CyberStrikeAI,
Cairn, PentAGI, HexStrike and Strix. It collects intelligence from approved sources,
validates and governs it, keeps it in a central registry, and distributes it in
three separate ways: STIX 2.1/TAXII 2.1, version-controlled detection rules, and
reviewable platform packages.

This plan is the working agreement for v1. The other planning documents are:
[ARCHITECTURE.md](ARCHITECTURE.md), [REQUIREMENTS.md](REQUIREMENTS.md),
[THREAT_MODEL.md](THREAT_MODEL.md), [DECISIONS.md](DECISIONS.md) and
[ROADMAP.md](ROADMAP.md). ROADMAP.md holds status and test results.

## Ground rules

- **Defensive only.** No scanning, exploitation, credential harvesting or automatic
  blocking. Platform packages are files for a human to review and deploy.
- **Behaviour over presence.** Running an AOF is not malicious on its own: security
  teams use these tools too. Intelligence records what was observed and who said so.
- **Upstream content is untrusted data.** Nothing downloaded is executed, imported or
  unpacked without limits.
- **Gates default to closed.** A source's licence must be reviewed and an analyst must
  approve an indicator before it can enter a public collection.
- **No LLM in the core pipeline.** AI-assisted analysis may come later as an optional
  module whose output is advisory only.
- **Approval required** before pushing to GitHub, standing up a public service
  (e.g. `taxii.haidr.net`), publishing intelligence, provisioning paid infrastructure
  or changing any customer security policy.
- **Library and service.** `haidr_tix` is an installable package with a small, stable
  public Python API, plus a FastAPI service and CLI. It never imports or refers to
  the private HAIDR platform (see DECISIONS.md, ADR-002).
- **Python work runs in a virtual environment** (`.venv`, managed with `uv`).

## Phases

Each phase ends with the same steps: run the tests, fix failures, update the
documents, record the actual test results in ROADMAP.md, make a local commit and
list the remaining limitations.

### Phase 0: Foundations
- Git repository, branch `feature/haidr-tix-v1`, `.venv`, `pyproject.toml`.
- The six planning documents. Apache-2.0 `LICENSE` and `NOTICE`.
- Package skeleton matching ARCHITECTURE.md §3.
- **Exit:** the package imports, the test runner works, and the first commit exists.

### Phase 1: Source research and source registry
- Research and record each initial source: owner, URL, format, update frequency, API,
  authentication, licence and redistribution, reliability, indicator types, detection
  rules, integrity mechanism and last successful update.
- `config/sources.yaml`, a typed source registry validated against a schema.
- `docs/sources/SOURCE_RESEARCH.md`, the evidence behind each entry.
- Social-media announcements are recorded as leads (`mode: lead`) and never parsed
  into indicators.
- **Exit:** `haidr-tix source list` shows every source and the schema rejects
  malformed entries.

### Phase 2: Ingestion pipeline
- A `SourceAdapter` interface with adapters for GitHub releases, GitHub repositories,
  TAXII 2.1, STIX bundles, structured HTTPS feeds, CSV, vendor APIs and local fixtures.
- A hardened HTTP client: host allow-list on every redirect hop, TLS always verified,
  timeouts, retries with exponential backoff and jitter, `Retry-After`, a per-host
  rate limit, a response-size cap, ETag and `Last-Modified` handling.
- Integrity checks: SHA-256 against `SHA256SUMS` or GitHub asset digests, and Ed25519
  signed manifests.
- Raw artifact storage and quarantine. Storage is content-addressed and never executed.
- Last-known-good retention: a failed source never removes intelligence.
- A single-writer lock: an advisory lock on PostgreSQL, a file lock on SQLite.
- CLI: `source list`, `source check`, `ingest --all [--dry-run]`, `status`.

### Phase 3: Central registry
- SQLAlchemy 2 models and Alembic migrations, with SQLite for development and
  PostgreSQL for production.
- Source assertions are stored separately from HAIDR conclusions (indicators).
- Exact-duplicate detection, STIX version management, conflict detection, history,
  expiration, explicit revocation, quarantine, protected-infrastructure exclusions
  and an approval workflow.
- An indicator that disappears upstream is flagged for reconciliation, never revoked
  automatically.
- A hash-chained audit log.

### Phase 4: Confidence and governance
- A configurable policy (`config/policy.yaml`) with tiers: 80–100 is a high-confidence
  candidate, 50–79 is contextual or hunting, below 50 is quarantine or review.
- Scoring factors: source reliability, evidence strength, independent corroboration
  (counted by original report, not by feed), recency, indicator type, shared hosting
  or CDN, false-positive risk, expiration and previous analyst decisions.
- Every score comes with a rationale.
- Exclusions: private, reserved, protected and malformed addresses; over-broad CIDR
  ranges; generic user agents; legitimate scanners; commercial infrastructure.
- Public and private scopes are kept apart. Licence, attribution and handling (TLP)
  are enforced before publication.

### Phase 5: STIX 2.1 normalization and publication
- STIX objects built and validated with the official `stix2` library and checked by
  `stix2-validator`. Identifiers are deterministic and versions explicit.
- Validity intervals, revocation, provenance (external references), confidence and
  source attribution.
- Versioned, reproducible exports: STIX JSON, CSV, generic JSON and platform review
  files. Each release has a SHA-256 checksum file and an Ed25519-signed manifest.
- Four logical collections: Agentic Threat Indicators, High-Confidence Curated
  Indicators, Behavioral Threat Intelligence, and Emerging Threats for Hunting.
  Detection rules are published separately.

### Phase 6: TAXII 2.1 exchange
- A local staging instance of OpenTAXII (`misp-opentaxii`) in its own venv or
  container. It is never exposed publicly.
- A replaceable `TaxiiPublisher` interface built on `taxii2-client`: discovery, API
  roots, collections, authenticated publication, envelopes, status polling,
  pagination, `added_after`, idempotency, reconciliation of failed publications,
  revocations and checkpoints.
- Separate reader and writer identities.
- CLI: `validate`, `export --format stix`, `publish --collection staging [--dry-run]`.
- An interoperability test against the staging server using `taxii2-client`, an
  established client.

### Phase 7: Microsoft Sentinel
- An integration guide covering the Threat Intelligence solution, the
  "Threat Intelligence - TAXII" connector, API root, collection ID, reader
  credentials, polling, and verification in `ThreatIntelIndicators`.
- Detection-as-code: analytics rules in YAML, a linter that enforces handling of the
  latest version, active state, expiration, revocation and confidence, and generation
  of ARM templates for Sentinel Repositories.
- Detections for: abnormal web request volume and errors; framework request markers;
  suspicious authentication; unexpected service-principal activity; web application
  process behaviour; unexpected outbound traffic; identity privilege changes;
  Key Vault and storage access; and correlated WAF, identity and workload events.
- GitHub Actions CI/CD guidance. The Sentinel upload API adapter is optional and off
  by default.
- **Honesty rule:** rules are marked `status: experimental` until they have been run
  against real telemetry in a staging workspace.

### Phase 8: Multi-cloud security adapters
- A standard adapter interface covering configuration validation, transformation, compatibility checks,
  dry-run, proposed-change comparison, error handling, audit logging, expiration and rollback planning.
- Google Cloud Armor (address groups, IPv4/IPv6, preview-mode rule proposals), AWS WAFv2 (separate IPv4/IPv6
  IP sets, REGIONAL/CLOUDFRONT, count mode, optimistic locking via LockToken), Azure Firewall (IP Groups,
  domain-rule proposals, threat-intelligence and IDPS policy assessment, log correlation), Azure WAF
  (Application Gateway and Front Door custom rules that preserve managed rules), Wazuh (CDB lists, rules,
  synthetic log validation) and generic outputs (TAXII, STIX, REST, CSV, JSON, IP and domain lists).
- Write adapters are disabled by default. No adapter ever syncs unverified intelligence into a blocking
  policy.

### Phase 9: Detection-rule repository
- Detection-as-code for KQL, Sigma, Suricata, Zeek, YARA, Azure WAF and Wazuh, with full per-rule metadata.
- An update workflow: check approved upstreams, detect changes, download only approved artifacts, verify
  integrity and licence, validate syntax, run tests, produce a change report and a review branch or PR,
  then promote after approval. Third-party rules with unclear rights are referenced, not copied.

### Phase 10: Administration dashboard and REST API
- A lightweight server-rendered dashboard covering sources, intelligence, signatures, publication and
  system views, plus a documented FastAPI REST API with role-based access. Public feed access is kept
  apart from administration and customer data.

### Phase 11: HAIDR integration and optional AI capabilities
- A read-only MCP server and API adapter for authorised agents.
- Optional, provider-agnostic analysis interfaces whose output is advisory only. The core works without
  them.

### Phase 12: Deployment architecture
- A: local Docker Compose with a one-command fixture demo. B: self-hosted Linux. C: Azure. D: AWS.
  E: Google Cloud. F: Kubernetes. Templates are labelled with their integration-test status. Nothing is
  provisioned without permission.

### Phase 13: Testing and quality assurance
- The full test matrix from the requirements ([REQUIREMENTS.md](REQUIREMENTS.md)), with every capability labelled unit-tested, integration-tested,
  mock-tested or untested.

### Phase 14: Open-source release preparation
- Release documentation set, GitHub Actions (lint, types, tests, coverage, dependency, secret and image
  scanning, SBOM, reproducible build, signed release manifests), and the v0.1.0 release candidate.
- **No tag or public release without approval.**

## Approval gates

| Action | Needs approval |
|---|---|
| Local commits on `feature/haidr-tix-v1` | No |
| Running a local staging TAXII server (localhost only) | No |
| Reading public source data for ingestion and tests | No |
| Pushing to GitHub or opening PRs | **Yes** |
| Publishing intelligence to any non-local destination | **Yes** |
| Creating `taxii.haidr.net` or any public endpoint | **Yes** |
| Provisioning paid infrastructure | **Yes** |
| Enabling Sentinel rules, firewall or WAF changes in a customer tenant | **Yes** |
| Marking a third-party source's licence as reviewed for redistribution | **Yes** (analyst sign-off) |

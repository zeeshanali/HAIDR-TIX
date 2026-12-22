# HAIDR-TIX Requirements

Requirement IDs are stable and referenced by tests and ROADMAP.md.

- **Priority:** M = must (v1), S = should (v1 if feasible), C = could (later).
- **Phase:** the phase in [PLAN.md](PLAN.md) that delivers the requirement.

## 1. Functional requirements

### Sources and ingestion
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-SRC-01 | A typed, schema-validated source registry (`config/sources.yaml`) records for each source: name, owner, URL, format, update frequency, API availability, authentication, licence and redistribution, reliability, indicator types, detection-rule availability, integrity mechanism and last successful update. | M | 1 |
| FR-SRC-02 | Sources have a mode: `ingest` (parse into registry), `monitor` (fetch and hash, alert on change) or `lead` (record only, needs verification). Social-media items are `lead`. | M | 1 |
| FR-SRC-03 | `haidr-tix source list` and `haidr-tix source check` show configuration and live health. | M | 2 |
| FR-ING-01 | A common `SourceAdapter` interface, with adapters for GitHub releases, GitHub repositories, TAXII 2.1, STIX bundles, HTTPS JSON feeds, CSV feeds, vendor APIs and local fixtures. | M | 2 |
| FR-ING-02 | Where applicable, adapters support scheduling, incremental updates, release version detection, ETag/`Last-Modified`, SHA-256 verification, signed manifest verification, pagination, timeouts, retries with exponential backoff, rate limiting, TLS verification, allowed hosts, maximum response size, duplicate detection and structured errors. | M | 2 |
| FR-ING-03 | A failed source keeps its last-known-good state and never removes existing intelligence. | M | 2 |
| FR-ING-04 | `ingest --all --dry-run` fetches and parses but writes nothing to the registry. | M | 2 |
| FR-ING-05 | A single-writer lock prevents overlapping writing jobs. | M | 2 |
| FR-ING-06 | Default schedules: indicators every 4 h, rule releases daily, expiration/revocation every 4 h, source health on every run. All are configurable. | M | 2 |

### Registry
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-REG-01 | Each indicator stores: unique ID, STIX ID and version, type, value, framework(s), source(s), evidence references, original upstream content, normalized content, confidence and rationale, severity, first/last seen, valid from/until, review date, revocation status, licence and redistribution status, handling restrictions, approval status, publication history, historical versions and audit information. | M | 3 |
| FR-REG-02 | Supported types: IPv4, IPv6, reviewed CIDR ranges, domain names, URLs, SHA-256 and other supported hashes (MD5, SHA-1, SHA-512), user agents, supported STIX patterns, attack patterns, tools, intrusion sets and threat actors, and relationships where verified. | M | 3 |
| FR-REG-03 | Source assertions are stored independently of HAIDR conclusions. | M | 3 |
| FR-REG-04 | Exact-duplicate detection, STIX version management, conflicting-record detection, history, expiration, explicit revocation, quarantine, source reliability scoring, approval workflow and protected-infrastructure exclusions. | M | 3 |
| FR-REG-05 | Disappearance from an upstream feed flags the indicator for reconciliation and never revokes it. | M | 3 |
| FR-REG-06 | Indexes and uniqueness constraints suit 10⁶+ indicators. | M | 3 |

### Confidence and governance
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-GOV-01 | A configurable policy sets tiers (default ≥ 80 high candidate, 50–79 contextual/hunting, < 50 quarantine/review) and factor weights. | M | 4 |
| FR-GOV-02 | Factors: source reliability, evidence strength, independent corroboration, recency, indicator type, shared hosting or CDN, false-positive risk, expiration and prior analyst decisions. Every score comes with a rationale. | M | 4 |
| FR-GOV-03 | Repeating the same original report does not raise confidence. | M | 4 |
| FR-GOV-04 | Private, reserved, protected and malformed addresses are excluded from public network-enforcement proposals. Overly broad or ambiguous ranges are rejected. | M | 4 |
| FR-GOV-05 | Legitimate scanners, generic user agents and commercial or shared infrastructure are not classified as malicious automatically. | M | 4 |
| FR-GOV-06 | Public and private collections are separate. Client-specific, restricted or credential data never enters a public collection. | M | 4 |
| FR-GOV-07 | Licence, attribution, redistribution and handling (TLP) policies are enforced before publication. | M | 4 |
| FR-GOV-08 | Analyst review workflow: approve, reject, mark false positive, revoke and set review date, each with reason and identity. | M | 4 |

### STIX and publication
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-PUB-01 | STIX 2.1 bundles are generated and validated with the official libraries (`stix2`, `stix2-validator`). | M | 5 |
| FR-PUB-02 | Stable identifiers, explicit versions, explicit validity intervals, revocation, provenance and external references, confidence metadata and source attribution. | M | 5 |
| FR-PUB-03 | Versioned, reproducible exports in STIX 2.1 JSON, CSV, generic JSON and platform-specific review files. | M | 5 |
| FR-PUB-04 | Releases have signed manifests and SHA-256 checksums. | M | 5 |
| FR-PUB-05 | Logical collections: Agentic Threat Indicators, High-Confidence Curated Indicators, Behavioral Threat Intelligence, Emerging Threats for Hunting. | M | 5 |
| FR-PUB-06 | TAXII collections hold only standard STIX object types. Detection rules are published separately. | M | 5 |
| FR-PUB-07 | Every publication is auditable, reproducible and subject to licence and review policy. | M | 5 |

### TAXII
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-TX-01 | A replaceable TAXII publishing adapter supporting discovery, API roots, collection UUIDs, authenticated publication, envelopes, status polling, object and manifest pagination, incremental retrieval, idempotent publication, reconciliation of failed publications, revocations and success checkpoints. | M | 6 |
| FR-TX-02 | A local staging deployment of OpenTAXII with separate reader and writer identities and collection-level access control. | M | 6 |
| FR-TX-03 | CLI commands: `validate`, `export --format stix`, `publish --collection staging [--dry-run]`, `status`. | M | 6 |
| FR-TX-04 | An interoperability test against the staging server with an established client (`taxii2-client`). | M | 6 |
| FR-TX-05 | A proposed public service at `https://taxii.haidr.net/taxii2/`, documented only. It is not created without approval. | M | 6 |

### Sentinel and detections
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-SEN-01 | An integration guide covering prerequisites, Content Hub, the Threat Intelligence solution, connector configuration, API root, collection ID, reader authentication, polling, connection and ingestion verification, KQL for active indicators, entity mapping and incident correlation. | M | 7 |
| FR-SEN-02 | KQL uses `ThreatIntelIndicators` and accounts for latest version, active state, expiration, revocation, confidence, false-positive risk and required telemetry. | M | 7 |
| FR-SEN-03 | Detections cover: web request volume and errors; framework request markers; suspicious authentication; service-principal activity; web-application process behaviour; unexpected outbound traffic; cloud identity privilege changes; Key Vault and storage access; and correlated WAF, identity and workload events. | M | 7 |
| FR-SEN-04 | Detection-as-code for Sentinel Repositories (ARM output), with GitHub Actions and Azure DevOps guidance. Rules are reviewed and staged before production. | M | 7 |
| FR-SEN-05 | Optional Sentinel upload-API adapter, off by default. | C | 7 |

### Platform packages, API and operations
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-PLT-01 | Reviewable packages for Defender XDR, Azure Firewall, Azure WAF, Cloud Armor, AWS WAF, Wazuh, Splunk, Elastic, MISP, OpenCTI, Suricata and generic formats, respecting each platform's limits. | S | 5/8 |
| FR-API-01 | FastAPI service: health, readiness, metrics, sources, indicators (filter, paginate), history, review queue and actions, status, exports. | M | 3–5 |
| FR-LIB-01 | A stable public Python API (`haidr_tix.__all__`): settings, registry, validation, normalization, scoring, STIX export and validation. | M | 2–5 |
| FR-OPS-01 | Docker, Docker Compose, Kubernetes CronJobs, systemd timers, cloud scheduled jobs and an HTTPS reverse proxy configuration. | S | 9 |

## 2. Non-functional requirements
| ID | Requirement |
|---|---|
| NFR-01 | Python 3.12+. Runs on Linux, in containers and on any cloud. No hard dependency on any one cloud provider. |
| NFR-02 | PostgreSQL in production and SQLite in development. Identical behaviour is verified by tests on both where practical. |
| NFR-03 | Ingestion of a 2,000-object STIX bundle completes in under 60 s on a laptop with SQLite. |
| NFR-04 | Exports are deterministic: the same registry state gives byte-identical files apart from the manifest timestamp. |
| NFR-05 | Structured JSON logs, Prometheus metrics, health checks, a Grafana dashboard and audit trails. |
| NFR-06 | Unit, integration and end-to-end tests. CI runs lint and tests on every change. |
| NFR-07 | Modules are loosely coupled and independently testable. Adapters are pluggable by entry in a registry. |
| NFR-08 | Every configuration option has a documented default and can be overridden by environment variable. |

## 3. Security requirements
| ID | Requirement |
|---|---|
| SR-01 | Upstream content is untrusted. It is never executed or imported, and archives are only read in memory with limits. |
| SR-02 | Outbound requests use HTTPS with verified TLS, allow-listed hosts (re-checked on redirect), size caps and timeouts. |
| SR-03 | Secrets come only from the environment or a secret manager. Configuration files hold variable names only. Secrets are never logged. |
| SR-04 | API write operations need authentication and an `analyst` or `admin` role. There is no anonymous write and no public admin or database interface. |
| SR-05 | TAXII: separate reader and writer identities, collection-level access control, no anonymous write, HTTPS and rate limiting. |
| SR-06 | The audit log is append-only and hash-chained. Publications record who, what, when and why. |
| SR-07 | Release manifests are signed (Ed25519). Private keys are never committed. |
| SR-08 | No offensive capability: no scanning, exploitation, credential harvesting or automatic production blocking. |
| SR-09 | Boundary rules: no imports of or references to HAIDR platform internals, and no private data in the repository. |

## 4. Governance and compliance requirements
| ID | Requirement |
|---|---|
| GR-01 | A third-party source is not redistributed until its licence and handling have been reviewed and recorded. |
| GR-02 | Exports carry the attribution each source requires. |
| GR-03 | TLP markings are applied. Public collections accept only TLP:CLEAR/WHITE and GREEN. |
| GR-04 | Publishing to any non-local destination, creating public services and changing customer security controls each need explicit human approval. For publishing, that approval is either interactive (`haidr-tix publish` asks before a non-local server unless `--yes`) or given once by the operator who configures a TAXII target and writer credentials for scheduled publication (ADR-019). Publishing never happens to a server nobody configured. |

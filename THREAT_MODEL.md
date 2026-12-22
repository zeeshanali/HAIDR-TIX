# HAIDR-TIX Threat Model

**Method.** STIDE per trust boundary, plus abuse cases specific to threat-intelligence
pipelines: poisoning, self-denial-of-service and data leakage. Threats are reviewed
at every phase. Status is shown as ✅ mitigated in code, 🟡 partially mitigated or
procedural, ⏳ planned.

## 1. Assets
| Asset | Why it matters |
|---|---|
| A1 Registry integrity | Wrong data leads downstream teams to block legitimate traffic or miss attacks. |
| A2 Public collections | Read by many organisations. Poisoned or leaked content scales the harm. |
| A3 Private / client intelligence | Confidential. Leaking it breaches trust and contracts. |
| A4 TAXII writer credentials | Allow publishing to every consumer. |
| A5 Release signing key | Lets anyone impersonate HAIDR releases. |
| A6 Audit log | The evidence for every decision. |
| A7 Source credentials (API keys) | Abuse or quota theft. |
| A8 Availability of feeds | Consumers depend on freshness and on last-known-good data. |

## 2. Trust boundaries
1. **TB1:** Internet sources → collectors (untrusted content).
2. **TB2:** Collectors → registry (parsed, validated data).
3. **TB3:** Analysts and API clients → API (authenticated users).
4. **TB4:** Registry → exports / TAXII server (publication).
5. **TB5:** TAXII server → consumers (Sentinel, OpenCTI…).
6. **TB6:** Platform packages → customer enforcement points (a human deploys them).

## 3. Threats and mitigations

### TB1: untrusted sources
| ID | Threat | Mitigation | Status |
|---|---|---|---|
| T1 | **Feed poisoning.** A compromised or malicious source injects benign infrastructure (e.g. a CDN, `8.8.8.8`, a customer IP) to make defenders block it themselves. | Reliability scoring; protected-infrastructure exclusions; shared-hosting and CDN penalties; private and reserved rejection; broad-CIDR rejection; public collections take only analyst-approved indicators or those approved by the audited publication policy (reliability A/B, reviewed licence, high or contextual tier, no protection flags), and analysts can reject or revoke at any time; enforcement packages limited to the high tier with no flags. | ✅ (rules) 🟡 (analyst process) |
| T2 | **Malicious content in artifacts.** Scripts, macros or archive bombs. | Nothing is executed; archives are read in memory with member, size and ratio limits and path checks; artifacts are stored read-only, content-addressed, in quarantine. | ✅ |
| T3 | **SSRF and redirect abuse** steering the collector to internal hosts or metadata endpoints. | Per-source host allow-list checked on every redirect hop; HTTPS only; redirects followed manually with a hop limit; destinations that resolve to private, loopback or link-local addresses are refused unless the source is explicitly marked internal. | ✅ |
| T4 | **Resource exhaustion** through huge or endless responses or slow-loris servers. | Streaming byte cap; connect and read timeouts; total deadline; limits on retries and pagination pages. | ✅ |
| T5 | **Tampered releases** (GitHub account or CDN compromise). | `SHA256SUMS` and GitHub asset digests verified; signed-manifest verification with pinned keys where the source supports it; mismatch → rejected, last-known-good kept. *Residual:* a checksum file from the same compromised release proves only transport integrity. | 🟡 |
| T6 | **Parser exploits** through malformed JSON, CSV or STIX. | Pure-Python parsers; schema validation; per-object error isolation (one bad object never aborts the run); STIX patterns validated before use. | ✅ |
| T7 | **Availability attack on sources** (a feed goes dark to erase intelligence). | Last-known-good retention; disappearance → reconciliation, never revocation (ADR-014). | ✅ |
| T8 | **Echo chamber.** Many feeds repeat one weak report to inflate confidence. | Corroboration counted by original report (ADR-007). | ✅ |

### TB2/TB3: registry and API
| ID | Threat | Mitigation | Status |
|---|---|---|---|
| T9 | **Concurrent jobs corrupt state.** | Single-writer lock (ADR-009); transactional upserts; uniqueness constraints. | ✅ |
| T10 | **Unauthorised approval or revocation through the API.** | API keys stored hashed; roles; write endpoints need `analyst`/`admin`; actions recorded in the audit log with identity. | ✅ |
| T11 | **Audit log tampering.** | Hash chain (`prev_hash` → `entry_hash`) with a verification command. Production should also ship logs to write-once storage. | ✅ / 🟡 |
| T12 | **SQL injection.** | ORM with bound parameters only; no string-built SQL. | ✅ |
| T13 | **Secrets disclosure** through logs or config. | Environment and secret-manager references only; a log redaction filter; `.gitignore` for keys and `.env`. | ✅ |
| T14 | **Repudiation** of analyst decisions. | Reviews store identity, time, reason and previous state; audit chain. | ✅ |

### TB4/TB5: publication
| ID | Threat | Mitigation | Status |
|---|---|---|---|
| T15 | **Private intelligence leaks into a public collection.** | Scope in the data model (ADR-005); public selectors filter on scope; the exporter re-checks before writing; TLP gate (AMBER/RED blocked from public); an end-to-end test enforces this. | ✅ |
| T16 | **Licence violation** through redistributing third-party data. | Licence gate closed by default (ADR-015); attribution in exports. | ✅ |
| T17 | **Writer credential theft** leading to the feed being hijacked. | Separate writer identity held only by the worker; secret manager; no anonymous write; TLS; rotation runbook. | 🟡 |
| T18 | **Release impersonation.** | Ed25519-signed manifests with a published public key; key custody in KMS or HSM in production (OI-12). | 🟡 |
| T19 | **Stale or revoked indicators keep being enforced** by consumers. | Explicit `valid_until`; revocations published as new versions; KQL templates require the `IsActive`, `Revoked` and `ValidUntil` filters (lint-enforced). | ✅ |
| T20 | **DoS on the public TAXII endpoint.** | Reverse-proxy rate limits; authenticated readers; pagination limits; caching. | ⏳ (deployment phase) |

### TB6: enforcement
| ID | Threat | Mitigation | Status |
|---|---|---|---|
| T21 | **Self-inflicted outage** from blocking a false positive (e.g. a shared CDN IP or a legitimate scanner). | Packages are review-only and never auto-applied; high tier only; no shared or CDN, generic-UA or protected flags; expiry built into every package; `REVIEW.md` lists each entry and its rationale. | ✅ |
| T22 | **Misattribution.** A tool's presence is treated as an attack (e.g. a security team running PentAGI). | Vendor and update hosts of frameworks are labelled `policy-violation` / tool-usage context, not malicious; this is documented in rule descriptions. | ✅ |

## 4. Abuse cases this product must not enable
- Using HAIDR-TIX to scan, exploit or attack anyone: no such code exists (SR-08).
- Publishing customer logs or credentials: scope and TLP gates apply, and parsers do
  not accept credential types into public scope.
- Automated blocking without review: there is no adapter that writes to a live
  control plane.

## 5. Residual risks and open items
- **R1.** Analyst error can still approve a poisoned indicator. Mitigations are
  two-person review for the curated high-confidence collection (planned) and
  automatic expiry.
- **R2.** The signing key is a file in development. Production custody is undecided
  (OI-12).
- **R3.** The OpenTAXII security posture (dependency CVEs, authentication defaults)
  is reviewed at deployment time. Its configuration is hardened by the bootstrap
  script (no public write, `support_basic_auth` only behind TLS).
- **R4.** KQL rules have not been run against real telemetry yet (ADR-012).

# HAIDR-TIX Roadmap and Status

This file is the single place for phase status, **actual** test results and open
items. It is updated at the end of every phase.

## Phase status

| Phase | Scope | Status | Commit |
|---|---|---|---|
| 0 | Foundations, planning documents, licence | ✅ Done | see git log |
| 1 | Source research and source registry | 🔄 In progress | |
| 2 | Ingestion pipeline | ⏳ Planned | |
| 3 | Central registry | ⏳ Planned | |
| 4 | Confidence and governance | ⏳ Planned | |
| 5 | STIX 2.1 normalization and publication | ⏳ Planned | |
| 6 | TAXII 2.1 exchange (OpenTAXII staging) | ⏳ Planned | |
| 7 | Microsoft Sentinel integration | ⏳ Planned | |
| 8 | Multi-cloud security adapters | ⏳ Planned | |
| 9 | Detection-rule repository | ⏳ Planned | |
| 10 | Administration dashboard and REST API | ⏳ Planned | |
| 11 | HAIDR integration and optional AI capabilities | ⏳ Planned | |
| 12 | Deployment architecture | ⏳ Planned | |
| 13 | Testing and quality assurance | ⏳ Planned | |
| 14 | Open-source release preparation (v0.1.0 RC) | ⏳ Planned | |

## Test results log

| Date | Phase | Command | Result |
|---|---|---|---|
| 2026-12-22 | 0 | n/a (documentation only) | n/a |
| 2026-12-22 | kernel | `pytest -q tests` / `ruff check src tests` | 81 passed / all checks passed |

## Open items

Research and decisions that are not finished are tracked here and not left
implicit. **OI** = open item.

| ID | Item | Owner | Status |
|---|---|---|---|
| OI-1 | Microsoft ARTEX and CyberStrikeAI posts: facts transcribed (2 user agents, ATT&CK mappings, hunting guidance). Reuse of Microsoft's KQL text under its Terms of Use has not been cleared, so HAIDR writes its own queries (ADR-017). | Maintainer | Open |
| OI-2 | Sentinel TAXII connector: the polling-frequency values, lookback options, objects-per-poll limits and ingested STIX object types are **not stated** in Microsoft Learn (page updated 2026-12-05). Verify in a real workspace. | Maintainer | Open |
| OI-3 | Whether the Sentinel TAXII connector ingests non-indicator SDOs (attack-pattern, intrusion-set, relationship). Until verified, the behavioural collection is treated as optional for Sentinel. | Maintainer | Open |
| OI-4 | OpenTAXII (`misp-opentaxii` 1.1.0): open TAXII 2.1 issues and the 1.1.0 changelog not yet reviewed; to be covered by the interoperability test. | Phase 6 | Open |
| OI-5 | ThreatDefence `agentic-attack-detections`: repository is MIT (confirmed). Indicators cite third-party reports (FBI PSA, Datadog, CrowdStrike, Kaspersky, Microsoft, "private incident response"). Analyst sign-off for public redistribution is pending, so `license.reviewed: false`. | Analyst | Open |
| OI-6 | Licence terms for MITRE ATT&CK data (GitHub reports NOASSERTION; ATT&CK Terms of Use apply), CISA KEV, and CIRCL/MISP OSINT feeds: not yet reviewed. Those sources stay disabled. | Analyst | Open |
| OI-7 | CyberStrikeAI GitHub repositories (`AIPentest/CyberStrikeAI`, `Ed1s0nZ/CyberStrikeAI`) return 404, which is consistent with Microsoft's statement that the open-source edition was discontinued on 2026-11-26. No code-derived indicators come from HAIDR's own review. | n/a | Noted |
| OI-8 | Current platform limits (IP entries per Azure Firewall IP Group, Azure WAF custom-rule match values, Cloud Armor ranges per rule, AWS WAF IP set size) must be checked against vendor documentation before packages are marked stable. | Phase 8 | Open |
| OI-9 | Sentinel ARM `apiVersion` for analytics rules: Microsoft Learn recommends 2025-09-01, 2025-06-01 or 2025-07-01-preview. To be confirmed in a staging deployment. | Phase 7 | Open |
| OI-10 | No live Sentinel workspace is available, so KQL is statically validated only (ADR-012). | Maintainer | Open |
| OI-11 | Public TAXII host `https://taxii.haidr.net/taxii2/` is **proposed only**. Not created; needs approval. | Owner | Awaiting approval |
| OI-12 | Production custody and rotation of the release-signing key (KMS or HSM). | Owner | Open |
| OI-13 | Further sources not yet surveyed in depth: national CERT advisories, public TAXII feeds (e.g. CISA AIS requires enrolment), other maintained detection repositories, and the Azure-Sentinel GitHub repository (MIT) for hunting-query references. | Phase 1+ | Open |
| OI-14 | The FBI PSA cited by ThreatDefence ("I-120526-PSA") has not been checked against the original. | Analyst | Open |

## Limitations (current)
- Kernel only: domain types, normalization, validation, schema, lock, audit, logging, metrics.

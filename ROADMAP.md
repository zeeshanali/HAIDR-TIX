# HAIDR-TIX Roadmap and Status

This file is the single place for phase status, **actual** test results and open
items. It is updated at the end of every phase.

## Phase status

| Phase | Scope | Status | Commit |
|---|---|---|---|
| 0 | Foundations, planning documents, licence | ✅ Done | `413954d`, `2b3e08f`, `975dc16` |
| 1 | Source research and source registry | ✅ Done (14 sources; the 9 enabled have licence reviews recorded; 3 await review, OI-6) | `c07d944` |
| 2 | Ingestion pipeline | ✅ Done (live dry run against ThreatDefence v2.16.0) | `c07d944` |
| 3 | Central registry | ✅ Done (migrations verified drift-free on SQLite) | `8cef35e` |
| 4 | Confidence and governance | ✅ Done | `8cef35e` |
| 5 | STIX 2.1 normalization and publication | ✅ Done | `46d5e75`, `7d4cbaa` |
| 6 | TAXII 2.1 exchange (OpenTAXII staging) | ✅ Done (interoperability test against real OpenTAXII 1.1.0) | `46d5e75` |
| 7 | Microsoft Sentinel integration | 🧪 Built; not yet run in a live workspace (OI-2, OI-3, OI-9, OI-10) | `fcfa732` |
| 8 | Multi-cloud security adapters | 🧪 Built; mock-tested only, no live platform yet | `6b416c7` |
| 9 | Detection-rule repository | 🧪 Built; 39 rules, all *experimental* (OI-22) | `fcfa732` |
| 10 | Administration dashboard and REST API | ✅ Done | `fbb6734` |
| 11 | HAIDR integration and optional AI capabilities | ✅ Done (read-only MCP; AI assistant advisory only) | `fbb6734` |
| 12 | Deployment architecture | 🧪 Compose stack verified locally; cloud and Kubernetes templates validated in CI, not integration-tested (OI-21) | `afb93b7` |
| 13 | Testing and quality assurance | 🔄 Automated suite complete; live-platform validation outstanding | `b638005`, `fa088c8` |
| 14 | Open-source release preparation | ✅ v0.1.0 released 2026-12-22 (experimental); signed artifacts and images | `afb93b7`, `v0.1.0` |
| — | Project website (tix.haidr.net) | ✅ Live | `2623718`, `c6a4d92` |

Legend: ✅ done and tested · 🧪 built and tested without the live platform · 🔄 in progress.

## Test results log

| Date | Phase | Command | Result |
|---|---|---|---|
| 2026-12-22 | 0 | n/a (documentation only) | n/a |
| 2026-12-22 | kernel | `pytest -q tests` / `ruff check src tests` | 81 passed / all checks passed |
| 2026-12-22 | 1–2 | `pytest -q tests/unit/test_kernel_* tests/unit/test_ingest_*` | 285 passed |
| 2026-12-22 | 1–2 | `haidr-tix ingest --source threatdefence-agentic-attack-detections --dry-run` (live) | exit 0; 1,065 assertions, 0 parse errors, checksums verified, nothing written |
| 2026-12-22 | 3–4 | registry, governance and confidence suites | 214 passed, 1 skipped (PostgreSQL migration test needs a database) |
| 2026-12-22 | 3–4 | registry performance (SQLite) | 2,000 assertions ingested in 1.78 s; full cycle 3.12 s (bound 60 s) |
| 2026-12-22 | 5–6 | publishing and TAXII suites | 158 passed |
| 2026-12-22 | 6 | `tests/integration/test_taxii_opentaxii.py` against OpenTAXII 1.1.0 (local and Docker image) | 4/4 passed, three runs |
| 2026-12-22 | 7, 9 | `haidr-tix detections validate --strict`; `detections build --check` | 39 rules, 0 errors, 0 warnings; 13 templates up to date |
| 2026-12-22 | 8 | adapter suites | 72 passed |
| 2026-12-22 | 10–11 | API, dashboard, MCP and AI guardrail suites | 159 passed |
| 2026-12-22 | 12 | `docker compose up -d --build`; `scripts/demo.sh` | all services healthy; demo 13/13 steps |
| 2026-12-22 | 2, 4, 6 | Fresh install, end to end: ingest, auto-approval and scheduled publication to a local OpenTAXII staging server | published `haidr-agentic-indicators` 938 objects, `haidr-curated-high-confidence` 221, `haidr-emerging-hunting` 316, `haidr-behavioral` 121; a second run published nothing new (idempotent) |
| 2026-12-22 | all | `pytest -q --cov=haidr_tix` | **912 passed, 7 skipped; coverage 89 %** |
| 2026-12-22 | all | `ruff check .`; `ruff format --check .`; `mypy src` | all clean (155 source files) |
| 2026-12-22 | all | gitleaks v8.30.1, full history and working tree | no leaks |

## Open items

Research and decisions that are not finished are tracked here and not left
implicit. **OI** = open item.

| ID | Item | Owner | Status |
|---|---|---|---|
| OI-1 | Microsoft ARTEX and CyberStrikeAI posts: facts transcribed (2 user agents, ATT&CK mappings, hunting guidance). Reuse of Microsoft's KQL text under its Terms of Use has not been cleared, so HAIDR writes its own queries (ADR-017). | Maintainer | Open |
| OI-2 | Sentinel TAXII connector: the polling-frequency values, lookback options, objects-per-poll limits and ingested STIX object types are **not stated** in Microsoft Learn (page updated 2026-12-05). Verify in a real workspace. | Maintainer | Open |
| OI-3 | Whether the Sentinel TAXII connector ingests non-indicator SDOs (attack-pattern, intrusion-set, relationship). Until verified, the behavioural collection is treated as optional for Sentinel. | Maintainer | Open |
| OI-4 | OpenTAXII (`misp-opentaxii` 1.1.0): open TAXII 2.1 issues and the 1.1.0 changelog not yet reviewed; to be covered by the interoperability test. Interoperability test passed (4/4); changelog review still pending. | Phase 6 | Partly closed |
| OI-5 | ThreatDefence `agentic-attack-detections`: repository is MIT (confirmed). Indicators cite third-party reports (FBI PSA, Datadog, CrowdStrike, Kaspersky, Microsoft, "private incident response"). Licence review recorded by the HAIDR-TIX maintainers on 2026-12-22 (`license.reviewed: true`, attribution required); the source is enabled. Still open: whether republishing values taken from the cited reports is acceptable (see also OI-14). | Analyst | Partly closed |
| OI-6 | Licence terms for MITRE ATT&CK data (GitHub reports NOASSERTION; ATT&CK Terms of Use apply), CISA KEV, and CIRCL/MISP OSINT feeds: not yet reviewed. Those sources stay disabled. | Analyst | Open |
| OI-7 | CyberStrikeAI GitHub repositories (`AIPentest/CyberStrikeAI`, `Ed1s0nZ/CyberStrikeAI`) return 404, which is consistent with Microsoft's statement that the open-source edition was discontinued on 2026-11-26. No code-derived indicators come from HAIDR's own review. | n/a | Noted |
| OI-8 | Current platform limits (IP entries per Azure Firewall IP Group, Azure WAF custom-rule match values, Cloud Armor ranges per rule, AWS WAF IP set size) must be checked against vendor documentation before packages are marked stable. Checked 2026-12-22; each limit carries its verify link (`adapters/limits.py`, COMPATIBILITY.md). | Phase 8 | Done |
| OI-9 | Sentinel ARM `apiVersion` for analytics rules: Microsoft Learn recommends 2025-09-01, 2025-06-01 or 2025-07-01-preview. To be confirmed in a staging deployment. | Phase 7 | Open |
| OI-10 | No live Sentinel workspace is available, so KQL is statically validated only (ADR-012). | Maintainer | Open |
| OI-11 | Public TAXII host `https://taxii.haidr.net/taxii2/` is **proposed only**. Not created; needs approval. | Owner | Awaiting approval |
| OI-12 | Production custody and rotation of the release-signing key (KMS or HSM). | Owner | Open |
| OI-13 | Further sources not yet surveyed in depth: national CERT advisories, public TAXII feeds (e.g. CISA AIS requires enrolment), other maintained detection repositories, and the Azure-Sentinel GitHub repository (MIT) for hunting-query references. | Phase 1+ | Open |
| OI-14 | The FBI PSA cited by ThreatDefence ("I-120526-PSA") has not been checked against the original. | Analyst | Open |
| OI-15 | GitHub private vulnerability reporting was off (GitHub's default). SECURITY.md and CODE_OF_CONDUCT.md rely on it. Enabled 2026-12-22. | Owner | Done |
| OI-16 | Settings consolidation: API/dashboard settings, scheduler intervals and the signing-key passphrase are read outside `Settings`. Move them in. | Maintainer | Open |
| OI-17 | Add `rescore` and `audit verify` to `scheduler run`. Done: `scheduler run` includes `rescore` and `audit-verify` (daily, read-only), plus the hourly `publish` job. Platforms that schedule jobs one at a time keep separate timers for them. | Maintainer | Done |
| OI-18 | The Caddy container ran as root (image default). Done: it runs as uid 10001 with no Linux capabilities at all (stricter than the planned `CAP_NET_BIND_SERVICE`) and binds 80/443 through `net.ipv4.ip_unprivileged_port_start=0`; checked in the local Compose smoke test and in CI. | Maintainer | Done |
| OI-19 | A published indicator that later falls below a collection's tier, or gains an enforcement-blocking flag, is not withdrawn early; consumers keep it until `valid_until`. | Maintainer | Open |
| OI-20 | A retraction passes the same TLP and licence gates as a publication, so revoking an indicator that later became AMBER does not reach a public collection. | Maintainer | Open |
| OI-21 | Cloud and Kubernetes templates are validated in CI (`terraform validate` and tflint, `bicep build` and lint, `kustomize build` and kubeconform, shellcheck, hadolint, `docker compose config`) but not integration-tested: none has been deployed to a live account or cluster. Some OCI values are marked "verify". | Maintainer | Open |
| OI-22 | Detection rules are validated structurally and with synthetic-event simulators only. pySigma, yara-python, `suricata -T`, Zeek and `wazuh-logtest` not yet run. | Maintainer | Open |
| OI-23 | HAIDR-SEN-0005's feed-marker branch expects `url:value LIKE` patterns that normalization does not emit; only its user-agent branch is active. | Maintainer | Open |
| OI-24 | The hardened HTTP client checks DNS before connecting; a DNS-rebinding window remains between the check and the connection (documented in `collectors/http.py`). | Maintainer | Open |
| OI-25 | The dashboard login throttle is per process. Rate-limit at the proxy when running several workers or replicas. | Operator | Documented |
| OI-26 | `cidr_requires_review` is an enforcement-blocking flag, so analyst-approved ranges never reach enforcement packages unless governance clears the flag after review. | Maintainer | Open |
| OI-27 | No MISP feed parser yet; the CIRCL OSINT source stays disabled. | Phase 1+ | Open |

## Publication policy note

The packaged policy enables **automatic approval** (`publication.auto_approve`), so a
fresh deployment publishes a populated feed without waiting for a person. Every
`publish` job (hourly) approves pending intelligence only when it is in the high or
contextual tier, every contributing source has reliability A or B and a reviewed
licence, and no blocking flag (protected, shared infrastructure, non-routable,
documentation or reserved, broad CIDR, generic user agent, scanner) is set. Decisions
are recorded with the actor `policy:auto-approve`. Analyst decisions always win, policy
approvals are reverted when their conditions stop holding (already-published versions
are not withdrawn early, OI-19), and a flood guard approves nothing when more than
`max_per_run` (5000) candidates appear at once. Details:
[docs/SOURCE_GOVERNANCE.md](docs/SOURCE_GOVERNANCE.md#automatic-approval).

## Limitations (current)

- **Experimental release.** Nothing has run against a live Sentinel workspace,
  cloud firewall, WAF or SIEM yet. Every platform output is a review package, and every
  detection rule is marked *experimental* until it has been validated against real telemetry.
- **No public feed.** `https://taxii.haidr.net/taxii2/` is proposed only (OI-11). Run your
  own instance.
- **Some licence reviews pending.** The enabled public sources have their licence reviews
  recorded (HAIDR-TIX maintainers, 2026-12-22). MITRE ATT&CK, CISA KEV and the CIRCL
  OSINT feed stay disabled until their terms are reviewed (OI-6).
- **Cloud templates are validated in CI but not integration-tested** (OI-21). The local
  Docker Compose stack is the verified deployment path.

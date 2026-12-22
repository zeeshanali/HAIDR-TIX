# HAIDR-TIX — HAIDR Threat Intelligence Exchange

[![CI](https://github.com/zeeshanali/HAIDR-TIX/actions/workflows/ci.yml/badge.svg)](https://github.com/zeeshanali/HAIDR-TIX/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)
![STIX 2.1 / TAXII 2.1](https://img.shields.io/badge/STIX%202.1-TAXII%202.1-informational.svg)
![Status: release candidate](https://img.shields.io/badge/status-v0.1.0%20release%20candidate-orange.svg)
[![Website: tix.haidr.net](https://img.shields.io/badge/website-tix.haidr.net-informational.svg)](https://tix.haidr.net)

**Website: <https://tix.haidr.net>**

**Open-source, defensive threat intelligence for AI-assisted offensive frameworks**:
ARTEX, CyberStrikeAI, Cairn, PentAGI, HexStrike, Strix and the agentic tools that follow
them. HAIDR-TIX collects intelligence from approved sources, validates and governs it,
and distributes it as **STIX 2.1 over TAXII 2.1**, **version-controlled detection
rules** and **reviewable platform packages**. **Microsoft Sentinel** is the primary
consumer, and every major SIEM, firewall and WAF can use the output.

HAIDR-TIX is part of the **HAIDR (Harnessing AI for Defense & Red Teaming) ecosystem**:
<https://haidr.net>. It is released as an independent component for the security
community. Use it as a Python library or deploy it on its own: on-premises, or on any
cloud.

> **Status: v0.1.0 release candidate (experimental).** The pipeline, registry, STIX/TAXII
> publication and adapters are covered by automated tests. Cloud templates and Sentinel
> analytics rules have **not** yet been validated in live tenants: see
> [COMPATIBILITY.md](COMPATIBILITY.md) and [ROADMAP.md](ROADMAP.md) for the exact test
> status of each part.

---

## Why

Agentic offensive frameworks chain ordinary tools (scanners, exploit kits, password
sprayers, web shells) at machine speed. Microsoft Threat Intelligence and community
researchers have published their network markers, behaviours and hunting guidance. That
intelligence is scattered, though, and arrives in formats that most firewalls cannot
consume. HAIDR-TIX turns it into something defenders can actually run:

- **Evidence before verdicts.** Having a framework installed is not proof of an attack;
  security teams use these tools too. Every indicator records who asserted it, on what
  evidence, with what confidence and until when.
- **Governed, not dumped.** Licence review, TLP handling, analyst approval,
  protected-infrastructure exclusions and expiry all happen *before* anything is
  published.
- **Standards first.** STIX 2.1, TAXII 2.1 and MITRE ATT&CK, using established open-source
  servers and libraries rather than custom protocols.

## How it works

```
 Approved sources ──► Source adapters ──► Quarantine ──► Validate & normalise
 (GitHub releases,    (HTTPS allow-list,   (raw bytes,     (canonical observables,
  TAXII, STIX, CSV,    TLS, size caps,      never           STIX patterns, exclusions)
  vendor APIs,         checksums,           executed)              │
  curated reports)     signed manifests)                           ▼
                                                   Provenance & licence ─► Dedupe, confidence,
                                                                           expiry ─► Registry
                                                                                       │
                                                          Analyst review & publication policy
                                         ┌──────────────────────────┼──────────────────────────┐
                                         ▼                          ▼                          ▼
                              STIX 2.1 + signed manifest   Detection-as-code         Platform packages
                                         │                 (KQL, Sigma, Suricata,    (review files; write
                                         ▼                  Zeek, YARA, WAF, Wazuh)   mode off by default)
                          TAXII 2.1 server (OpenTAXII)              │                          │
                                         │                          ▼                          ▼
                       Microsoft Sentinel, OpenCTI, MISP   Sentinel Repositories     Azure Firewall/WAF,
                       and any TAXII 2.1 client            (CI/CD)                   Cloud Armor, AWS WAF,
                                                                                     Wazuh, Splunk, Elastic…
```

There are three independent distribution channels, and indicators are never mixed with
detection rules. Most firewalls cannot consume TAXII, so they receive platform-specific
files for human review instead. Details: [ARCHITECTURE.md](ARCHITECTURE.md).

## Features

| Area | What you get |
|---|---|
| Ingestion | Adapters for GitHub releases and repositories, TAXII 2.1, STIX bundles, HTTPS/CSV feeds, vendor APIs and curated files. Incremental fetching (ETag/`Last-Modified`), SHA-256 and signed-manifest verification, retries with backoff, rate limits, host allow-lists, size caps. Last-known-good retention. |
| Registry | PostgreSQL (SQLite for development). Source assertions are kept separate from HAIDR conclusions, with history, conflict detection, expiry, explicit revocation, reconciliation and a hash-chained audit log. |
| Confidence & governance | Configurable scoring with a rationale: reliability, evidence, independent corroboration (no echo inflation), recency, false-positive risk. Licence and TLP gates, public/private scope isolation, analyst approval workflow. |
| STIX / TAXII | Validated STIX 2.1 bundles with deterministic IDs, validity windows and revocations. Reproducible exports with SHA-256 sums and Ed25519-signed manifests. Idempotent TAXII 2.1 publishing with checkpoints. |
| Microsoft Sentinel | Native *Threat Intelligence - TAXII* connector guide, `ThreatIntelIndicators` KQL with latest-version/active/expiry/revocation hygiene, analytics rules for agentic-attack behaviours, ARM output for Sentinel Repositories. |
| Other platforms | Review-only packages for Azure Firewall, Azure WAF, Google Cloud Armor, AWS WAF, Wazuh, Splunk, Elastic, MISP, OpenCTI, Suricata and generic lists. See [COMPATIBILITY.md](COMPATIBILITY.md). |
| Operations | CLI, FastAPI REST API and admin dashboard, Prometheus metrics, Grafana dashboard, JSON logs, single-writer lock, Docker Compose, Kubernetes and Azure/AWS/GCP templates. |

## Quick start

```bash
git clone https://github.com/zeeshanali/HAIDR-TIX.git && cd HAIDR-TIX
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
scripts/demo.sh          # safe demo with synthetic fixtures; publishes nothing publicly
```

Or run the full local stack (PostgreSQL, API, worker, OpenTAXII, Caddy):

```bash
cp .env.example .env     # set every CHANGE-ME
docker compose up -d --build
```

Full instructions: [INSTALL.md](INSTALL.md) · 10-minute tour: [QUICKSTART.md](QUICKSTART.md)

## Microsoft Sentinel in five steps

1. Run HAIDR-TIX with a TAXII 2.1 server that is reachable over **HTTPS with a publicly
   trusted certificate** (OpenTAXII is included; see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).
2. Create a dedicated **reader** account for Sentinel. Never share the writer account.
3. In Sentinel, open **Content hub** and install the **Threat Intelligence** solution.
4. Open **Data connectors → Threat Intelligence - TAXII** and enter a friendly name, the
   **API root URL**, the **collection ID** (e.g. *HAIDR High-Confidence Curated
   Indicators*), the reader username and password, and the polling frequency.
5. Verify ingestion in the `ThreatIntelIndicators` table, then deploy the reviewed
   analytics rules. Enable them in staging first.

The complete guide, including KQL and entity mapping, is in
[docs/integrations/SENTINEL.md](docs/integrations/SENTINEL.md).

> A public HAIDR feed at `https://taxii.haidr.net/taxii2/` is **proposed** and not live yet.
> Run your own instance today.

## Documentation

| Document | Contents |
|---|---|
| [INSTALL.md](INSTALL.md) | Requirements, installation (venv, pip, Docker, Compose), configuration, first run, upgrades, troubleshooting |
| [QUICKSTART.md](QUICKSTART.md) | Fixture demo and connecting Sentinel to a staging server |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, data model, scopes, public Python API |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Options A–G (Compose, Linux, Azure, AWS, Google Cloud, Kubernetes, Oracle Cloud) and their test status |
| [docs/cloud/](docs/cloud/) | Step-by-step guides: [Azure](docs/cloud/AZURE.md) · [AWS](docs/cloud/AWS.md) · [Google Cloud](docs/cloud/GCP.md) · [Oracle Cloud](docs/cloud/ORACLE.md) · [Kubernetes](docs/cloud/KUBERNETES.md) · [Self-hosted Linux / VPS](docs/cloud/SELF_HOSTED.md) |
| [docs/integrations/](docs/integrations/) | Sentinel, TAXII and per-platform guides |
| [COMPATIBILITY.md](COMPATIBILITY.md) | Platform compatibility matrix with test status |
| [docs/SOURCE_GOVERNANCE.md](docs/SOURCE_GOVERNANCE.md) | Source vetting, licensing, TLP, confidence and review policy |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Threats to the exchange itself and their mitigations |
| [DECISIONS.md](DECISIONS.md) | Architecture decision records |
| [REQUIREMENTS.md](REQUIREMENTS.md) · [ROADMAP.md](ROADMAP.md) | Requirements, phase status, test log and open items |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Community |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## Use as a library

```python
import haidr_tix as tix

result = tix.validate_observable("ipv4-addr", "203.0.113.7")
print(result.ok, result.flags)
```

The stable public API is exactly `haidr_tix.__all__` (see
[ARCHITECTURE.md §8](ARCHITECTURE.md)). Everything else is internal.

## Scope and safety

HAIDR-TIX is **defensive only**. It performs no scanning, exploitation, credential
harvesting or automatic blocking. Platform write adapters are disabled by default, and
any enforcement change requires human review, protected-resource exclusions, scoped
credentials, expiry and a rollback plan. Third-party intelligence is redistributed only
after its licence has been reviewed, and with attribution.

## Licence

Code: [Apache License 2.0](LICENSE). See [NOTICE](NOTICE). Third-party intelligence and
detection rules keep their own licences and attribution, tracked for each source.

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. Microsoft Sentinel and
Microsoft Defender are trademarks of Microsoft Corporation. Their use here is for
identification and interoperability only.

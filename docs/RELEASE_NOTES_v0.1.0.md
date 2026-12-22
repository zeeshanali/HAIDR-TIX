# HAIDR-TIX v0.1.0: release notes (DRAFT, release candidate)

> Draft. Not yet tagged or published. Final test results are recorded in ROADMAP.md
> before tagging.

HAIDR-TIX is an open-source, defensive threat intelligence exchange for AI-assisted
offensive frameworks (ARTEX, CyberStrikeAI, Cairn, PentAGI, HexStrike, Strix and others),
and part of the HAIDR ecosystem (<https://haidr.net>). Website: <https://tix.haidr.net>.
This first release candidate
provides the complete pipeline from approved sources to Microsoft Sentinel and other
platforms.

## Highlights

- **Governed ingestion** from GitHub releases and repositories, TAXII 2.1, STIX, CSV,
  HTTPS feeds, vendor APIs and curated analyst files. Each source has an allow-list, TLS,
  size caps, checksums and signed-manifest checks, quarantine and last-known-good
  retention.
- **Central registry** that keeps each source's assertions separate from HAIDR's
  conclusions, with history, conflicts, expiry, explicit revocation, reconciliation (no
  silent revocation) and a hash-chained audit log.
- **Confidence with reasons**: reliability, evidence, independent corroboration counted
  by original report, recency, false-positive risk and analyst decisions.
- **Safety gates**: licence review, TLP, public/private scope isolation, protected and
  shared infrastructure exclusions, analyst approval.
- **STIX 2.1 and TAXII 2.1**: deterministic identifiers, validity windows, revocations,
  reproducible exports with SHA-256 sums and Ed25519-signed manifests, and idempotent
  publication to OpenTAXII.
- **Microsoft Sentinel**: native TAXII connector guide, `ThreatIntelIndicators` KQL and
  analytics rules for agentic-attack behaviours (experimental until validated in a
  staging workspace).
- **Other platforms**: review-only packages for Azure Firewall/WAF, Google Cloud Armor,
  AWS WAF, Wazuh, Splunk, Elastic, MISP, OpenCTI and Suricata. Write mode is off by
  default.
- **Operations**: REST API and admin dashboard, Prometheus/Grafana, Docker Compose,
  Linux, Kubernetes, Azure, AWS, Google Cloud and Oracle Cloud templates, and a signed,
  reproducible release pipeline.

## Installation

See [INSTALL.md](../INSTALL.md). Container image (after release):
`ghcr.io/zeeshanali/haidr-tix:0.1.0`. Verify signatures as described in
[RELEASE_PROCESS.md](RELEASE_PROCESS.md).

## TAXII connection

See [integrations/TAXII.md](integrations/TAXII.md). A public HAIDR feed at
`https://taxii.haidr.net/taxii2/` is **proposed** and not yet available. Run your own
instance.

## Platform compatibility

See [COMPATIBILITY.md](../COMPATIBILITY.md) for each platform's status: unit-tested,
mock-tested, integration-tested or untested.

## Known limitations

- Sentinel analytics rules are statically validated only; they have not yet been run
  against live telemetry (`status: experimental`).
- The Sentinel TAXII connector's polling options, limits and supported STIX object types
  are not fully documented by Microsoft and have not been verified in a live workspace.
- Cloud templates (Azure, AWS, Google Cloud, Oracle Cloud) and Kubernetes manifests are
  not integration-tested.
- Third-party sources ship with `license.reviewed: false`. Public redistribution stays
  disabled until a maintainer records each review.
- Platform write adapters are intentionally disabled; packages are files for human
  review.
- Production custody of the release-signing key (KMS or HSM) is still open.

## Roadmap

- Validate the Sentinel connector and analytics rules in an authorised staging workspace.
- Integration-test the cloud templates; add Helm packaging.
- A public, read-only HAIDR feed (subject to approval and governance).
- Optional analyst-assistance features (advisory only; never approving or enforcing).

# HAIDR-TIX v0.1.0: release notes

> Released 2026-12-22. First public release, **experimental**: see
> [Known limitations](#known-limitations) and the test log in [ROADMAP.md](../ROADMAP.md).

HAIDR-TIX is an open-source, defensive threat intelligence exchange for AI-assisted
offensive frameworks (ARTEX, CyberStrikeAI, Cairn, PentAGI, HexStrike, Strix and others),
and part of the HAIDR ecosystem (<https://haidr.net>). Website: <https://tix.haidr.net>.
This first release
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
  shared infrastructure exclusions, and approval by an analyst or by a strict, audited
  auto-approval policy (high or contextual tier, licence-reviewed sources with
  reliability A or B, no blocking flags). Analyst decisions always win.
- **A feed that fills itself**: the scheduler ingests the enabled sources every 4 hours,
  approves eligible intelligence and publishes it to TAXII every hour, idempotently. The
  enabled public sources ship with their licence reviews recorded, and new feeds can be
  added with one YAML file or `haidr-tix source add`. In our test run against a local
  OpenTAXII staging server, a fresh install published 938 objects to
  `haidr-agentic-indicators`, 221 to `haidr-curated-high-confidence`, 316 to
  `haidr-emerging-hunting` and 121 to `haidr-behavioral`; a second run published
  nothing new.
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

See [INSTALL.md](../INSTALL.md). With Docker Compose, `scripts/init-env.sh` creates
`.env` with a random secret for every `CHANGE-ME`, then `docker compose up -d --build`
starts the stack. Container image (after release):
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
  validated in CI but not integration-tested.
- The enabled public sources ship with licence reviews recorded by the HAIDR-TIX
  maintainers (2026-12-22). Check that the terms fit your own use. MITRE ATT&CK, CISA
  KEV and the CIRCL OSINT feed stay disabled until their terms are reviewed.
- Automatic approval is enabled in the packaged policy. When a policy approval is
  reverted, versions already published are not withdrawn early; consumers keep them
  until `valid_until`. Set `publication.auto_approve.enabled: false` to require a person
  for every approval.
- Platform write adapters are intentionally disabled; packages are files for human
  review.
- Production custody of the release-signing key (KMS or HSM) is still open.

## Roadmap

- Validate the Sentinel connector and analytics rules in an authorised staging workspace.
- Integration-test the cloud templates; add Helm packaging.
- A public, read-only HAIDR feed (subject to approval and governance).
- Optional analyst-assistance features (advisory only; never approving or enforcing).

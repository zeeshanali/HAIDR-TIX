# Changelog

All notable changes to HAIDR-TIX are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0,
minor versions may contain breaking changes; they are always listed here.

## [Unreleased]

## [0.1.0] - 2026-12-22

First public release (experimental). Release notes:
[docs/RELEASE_NOTES_v0.1.0.md](docs/RELEASE_NOTES_v0.1.0.md).

### Added
- Planning and governance documents: plan, architecture, requirements, threat model,
  architecture decision records (ADR-001 to ADR-018) and roadmap.
- Core library: domain types, observable normalization, STIX 2.1 pattern construction
  and recognition, validation flags (non-routable, protected and shared infrastructure,
  generic user agents, scanners, broad CIDR rejection), and the public Python API
  (`haidr_tix.__all__`).
- Central registry schema (PostgreSQL/SQLite) separating source assertions from HAIDR
  conclusions, with evidence links, history, conflicts, reviews, publications,
  checkpoints, detection-rule catalogue and a hash-chained audit log.
- Single-writer lock (PostgreSQL advisory lock / file lock), JSON logging with secret
  redaction, Prometheus metrics.
- Source registry, ingestion adapters, governance and confidence scoring, STIX export
  and signed manifests, TAXII 2.1 publishing to OpenTAXII, Microsoft Sentinel
  integration and detection-as-code, multi-cloud review-only adapters, REST API and
  administration dashboard (see ROADMAP.md for per-phase status).
- Self-filling feed: `haidr-tix scheduler run` runs, in order, `indicators` (4 h),
  `rules` (24 h), `publish` (1 h), `expire` (4 h), `rescore` (24 h), `audit-verify`
  (24 h, read-only) and `health`. The `publish` job applies the auto-approval policy and
  then publishes the configured collections to the TAXII target. It is idempotent, and
  without `HAIDR_TIX_TAXII_API_ROOT_URL` it only approves and says so.
- Policy-based automatic approval (`publication.auto_approve` in `policy.yaml`, enabled
  in the packaged policy): approves pending intelligence in the high or contextual tier
  from licence-reviewed sources with reliability A or B and no blocking flags, with the
  actor `policy:auto-approve`. Analyst decisions always win; policy approvals are
  reverted when their conditions stop holding; a flood guard (`max_per_run`, default
  5000) approves nothing when too many candidates appear at once.
- Settings `HAIDR_TIX_SOURCES_DIR`, `HAIDR_TIX_PUBLISH_COLLECTIONS` and
  `HAIDR_TIX_TAXII_TARGET` (default `staging`).
- Feeds ship populated: the licences of the enabled public sources in
  `config/sources.yaml` were reviewed by the HAIDR-TIX maintainers on 2026-12-22, and an
  attributed transcription of Microsoft Threat Intelligence reporting
  (`config/curated/microsoft-aof.yaml`) is enabled.
- Adding feeds without editing `config/sources.yaml`: drop-in files in
  `config/sources.d/`, and `haidr-tix source add` / `source remove`
  (`docs/sources/ADDING_FEEDS.md`).
- `scripts/init-env.sh`: creates `.env` from `.env.example` with a distinct random secret
  for every `CHANGE-ME` (mode 0600, secrets never printed), with `--site`, `--output`
  and `--force` options.
- Deployment: Dockerfile (non-root, read-only root filesystem), Docker Compose stack
  with Caddy TLS proxy (non-root, no Linux capabilities), OpenTAXII, optional
  Prometheus/Grafana and a fixture demo; self-hosted Linux (Compose and systemd),
  Kubernetes (kustomize), Azure (Bicep), AWS, Google Cloud and Oracle Cloud
  Infrastructure (Terraform) templates, with daily `rescore` and `audit verify` jobs on
  every platform. The cloud templates are validated in CI but not integration-tested.
- Step-by-step installation guides for Azure, AWS, Google Cloud, Oracle Cloud,
  Kubernetes and self-hosted Linux servers (`docs/cloud/`).
- A gitleaks configuration that also flags cloud account, subscription, tenant and
  resource identifiers and e-mail addresses.
- CI/CD: formatting, lint, type checks, tests with coverage, `pip-audit`, gitleaks,
  Trivy, CycloneDX SBOMs, a reproducible-build check, and a signed draft-release workflow
  gated by environment approval.
- Community documents: README, INSTALL, QUICKSTART, CONTRIBUTING, SECURITY,
  CODE_OF_CONDUCT (Contributor Covenant 2.1) and issue/PR templates.

[Unreleased]: https://github.com/zeeshanali/HAIDR-TIX/commits/feature/haidr-tix-v1

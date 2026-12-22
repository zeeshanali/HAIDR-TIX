# Changelog

All notable changes to HAIDR-TIX are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0,
minor versions may contain breaking changes; they are always listed here.

## [Unreleased]

Planned as **0.1.0** (first release candidate). Not yet tagged or released.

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
- Deployment: Dockerfile (non-root, read-only root filesystem), Docker Compose stack
  with Caddy TLS proxy, OpenTAXII, optional Prometheus/Grafana and a fixture demo;
  self-hosted Linux (Compose and systemd), Kubernetes (kustomize), Azure (Bicep), AWS,
  Google Cloud and Oracle Cloud Infrastructure (Terraform) templates, with daily
  `rescore` and `audit verify` jobs on every platform. The cloud templates are not
  integration-tested.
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

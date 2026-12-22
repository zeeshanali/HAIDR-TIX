# Security policy

HAIDR-TIX is security tooling that other organisations feed into their SIEMs and
firewalls, so vulnerabilities and bad data can have outsized impact. We appreciate
responsible reports.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (release candidate) | Yes: security fixes |
| < 0.1 / unreleased branches | No |

Once 1.0 is released, the latest minor release and the previous minor release receive
security fixes.

## Reporting a vulnerability

Report privately through **GitHub private vulnerability reporting**:
<https://github.com/zeeshanali/HAIDR-TIX/security/advisories/new>

Please include the affected version or commit, the component, reproduction steps and the
impact. **Do not** open public issues, pull requests or discussions for vulnerabilities.

What to expect:

- acknowledgement within **3 business days**;
- an initial assessment within **10 business days**;
- coordinated disclosure: we agree on a disclosure date (normally within 90 days) and
  credit you in the advisory unless you prefer otherwise.

## Scope

In scope:

- the `haidr_tix` package, CLI, API and dashboard;
- container image, Compose stack, Kubernetes and cloud templates in this repository;
- release integrity: checksums, signatures, SBOMs and the CI/CD workflows;
- **intelligence integrity**: anything that lets an attacker inject, alter, suppress or
  leak intelligence (feed poisoning, scope or TLP bypass, private data reaching public
  collections, licence-gate bypass, audit-log tampering).

Out of scope:

- vulnerabilities in third-party dependencies with no exploitable path in HAIDR-TIX (report
  them upstream; we track them with `pip-audit`, Dependabot and Trivy);
- OpenTAXII itself (report to <https://github.com/MISP/OpenTAXII>), unless our
  configuration makes it exploitable;
- findings that need a compromised host or administrator credentials, unless they cross
  a documented trust boundary (see [THREAT_MODEL.md](THREAT_MODEL.md));
- social engineering and denial-of-service testing against infrastructure you do not own.

Never test against public HAIDR infrastructure without written permission. Use a local
deployment.

## Intelligence false positives and takedown requests

A false positive in a feed can cause defenders to block legitimate services. If an
indicator or rule wrongly flags your infrastructure:

- **public report**: use the *False positive / takedown request* issue form;
- **confidential report**: use private vulnerability reporting (link above) and put
  "False positive" in the title.

Valid reports lead to the indicator being **revoked** (a new STIX version with
`revoked: true`, which propagates to TAXII consumers) and the value being added to the
protected-infrastructure exclusions. We aim to act on confirmed reports within
**2 business days**.

## Hardening guidance for operators

See [deployments/linux/hardening.md](deployments/linux/hardening.md),
[THREAT_MODEL.md](THREAT_MODEL.md) and [INSTALL.md](INSTALL.md). In particular: keep TAXII
reader and writer identities separate, never enable anonymous write, keep administration
interfaces private, and keep signing keys out of the repository and off public servers.

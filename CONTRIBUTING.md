# Contributing to HAIDR-TIX

Thank you for helping defenders. HAIDR-TIX is part of the HAIDR ecosystem
(<https://haidr.net>) and welcomes code, detection rules, source proposals,
documentation and false-positive reports.

By contributing you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE) (inbound = outbound) and that you follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Ground rules

- **Defensive only.** No scanning, exploitation, credential harvesting or features that
  push unreviewed intelligence into blocking policies.
- **No secrets, customer data or restricted intelligence** (TLP:AMBER/RED) in issues,
  pull requests, fixtures or logs.
- **Synthetic test data only**: RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`) addresses, RFC 2606 names
  (`example.com`, `.test`, `.invalid`).
- **Honest status.** Label what is unit-tested, integration-tested, mock-tested or
  untested. Never claim a detection works without validating it against real telemetry.
- **Boundary.** `haidr_tix` must not import or reference private platform code
  (`scripts/check_boundaries.py` enforces this).

## Development setup

Always work in a virtual environment.

```bash
git clone https://github.com/zeeshanali/HAIDR-TIX.git && cd HAIDR-TIX
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,postgres,mcp]"
```

Before opening a pull request:

```bash
ruff format src tests
ruff check src tests
mypy
pytest -q -m "not integration and not network"
python scripts/check_boundaries.py
```

Integration tests (`-m integration`) need local services such as the staging OpenTAXII
server (`scripts/staging_taxii.sh`). PostgreSQL tests run when
`HAIDR_TIX_TEST_POSTGRES_URL` is set.

### Style

- Python 3.12+, full type hints, docstrings on public functions, `ruff` formatting
  (line length 110).
- Keep modules loosely coupled, following the layering in
  [ARCHITECTURE.md §3](ARCHITECTURE.md).
- The stable public API is `haidr_tix.__all__`. Changing it needs a CHANGELOG entry and,
  from 1.0, a semver-appropriate version bump.
- Significant design changes need an ADR in [DECISIONS.md](DECISIONS.md).

### Commits and pull requests

- Small, focused pull requests with tests. Use the pull request template checklist.
- Write clear commit messages in the imperative mood. A `Signed-off-by:` line
  (`git commit -s`, Developer Certificate of Origin) is welcome but optional.
- CI must pass: formatting, lint, types, tests, dependency audit, secret scan, container
  scan and the reproducible-build check.

## Proposing an intelligence source

Open a **Propose an intelligence source** issue with:

1. owner, URL, format, update frequency, API and authentication requirements;
2. **licence and redistribution evidence** (a link to the licence or terms; whether
   redistribution and commercial use are allowed; the attribution required);
3. integrity mechanisms (checksums, signatures), indicator types and frameworks covered;
4. why the source is reliable, and whether it is original research or aggregation.

Maintainers add the source to `config/sources.yaml` with `license.reviewed: false`.
(Operators add their own feeds without a pull request: a drop-in file in
`config/sources.d/` or `haidr-tix source add`; see
[docs/sources/ADDING_FEEDS.md](docs/sources/ADDING_FEEDS.md).)
Public redistribution is enabled only after a maintainer records the licence review
(reviewer and date). Social-media posts are accepted as **leads** that need
verification, never as feeds. See [docs/SOURCE_GOVERNANCE.md](docs/SOURCE_GOVERNANCE.md).

## Contributing detection rules

- Put rules under `detections/<platform>/` with complete metadata: ID, version,
  platform, source, licence, framework association, behaviour, required telemetry,
  severity, confidence, ATT&CK mapping, false-positive considerations and test results.
- Include tests or synthetic samples, and run `haidr-tix detections validate`.
- Sentinel rules that read `ThreatIntelIndicators` must select the latest version and
  filter active, unexpired, unrevoked indicators by confidence. The linter enforces this.
- New rules start as `status: experimental`. They move to `stable` only with recorded
  evidence from a staging workspace.
- Do not copy third-party rules whose licence is unclear; reference them with metadata.

## Reporting false positives

Use the **False positive / takedown request** issue form. If the report involves
infrastructure details you do not want public, use private reporting (see
[SECURITY.md](SECURITY.md)).

## Security issues

Do **not** open public issues for vulnerabilities. Follow [SECURITY.md](SECURITY.md).

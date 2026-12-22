# Microsoft Defender XDR (custom indicators) adapter

> **Status: mock-tested.** Unit tests check the CSV columns, chunking and action
> split. Not yet imported into a live tenant. HAIDR-TIX never calls the Defender API.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

| File | Purpose |
| --- | --- |
| `indicators-audit-001.csv`... | Portal import files with action **Audit** (alert, no block), 500 rows each. |
| `block-candidates-001.csv`... | The subset that passes the enforcement gate (tier high, confidence ≥ 80, no blocking flag), with action **Block**. Import these only after the Audit period. |

Columns: `IndicatorType, IndicatorValue, ExpirationTime, Action, Severity, Title,
Description, RecommendedActions, RbacGroups, Category, MitreTechniques, GenerateAlert`.
`ExpirationTime` uses `YYYY-MM-DDTHH:MM:SS.0Z`. Titles start with `HAIDR-TIX:`, which
is how the diff recognises indicators this tool manages.

Types: `IpAddress` (public IPv4 and IPv6 only), `DomainName`, `Url`, `FileSha1`, `FileSha256`.

## Configuration

| Option | Default | Notes |
| --- | --- | --- |
| `generate_alert` | `true` | |
| `category` | `SuspiciousActivity` | |
| `rbac_groups` | empty (all devices) | |
| `batch_size` | `500` | The portal import limit. |
| `tenant_budget` | `15000` | Slots this package may use. Lower it when other sources also create indicators. |

## Deploy

1. Settings → Endpoints → Indicators → Import: import each `indicators-audit-*.csv`.
2. Review the alerts for at least a week.
3. Import `block-candidates-*.csv` after change approval.

## Diff

Pass the output of `GET /api/indicators` (`{"value": [...]}`) as `--current`. Only
indicators whose title starts with `HAIDR-TIX` are treated as managed. Other
indicators are counted and never proposed for removal. CSV import cannot delete, so
`changeset/removals.csv` lists the indicator ids to delete by hand.

## Not supported

CIDR ranges, MD5, user agents, STIX patterns, private or documentation IP ranges.

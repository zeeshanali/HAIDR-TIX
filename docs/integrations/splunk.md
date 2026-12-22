# Splunk adapter

> **Status: mock-tested.** Unit tests check the lookup CSVs and `.conf` files. Not yet
> installed on a live search head. HAIDR-TIX never connects to Splunk.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

A small Splunk app, `haidr_tix_ti/`:

| File | Purpose |
| --- | --- |
| `lookups/haidr_tix_ip.csv` | `ip` (CIDR form), with `CIDR(ip)` matching. |
| `lookups/haidr_tix_domain.csv`, `haidr_tix_url.csv`, `haidr_tix_hash.csv` | Exact (case-insensitive) lookups. |
| `lookups/haidr_tix_useragent.csv` | `WILDCARD(http_user_agent)`: prefixes keep their trailing `*`. |
| `default/transforms.conf` | Lookup definitions. |
| `default/macros.conf` | `haidr_tix_<kind>_enrich(field)` and `haidr_tix_active(field)`, which also checks expiry. |
| `default/savedsearches.conf` | Five CIM correlation searches (Network_Traffic, Web, Network_Resolution, Endpoint), **all `disabled = 1`**. |
| `default/app.conf`, `metadata/default.meta` | App metadata; lookups and macros exported system-wide. |

Every lookup row carries `stix_id`, `confidence`, `tier`, `severity`, `tlp` and
`expires` (epoch seconds). The searches drop rows whose `expires` has passed, so a
stale package fails safe.

## Configuration

| Option | Default |
| --- | --- |
| `cron_schedule` | `*/15 * * * *` |
| `earliest_time` | `-20m` |
| `summaries_only` | `true` (needs accelerated CIM data models) |

## Deploy

1. Copy `haidr_tix_ti/` to `$SPLUNK_HOME/etc/apps/` (or package it for Splunk Cloud
   vetting) and restart.
2. Check `| inputlookup haidr_tix_ip`.
3. Enable one search at a time and watch its volume before routing it to responders.
4. Rebuild the package at least daily.

## Not supported

STIX patterns. User-agent values with `*` in the middle are excluded, because a
WILDCARD lookup cannot escape them.

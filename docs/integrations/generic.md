# Generic export adapter

> **Status: mock-tested.** Unit tests check that `indicators.json` round-trips and that
> the lists contain only enforcement-eligible values.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

| File | Purpose |
| --- | --- |
| `indicators.json` | Every selected export record with full provenance. Loads back with `haidr_tix.adapters.base.load_records` and works as `--input` for any adapter. |
| `indicators.csv` | The same records for spreadsheets. Cells that would start a formula are prefixed with `'`. |
| `lists/ipv4.txt`, `lists/ipv6.txt`, `lists/domains.txt` | One value per line, **only** records that pass the enforcement gate (tier high, confidence ≥ `list_min_confidence`, no enforcement-blocking flag). |
| `CONSUME.md` | How to consume the package, with pointers to TAXII and the REST API. |

Export mode includes contextual records in the JSON and CSV (flags travel with them),
but never in the plain lists. Those lists are meant for firewall external lists, which
have no other way to tell records apart.

## Configuration

| Option | Default | Notes |
| --- | --- | --- |
| `list_min_confidence` | `80` | Cannot go below 80. |

## Use

```bash
haidr-tix adapters build --platform generic --collection haidr-curated-high-confidence --out ./pkg/generic
```

Publish the lists internally and rebuild them at least daily, so expired and revoked
values drop out. Start with alerting, and move to blocking only after a review period.

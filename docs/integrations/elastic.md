# Elastic Security adapter

> **Status: mock-tested.** Unit tests check the ECS documents, bulk file, template and
> rule JSON. Not yet loaded into a live cluster. HAIDR-TIX never connects to Elastic.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

| File | Purpose |
| --- | --- |
| `indicators.ndjson` | One ECS document per indicator (`event.kind: enrichment`, `threat.indicator.*`). |
| `indicators.bulk.ndjson` | The same documents with `_bulk` `create` actions for the data stream. |
| `index-template.json` | Composable template for `logs-ti_haidr_tix.indicator-*`, mapping `threat.indicator.ip` as `ip` and dates as `date`. |
| `rules/indicator-match.ndjson` | Four Kibana indicator-match rules (IP, domain, URL, file hash), **`enabled: false`**. |

Field mapping: `threat.indicator.ip`, `threat.indicator.url.domain`,
`threat.indicator.url.full`, `threat.indicator.file.hash.{md5,sha1,sha256,sha512}`.
`threat.indicator.confidence` is High (≥ 80), Medium (≥ 50) or Low.
`threat.indicator.marking.tlp` is the TLP in uppercase. HAIDR-TIX detail goes under
`haidr_tix.*` (`stix_id`, `confidence_score`, `tier`, `flags`, `valid_until`...). The
rules' `threat_query` only reads indicators with `haidr_tix.valid_until >= now`.

## Configuration

| Option | Default |
| --- | --- |
| `data_stream` | `logs-ti_haidr_tix.indicator-default` |
| `source_indices` | `logs-*`, `filebeat-*`, `packetbeat-*` |
| `max_cidr_expand` | `256` (ECS `ip` fields hold single addresses) |
| `rule_interval` | `1h` |

## Deploy

1. `PUT _index_template/haidr-tix-indicators` with `index-template.json`.
2. `POST _bulk` with `indicators.bulk.ndjson`, using an API key limited to that data stream.
3. Import the rules in Kibana (Security → Rules → Import), preview them, and enable
   one at a time.

## Not supported

User agents and STIX patterns.

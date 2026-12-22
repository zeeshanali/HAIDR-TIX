# Curated sources

Some valuable intelligence is published only as prose: a vendor blog post with a table
of user agents, ATT&CK techniques and hunting queries, but no machine-readable feed. A
**curated file** is an analyst's transcription of such a report into a small YAML file
that HAIDR-TIX can ingest like any other source.

## How it works

1. An analyst reads the report and copies the facts it states (and only those) into a
   YAML file in the deployment's curated directory: `HAIDR_TIX_CURATED_DIR`, which
   defaults to `var/curated/`. That directory is git-ignored, so transcriptions stay
   with the deployment.
2. A `curated_file` source in `config/sources.yaml` points at the file with
   `options.file`. Paths cannot escape the curated directory.
3. `haidr-tix ingest --source <id>` validates the file against the schema below,
   quarantines it, and records every indicator as an assertion of that source, with
   the report as evidence.
4. Curated indicators go through the same validation, confidence scoring, analyst
   review and licence checks as every other source. Nothing is published until the
   source's licence review is recorded and the indicators are approved.

Start from [`example.yaml`](example.yaml). All its values are synthetic.

## Schema (`version: 1`)

| Field | Required | Meaning |
|---|---|---|
| `title` | yes | What the file transcribes |
| `publisher` | yes | Who published the report |
| `retrieved_at` | yes | Date you read the report (YYYY-MM-DD) |
| `defaults.frameworks` | no | Framework names applied to every indicator |
| `defaults.confidence` | no | 0–100, applied when an indicator has none |
| `defaults.tlp` | no | `clear`, `green`, `amber`, `amber+strict` or `red` |
| `defaults.valid_days` | no | Expiry relative to `retrieved_at` |
| `defaults.evidence` | no | List of `{source_name, url}`: the report itself |
| `indicators[].type` | yes | `ipv4`, `ipv6`, `domain`, `url`, `sha256`, `sha1`, `md5`, `sha512`, `user-agent` or `stix-pattern` |
| `indicators[].value` | yes | The value as published. A `user-agent` ending in `*` is a prefix match |
| `indicators[].description`, `name`, `id` | no | Context, and a stable id if you want one |
| `indicators[].frameworks`, `confidence`, `tlp`, `evidence` | no | Override the defaults |
| `indicators[].attack_techniques` | no | ATT&CK technique ids such as `T1595.002` |
| `indicators[].valid_from`, `valid_until` | no | Dates (YYYY-MM-DD) |

Unknown fields are rejected, so a typo cannot silently drop data. One bad indicator is
reported and skipped; it never blocks the rest of the file.

## Rules for analysts

- Transcribe only what the report states. Put your own interpretation in
  `description`, and mark it as yours.
- Keep the report URL in `evidence`. Every indicator must be traceable to its source.
- Respect the report's terms. Facts such as a user-agent string can usually be
  recorded; long passages of text cannot. Record the licence decision in the source's
  `license` block (`reviewed`, `reviewed_by`, `reviewed_at`) before anything is
  published.
- Prefer behaviour (ATT&CK techniques, hunting logic) over brittle values. When a
  report says a value is changeable, lower its confidence and set `valid_until`.

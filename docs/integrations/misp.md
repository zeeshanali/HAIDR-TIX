# MISP adapter

> **Status: mock-tested.** Unit tests check the event, feed manifest and `hashes.csv`.
> Not yet imported into a live MISP instance. HAIDR-TIX never connects to MISP.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

| File | Purpose |
| --- | --- |
| `event.json` | One MISP event (unpublished, **distribution 0**: your organisation only). |
| `feed/manifest.json`, `feed/<event-uuid>.json`, `feed/hashes.csv` | A static MISP feed of the same event. |

UUIDs are deterministic (UUIDv5), so a rebuilt package updates the same event and
attributes instead of creating duplicates.

Attribute types: `ip-src` (or `ip-dst`, configurable), `domain`, `url`,
`md5` / `sha1` / `sha256` / `sha512`, `user-agent`, `stix2-pattern`. Each attribute
carries a `tlp:*` tag, and the comment holds confidence, tier, expiry, flags and
ATT&CK techniques.

`to_ids` is **true only** for records that pass the enforcement gate (tier high,
confidence ≥ 80, no blocking flag), and never for prefix user agents or STIX
patterns. This keeps MISP's IDS exports conservative.

## Configuration

| Option | Default |
| --- | --- |
| `event_info` | `HAIDR-TIX threat intelligence` |
| `org_name` | `HAIDR-TIX` |
| `ip_attribute_type` | `ip-src` |
| `threat_level_id` | `2` |

## Deploy

- **One-off:** Events → Import from → MISP JSON, then select `event.json`.
- **Feed:** serve `feed/` over HTTPS on an internal host, and add it under Sync Actions →
  Feeds (format: MISP feed). Leave it disabled until a test fetch has been reviewed.

Widen distribution or publish only after review, and only as far as the TLP allows.

## Not supported

MISP has no per-attribute expiry. Expiry is in the comment, so pair the feed with a
decay model or a regular rebuild.

# OpenCTI adapter

> **Status: mock-tested.** Unit tests check the ingestion settings and the STIX bundle.
> Not yet run against a live OpenCTI platform. HAIDR-TIX never connects to OpenCTI.

HAIDR-TIX (<https://tix.haidr.net>) is part of the HAIDR ecosystem (<https://haidr.net>). Shared behaviour is described in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## What it builds

| File | Purpose |
| --- | --- |
| `opencti-taxii-ingestion.json` | Settings for Data → Ingestion → TAXII feeds, created with `ingestion_running: false`. |
| `opencti-taxii-ingestion.graphql` | The equivalent `ingestionTaxiiAdd` mutation. |
| `bundle.json` | STIX 2.1 bundle for a one-off manual import (Data → Import). It is built by the same code that publishes to TAXII. |
| `README.md` | Short integration notes. |

The preferred integration is **TAXII pull**: OpenCTI polls your HAIDR-TIX TAXII 2.1
collection (see [TAXII.md](TAXII.md)), so updates and revocations flow automatically.

## Configuration

| Option | Default |
| --- | --- |
| `taxii_api_root` | `https://<YOUR_TAXII_HOST>/taxii2/<API_ROOT>/` (must be `https://`) |
| `collection_id` | `<COLLECTION_ID>` |
| `authentication_type` | `bearer` |
| `feed_name` | `HAIDR-TIX` |

The package warns while the placeholders are still in place. Enter the API key in
OpenCTI's own form; it is never written to a file.

A public HAIDR feed at `https://taxii.haidr.net/taxii2/` is **proposed** and not live.
Point OpenCTI at your own deployment.

## Deploy

1. Create a dedicated ingestion user in OpenCTI.
2. Test-import `bundle.json`.
3. Create the TAXII feed from the settings file and start it.

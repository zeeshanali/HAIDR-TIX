# TAXII 2.1 integration

HAIDR-TIX publishes governed STIX 2.1 content to any TAXII 2.1 server and ships a
tested reference server based on OpenTAXII 1.1.0
([`deployments/docker/opentaxii`](../../deployments/docker/opentaxii/README.md)).
This page is for two audiences: people who **consume** a HAIDR-TIX feed, and
people who **operate** one.

> **Public HAIDR feed.** A public endpoint at `https://taxii.haidr.net/taxii2/` is
> **proposed only**. It does not exist yet. Do not configure it. Run your own
> instance, or consume the signed file releases (`haidr-tix export`).

## Endpoints and identifiers

| Resource | Path |
| --- | --- |
| Discovery | `/taxii2/` (authentication required) |
| API root | `/taxii2/b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b/` |
| Collections | `<api root>collections/` |
| Objects | `<api root>collections/<collection id>/objects/` |
| Manifest | `<api root>collections/<collection id>/manifest/` |
| Status | `<api root>status/<status id>/` |

The UUIDs are the same on every server that was bootstrapped with
`deployments/docker/opentaxii/bootstrap.py`. Each one is a uuid5 in the HAIDR-TIX
namespace:

| Collection (alias) | UUID | Visibility | Use |
| --- | --- | --- | --- |
| `haidr-agentic-indicators` | `f10768be-4582-50d3-890f-94dc538be23a` | public content | Reviewed indicators for AI-agent, MCP and LLM-tooling threats |
| `haidr-curated-high-confidence` | `a9d91bfb-d0fa-5a50-af05-709e2a4fcef3` | public content | Enforcement-grade indicators |
| `haidr-behavioral` | `cdab0674-c68d-557a-ab70-5147c0b08987` | public content | Attack patterns, malware, tools and relationships; no atomic indicators |
| `haidr-emerging-hunting` | `9799d605-3001-528f-9bbb-e3b25c6f0df5` | public content | Lower-confidence indicators for hunting; **do not block on these** |
| `staging` | `7867d0dd-575f-555e-acac-f8cba1a6ccf1` | private | Publication tests only; never exposed |

"Public content" means the collection carries only public-scope intelligence at
TLP:CLEAR or TLP:GREEN. Whether anonymous clients may read it is a server
setting (`HAIDR_TAXII_PUBLIC_READ`), and it is off by default.

HAIDR-TIX chooses the target collection in this order:
1. `--collection-id`;
2. `taxii_collection_id` in `collections.yaml`, or `HAIDR_TIX_COLLECTION_<NAME>_ID`;
3. a server collection whose alias equals `taxii_alias`, or the collection name;
4. the default UUID above.

## Identities

| Identity | Permissions | Who uses it |
| --- | --- | --- |
| writer (`haidr-writer`) | read + write on all HAIDR collections | Only HAIDR-TIX: the scheduled `publish` job and `haidr-tix publish` |
| reader (`haidr-reader`) | read | Consumers: SIEMs, TIPs, scripts |
| anonymous | none by default | Optional read-only access to listed public collections |

The usernames are the bootstrap defaults. The Docker Compose stack takes them
from `TAXII_WRITER_USERNAME` and `TAXII_READER_USERNAME` in `.env`
(`haidr-publisher` and `taxii-reader` unless you change them). Passwords are
generated at deployment time (`scripts/init-env.sh` for Compose), and nothing
in this repository contains credentials. Basic authentication is used over TLS. Give each consuming
platform its own reader account if you need per-consumer revocation. Run
`opentaxii-create-account`, or re-run the bootstrap with other usernames.

## Consuming a collection

Every object is STIX 2.1 and every object is versioned:

- **New or changed indicator**: a new version of the same `id` with a later
  `modified`.
- **Retraction**: a new version with `"revoked": true`. Consumers must apply the
  latest version of each `id` and stop using revoked indicators.
- **Expiry**: `valid_until`. Consumers should stop enforcing an indicator after
  it expires, even when no revocation arrives.
- **Identifiers are deterministic**: the same observable always has the same
  indicator `id`, so a re-import updates the indicator instead of duplicating it.

Poll incrementally. Store the `X-TAXII-Date-Added-Last` response header (or the
largest `date_added` from the manifest) and pass it back as `added_after`.
Page through the results with `limit`, and with `next` while `more` is true:

```bash
API=https://taxii.example.org/taxii2/b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b
COL=f10768be-4582-50d3-890f-94dc538be23a
curl -sS -u "haidr-reader:<TAXII_READER_PASSWORD>" \
  -H 'Accept: application/taxii+json;version=2.1' \
  "$API/collections/$COL/objects/?added_after=2026-12-01T00:00:00.000Z&limit=500&match[type]=indicator"
```

```python
from taxii2client.v21 import Collection, as_pages

col = Collection(
    "https://taxii.example.org/taxii2/b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b/"
    "collections/f10768be-4582-50d3-890f-94dc538be23a/",
    user="haidr-reader", password="<TAXII_READER_PASSWORD>",
)
for page in as_pages(col.get_objects, per_request=500, added_after="2026-12-01T00:00:00.000Z"):
    for obj in page.get("objects", []):
        ...  # upsert by (id, modified); drop revoked ids
```

Use `match[version]=all` for full history (the default is the latest version).

### Content details

- Each bundle contains the HAIDR identity (`created_by_ref`) and an
  `extension-definition` (`toplevel-property-extension`) that declares the
  `x_haidr_*` properties: tier, scope, sources, confidence rationale, severity,
  frameworks and related fields. The JSON Schema is
  [`schemas/stix-extension-haidr-v1.json`](../../schemas/stix-extension-haidr-v1.json).
  Clients that ignore extensions can safely drop these properties.
- TLP is expressed with the standard TLP 2.0 marking-definition objects. TLP:CLEAR
  uses the STIX `TLP:WHITE` marking id.
- `external_references` carry ATT&CK technique ids, links to the original
  evidence, and attribution notices that source licences require. Keep these
  attribution notices when you redistribute.
- `indicator_types` is `anomalous-activity` for hunting-grade content, such as
  shared infrastructure or broad patterns, and `malicious-activity` otherwise.

**Documented STIX deviations.** Both are departures from SHOULD-level advice, so
the official validator's checks for them are not run. Everything else passes
`stix2-validator` in strict mode.
- **Check 103:** identifiers are UUIDv5 rather than UUIDv4, so that identifiers
  are deterministic.
- **Check 302:** evidence links carry no `hashes`, because they point to live
  pages.

### Platform notes

| Platform | How | Tested here |
| --- | --- | --- |
| Microsoft Sentinel | Threat Intelligence (TAXII) data connector: API root URL, collection id, reader credentials. See [SENTINEL.md](SENTINEL.md) | no; configuration documented only |
| OpenCTI | TAXII 2.1 feed ingester: API root URL, collection id, basic auth | no |
| MISP | Use a TAXII 2.1 client such as `taxii2-client`, or import the STIX 2.1 file from a signed release | no |
| Any TAXII 2.1 client | `taxii2-client` 2.3 (Python) | **yes**: integration tests read back with it |

If you have no TAXII client, use the signed file releases instead. Verify them
with `haidr-tix verify-release <dir> --public-key <key> --require-signature`.

## Operating a TAXII server

### Publishing

| Setting | Meaning |
| --- | --- |
| `HAIDR_TIX_TAXII_API_ROOT_URL` | API root URL (required); HTTPS |
| `HAIDR_TIX_TAXII_DISCOVERY_URL` | Discovery URL (optional) |
| `HAIDR_TIX_TAXII_USERNAME` / `HAIDR_TIX_TAXII_PASSWORD` | Writer identity |
| `HAIDR_TIX_TAXII_TOKEN` | Bearer token instead of username and password (takes precedence) |
| `HAIDR_TIX_HTTP_CA_BUNDLE` | CA bundle for a private PKI. TLS verification cannot be disabled |
| `HAIDR_TIX_TAXII_ALLOW_INSECURE_LOCALHOST` | Allow `http://` to loopback only (local staging); rejected in production |
| `HAIDR_TIX_PUBLISH_COLLECTIONS` | Collections the scheduled `publish` job publishes, as a JSON list. Default: the four public `haidr-*` collections; `[]` approves without publishing |
| `HAIDR_TIX_TAXII_TARGET` | Target label of the scheduled job's checkpoints (default `staging`). Keep it equal to the `--target` you use with `haidr-tix publish` |

**Scheduled publication.** The scheduler's `publish` job runs every hour
(`haidr-tix scheduler run`, or `haidr-tix scheduler run-once --job publish`). It
first applies the auto-approval policy
([SOURCE_GOVERNANCE.md](../SOURCE_GOVERNANCE.md#automatic-approval)), then
publishes each collection in `HAIDR_TIX_PUBLISH_COLLECTIONS` exactly as the
command below does. Unlike the command, it does not ask before publishing to a
non-local server, so set the target deliberately. If
`HAIDR_TIX_TAXII_API_ROOT_URL` is unset, it only approves and reports
`skipped: no TAXII target configured`. In the Docker Compose stack the `worker`
service publishes to the bundled OpenTAXII server this way.

Manual publication:

```bash
haidr-tix publish --collection haidr-agentic-indicators --dry-run   # build, validate and plan; sends nothing
haidr-tix publish --collection haidr-agentic-indicators              # asks before a non-local server unless --yes
haidr-tix publish reconcile --collection haidr-agentic-indicators   # settle pending statuses, retry failures
```

What a publication does:
1. Selects eligible content through the governance layer.
2. Builds the bundle and validates it. Publication is refused when the bundle
   is invalid, or when private-scope or TLP:AMBER+ content would reach a
   public collection.
3. Skips object versions that this target collection has already confirmed.
   The checkpoints are keyed on `(target, collection, id, modified)`.
4. Splits the rest into envelopes no larger than the server's
   `max_content_length`.
5. Polls each TAXII status resource, then records per-object success, failure
   or pending state.

A failed envelope does not stop the others. The run is reported as `partial`
and the command exits `1`. Re-running is safe, because TAXII servers ignore an
`(id, version)` pair they already hold. Each run is recorded as a `Publication`
row and an audit-log entry. Exit codes:
- `0`: success or no-op;
- `1`: failed, partial or pending;
- `2`: configuration or usage error;
- `75`: another writer holds the lock.

### Local staging server

```bash
scripts/staging_taxii.sh                 # first run: creates .venv-opentaxii (hash-pinned), bootstraps, starts on 127.0.0.1:9000
eval "$(scripts/staging_taxii.sh env)"   # exports HAIDR_TIX_TAXII_* and HAIDR_TIX_TEST_TAXII_*
haidr-tix publish --collection staging --dry-run
haidr-tix publish --collection staging
.venv/bin/pytest -m integration tests/integration/test_taxii_opentaxii.py
scripts/staging_taxii.sh stop
```

The script:
- always binds to `127.0.0.1`. Use `HAIDR_STAGING_PORT=<port>` if 9000 is taken;
- keeps its state in `var/opentaxii/` (gitignored, mode 0700);
- generates random credentials on first use, in `credentials.env` (mode 0600).

`scripts/staging_taxii.sh reset --yes` deletes the staging data.

The integration tests:
- publish synthetic objects of every observable type in several envelopes;
- read them back as the reader, both through HAIDR-TIX and through plain
  `taxii2-client`, and check that the objects are byte-identical;
- check idempotency, revocation versions, `added_after` and pagination;
- check that anonymous and reader writes are refused by the server.

They run only when `HAIDR_TIX_TEST_TAXII_URL` is set, and they refuse
non-loopback URLs.

### Production

Use the container image behind the Caddy TLS proxy, with PostgreSQL. See
[deployments/docker/opentaxii/README.md](../../deployments/docker/opentaxii/README.md).
Keep `/management/*` private, and keep `staging` private.

### Troubleshooting

| Symptom | Cause |
| --- | --- |
| `401` | Wrong or missing credentials (or anonymous access to a private resource) |
| `404` on write with valid credentials | OpenTAXII's answer when the identity lacks write permission, or when the collection id is wrong |
| `413` | The envelope is above `max_content_length`. HAIDR-TIX reads the limit from the API root; check what a proxy in front allows |
| Outcome `pending` | The server has not finished within the timeout. Run `haidr-tix publish reconcile` |
| `plain HTTP is only allowed for localhost` | Use HTTPS, or set the insecure-localhost flag for loopback staging |

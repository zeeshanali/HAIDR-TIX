# OpenTAXII server for HAIDR-TIX

A TAXII 2.1 server image based on [OpenTAXII](https://github.com/MISP/OpenTAXII)
1.1.0 (`misp-opentaxii`). HAIDR-TIX publishes to it over HTTP(S) and never
imports it. Any TAXII 2.1 server works; this one is the tested reference.

| File | Purpose |
| --- | --- |
| `Dockerfile` | Python 3.12 slim image, hash-pinned dependencies, runs as uid 10001 |
| `requirements.in` / `requirements.txt` | Top-level pins / full hash-pinned lock |
| `opentaxii.yml` | Server configuration with no secrets: TAXII 2.1 only, authenticated discovery, 10 MiB requests |
| `entrypoint.sh` | Maps environment variables, refuses a missing or weak token secret, bootstraps, starts gunicorn |
| `bootstrap.py` / `bootstrap.sh` | Idempotent creation of the API root, the five collections and the writer and reader accounts |

## Identifiers

The bootstrap creates the same UUIDs on every server. They are uuid5 values in
the HAIDR-TIX namespace and equal `haidr_tix.taxii.collections` defaults, so
consumers configure them once:

| Object | Alias | UUID |
| --- | --- | --- |
| API root `/taxii2/<id>/` | - | `b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b` |
| haidr-agentic-indicators | `haidr-agentic-indicators` | `f10768be-4582-50d3-890f-94dc538be23a` |
| haidr-curated-high-confidence | `haidr-curated-high-confidence` | `a9d91bfb-d0fa-5a50-af05-709e2a4fcef3` |
| haidr-behavioral | `haidr-behavioral` | `cdab0674-c68d-557a-ab70-5147c0b08987` |
| haidr-emerging-hunting | `haidr-emerging-hunting` | `9799d605-3001-528f-9bbb-e3b25c6f0df5` |
| staging | `staging` | `7867d0dd-575f-555e-acac-f8cba1a6ccf1` |

## Run

Generate the secrets when you deploy and keep them in a file only you can read, so
they never appear on a command line (`ps`, shell history). Never commit them.

```bash
docker build -t haidr-tix-opentaxii deployments/docker/opentaxii

umask 077
printf '%s=%s\n' \
  OPENTAXII_AUTH_SECRET "$(openssl rand -hex 32)" \
  TAXII_WRITER_PASSWORD "$(openssl rand -hex 32)" \
  TAXII_READER_PASSWORD "$(openssl rand -hex 32)" > opentaxii.env

docker run -d --name opentaxii \
  -p 127.0.0.1:9000:9000 \
  -v haidr-opentaxii-data:/data \
  --env-file opentaxii.env \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  haidr-tix-opentaxii
```

`docker-compose.yml` at the repository root runs the same image behind Caddy and
passes it only these variables, interpolated from `.env`.

| Variable | Required | Meaning |
| --- | --- | --- |
| `OPENTAXII_AUTH_SECRET` | yes | Token-signing secret: 32+ characters and not purely numeric. Keep it stable; changing it invalidates issued tokens |
| `TAXII_WRITER_USERNAME` / `TAXII_WRITER_PASSWORD` | for bootstrap | Publisher identity (read and write on all HAIDR collections). Default user `haidr-writer` |
| `TAXII_READER_USERNAME` / `TAXII_READER_PASSWORD` | for bootstrap | Consumer identity (read only; never on `staging`). Default user `haidr-reader` |
| `HAIDR_TAXII_PUBLIC_READ` | no | Space-separated collections that allow anonymous read access, e.g. `haidr-agentic-indicators`. `staging` is always refused |
| `OPENTAXII_DOMAIN` | no | Host and port that the server reports |
| `OPENTAXII_AUTH_API__PARAMETERS__DB_CONNECTION` | no | Accounts database (default: SQLite under `/data`) |
| `OPENTAXII_TAXII2__PERSISTENCE_API__PARAMETERS__DB_CONNECTION` | no | Objects database (default: SQLite under `/data`) |
| `GUNICORN_CMD_ARGS` | no | For example `--workers 4` when the databases are PostgreSQL |

The `HAIDR_TAXII_*` spellings (`HAIDR_TAXII_WRITER_PASSWORD`, ...) are also
accepted. The entrypoint runs the bootstrap on every start; the bootstrap is
idempotent. It re-applies titles, permissions and passwords. No collection is
ever publicly writable.

### PostgreSQL

SQLite on the `/data` volume is enough for staging and small feeds. For
production, point both database variables at PostgreSQL. `psycopg2-binary` is
included in the image:

```bash
-e OPENTAXII_AUTH_API__PARAMETERS__DB_CONNECTION='postgresql+psycopg2://<user>:<password>@<host>/<db>' \
-e OPENTAXII_TAXII2__PERSISTENCE_API__PARAMETERS__DB_CONNECTION='postgresql+psycopg2://<user>:<password>@<host>/<db>' \
-e GUNICORN_CMD_ARGS='--workers 4'
```

## Security notes

- The container listens on all interfaces inside its network namespace. Publish
  the port on `127.0.0.1` only and expose it through the TLS reverse proxy in
  `deployments/docker/caddy`. That proxy forwards `/taxii2/*` only and never
  `/management/*`.
- HAIDR-TIX refuses plain HTTP except to loopback addresses, and only when
  `HAIDR_TIX_TAXII_ALLOW_INSECURE_LOCALHOST=true`. That setting is rejected in
  production.
- Discovery requires authentication (`public_discovery: false`). Collections
  are private unless they are listed in `HAIDR_TAXII_PUBLIC_READ`.
- OpenTAXII answers an authenticated identity that lacks write permission with
  **404** rather than 403, and an anonymous request with **401**.
- `allow_custom_properties` is `false`. HAIDR objects declare their `x_haidr_*`
  properties through a STIX 2.1 extension definition and pass the stricter check.
- Back up the `/data` volume or the PostgreSQL databases. Tokens are stateless
  (JWT), signed with `OPENTAXII_AUTH_SECRET`.

## Local staging without Docker

`scripts/staging_taxii.sh` runs the same configuration and bootstrap from a
separate virtual environment (`.venv-opentaxii`) on `127.0.0.1`. See
[docs/integrations/TAXII.md](../../../docs/integrations/TAXII.md).

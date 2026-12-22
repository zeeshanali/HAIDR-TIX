# Installing HAIDR-TIX

This guide covers every supported way to install and run HAIDR-TIX (part of the HAIDR
ecosystem, <https://haidr.net>; project website <https://tix.haidr.net>). For a guided
tour, see [QUICKSTART.md](QUICKSTART.md).
For production, follow the step-by-step guide for your platform:
[self-hosted Linux / VPS](docs/cloud/SELF_HOSTED.md) · [Azure](docs/cloud/AZURE.md) ·
[AWS](docs/cloud/AWS.md) · [Google Cloud](docs/cloud/GCP.md) ·
[Oracle Cloud](docs/cloud/ORACLE.md) · [Kubernetes](docs/cloud/KUBERNETES.md)
(overview and test status: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).

- [1. Requirements](#1-requirements)
- [2. Install from source (virtual environment)](#2-install-from-source-virtual-environment)
- [3. Install with pip from Git](#3-install-with-pip-from-git)
- [4. Docker image](#4-docker-image)
- [5. Docker Compose stack](#5-docker-compose-stack)
- [6. Configuration](#6-configuration)
- [7. First run](#7-first-run)
- [8. Staging TAXII server](#8-staging-taxii-server)
- [9. Upgrading](#9-upgrading)
- [10. Uninstalling](#10-uninstalling)
- [11. Troubleshooting](#11-troubleshooting)

---

## 1. Requirements

| Component | Version | Notes |
|---|---|---|
| Python | 3.12 or 3.13 | Always install into a virtual environment, never into the system Python |
| OS | Linux (tested), macOS (should work) | Windows: use WSL2 or Docker |
| Database | SQLite (bundled, development) or PostgreSQL 14+ (production; 16 recommended) | |
| Docker | Engine 24+ with Compose v2.24+ | Only for the container and Compose options |
| Network | Outbound HTTPS to the hosts listed in `config/sources.yaml` | Inbound only through the reverse proxy |

Hardware for a single instance: 1 vCPU, 1–2 GB RAM and a few GB of disk handle tens of
thousands of indicators.

## 2. Install from source (virtual environment)

Recommended for evaluation, development and contributing.

```bash
git clone https://github.com/zeeshanali/HAIDR-TIX.git
cd HAIDR-TIX
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"            # add ,postgres for PostgreSQL and ,mcp for the MCP server
haidr-tix --version
```

With [uv](https://docs.astral.sh/uv/):

```bash
uv venv --python 3.12 .venv && . .venv/bin/activate
uv pip install -e ".[dev,postgres]"
```

Run the test suite to confirm the installation:

```bash
pytest -q -m "not integration and not network"
```

## 3. Install with pip from Git

To use HAIDR-TIX as a **library** or a CLI without cloning:

```bash
python3.12 -m venv ~/.venvs/haidr-tix && . ~/.venvs/haidr-tix/bin/activate
pip install "haidr-tix[postgres] @ git+https://github.com/zeeshanali/HAIDR-TIX.git@v0.1.0"
```

| Extra | Adds |
|---|---|
| `postgres` | `psycopg` driver for PostgreSQL |
| `mcp` | Read-only MCP server for authorised agents (`haidr-tix mcp serve`) |
| `dev` | Test, lint, type-check and audit tooling |

The package ships default policy, collection and exclusion files. Source definitions are
deployment-specific: copy `config/sources.yaml` from the repository (or write your own),
and point `HAIDR_TIX_SOURCES_FILE` at it.

Library use:

```python
import haidr_tix as tix
print(tix.validate_observable("domain-name", "Bad.Example.COM.").observable)
```

## 4. Docker image

```bash
docker build -t haidr-tix:local .
docker run --rm haidr-tix:local --version
docker run --rm -v haidr-tix-data:/var/lib/haidr-tix haidr-tix:local source list
```

The image runs as uid 10001, stores state in `/var/lib/haidr-tix` (a volume), and
supports a read-only root filesystem. Its health check calls the API's `/healthz`; set
`HAIDR_TIX_HEALTHCHECK_URL=none` for one-shot job containers.

## 5. Docker Compose stack

The local stack is PostgreSQL, a migration job, the API and dashboard, the scheduler
worker, OpenTAXII (staging TAXII 2.1) and Caddy (TLS reverse proxy, the only published
port). Prometheus and Grafana are optional.

```bash
cp .env.example .env
# Replace every CHANGE-ME (use `openssl rand -hex 32` for passwords and secrets).
docker compose up -d --build
docker compose ps
curl -k https://localhost:8443/healthz
```

| URL (default) | Service |
|---|---|
| `https://localhost:8443/admin` | Administration dashboard (API key login) |
| `https://localhost:8443/api/v1/` | REST API ([docs/API.md](docs/API.md)) |
| `https://localhost:8443/taxii2/` | TAXII 2.1 discovery (OpenTAXII) |
| `https://localhost:8443/grafana/` | Grafana (`--profile monitoring`) |

Caddy uses its internal CA for `localhost`, so browsers warn until you trust the CA
(`docker compose exec caddy caddy trust` prints instructions) or accept the warning.

Profiles:

```bash
docker compose --profile monitoring up -d     # Prometheus, Grafana, node-exporter
docker compose --profile demo run --rm demo   # synthetic fixture demo (own volume)
docker compose run --rm publisher publish --collection staging --dry-run   # staging TAXII
```

Only the `publisher` tool service is configured to publish (it alone sets the
`HAIDR_TIX_TAXII_*` target and writer identity). Publication is always a manual step.

### Production and cloud deployments

Step-by-step guides, each with architecture, secrets, database, scheduled jobs, HTTPS
with restricted administration, a staging TAXII server, Microsoft Sentinel and the
cloud's WAF or firewall, backups, upgrades, teardown and an honest test status:

| Platform | Guide | Templates |
|---|---|---|
| Your own Linux server (Hetzner or any VPS) | [docs/cloud/SELF_HOSTED.md](docs/cloud/SELF_HOSTED.md) | `deployments/linux/` |
| Microsoft Azure | [docs/cloud/AZURE.md](docs/cloud/AZURE.md) | `deployments/azure/` (Bicep) |
| AWS | [docs/cloud/AWS.md](docs/cloud/AWS.md) | `deployments/aws/` (Terraform) |
| Google Cloud | [docs/cloud/GCP.md](docs/cloud/GCP.md) | `deployments/gcp/` (Terraform) |
| Oracle Cloud Infrastructure | [docs/cloud/ORACLE.md](docs/cloud/ORACLE.md) | `deployments/oci/` (Terraform) |
| Any Kubernetes cluster | [docs/cloud/KUBERNETES.md](docs/cloud/KUBERNETES.md) | `deployments/kubernetes/` (kustomize) |

The comparison and test status of every option are in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## 6. Configuration

Settings come from environment variables prefixed `HAIDR_TIX_`. Secrets come only from
the environment or a secret manager, never from committed YAML.

| Variable | Default | Purpose |
|---|---|---|
| `HAIDR_TIX_ENVIRONMENT` | `development` | `development`, `staging` or `production` (production refuses test-only switches) |
| `HAIDR_TIX_DATA_DIR` | `var` | Data directory: SQLite database, quarantined artifacts, exports, keys |
| `HAIDR_TIX_DATABASE_URL` | SQLite in the data dir | e.g. `postgresql+psycopg://user:pass@host:5432/haidr_tix` |
| `HAIDR_TIX_SOURCES_FILE` | `config/sources.yaml` | Source registry |
| `HAIDR_TIX_POLICY_FILE` | packaged default | Confidence and publication policy |
| `HAIDR_TIX_COLLECTIONS_FILE` | packaged default | Logical collections |
| `HAIDR_TIX_EXCLUSIONS_FILE` | packaged default | Protected and shared infrastructure, generic user agents |
| `HAIDR_TIX_CURATED_DIR` | `<data_dir>/curated` | Analyst-curated intelligence files |
| `HAIDR_TIX_LOG_LEVEL` / `HAIDR_TIX_LOG_JSON` | `INFO` / `true` | Logging (JSON to stderr, secrets redacted) |
| `HAIDR_TIX_METRICS_TEXTFILE` | unset | Prometheus textfile output for batch jobs |
| `HAIDR_TIX_HTTP_*` | see `Settings` | Timeouts, size cap, retries, backoff, redirects, CA bundle, rate limit |
| `HAIDR_TIX_TAXII_DISCOVERY_URL` / `HAIDR_TIX_TAXII_API_ROOT_URL` | unset | TAXII server to publish to |
| `HAIDR_TIX_TAXII_USERNAME` / `HAIDR_TIX_TAXII_PASSWORD` | unset | TAXII **writer** identity, used only by `haidr-tix publish` |
| `HAIDR_TIX_TAXII_TOKEN` | unset | Bearer token for the TAXII target; takes precedence over username and password |
| `HAIDR_TIX_TAXII_ALLOW_INSECURE_LOCALHOST` | `false` | Allow plain HTTP to a `localhost` staging server (refused in production) |
| `HAIDR_TIX_SIGNING_KEY_FILE` | `<data_dir>/keys/…` | Ed25519 key for release manifests (never commit it) |
| `HAIDR_TIX_SIGNING_KEY_PASSPHRASE` | unset | Passphrase that protects the signing private key |
| `HAIDR_TIX_SESSION_SECRET` | unset | Dashboard session signing secret, at least 32 characters (required in production, or the dashboard is disabled) |
| `HAIDR_TIX_API_KEYS_FILE` | unset | Hashed API keys with roles (`reader`, `analyst`, `admin`) |
| `HAIDR_TIX_API_PUBLIC_READ` | `false` | Allow anonymous read of approved public intelligence only |

Source credentials (for example `GITHUB_TOKEN`) are referenced **by variable name** in
`config/sources.yaml` and read from the environment at run time.

## 7. First run

```bash
haidr-tix db upgrade                       # create or upgrade the schema
haidr-tix source list                      # configured sources, licence and review status
haidr-tix source check                     # live reachability (read-only)
haidr-tix ingest --all --dry-run           # fetch and parse, write nothing
haidr-tix ingest --all                     # ingest into the registry
haidr-tix status                           # source health, counts, last runs
haidr-tix review list                      # analyst review queue
haidr-tix export --format stix --collection staging --out var/exports
haidr-tix validate                         # STIX 2.1 validation of the export
haidr-tix serve --host 127.0.0.1 --port 8000
```

New third-party sources start with `license.reviewed: false`, so their intelligence
cannot reach a public collection until an analyst records the licence review. This is
deliberate; see [docs/SOURCE_GOVERNANCE.md](docs/SOURCE_GOVERNANCE.md).

Scheduling: run `haidr-tix scheduler run` as a long-lived worker, or call
`haidr-tix scheduler run-once --job <indicators|rules|expire>` from cron, systemd timers,
Kubernetes CronJobs or cloud schedulers. Also schedule, once a day:

- `haidr-tix rescore`: recency decay and policy or exclusion changes only take effect
  when it runs;
- `haidr-tix audit verify`: checks the hash-chained audit log (read-only).

Every template in `deployments/` already includes both. Exit code `75` means another
writer held the single-writer lock and the run was skipped safely.

## 8. Staging TAXII server

A local OpenTAXII (`misp-opentaxii`) server for publication tests. It always binds to
127.0.0.1 and keeps its state, random credentials included, in `var/opentaxii/`:

```bash
scripts/staging_taxii.sh                     # first run: setup (.venv-opentaxii), then start
eval "$(scripts/staging_taxii.sh env)"       # export HAIDR_TIX_TAXII_* for the local writer
haidr-tix publish --collection staging --dry-run
haidr-tix publish --collection staging
scripts/staging_taxii.sh stop
```

If port 9000 is taken, start it on another port with
`HAIDR_STAGING_PORT=9100 scripts/staging_taxii.sh` (use the same variable for `env`).
With Docker Compose, use the `publisher` tool service instead (see section 5).

It is for local testing only. Never expose the staging server publicly. TAXII connection
details for consumers are in [docs/integrations/TAXII.md](docs/integrations/TAXII.md).

## 9. Upgrading

1. Read [CHANGELOG.md](CHANGELOG.md) and back up the database and data directory
   (`deployments/linux/backup.sh`).
2. Install the new version (`git pull && pip install -e .`, a new image tag, or
   `pip install --upgrade "haidr-tix @ git+…@vX.Y.Z"`).
3. Run `haidr-tix db upgrade` before starting the new API or worker.
4. Check `/readyz`, `haidr-tix status` and `haidr-tix audit verify`.

## 10. Uninstalling

```bash
docker compose down            # add -v to delete the volumes (database, artifacts, exports)
pip uninstall haidr-tix        # inside the virtual environment, or just delete .venv
rm -rf var/                    # local data directory (SQLite, artifacts, exports, keys)
```

Revoke any TAXII reader accounts and API keys you issued to consumers.

## 11. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `command not found: haidr-tix` | The virtual environment is not active: `. .venv/bin/activate` |
| Job exits with code 75 | Another job held the single-writer lock; this is normal for overlapping schedules |
| A source fails with "host not allowed" | A redirect or URL points outside the source's `allowed_hosts`; review before widening the list |
| Integrity verification failed | The upstream checksum did not match, so the artifact was rejected and last-known-good data kept. Check the upstream release |
| No indicators in a public collection | Expected until the source licence is reviewed and indicators are approved (`haidr-tix review list`) |
| `ValidationError: test_mode_allow_reserved must never be enabled in production` | Remove `HAIDR_TIX_TEST_MODE_ALLOW_RESERVED` from production settings |
| Browser TLS warning on `https://localhost:8443` | Caddy's internal CA is not trusted; trust it or use a real hostname |
| Sentinel shows no indicators | Check the API root URL (it ends with the API root path, not `/taxii2/`), the collection ID, reader credentials and that the certificate is publicly trusted |
| Compose: `set POSTGRES_PASSWORD in .env` | Copy `.env.example` to `.env` and fill in every value |

Still stuck? Open an issue (do not paste secrets or restricted intelligence):
<https://github.com/zeeshanali/HAIDR-TIX/issues>.

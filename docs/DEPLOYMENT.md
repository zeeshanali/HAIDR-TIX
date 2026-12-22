# Deployment options

HAIDR-TIX is cloud-independent. The same container image (or Python package) runs on a
laptop, a single Linux server, any Kubernetes cluster or any of the major clouds. Every
option uses the same building blocks:

```
            ┌──────────── HTTPS reverse proxy / load balancer (TLS, rate limits, WAF) ────────────┐
 analysts ─►│ /admin, /api/v1 (restricted)                    /taxii2/ (authenticated readers) ◄──┼─ Sentinel, OpenCTI…
            └───────────────┬──────────────────────────────────────────────┬──────────────────────┘
                            │                                              │
                  HAIDR-TIX API + dashboard                       TAXII 2.1 server (OpenTAXII)
                            │                                              ▲ writer identity
                       PostgreSQL ◄── single-writer lock ──► scheduled jobs (indicators, rules, publish, expire, rescore, audit-verify)
                                                                  │
                                                   outbound HTTPS to approved sources only
```

## Options and test status

"Integration-tested" means the template was deployed end to end by the maintainers and
the documented checks passed. Templates that are not integration-tested are reviewed
starting points: validate them in a non-production account first.

| Option | Platform | Files | Guide | Validation performed | Integration-tested |
|---|---|---|---|---|---|
| **A** | Local Docker Compose | `docker-compose.yml`, `deployments/docker/` | [INSTALL.md §5](../INSTALL.md#5-docker-compose-stack), [QUICKSTART.md](../QUICKSTART.md) | `docker compose config` (every profile); images built; hadolint; local smoke test of the full stack (non-root Caddy) and of the demo profile; unit tests | Local smoke test only: see the note below |
| **B** | Self-hosted Linux / Hetzner / any VPS | `deployments/linux/` | [cloud/SELF_HOSTED.md](cloud/SELF_HOSTED.md) | `docker compose config` with the production override; `caddy validate`; shellcheck | No |
| **C** | Microsoft Azure | `deployments/azure/main.bicep` | [cloud/AZURE.md](cloud/AZURE.md) | `az bicep build` and `az bicep lint` in CI | No |
| **D** | AWS | `deployments/aws/*.tf` | [cloud/AWS.md](cloud/AWS.md) | `terraform fmt`, `validate`, tflint in CI | No |
| **E** | Google Cloud | `deployments/gcp/*.tf` | [cloud/GCP.md](cloud/GCP.md) | `terraform fmt`, `validate`, tflint in CI | No |
| **F** | Kubernetes | `deployments/kubernetes/base/` | [cloud/KUBERNETES.md](cloud/KUBERNETES.md) | `kustomize build` and strict kubeconform (Kubernetes 1.33) in CI; policy-checked by unit tests | No |
| **G** | Oracle Cloud Infrastructure | `deployments/oci/*.tf` | [cloud/ORACLE.md](cloud/ORACLE.md) | `terraform fmt`, `validate`, tflint in CI | No |

Note on option A: in a local smoke test (2026-12-22) `docker compose up -d --build`
started PostgreSQL, ran the migration, and brought the API, worker, OpenTAXII and Caddy up
healthy. Through Caddy, `/healthz` and `/readyz` returned 200, `/taxii2/` returned 401
without credentials and the discovery document with reader credentials, and `/metrics`
and `/management/*` returned 404. The worker completed the indicators, rules, expire and
health jobs. `docker compose --profile demo run --rm demo` completed every demo step.
A second run from a clean checkout (`scripts/init-env.sh && docker compose up -d --build`,
default profile) published without any manual step: the worker's first pass (indicators,
rules, publish, expire, rescore, audit-verify, health) succeeded, and a reader account saw
938, 316, 221 and 121 objects in the agentic, emerging, high-confidence and behavioral
collections, and could not read `staging`. With the monitoring profile and a reader key
in `HAIDR_TIX_METRICS_API_KEY`, Prometheus scraped the API and the job metrics. These
counts depend on the upstream sources on the day.

## Choosing an option

| Need | Choose |
|---|---|
| Evaluate, develop, demo | **A**, Docker Compose on a laptop |
| Cheapest always-on production, full control | **B**, one Linux VM with Compose, Caddy and backups |
| Already on Azure and using Microsoft Sentinel | **C**: Container Apps Jobs, PostgreSQL Flexible Server, Key Vault |
| Already on AWS | **D**: ECS Fargate and EventBridge Scheduler, RDS, Secrets Manager |
| Already on Google Cloud | **E**: Cloud Run Jobs and Cloud Scheduler, Cloud SQL, Secret Manager |
| Existing Kubernetes platform | **F**: kustomize base with CronJobs, NetworkPolicies, PDB |
| Already on Oracle Cloud | **G**: OKE CronJobs or Container Instances, OCI Database with PostgreSQL, Vault |

## Requirements common to every option

1. **PostgreSQL** in production (SQLite is for development only).
2. **Migrations** (`haidr-tix db upgrade`) before each new version starts.
3. **Scheduled jobs**: `haidr-tix scheduler run-once --job <name>` for `indicators`
   (every 4 h), `rules` (daily), `publish` (hourly), `expire` (every 4 h), `rescore` and
   `audit-verify` (daily), or one long-lived `haidr-tix scheduler run` worker that runs
   them all. The PostgreSQL advisory lock makes overlapping runs safe. Exit code 75 means
   "skipped, another writer is active" and should be treated as success.
4. **Secrets** from the platform secret store, injected as environment variables.
5. **HTTPS** in front of the API and TAXII server, with administration paths restricted
   (VPN or IP allow-list).
6. **TAXII identities**: a writer for the publish job (only that job receives it) and a
   separate reader for each consumer.
7. **Backups** of the database (and of the data directory, if artifacts and exports must
   be kept), with regular restore tests.
8. **No paid resources are created by this project.** Every cloud template shows commands
   for you to run in your own account, after review.

## The feed fills itself

Every option is set up so that, once the migration has run, nothing else is manual:

- `indicators` ingests the enabled sources every 4 hours (`config/sources.yaml` plus the
  drop-in files in `config/sources.d/`, both shipped in the image);
- `publish` runs every hour: it approves the intelligence that meets the auto-approval
  policy, then publishes the four collections `haidr-agentic-indicators`,
  `haidr-curated-high-confidence`, `haidr-emerging-hunting` and `haidr-behavioral` to the
  TAXII API root in `HAIDR_TIX_TAXII_API_ROOT_URL`. It is idempotent: a run with nothing
  new publishes nothing. Without a TAXII API root it still approves and reports
  `skipped: no TAXII target configured`; `HAIDR_TIX_PUBLISH_COLLECTIONS='[]'` turns
  publication off.

With Docker Compose (option A) the worker publishes to the bundled OpenTAXII; with the
production override (option B) it publishes over HTTPS through Caddy. On the other
options, point the publish job at your TAXII server's HTTPS API root. The bundled
OpenTAXII image's API root id is `b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b`.

### Check the feed

- `haidr-tix status` lists every job's last run; `publish` should be `success`.
- `haidr-tix scheduler run-once --job publish --json` runs the job once more and prints
  `published` and `skipped` counts per collection. It is safe at any time: objects
  already published are skipped, and a run that finds the writer lock held exits 75.
- Count what a consumer sees, with a **reader** account and any TAXII 2.1 client. With
  the Python package installed (`taxii2-client` is one of its dependencies):

```bash
python - <<'PY'
from taxii2client.v21 import ApiRoot, as_pages
root = ApiRoot("https://<TAXII_HOST>/taxii2/b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b/",
               user="<READER_USERNAME>", password="<READER_PASSWORD>")
for c in root.collections:
    if not c.can_read:  # staging is listed but never readable by readers
        continue
    n = sum(len(page.get("objects", [])) for page in as_pages(c.get_objects, per_request=500))
    print(f"{c.title}: {n} objects")
PY
```

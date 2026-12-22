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
                       PostgreSQL ◄── single-writer lock ──► scheduled jobs (indicators, rules, expire, rescore, audit)
                                                                  │
                                                   outbound HTTPS to approved sources only
```

## Options and test status

"Integration-tested" means the template was deployed end to end by the maintainers and
the documented checks passed. Templates that are not integration-tested are reviewed
starting points: validate them in a non-production account first.

| Option | Platform | Files | Guide | Validation performed | Integration-tested |
|---|---|---|---|---|---|
| **A** | Local Docker Compose | `docker-compose.yml`, `deployments/docker/` | [INSTALL.md §5](../INSTALL.md#5-docker-compose-stack), [QUICKSTART.md](../QUICKSTART.md) | `docker compose config`; image built; local smoke test of the full stack and of the demo profile; unit tests | Local smoke test only: see the note below |
| **B** | Self-hosted Linux / Hetzner / any VPS | `deployments/linux/` | [cloud/SELF_HOSTED.md](cloud/SELF_HOSTED.md) | `docker compose config` with the production override; `bash -n` on scripts | No |
| **C** | Microsoft Azure | `deployments/azure/main.bicep` | [cloud/AZURE.md](cloud/AZURE.md) | Reviewed only (no Bicep CLI available) | No |
| **D** | AWS | `deployments/aws/*.tf` | [cloud/AWS.md](cloud/AWS.md) | Reviewed only (no Terraform available) | No |
| **E** | Google Cloud | `deployments/gcp/*.tf` | [cloud/GCP.md](cloud/GCP.md) | Reviewed only (no Terraform available) | No |
| **F** | Kubernetes | `deployments/kubernetes/base/` | [cloud/KUBERNETES.md](cloud/KUBERNETES.md) | YAML parsed and policy-checked by unit tests | No |
| **G** | Oracle Cloud Infrastructure | `deployments/oci/*.tf` | [cloud/ORACLE.md](cloud/ORACLE.md) | Reviewed only (no Terraform available) | No |

Note on option A: in a local smoke test (2026-12-22) `docker compose up -d --build`
started PostgreSQL, ran the migration, and brought the API, worker, OpenTAXII and Caddy up
healthy. Through Caddy, `/healthz` and `/readyz` returned 200, `/taxii2/` returned 401
without credentials and the discovery document with reader credentials, and `/metrics`
and `/management/*` returned 404. The worker completed the indicators, rules, expire and
health jobs. `docker compose --profile demo run --rm demo` completed every demo step.
The monitoring profile and end-to-end publication through the `publisher` service were
not part of this test.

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
3. **Scheduled jobs**: `haidr-tix scheduler run-once --job <indicators|rules|expire>`
   (or one long-lived `haidr-tix scheduler run` worker), plus a daily `haidr-tix rescore`
   (recency decay and policy or exclusion changes take effect only when it runs) and a
   daily `haidr-tix audit verify`. The PostgreSQL advisory lock makes overlapping runs
   safe. Exit code 75 means "skipped, another writer is active" and should be treated as
   success.
4. **Secrets** from the platform secret store, injected as environment variables.
5. **HTTPS** in front of the API and TAXII server, with administration paths restricted
   (VPN or IP allow-list).
6. **TAXII identities**: a writer for the worker and a separate reader for each consumer.
7. **Backups** of the database (and of the data directory, if artifacts and exports must
   be kept), with regular restore tests.
8. **No paid resources are created by this project.** Every cloud template shows commands
   for you to run in your own account, after review.

# Install and use HAIDR-TIX on Google Cloud

> **Integration-test status:** not integration-tested. `deployments/gcp/*.tf` passes `terraform fmt`, `terraform validate` and tflint (checked on every commit by the `deploy-templates` CI job); `plan` and `apply` have not been run by the project.

> **Cost:** this creates paid resources: Cloud SQL for PostgreSQL, Cloud Run job
> executions (and the optional API service), Cloud Scheduler jobs, Secret Manager and
> Cloud Monitoring. Run `terraform destroy` when you finish evaluating.

Part of HAIDR-TIX (<https://tix.haidr.net>), the open threat intelligence exchange in
the HAIDR ecosystem (<https://haidr.net>). Read [docs/DEPLOYMENT.md](../DEPLOYMENT.md) first for the common
requirements. Every value in `<ANGLE_BRACKETS>` is a placeholder: never commit real
account, subscription, tenant or project identifiers, keys or passwords.

## Prerequisites

- A Google Cloud project where you may create resources (`<PROJECT_ID>`), Terraform 1.6
  or later and the `gcloud` CLI.
- An image in Artifact Registry (or the public GHCR image once released).
- A TAXII 2.1 server for staging.

## Architecture

```
 Analysts ──VPN/allow-list──► External HTTPS load balancer + Cloud Armor
                                    │ (serverless NEG)
                                    ▼
                         Cloud Run service: API + dashboard
                                    │
 Cloud Scheduler ──► Cloud Run Jobs ──► Cloud SQL for PostgreSQL 16 (TLS only, PITR)
  indicators · rules · expire        ▲
                                     └── secrets from Secret Manager (service account)
            ▼
   TAXII 2.1 server (writer) ◄── Microsoft Sentinel (reader)
```

All files: [`deployments/gcp/`](../../deployments/gcp/).

## 1. Secrets

Terraform generates the database password and stores the database URL and TAXII writer
password in **Secret Manager**. The application service account can read the database
URL; only the publish job's own service account can also read the TAXII writer password.
The scheduler service account may only invoke the jobs. Create the API secrets yourself:

```bash
python -m venv .venv && . .venv/bin/activate && pip install haidr-tix
haidr-tix api-keys create --name admin --role admin --file api-keys.yaml
gcloud secrets create haidr-tix-api-keys --data-file=api-keys.yaml --project <PROJECT_ID>
openssl rand -hex 32 | gcloud secrets create haidr-tix-session-secret --data-file=- --project <PROJECT_ID>
```

## 2. Deploy

```bash
cd deployments/gcp
terraform init
terraform plan -out tfplan -var project_id=<PROJECT_ID> -var region=<REGION> \
  -var image=<REGION>-docker.pkg.dev/<PROJECT_ID>/<REPOSITORY>/haidr-tix:0.1.0 \
  -var taxii_discovery_url=https://<TAXII_HOST>/taxii2/ \
  -var taxii_api_root_url=https://<TAXII_HOST>/taxii2/<API_ROOT_ID>/
terraform apply tfplan
```

## 3. Database

Cloud SQL for PostgreSQL 16 with a **private IP only** (private services access; no
public endpoint), automated backups, point-in-time recovery, encrypted connections only
and deletion protection. The jobs reach it through Direct VPC egress on the template's
subnet and connect with `sslmode=require`: the connection is encrypted, but the server
is not authenticated unless you add the instance's CA certificate to the image and
switch the database URL to `sslmode=verify-ca&sslrootcert=<path>`. Apply migrations once, and before every
upgrade:

```bash
gcloud run jobs execute "$(terraform output -raw migrate_job)" --region <REGION> --wait
```

## 4. Scheduled jobs

**Cloud Scheduler** calls the Cloud Run Jobs `:run` API with OAuth. Each job has
parallelism 1 and no retries, and a Cloud Monitoring alert fires on failed executions
(`schedules` variable):

| Job | Schedule (UTC) | Command |
|---|---|---|
| `indicators` | every 4 hours at :05 | `haidr-tix scheduler run-once --job indicators` |
| `rules` | daily 03:20 | `haidr-tix scheduler run-once --job rules` |
| `publish` | hourly at :25 | `haidr-tix scheduler run-once --job publish`: auto-approval, then publication of the four `haidr-*` collections to TAXII (idempotent) |
| `expire` | every 4 hours at :35 | `haidr-tix scheduler run-once --job expire` |
| `rescore` | daily 02:50 | `haidr-tix scheduler run-once --job rescore`: recency decay, policy and exclusion changes take effect only when it runs |
| `audit-verify` | daily 05:50 | `haidr-tix scheduler run-once --job audit-verify`: checks the hash-chained audit log (read-only) |

The registry has a **single writer** at any time. Every job that writes takes a
PostgreSQL advisory lock; if another job (or a migration) holds it, the new run stops
at once with exit code **75** ("skipped") and the next scheduled run picks up the work.
The templates treat 75 as success, so a skipped run does not raise a failure alert.

Never disable the lock or run two schedulers against the same database without it.

**The feed fills itself.** Once the migration has run, nothing else is manual:
`indicators` ingests the enabled sources every 4 hours and `publish` approves eligible
intelligence and publishes the four `haidr-*` collections every hour. Only the publish
Cloud Run Job receives the TAXII writer settings (`taxii_api_root_url`,
`taxii_writer_username`), and only its own service account can read the writer password.
To check: `gcloud run jobs executions list --job haidr-tix-publish` (the execution's
log ends with `publish: success`), then count each collection with a reader account.
See [Check the feed](../DEPLOYMENT.md#check-the-feed) for the commands.

## 5. API and dashboard behind HTTPS

The template does not deploy the API. Deploy it as a Cloud Run service that accepts
traffic only from the load balancer:

```bash
gcloud run deploy haidr-tix-api --region <REGION> --project <PROJECT_ID> \
  --image <IMAGE> --args=serve,--host,0.0.0.0,--port,8000 --port 8000 \
  --service-account "$(terraform output -raw app_service_account)" \
  --network "$(terraform output -raw network)" --subnet "$(terraform output -raw jobs_subnet)" \
  --vpc-egress private-ranges-only \
  --set-env-vars HAIDR_TIX_ENVIRONMENT=production,HAIDR_TIX_API_KEYS_FILE=/etc/haidr-tix/api-keys.yaml \
  --set-secrets HAIDR_TIX_DATABASE_URL=haidr-tix-database-url:latest,HAIDR_TIX_SESSION_SECRET=haidr-tix-session-secret:latest,/etc/haidr-tix/api-keys.yaml=haidr-tix-api-keys:latest \
  --ingress internal-and-cloud-load-balancing --allow-unauthenticated
```

`--allow-unauthenticated` lets requests reach the application, which enforces its own
API keys. Direct VPC egress lets the service reach Cloud SQL's private IP. Set
`FORWARDED_ALLOW_IPS` to the addresses of the proxies in front of the API (the load
balancer appends its own address to `X-Forwarded-For`), so that login throttling sees
the real client; never `*`. `internal-and-cloud-load-balancing` blocks direct access to the `run.app` URL.
Grant the application service account access to the two new secrets. Put an **external
HTTPS load balancer** with a Google-managed certificate and a **Cloud Armor** policy in
front:

| Path | Who may reach it |
|---|---|
| `/taxii2/` | TAXII consumers with their own reader credentials (Sentinel, OpenCTI, …) |
| `/healthz`, `/readyz` | load balancer health checks |
| `/api/v1/public/` | anyone, only if you enable `HAIDR_TIX_API_PUBLIC_READ` (public, approved data) |
| `/admin` (dashboard), every other `/api/v1/` path, `/docs`, `/openapi.json` | analysts and administrators only: VPN, private network or an IP allow-list (API keys are still required) |
| `/metrics` | your monitoring system only (it also requires a reader API key) |
| `/management/*` (OpenTAXII) | never exposed |

## Staging TAXII server

Run the OpenTAXII image from `deployments/docker/opentaxii` as a Cloud Run service behind
the same load balancer (path `/taxii2/`), or use any TAXII 2.1 server you already
operate. OpenTAXII needs persistent storage: point it at a Cloud SQL database rather
than a local file. Create a **writer** for HAIDR-TIX and a **reader** for each consumer,
and set `taxii_api_root_url` to the server's HTTPS API root. The hourly `publish` job publishes the four `haidr-*` collections to that server
automatically (see Scheduled jobs). The private `staging` collection is for manual
tests from an operator workstation with the writer credentials:

```bash
haidr-tix publish --collection staging --dry-run
haidr-tix publish --collection staging
```

## Connect Microsoft Sentinel

Sentinel pulls indicators from your TAXII server with its **Threat Intelligence - TAXII**
data connector. HAIDR-TIX never writes to Sentinel.

1. Create a TAXII **reader** account for Sentinel on your TAXII server, with read access
   to the collection you want it to receive (start with `staging`). Never give
   Sentinel the writer credentials.
2. Find the API root URL and the collection ID:

   ```bash
   curl -fsS -u <SENTINEL_READER>:<PASSWORD> https://<TAXII_HOST>/taxii2/
   python -c "from haidr_tix.taxii.collections import default_collection_id as c; print(c('staging'))"
   ```

3. In Microsoft Sentinel open **Content hub**, install the **Threat Intelligence**
   solution, then open **Data connectors → Threat Intelligence - TAXII**.
4. Enter a friendly name, the API root URL, the collection ID, the reader username and
   password, and a polling frequency (hourly is enough for HAIDR-TIX).
5. After the first poll, check the data:

   ```kusto
   ThreatIntelIndicators
   | where TimeGenerated > ago(1d)
   | summarize count() by SourceSystem
   ```

Sentinel connects from Microsoft's service over the internet, so the TAXII endpoint
needs a publicly trusted TLS certificate and must be reachable from the internet. Protect
it with reader authentication, rate limits and the WAF below rather than an IP
allow-list. See [docs/integrations/SENTINEL.md](../integrations/SENTINEL.md) for the
analytics rules and KQL. The connector has not yet been verified against a live
workspace by the project.

### Google Cloud Armor

Build the `cloud_armor` package: security policy rules with `src_ip_ranges` matches,
split to respect Cloud Armor's per-rule range limit, with priorities you can review.
Apply them with `gcloud compute security-policies rules create` after review.

Firewall and WAF packages are **review-only files**: HAIDR-TIX does not change your
firewall. Inspect the package, check it against your own allow-lists, then apply it with
your normal change process. Build a package from an approved, high-confidence
collection (`haidr-tix adapters list` shows every adapter and its test status):

```bash
haidr-tix adapters build --platform <ADAPTER> --collection haidr-curated-high-confidence --out ./packages/<ADAPTER>
```

Each package contains the artifacts, `REVIEW.md`, `proposal.json` and `SHA256SUMS`.
`haidr-tix adapters diff` compares a proposal with an export of the platform's current
state, and `haidr-tix adapters rollback-plan` writes the inverse change set.

Package names, formats and per-platform limits are listed in
[COMPATIBILITY.md](../../COMPATIBILITY.md).

## Backups and upgrades

- **Backups:** Cloud SQL automated backups and point-in-time recovery. Create an
  on-demand backup before each upgrade: `gcloud sql backups create --instance <INSTANCE>`.
- **Upgrades:** `terraform apply -var image=<IMAGE>:<NEW_VERSION> ...`, run the
  migration job, then `gcloud run deploy haidr-tix-api --image <IMAGE>:<NEW_VERSION>`.

## Teardown

```bash
gcloud run services delete haidr-tix-api --region <REGION>
terraform destroy
gcloud secrets delete haidr-tix-api-keys && gcloud secrets delete haidr-tix-session-secret
```

Cloud SQL deletion protection must be turned off (`deletion_protection = false`, apply)
before `destroy` can remove the instance.

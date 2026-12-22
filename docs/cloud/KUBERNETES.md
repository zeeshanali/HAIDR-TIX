# Install and use HAIDR-TIX on Kubernetes

> **Integration-test status:** not integration-tested. The kustomize base in `deployments/kubernetes/base/` renders with `kustomize build`, passes strict kubeconform schema validation for Kubernetes 1.33 (checked on every commit by the `deploy-templates` CI job) and is policy-checked by the unit tests (`tests/unit/test_deploy_*.py`), but has not been applied to a cluster by the project.

> **Cost:** depends on your cluster. The base requests about 1 vCPU and 2 GiB of memory
> in total, plus a PostgreSQL database and two persistent volumes.

Part of HAIDR-TIX (<https://tix.haidr.net>), the open threat intelligence exchange in
the HAIDR ecosystem (<https://haidr.net>). Read [docs/DEPLOYMENT.md](../DEPLOYMENT.md) first for the common
requirements. Every value in `<ANGLE_BRACKETS>` is a placeholder: never commit real
account, subscription, tenant or project identifiers, keys or passwords.

Works on any conformant cluster: AKS, EKS, GKE, OKE, k3s, RKE2 or OpenShift (with the
usual security-context adjustments).

## Prerequisites

- Kubernetes 1.28 or later, `kubectl` (kustomize is built in) and an ingress controller
  with TLS (the NetworkPolicies assume ingress-nginx in the `ingress-nginx` namespace).
- A CNI that enforces NetworkPolicies (Calico, Cilium, the cloud's network policy add-on).
- A StorageClass with `ReadWriteMany` for the shared data volume, or change it to
  `ReadWriteOnce` if all pods run on one node.
- PostgreSQL 16: a managed database (recommended) or an operator such as CloudNativePG.
- A TAXII 2.1 server for staging (the base includes OpenTAXII).

## Architecture

```
 Analysts ──VPN/allow-list──► Ingress (TLS, rate limit, WAF if available)
                                 │ /             │ /taxii2/
                                 ▼               ▼
                 Deployment: API (2 replicas)   Deployment: OpenTAXII ◄── Sentinel (reader)
                                 │                       ▲ writer
 CronJobs (concurrencyPolicy: Forbid) ───────────────────┘
  indicators · rules · expire ──► PostgreSQL (managed or operator)
 NetworkPolicies: default deny, explicit allows · Pod Security: restricted
```

All files: [`deployments/kubernetes/`](../../deployments/kubernetes/).

## 1. Secrets

Create secrets out of band. Never commit them; `secret.example.yaml` only shows the keys.

```bash
kubectl create namespace haidr-tix
kubectl -n haidr-tix create secret generic haidr-tix-secrets --from-env-file=haidr-tix.secrets.env
kubectl -n haidr-tix create secret generic haidr-tix-taxii-writer --from-env-file=taxii-writer.env
kubectl -n haidr-tix create secret generic opentaxii-secrets --from-env-file=opentaxii.secrets.env
```

`haidr-tix.secrets.env` holds `HAIDR_TIX_DATABASE_URL` and `HAIDR_TIX_SESSION_SECRET`.
`taxii-writer.env` holds `HAIDR_TIX_TAXII_USERNAME` and `HAIDR_TIX_TAXII_PASSWORD`; only
the hourly publish CronJob mounts it. Prefer External Secrets Operator, Sealed Secrets or your
cloud's secrets CSI driver in production. API keys:

```bash
haidr-tix api-keys create --name admin --role admin --file api-keys.yaml   # prints the key once
kubectl -n haidr-tix create secret generic haidr-tix-api-keys --from-file=api-keys.yaml
```

## 2. Deploy

Create an overlay with your image registry, ingress namespace, database CIDR and storage
class, then:

```bash
kubectl apply -k deployments/kubernetes/base          # or: kubectl apply -k <YOUR_OVERLAY>
kubectl -n haidr-tix wait --for=condition=complete job/haidr-tix-migrate --timeout=5m
kubectl -n haidr-tix get pods,cronjobs
```

## 3. Database

Point `HAIDR_TIX_DATABASE_URL` at PostgreSQL 16 with TLS
(`postgresql+psycopg://<USER>:<PASSWORD>@<HOST>:5432/haidr_tix?sslmode=require`). Edit the
egress NetworkPolicy to match your database address. The `haidr-tix-migrate` Job runs
`haidr-tix db upgrade`; delete and re-apply it before each upgrade.

## 4. Scheduled jobs

Six CronJobs with `concurrencyPolicy: Forbid`, `startingDeadlineSeconds: 600`,
`backoffLimit: 1` and a one-hour deadline. Exit code 75 is mapped to success by the
container command.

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
intelligence and publishes the four `haidr-*` collections every hour. Only the
`haidr-tix-publish` CronJob mounts the `haidr-tix-taxii-writer` secret; the API root is
`HAIDR_TIX_TAXII_API_ROOT_URL` in the ConfigMap.
To fill the feed at once: `kubectl -n haidr-tix create job --from=cronjob/haidr-tix-indicators first-ingest`,
then the same with `haidr-tix-publish`. To check: `kubectl -n haidr-tix logs job/<publish job>`
ends with `publish: success`; then count each collection with a reader account.
See [Check the feed](../DEPLOYMENT.md#check-the-feed) for the commands.

## 5. API and dashboard behind HTTPS

Expose the API and `/taxii2/` through your ingress with TLS (cert-manager). Restrict the
administration paths with a separate Ingress object that carries an IP allow-list
annotation (for example `nginx.ingress.kubernetes.io/whitelist-source-range`):

| Path | Who may reach it |
|---|---|
| `/taxii2/` | TAXII consumers with their own reader credentials (Sentinel, OpenCTI, …) |
| `/healthz`, `/readyz` | load balancer health checks |
| `/api/v1/public/` | anyone, only if you enable `HAIDR_TIX_API_PUBLIC_READ` (public, approved data) |
| `/admin` (dashboard), every other `/api/v1/` path, `/docs`, `/openapi.json` | analysts and administrators only: VPN, private network or an IP allow-list (API keys are still required) |
| `/metrics` | your monitoring system only (it also requires a reader API key) |
| `/management/*` (OpenTAXII) | never exposed |

The API trusts `X-Forwarded-For` only from `FORWARDED_ALLOW_IPS` (set in `api.yaml`; the
base uses `10.0.0.0/8`). Set it to your cluster's pod CIDR, where the ingress controller
runs, so login throttling sees the real client; never `*`. The `api` NetworkPolicy
already limits who can connect to the API.

## Staging TAXII server

The base deploys OpenTAXII with its own volume and secrets. Create a **writer** for
HAIDR-TIX and a **reader** for each consumer. Expose `/taxii2/` through your ingress
with TLS and set `HAIDR_TIX_TAXII_API_ROOT_URL` and `HAIDR_TIX_TAXII_DISCOVERY_URL` in
your overlay to those HTTPS URLs: plain HTTP is refused in production, so the in-cluster
`http://opentaxii:9000` address cannot be used for publication. If the ingress resolves
to a private address, allow that egress for the jobs in `networkpolicies.yaml`.

**Keep TAXII read-only from the internet.** Consumers only need `GET` (and `HEAD`,
`OPTIONS`); a leaked writer password alone must not be enough to change the collections.
Serve `/taxii2/` publicly for reads and refuse every other method there (a WAF rule, or
your ingress controller's method filter), and let the publish CronJob write through a
second, internal Ingress or one restricted with `whitelist-source-range` to your cluster's
egress addresses. Point `HAIDR_TIX_TAXII_API_ROOT_URL` at that write path.

The hourly `publish` job publishes the four `haidr-*` collections to that server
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

### Cloud WAF or ingress allow-lists

Use the package for the WAF in front of your cluster: `azure_waf` (AKS with Application
Gateway), `aws_waf` (EKS with ALB), `cloud_armor` (GKE), or the `generic` IP lists for
OKE (OCI WAF), ingress-nginx deny lists and on-premises firewalls.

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

- **Backups:** use your managed database's backups, or a CronJob running `pg_dump` to
  object storage. Back up the `haidr-tix-data` volume with Velero or snapshots if you keep
  exports there.
- **Upgrades:** update the image tags in your overlay, re-run the migrate Job, then
  `kubectl apply -k`. The API Deployment rolls out with its PodDisruptionBudget.

## Teardown

```bash
kubectl delete -k deployments/kubernetes/base
kubectl delete namespace haidr-tix     # also removes PVCs; check the reclaim policy first
```

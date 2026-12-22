# Install and use HAIDR-TIX on Microsoft Azure

> **Integration-test status:** not integration-tested. `deployments/azure/main.bicep` has been reviewed but not compiled or deployed by the project.

> **Cost:** this creates paid resources: Azure Database for PostgreSQL Flexible Server,
> Container Apps (API and jobs), Key Vault and Log Analytics. Delete the resource group
> when you finish evaluating.

Part of HAIDR-TIX (<https://tix.haidr.net>), the open threat intelligence exchange in
the HAIDR ecosystem (<https://haidr.net>). Read [docs/DEPLOYMENT.md](../DEPLOYMENT.md) first for the common
requirements. Every value in `<ANGLE_BRACKETS>` is a placeholder: never commit real
account, subscription, tenant or project identifiers, keys or passwords.

## Prerequisites

- An Azure subscription where you may create resources, and the Azure CLI (`az`) with
  Bicep (`az bicep install`).
- A container registry you control (Azure Container Registry, or the public
  `ghcr.io/zeeshanali/haidr-tix` image once released).
- A TAXII 2.1 server for staging (see [Staging TAXII server](#staging-taxii-server)).
- Python 3.12 locally, to create API keys (`pip install haidr-tix` in a venv).

## Architecture

```
 Analysts ──VPN/allow-list──► Front Door or App Gateway (HTTPS + Azure WAF)
                                    │
                                    ▼
                      Container App: API + dashboard (internal ingress)
                                    │
 Container Apps Jobs (cron) ──────► Azure Database for PostgreSQL Flexible Server
  indicators · rules · expire       ▲
            │                       └── secrets from Key Vault (managed identity)
            ▼
   TAXII 2.1 server (writer) ◄── Microsoft Sentinel (reader, Threat Intelligence - TAXII)
```

All files: [`deployments/azure/`](../../deployments/azure/).

## 1. Secrets

The template stores the database URL, TAXII writer password, dashboard session secret
and API key digests in **Key Vault** (RBAC mode, purge protection). Container Apps read
them through a user-assigned managed identity with the *Key Vault Secrets User* role.

```bash
python -m venv .venv && . .venv/bin/activate && pip install haidr-tix
haidr-tix api-keys create --name admin --role admin --file api-keys.yaml   # prints the key once
haidr-tix api-keys create --name analyst --role analyst --file api-keys.yaml
```

`api-keys.yaml` holds SHA-256 digests only. Store the printed keys in your password
manager.

## 2. Deploy

```bash
az login
az group create -n rg-haidr-tix -l <REGION>
az deployment group create -g rg-haidr-tix -f deployments/azure/main.bicep \
  -p image=<REGISTRY>/haidr-tix:0.1.0 registryServer=<REGISTRY> \
     postgresAdminPassword="$(openssl rand -hex 24)" \
     sessionSecret="$(openssl rand -hex 32)" \
     apiKeysYaml="$(cat api-keys.yaml)" \
     taxiiDiscoveryUrl=https://<TAXII_HOST>/taxii2/ \
     taxiiWriterPassword='<TAXII_WRITER_PASSWORD>'
```

## 3. Database

The template creates PostgreSQL 16 Flexible Server (Burstable B1ms, TLS required) and the
`haidr_tix` database. Apply migrations once, and again before every upgrade:

```bash
az containerapp job start -g rg-haidr-tix -n haidrtix-job-migrate
az containerapp job execution list -g rg-haidr-tix -n haidrtix-job-migrate -o table
```

For production, replace the `AllowAzureServices` firewall rule with VNet integration
(private access) and size the server for your data volume.

## 4. Scheduled jobs

Five scheduled Container Apps Jobs, each with parallelism 1 and a 1-hour timeout
(`schedules` parameter):

| Job | Schedule (UTC) | Command |
|---|---|---|
| `indicators` | every 4 hours at :05 | `haidr-tix scheduler run-once --job indicators` |
| `rules` | daily 03:20 | `haidr-tix scheduler run-once --job rules` |
| `expire` | every 4 hours at :35 | `haidr-tix scheduler run-once --job expire` |
| `rescore` | daily 02:50 | `haidr-tix rescore`: recency decay, policy and exclusion changes take effect only when it runs |
| `audit-verify` | daily 05:50 | `haidr-tix audit verify`: checks the hash-chained audit log (read-only) |

An Azure Functions timer trigger is an alternative (see the
[template README](../../deployments/azure/README.md)).

The registry has a **single writer** at any time. Every job that writes takes a
PostgreSQL advisory lock; if another job (or a migration) holds it, the new run stops
at once with exit code **75** ("skipped") and the next scheduled run picks up the work.
The templates treat 75 as success, so a skipped run does not raise a failure alert.
Never disable the lock or run two schedulers against the same database without it.

## 5. API and dashboard behind HTTPS

The API container app has **internal** ingress only. Publish it through **Azure Front
Door** or **Application Gateway** with a managed certificate and an **Azure WAF** policy:

| Path | Who may reach it |
|---|---|
| `/taxii2/` | TAXII consumers with their own reader credentials (Sentinel, OpenCTI, …) |
| `/healthz`, `/readyz` | load balancer health checks |
| `/api/v1/public/` | anyone, only if you enable `HAIDR_TIX_API_PUBLIC_READ` (public, approved data) |
| `/admin` (dashboard), every other `/api/v1/` path, `/docs`, `/openapi.json` | analysts and administrators only: VPN, private network or an IP allow-list (API keys are still required) |
| `/metrics` | your monitoring system only (it also requires a reader API key) |
| `/management/*` (OpenTAXII) | never exposed |

Use a Front Door or WAF custom rule (`RemoteAddr` match) or Private Link with your VPN to
restrict the administration paths. The dashboard needs `HAIDR_TIX_SESSION_SECRET`, which
the template sets from Key Vault; without it the dashboard switches itself off in
production.

## Staging TAXII server

Run the OpenTAXII image from `deployments/docker/opentaxii` as a second container app
with external HTTPS ingress, or use any TAXII 2.1 server you already operate. Create two
accounts: a **writer** for HAIDR-TIX and a **reader** for each consumer. Then publish to
staging only:

```bash
haidr-tix publish --collection staging --dry-run
haidr-tix publish --collection staging
```

Publishing to any public or shared collection requires a maintainer's approval.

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

### Azure WAF and Azure Firewall

Build the `azure_waf` package (custom rules with `IPMatch` conditions for Front Door or
Application Gateway WAF policies) or the `azure_firewall` package (IP Groups for Azure
Firewall network rules). Both packages respect the per-rule and per-group limits of the
service.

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

- **Backups:** Flexible Server keeps automated backups with point-in-time restore
  (7 days by default, up to 35). Enable geo-redundant backup for production. Export the
  audit log regularly with `haidr-tix audit verify` as part of your checks.
- **Upgrades:** read the release notes, then:

  ```bash
  az deployment group create ... -p image=<REGISTRY>/haidr-tix:<NEW_VERSION> ...
  az containerapp job start -g rg-haidr-tix -n haidrtix-job-migrate
  ```

## Teardown

```bash
az group delete -n rg-haidr-tix
az keyvault purge -n <KEY_VAULT_NAME>   # only after the soft-delete period, if allowed
```

Key Vault purge protection keeps the vault name reserved for its retention period.

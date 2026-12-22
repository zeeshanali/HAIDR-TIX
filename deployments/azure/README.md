# Option C: Microsoft Azure

> **Status: not integration-tested.** The template has not been deployed or compiled by the
> maintainers yet (no Azure subscription or Bicep CLI was used). Review it before use.
>
> **Cost warning:** deploying creates **paid** resources: PostgreSQL Flexible Server
> (Burstable B1ms), Container Apps, Log Analytics ingestion and Key Vault operations. Use a
> dedicated resource group and delete it when you are done evaluating.

`main.bicep` deploys:

| Resource | Purpose |
|---|---|
| Log Analytics workspace (Azure Monitor) | Container logs (JSON) and metrics |
| User-assigned managed identity | Reads Key Vault secrets, optionally pulls images (AcrPull) |
| Key Vault (RBAC, purge protection) | Database URL and TAXII writer password |
| Azure Database for PostgreSQL Flexible Server 16 | Registry and audit trail |
| Container Apps environment | Runs the API and the jobs |
| Container app `…-api` | API and dashboard with **internal** ingress only |
| Container Apps Jobs `…-job-indicators/rules/expire` | Scheduled jobs (`parallelism: 1`, `replicaTimeout: 3600`) |
| Container Apps Job `…-job-migrate` | Manual: `haidr-tix db upgrade` |

## Deploy (commands shown, not executed by the project)

```bash
az group create -n rg-haidr-tix -l westeurope
az deployment group create -g rg-haidr-tix -f deployments/azure/main.bicep \
  -p image=<REGISTRY>.azurecr.io/haidr-tix:0.1.0 \
     registryServer=<REGISTRY>.azurecr.io \
     postgresAdminPassword="$(openssl rand -hex 24)" \
     sessionSecret="$(openssl rand -hex 32)" \
     apiKeysYaml="$(cat api-keys.yaml)" \
     taxiiDiscoveryUrl=https://taxii.example.org/taxii2/ \
     taxiiWriterPassword='<TAXII_WRITER_PASSWORD>'
# Run migrations once (and after every upgrade)
az containerapp job start -g rg-haidr-tix -n haidrtix-job-migrate
```

Grant the managed identity `AcrPull` on your registry if you use a private one.

## Concurrency

Scheduled jobs use `parallelism: 1`. Different jobs can still overlap, so the
application's PostgreSQL advisory lock is the single-writer guarantee. A job that cannot
take the lock exits 75; the job command reports that as success.

## Production hardening (not in the template)

- Private networking: VNet-integrated Container Apps environment, PostgreSQL private
  access, Key Vault private endpoint, and remove the `AllowAzureServices` firewall rule.
- Durable artifact storage: mount an Azure Files share at `/var/lib/haidr-tix` if you
  need quarantined raw artifacts and exports to persist between job runs. The registry
  itself is durable in PostgreSQL.
- Expose the API (if needed) and the TAXII server through Azure Front Door or
  Application Gateway with WAF, and restrict `/admin`.
- Diagnostic settings for PostgreSQL and Key Vault to the Log Analytics workspace.

## TAXII server on Azure

Run the OpenTAXII image (`deployments/docker/opentaxii`) as an additional container app
with **external** HTTPS ingress, or use any compliant TAXII 2.1 server. Microsoft Sentinel's
*Threat Intelligence - TAXII* connector needs a publicly reachable HTTPS API root with a
trusted certificate, plus the reader credentials. See `docs/integrations/` for the
Sentinel guide.

## Alternative: Azure Functions timer triggers

If you prefer Functions, a timer-triggered Python function can call the same job entry
point (`haidr_tix` scheduler, `run-once --job indicators`) on the same schedules. All state
(fetch state, checkpoints, single-writer lock) lives in PostgreSQL, so Functions' stateless
execution is safe. Set the function timeout above the longest expected job, and keep the
Consumption plan's 10-minute limit in mind (use Flex Consumption or Premium for longer
jobs). This variant is documented only; no template is provided.

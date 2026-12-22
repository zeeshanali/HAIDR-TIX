# Option C: Microsoft Azure

> **Status: not integration-tested.** `az bicep build` and `az bicep lint` pass in CI; the
> template has not been deployed by the maintainers (no Azure subscription was used). Review it before use.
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
| Container Apps Jobs `…-job-indicators/rules/publish/expire/rescore/audit-verify` | Scheduled `haidr-tix scheduler run-once --job <name>` (`parallelism: 1`, `replicaTimeout: 3600`) |
| Container Apps Job `…-job-migrate` | Manual: `haidr-tix db upgrade` |

## Deploy (commands shown, not executed by the project)

```bash
az group create -n rg-haidr-tix -l westeurope
# Secrets go into a 0600 parameters file built from environment variables, so they never
# appear on a command line (ps, shell history).
read -rsp 'TAXII writer password: ' TAXII_WRITER_PASSWORD; echo
export TAXII_WRITER_PASSWORD PG_PASSWORD="$(openssl rand -hex 24)" SESSION_SECRET="$(openssl rand -hex 32)"
umask 077
jq -n --rawfile keys api-keys.yaml '{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
  contentVersion: "1.0.0.0",
  parameters: {
    postgresAdminPassword: {value: env.PG_PASSWORD}, sessionSecret: {value: env.SESSION_SECRET},
    taxiiWriterPassword: {value: env.TAXII_WRITER_PASSWORD}, apiKeysYaml: {value: $keys}}}' \
  > secrets.parameters.json
az deployment group create -g rg-haidr-tix -f deployments/azure/main.bicep \
  -p @secrets.parameters.json \
  -p image=<REGISTRY>.azurecr.io/haidr-tix:0.1.0 \
     registryServer=<REGISTRY>.azurecr.io \
     taxiiDiscoveryUrl=https://taxii.example.org/taxii2/ \
     taxiiApiRootUrl=https://taxii.example.org/taxii2/<API_ROOT_ID>/
rm -f secrets.parameters.json
# Run migrations once (and after every upgrade)
az containerapp job start -g rg-haidr-tix -n haidrtix-job-migrate
```

The feed fills itself: `…-job-indicators` ingests the enabled sources every 4 hours and
`…-job-publish` approves eligible intelligence and publishes the four `haidr-*`
collections to `taxiiApiRootUrl` every hour. Only the publish job receives the TAXII
writer settings and password. With the bundled OpenTAXII image the API root id is
`b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b`. To fill the feed straight away, start the jobs by
hand once (`az containerapp job start -n haidrtix-job-indicators`, then
`-n haidrtix-job-publish`); the publish job's log in Log Analytics ends with
`publish: success`. See [Check the feed](../../docs/DEPLOYMENT.md#check-the-feed).

Grant the managed identity `AcrPull` on your registry if you use a private one.

## Concurrency

Scheduled jobs use `parallelism: 1`. Different jobs can still overlap, so the
application's PostgreSQL advisory lock is the single-writer guarantee. A job that cannot
take the lock exits 75; the job command reports that as success.

## Production hardening (not in the template)

- Key Vault private endpoint. The template already puts the Container Apps environment
  in its own VNet and gives PostgreSQL private access only (delegated subnet, private DNS
  zone, `publicNetworkAccess: Disabled`); the apps connect with `sslmode=verify-full`.
- A least-privilege database role. The apps connect as the server administrator: after
  the first deployment, create a role that owns only the `haidr_tix` database (from a
  host in the VNet), store its URL as a new version of the `haidr-tix-database-url`
  secret, and restart the apps and jobs.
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

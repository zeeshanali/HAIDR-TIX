# Install and use HAIDR-TIX on Oracle Cloud Infrastructure

> **Integration-test status:** not integration-tested. `deployments/oci/*.tf` passes `terraform fmt`, `terraform validate` and tflint (checked on every commit by the `deploy-templates` CI job); `plan` and `apply` have not been run by the project.

> **Cost:** this creates paid resources: OCI Database with PostgreSQL (billed while it
> exists, even when idle), Container Instances, a NAT gateway, Vault secrets and, if
> enabled, a flexible load balancer. Some may fall outside Always Free. Run
> `terraform destroy` when you finish evaluating.

Part of HAIDR-TIX (<https://tix.haidr.net>), the open threat intelligence exchange in
the HAIDR ecosystem (<https://haidr.net>). Read [docs/DEPLOYMENT.md](../DEPLOYMENT.md) first for the common
requirements. Every value in `<ANGLE_BRACKETS>` is a placeholder: never commit real
account, subscription, tenant or project identifiers, keys or passwords.

## Prerequisites

- An OCI tenancy and a compartment (`<COMPARTMENT_OCID>`) where you may manage networking,
  Container Instances, OCI Database with PostgreSQL, Vault, Resource Scheduler, Logging,
  Monitoring and IAM policies.
- Terraform 1.6 or later and the OCI CLI configured (`oci setup config`), or Cloud Shell.
- A certificate in OCI Certificates if you want the public HTTPS load balancer.
- A TAXII 2.1 server for staging.

## Architecture

```
 Analysts ──VPN/allow-list──► OCI flexible load balancer (HTTPS) + OCI WAF
                                    │ (public subnet)
                                    ▼
                    Container Instance: API + dashboard (private subnet)
                                    │
 OCI Resource Scheduler ──► Container Instance per job ──► OCI Database with PostgreSQL 16
  stop (T-5 min) / start (T)  (restart policy NEVER)       ▲   (private, daily backups)
                                                           └── secrets from OCI Vault
            ▼
   TAXII 2.1 server (writer) ◄── Microsoft Sentinel (reader)
```

All files: [`deployments/oci/`](../../deployments/oci/). Already running OKE? Use the
Kubernetes guide instead ([KUBERNETES.md](KUBERNETES.md)) with an OCI Database with
PostgreSQL.

## 1. Secrets

Terraform generates the database password and session secret and stores them, the
database URL and the TAXII writer password in **OCI Vault** (software-protected key).
Container Instances cannot resolve Vault references at start-up, so Terraform reads the
current secret versions and passes them as environment variables: restrict `read` on
container instances to operators.

```bash
python -m venv .venv && . .venv/bin/activate && pip install haidr-tix
haidr-tix api-keys create --name admin --role admin --file api-keys.yaml
export TF_VAR_api_keys_yaml="$(cat api-keys.yaml)"
export TF_VAR_taxii_password='<TAXII_WRITER_PASSWORD>'
export TF_VAR_region=<REGION> TF_VAR_compartment_ocid=<COMPARTMENT_OCID>
```

Keep Terraform state in an encrypted, access-controlled backend (for example OCI Object
Storage): it contains the generated passwords.

## 2. Deploy

```bash
cd deployments/oci
terraform init
terraform plan -out tfplan \
  -var taxii_discovery_url=https://<TAXII_HOST>/taxii2/ \
  -var taxii_api_root_url=https://<TAXII_HOST>/taxii2/<API_ROOT_ID>/ \
  -var create_load_balancer=true -var certificate_ocid=<CERTIFICATE_OCID> \
  -var 'admin_allowlist_cidrs=["<OFFICE_OR_VPN_CIDR>"]'
terraform apply tfplan
```

## 3. Database

OCI Database with PostgreSQL 16 in the private subnet, reachable only from the
application network security group, with daily backups (14 days). The containers
connect with `sslmode=require`: encrypted, but the server is not authenticated, because
its CA is not in the image's system CA store. To verify it, add the CA certificate from
the OCI console to a derived image and set `database_sslmode = "verify-ca"` and
`database_sslrootcert`. The migration
container instance runs `haidr-tix db upgrade` when it is created. Run it again before
every upgrade:

```bash
oci container-instances container-instance start \
  --container-instance-id "$(terraform output -raw migrate_container_instance_id)"
```

The template connects as the admin user to the `postgres` database. For production,
create a dedicated database and least-privilege role from a host in the VCN (OCI Bastion),
store the new URL as a new version of the `haidr-tix-database-url` secret and apply again.

## 4. Scheduled jobs

Each job is a Container Instance with restart policy **NEVER** that runs its command
once and exits. **OCI Resource Scheduler** stops the instance five minutes before each
run and starts it at the scheduled time; an IAM policy allows only Resource Scheduler
principals to do so (`schedules` variable):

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
job's container instance receives the TAXII writer settings (`taxii_api_root_url`,
`taxii_username`) and the writer password from Vault.
To check: `oci container-instances container retrieve-logs` for the publish job's
container ends with `publish: success`; then count each collection with a reader
account.
See [Check the feed](../DEPLOYMENT.md#check-the-feed) for the commands.

## 5. API and dashboard behind HTTPS

With `create_load_balancer=true`, a public flexible load balancer terminates HTTPS with
your OCI Certificates certificate and forwards to the API on port 8000. Its network
security group only accepts `admin_allowlist_cidrs`. Attach an **OCI WAF** policy to
the load balancer for rate limiting and access control:

| Path | Who may reach it |
|---|---|
| `/taxii2/` | TAXII consumers with their own reader credentials (Sentinel, OpenCTI, …) |
| `/healthz`, `/readyz` | load balancer health checks |
| `/api/v1/public/` | anyone, only if you enable `HAIDR_TIX_API_PUBLIC_READ` (public, approved data) |
| `/admin` (dashboard), every other `/api/v1/` path, `/docs`, `/openapi.json` | analysts and administrators only: VPN, private network or an IP allow-list (API keys are still required) |
| `/metrics` | your monitoring system only (it also requires a reader API key) |
| `/management/*` (OpenTAXII) | never exposed |

If Sentinel must reach a TAXII server behind this load balancer, give TAXII its own
listener or load balancer open to the internet: Sentinel's addresses cannot be
allow-listed reliably. Keep the administration paths restricted.

## Staging TAXII server

Run the OpenTAXII image from `deployments/docker/opentaxii` as another Container Instance
(with an OCI Database with PostgreSQL database for its state) behind a public HTTPS load
balancer, or use any TAXII 2.1 server you already operate. Create a **writer** for
HAIDR-TIX and a **reader** for each consumer, and set `taxii_api_root_url` to the
server's HTTPS API root. The hourly `publish` job publishes the four `haidr-*` collections to that server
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

### OCI WAF (generic IP lists)

OCI WAF has no dedicated adapter yet. Use the `generic` package (plain IPv4 and IPv6
lists with a checksum) and load it into an **OCI WAF network address list** that a WAF
policy access rule references:

```bash
oci waf network-address-list create-network-address-list-addresses \
  --compartment-id <COMPARTMENT_OCID> --display-name haidr-tix-block \
  --addresses file://packages/generic/oci-addresses.json
```

Convert the reviewed list to the JSON array the CLI expects; check the size limits of
network address lists in your tenancy first.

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

- **Backups:** OCI Database with PostgreSQL daily backups (retention set by
  `backup_retention_days`). Take an on-demand backup before upgrades from the console or
  `oci psql backup create`.
- **Upgrades:** `terraform apply -var image=ghcr.io/zeeshanali/haidr-tix:<NEW_VERSION>`
  (this recreates the container instances), then start the migration instance.

## Teardown

```bash
terraform destroy
```

OCI Vault keys and vaults are scheduled for deletion (7 to 30 days) instead of being
removed at once.

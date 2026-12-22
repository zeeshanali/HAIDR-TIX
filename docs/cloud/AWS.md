# Install and use HAIDR-TIX on AWS

> **Integration-test status:** not integration-tested. `deployments/aws/*.tf` passes `terraform fmt`, `terraform validate` and tflint (checked on every commit by the `deploy-templates` CI job); `plan` and `apply` have not been run by the project.

> **Cost:** this creates paid resources: RDS for PostgreSQL, Fargate tasks, CloudWatch
> logs and alarms, Secrets Manager secrets, an internal ALB (optional) and, in your VPC,
> a NAT gateway for outbound HTTPS. Run `terraform destroy` when you finish evaluating.

Part of HAIDR-TIX (<https://tix.haidr.net>), the open threat intelligence exchange in
the HAIDR ecosystem (<https://haidr.net>). Read [docs/DEPLOYMENT.md](../DEPLOYMENT.md) first for the common
requirements. Every value in `<ANGLE_BRACKETS>` is a placeholder: never commit real
account, subscription, tenant or project identifiers, keys or passwords.

## Prerequisites

- An AWS account, Terraform 1.6 or later and the AWS CLI with credentials for a role
  that may create the resources below.
- A VPC with at least two private subnets and outbound internet access (NAT gateway).
- An image in a registry the tasks can pull (Amazon ECR, or the public GHCR image once
  released).
- A TAXII 2.1 server for staging.

## Architecture

```
 Analysts ──VPN/allow-list──► ALB (HTTPS, ACM certificate) + AWS WAF
                                   │
                                   ▼
                     ECS Fargate service: API + dashboard (optional)
                                   │
 EventBridge Scheduler ──► ECS Fargate tasks ──► RDS for PostgreSQL 16 (private, encrypted)
  indicators · rules · expire      ▲
                                   └── secrets from Secrets Manager (execution role)
                 ▼
   TAXII 2.1 server (writer) ◄── Microsoft Sentinel (reader)
```

All files: [`deployments/aws/`](../../deployments/aws/).

## 1. Secrets

Terraform generates the database password and stores the database URL, the TAXII writer
password, the dashboard session secret and the API key digests in **Secrets Manager**.
Only the ECS execution role can read them; the task role has no AWS permissions.

```bash
python -m venv .venv && . .venv/bin/activate && pip install haidr-tix
haidr-tix api-keys create --name admin --role admin --file api-keys.yaml
export TF_VAR_api_keys_yaml="$(cat api-keys.yaml)"
export TF_VAR_taxii_writer_password='<TAXII_WRITER_PASSWORD>'
```

Use an encrypted remote state backend (S3 with KMS and a lock table): the state contains
the generated database password.

## 2. Deploy

```bash
cd deployments/aws
terraform init
terraform plan -out tfplan -var region=<REGION> -var image=<IMAGE> -var vpc_id=<VPC_ID> \
  -var 'private_subnet_ids=["<SUBNET_ID_A>","<SUBNET_ID_B>"]' \
  -var taxii_discovery_url=https://<TAXII_HOST>/taxii2/ \
  -var taxii_api_root_url=https://<TAXII_HOST>/taxii2/<API_ROOT_ID>/ -var create_api_service=true \
  -var api_certificate_arn=<ACM_CERTIFICATE_ARN>
terraform apply tfplan
```

## 3. Database

RDS for PostgreSQL 16 is private, encrypted, keeps 14 days of automated backups and has
deletion protection. The tasks connect with `sslmode=require`: encrypted, but the server
is not authenticated, because the RDS CA bundle is not in the image's system CA store.
To verify it, build a derived image that contains the RDS `global-bundle.pem` and set
`database_sslmode = "verify-full"` and `database_sslrootcert` to its path. Apply
migrations once, and again before every upgrade:

```bash
aws ecs run-task --cluster haidr-tix --launch-type FARGATE \
  --task-definition "$(terraform output -raw migrate_task_definition)" \
  --network-configuration 'awsvpcConfiguration={subnets=[<SUBNET_ID_A>],securityGroups=[<TASKS_SECURITY_GROUP_ID>],assignPublicIp=DISABLED}'
```

## 4. Scheduled jobs

**EventBridge Scheduler** starts one Fargate task per job, with no flexible window and no
retries (`schedules` variable):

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
task definition receives the TAXII writer settings (`taxii_api_root_url`,
`taxii_writer_username`) and the writer password from Secrets Manager.
To check: the publish task's CloudWatch log ends with `publish: success`; then count
each collection with a reader account.
See [Check the feed](../DEPLOYMENT.md#check-the-feed) for the commands.

## 5. API and dashboard behind HTTPS

With `create_api_service=true` the API runs as a Fargate service behind an **internal**
ALB that serves HTTPS only (`api_certificate_arn`, an ACM certificate for the DNS name you
point at the ALB; port 80 redirects to 443). The API trusts `X-Forwarded-For` from the
VPC range only, where the ALB nodes are. To reach it from outside, put CloudFront or a
public ALB in front and attach an **AWS WAF** web ACL:

| Path | Who may reach it |
|---|---|
| `/taxii2/` | TAXII consumers with their own reader credentials (Sentinel, OpenCTI, …) |
| `/healthz`, `/readyz` | load balancer health checks |
| `/api/v1/public/` | anyone, only if you enable `HAIDR_TIX_API_PUBLIC_READ` (public, approved data) |
| `/admin` (dashboard), every other `/api/v1/` path, `/docs`, `/openapi.json` | analysts and administrators only: VPN, private network or an IP allow-list (API keys are still required) |
| `/metrics` | your monitoring system only (it also requires a reader API key) |
| `/management/*` (OpenTAXII) | never exposed |

Restrict the administration paths with a WAF rule that combines a path match and an IP
set of your offices or VPN, or keep the ALB internal and reach it through your VPN.

## Staging TAXII server

Run the OpenTAXII image from `deployments/docker/opentaxii` as another ECS service behind
a public HTTPS ALB with AWS WAF, or use any TAXII 2.1 server you already operate. Create a
**writer** account for HAIDR-TIX and a **reader** for each consumer, and set
`taxii_api_root_url` to the server's HTTPS API root. The hourly `publish` job publishes the four `haidr-*` collections to that server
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

### AWS WAF

Build the `aws_waf` package: IPv4 and IPv6 **IP sets** (kept within the service's
per-set address limit) plus a rule that references them. Review the files, then create
or update the IP sets with `aws wafv2 update-ip-set` using the lock token AWS returns.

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

- **Backups:** RDS automated backups (14 days) and point-in-time restore. Take a manual
  snapshot before each upgrade: `aws rds create-db-snapshot ...`.
- **Upgrades:** `terraform apply -var image=<IMAGE>:<NEW_VERSION> ...`, then run the
  migration task again. The scheduled tasks pick up the new task definition on their
  next run.

## Teardown

```bash
terraform destroy
```

Deletion protection on RDS stops `destroy` until you set `deletion_protection = false`
and apply again. Secrets Manager keeps deleted secrets for their recovery window.

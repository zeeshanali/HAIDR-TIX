# Option G: Oracle Cloud Infrastructure (Container Instances + Resource Scheduler)

> **Status: not integration-tested.** `terraform fmt`, `validate` and tflint pass in CI; the
> project has not run `plan` or `apply` against an OCI tenancy. Resource arguments follow the OCI Terraform
> provider documentation; check them against the provider version you use.
>
> **Cost warning:** this creates **paid** resources: OCI Database with PostgreSQL (billed
> per OCPU, memory and storage, even when idle), Container Instances (the API runs all
> the time; jobs run briefly), a NAT gateway, Vault secrets and, if enabled, a flexible
> load balancer. Some of these may fall outside Always Free. Run `terraform destroy` when
> you are done evaluating.

The step-by-step guide is in [docs/cloud/ORACLE.md](../../docs/cloud/ORACLE.md).

| File | Contents |
|---|---|
| `versions.tf` | providers (`oracle/oci`, `random`) |
| `variables.tf` | inputs: region, compartment, image, network CIDRs, PostgreSQL shape, schedules, TAXII target, alarm email |
| `network.tf` | VCN, private subnet (NAT and service gateway), public subnet (load balancer only), network security groups |
| `main.tf` | OCI Vault (key and secrets), OCI Database with PostgreSQL 16 (daily backups), Container Instances for the API, the migration and each job, OCI Resource Scheduler schedules and their IAM policy, Logging log group, Notifications topic, Monitoring alarms |
| `lb.tf` | optional public flexible load balancer with an HTTPS listener (OCI Certificates) |
| `outputs.tf` | private IPs, container instance IDs, Vault ID |

## Use (commands are examples; they have not been run by the project)

```bash
cd deployments/oci
export TF_VAR_region=<REGION>                       # e.g. eu-frankfurt-1
export TF_VAR_compartment_ocid=<COMPARTMENT_OCID>   # never commit OCIDs
export TF_VAR_taxii_password=<TAXII_WRITER_PASSWORD>
terraform init
terraform plan -out tfplan \
  -var 'taxii_discovery_url=https://<TAXII_HOST>/taxii2/' \
  -var 'taxii_api_root_url=https://<TAXII_HOST>/taxii2/<API_ROOT_ID>/'
terraform apply tfplan
```

The feed fills itself: the `indicators` job ingests the enabled sources every 4 hours
and the `publish` job approves eligible intelligence and publishes the four `haidr-*`
collections to `taxii_api_root_url` every hour. Only the publish job's container
instance gets the TAXII writer settings and password. With the bundled OpenTAXII image
the API root id is `b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b`. The publish container's log
(`oci container-instances container retrieve-logs`) ends with `publish: success`. See
[Check the feed](../../docs/DEPLOYMENT.md#check-the-feed).

Use a remote state backend with encryption and restricted access (for example an OCI
Object Storage bucket): the state contains the generated database password.

### Upgrades

```bash
terraform apply -var image=ghcr.io/zeeshanali/haidr-tix:<NEW_VERSION>
oci container-instances container-instance start \
  --container-instance-id "$(terraform output -raw migrate_container_instance_id)"
```

Changing the image recreates the container instances. The migration instance runs
`haidr-tix db upgrade` under the single-writer lock; jobs that start at the same time
exit 75 (skipped) and run again on their next schedule.

## Design

```
 Resource Scheduler ── stop (T-5 min) / start (T) ──► Container Instance per job (restart: NEVER)
                                                          │ haidr-tix scheduler run-once --job <job>
 Load balancer (optional, HTTPS, allow-list, OCI WAF) ──► API Container Instance (restart: ALWAYS)
                                                          │
                     OCI Vault secrets ─────────────────► env vars    ──► OCI Database with PostgreSQL (private)
```

- **Scheduled jobs.** OCI Resource Scheduler stops each job's container instance a few
  minutes before its run and starts it at the scheduled time. Every start runs the job
  once. This works whether or not a finished instance stays active.
- **Single writer.** The PostgreSQL advisory lock is the real guarantee: a job that
  cannot take the lock exits 75, and the container command reports this as success.
- **Secrets.** The database password, database URL, session secret and TAXII password are
  stored in OCI Vault and read back at apply time (the TAXII password goes to the publish
  job's container instance only). Container Instances do not resolve
  Vault references when they start, so the values are also present in the container
  instance configuration: limit `inspect`/`read` on `compute-container-family` to
  operators. For stricter handling, run on OKE with the OCI Secrets Store CSI driver.
- **Storage.** The data directory is ephemeral. Registry state is in PostgreSQL. Keep
  exports in Object Storage if you need them after a run.
- **Database.** The template connects to the `postgres` database with the admin user.
  After the first apply, create a dedicated database and a least-privilege role from a
  host in the VCN (for example OCI Bastion), store the new URL as a new version of the
  `haidr-tix-database-url` secret, and apply again.
- **Logging and monitoring.** A log group, a Notifications topic and two alarms are
  created. Check the metric names in your region's Metrics Explorer. Container output can
  be read with `oci container-instances container retrieve-logs`. For central logs, ship
  JSON logs to OCI Logging with a log-forwarding sidecar, or run on OKE.
- **TAXII server.** Host the staging TAXII server (the OpenTAXII image from
  `deployments/docker/opentaxii`) as another container instance behind the load
  balancer, or use any TAXII 2.1 server you already run. Plain HTTP is accepted only for
  localhost, so the target must be HTTPS.

## Alternative: OKE

If you already run Oracle Container Engine for Kubernetes, deploy the kustomize base in
`deployments/kubernetes` (CronJobs with `concurrencyPolicy: Forbid`) and point it at an
OCI Database with PostgreSQL. See [docs/cloud/KUBERNETES.md](../../docs/cloud/KUBERNETES.md).

## Teardown

```bash
terraform destroy
```

OCI Vault keys and vaults go through a scheduled deletion period (7 to 30 days) and stay
in the compartment until it ends. Database backups follow their retention setting.

# Option E: Google Cloud (Cloud Run Jobs + Cloud Scheduler)

> **Status: not integration-tested.** `terraform validate`/`plan` have not been run by the
> project (no GCP project or Terraform binary was used). Review before applying.
>
> **Cost warning:** creates **paid** resources: Cloud SQL for PostgreSQL 16, Cloud Run
> Jobs executions, Cloud Scheduler jobs, Secret Manager and Cloud Monitoring.

`main.tf` deploys:

- service accounts for the application (Cloud SQL client, secret accessor) and the
  scheduler (Cloud Run invoker on the jobs only);
- Cloud SQL PostgreSQL 16 with automated backups, point-in-time recovery, TLS-only
  connections and deletion protection;
- Secret Manager secrets for the database URL and TAXII writer password;
- Cloud Run Jobs `indicators`, `rules`, `expire` (parallelism 1, no retries) and `migrate`;
- Cloud Scheduler jobs calling the Cloud Run Jobs `:run` API with OAuth;
- a Cloud Monitoring alert on failed job executions.

```bash
cd deployments/gcp
terraform init
terraform plan -var project_id=<PROJECT_ID> -var region=<REGION> -var image=<IMAGE> -out tfplan
terraform apply tfplan
gcloud run jobs execute "$(terraform output -raw migrate_job)" --region <REGION> --wait
```

The application's PostgreSQL advisory lock is the single-writer guarantee; a job that
cannot take it exits 75, which the container command reports as success. Job storage is
ephemeral (`/tmp/haidr-tix`); the registry is durable in Cloud SQL. Mount a Cloud Storage
or Filestore volume if raw artifacts and exports must persist.

Host the TAXII server as a Cloud Run **service** (OpenTAXII image) with HTTPS, or use any
compliant TAXII 2.1 server. Put Cloud Armor in front of public endpoints.

The API is not part of this template. Deploying it as a Cloud Run service behind an
external HTTPS load balancer with Cloud Armor is described step by step in
[docs/cloud/GCP.md](../../docs/cloud/GCP.md).

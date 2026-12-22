# Option E: Google Cloud (Cloud Run Jobs + Cloud Scheduler)

> **Status: not integration-tested.** `terraform fmt`, `validate` and tflint pass in CI;
> `plan`/`apply` have not been run by the project (no GCP project was used). Review before applying.
>
> **Cost warning:** creates **paid** resources: Cloud SQL for PostgreSQL 16, Cloud Run
> Jobs executions, Cloud Scheduler jobs, Secret Manager and Cloud Monitoring.

`main.tf` deploys:

- service accounts for the application (database secret accessor), the publish job (the
  same plus the TAXII writer password) and the scheduler (Cloud Run invoker on the jobs
  only);
- a VPC with a subnet for the jobs' Direct VPC egress, and private services access;
- Cloud SQL PostgreSQL 16 with a **private IP only** (no public endpoint), automated
  backups, point-in-time recovery, TLS-only connections and deletion protection. The
  jobs connect with `sslmode=require` (encrypted; the server is not authenticated unless
  you add the instance CA to the image and switch to `verify-ca`);
- Secret Manager secrets for the database URL and TAXII writer password;
- Cloud Run Jobs `indicators`, `rules`, `publish`, `expire`, `rescore`, `audit-verify`
  (each `haidr-tix scheduler run-once --job <name>`, parallelism 1, no retries) and `migrate`;
- Cloud Scheduler jobs calling the Cloud Run Jobs `:run` API with OAuth;
- a Cloud Monitoring alert on failed job executions.

```bash
cd deployments/gcp
terraform init
export TF_VAR_taxii_writer_password='<TAXII_WRITER_PASSWORD>'
terraform plan -var project_id=<PROJECT_ID> -var region=<REGION> -var image=<IMAGE> \
  -var taxii_api_root_url=https://taxii.example.org/taxii2/<API_ROOT_ID>/ -out tfplan
terraform apply tfplan
gcloud run jobs execute "$(terraform output -raw migrate_job)" --region <REGION> --wait
```

The feed fills itself: `indicators` ingests the enabled sources every 4 hours and
`publish` approves eligible intelligence and publishes the four `haidr-*` collections to
`taxii_api_root_url` every hour. Only the publish job gets the TAXII writer settings,
and only its service account can read the writer password. With the bundled OpenTAXII
image the API root id is `b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b`. To fill the feed straight
away, run `gcloud run jobs execute haidr-tix-indicators --wait` and then
`haidr-tix-publish`; the publish execution's log ends with `publish: success`. See
[Check the feed](../../docs/DEPLOYMENT.md#check-the-feed).

The application's PostgreSQL advisory lock is the single-writer guarantee; a job that
cannot take it exits 75, which the container command reports as success. Job storage is
ephemeral (`/tmp/haidr-tix`); the registry is durable in Cloud SQL. Mount a Cloud Storage
or Filestore volume if raw artifacts and exports must persist.

Host the TAXII server as a Cloud Run **service** (OpenTAXII image) with HTTPS, or use any
compliant TAXII 2.1 server. Put Cloud Armor in front of public endpoints.

The API is not part of this template. Deploying it as a Cloud Run service behind an
external HTTPS load balancer with Cloud Armor is described step by step in
[docs/cloud/GCP.md](../../docs/cloud/GCP.md).

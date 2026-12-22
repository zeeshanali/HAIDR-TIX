# Option D: AWS (ECS Fargate + EventBridge Scheduler)

> **Status: not integration-tested.** `terraform fmt`, `validate` and tflint pass in CI;
> `plan`/`apply` have not been run by the project (no AWS account was used). Review before applying.
>
> **Cost warning:** creates **paid** resources: RDS PostgreSQL, Fargate tasks, CloudWatch
> logs/metrics, Secrets Manager secrets, and an internal ALB if `create_api_service=true`.
> The tasks also need outbound internet access (NAT gateway, which is billed hourly).

| File | Contents |
|---|---|
| `versions.tf` | providers (aws, random) |
| `variables.tf` | inputs: image, VPC, private subnets, schedules, TAXII target |
| `main.tf` | security groups, RDS PostgreSQL 16 (encrypted, private, 14-day backups, deletion protection), Secrets Manager, IAM, CloudWatch log group + error alarm, ECS cluster, job task definitions, EventBridge Scheduler schedules (`flexible_time_window = OFF`, no retries) |
| `api.tf` | optional API service behind an internal HTTPS-only ALB (`api_certificate_arn`) |
| `outputs.tf` | endpoints, migration task definition |

## Use

```bash
cd deployments/aws
terraform init
export TF_VAR_api_keys_yaml="$(cat api-keys.yaml)"   # optional, digests only
export TF_VAR_taxii_writer_password='<TAXII_WRITER_PASSWORD>'
terraform plan -var region=<REGION> -var image=<IMAGE> -var vpc_id=<VPC_ID> \
  -var 'private_subnet_ids=["<SUBNET_ID_A>","<SUBNET_ID_B>"]' \
  -var taxii_api_root_url=https://taxii.example.org/taxii2/<API_ROOT_ID>/ -out tfplan
terraform apply tfplan
# run migrations once per upgrade:
aws ecs run-task --cluster haidr-tix --launch-type FARGATE \
  --task-definition $(terraform output -raw migrate_task_definition) \
  --network-configuration 'awsvpcConfiguration={subnets=[<SUBNET_ID_A>],securityGroups=[<TASKS_SECURITY_GROUP_ID>],assignPublicIp=DISABLED}'
```

## The feed fills itself

One task definition and EventBridge schedule per job, each running
`haidr-tix scheduler run-once --job <name>`: indicators (every 4 h), rules (daily),
publish (hourly), expire (every 4 h), rescore and audit-verify (daily). The publish job
approves eligible intelligence and publishes the four `haidr-*` collections to
`taxii_api_root_url`; it is the only task definition that receives the TAXII writer
username and password. With the bundled OpenTAXII image the API root id is
`b75be7c3-b4a6-5cdc-acc8-e7a988fcb29b`. The publish task's CloudWatch log ends with
`publish: success`. See [Check the feed](../../docs/DEPLOYMENT.md#check-the-feed).

## Concurrency

EventBridge Scheduler can start schedules close together. The application's PostgreSQL
advisory lock is the single-writer guarantee: a task that cannot take it exits 75, which
the container command reports as success.

## Notes

- Containers run as uid 10001 with a read-only root filesystem and all capabilities
  dropped. Fargate task storage is ephemeral; the registry lives in RDS. Mount EFS at
  `/var/lib/haidr-tix` if raw artifacts and exports must persist between runs.
- Host the TAXII server (OpenTAXII image) as an additional ECS service behind a public
  HTTPS ALB with AWS WAF, or use any compliant TAXII 2.1 server.

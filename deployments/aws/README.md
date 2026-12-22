# Option D: AWS (ECS Fargate + EventBridge Scheduler)

> **Status: not integration-tested.** `terraform validate`/`plan` have not been run by the
> project (no AWS account or Terraform binary was used). Review before applying.
>
> **Cost warning:** creates **paid** resources: RDS PostgreSQL, Fargate tasks, CloudWatch
> logs/metrics, Secrets Manager secrets, and an internal ALB if `create_api_service=true`.
> The tasks also need outbound internet access (NAT gateway, which is billed hourly).

| File | Contents |
|---|---|
| `versions.tf` | providers (aws, random) |
| `variables.tf` | inputs: image, VPC, private subnets, schedules, TAXII target |
| `main.tf` | security groups, RDS PostgreSQL 16 (encrypted, private, 14-day backups, deletion protection), Secrets Manager, IAM, CloudWatch log group + error alarm, ECS cluster, job task definitions, EventBridge Scheduler schedules (`flexible_time_window = OFF`, no retries) |
| `api.tf` | optional API service behind an internal ALB |
| `outputs.tf` | endpoints, migration task definition |

## Use

```bash
cd deployments/aws
terraform init
export TF_VAR_api_keys_yaml="$(cat api-keys.yaml)"   # optional, digests only
terraform plan -var region=<REGION> -var image=<IMAGE> -var vpc_id=<VPC_ID> \
  -var 'private_subnet_ids=["<SUBNET_ID_A>","<SUBNET_ID_B>"]' -out tfplan
terraform apply tfplan
# run migrations once per upgrade:
aws ecs run-task --cluster haidr-tix --launch-type FARGATE \
  --task-definition $(terraform output -raw migrate_task_definition) \
  --network-configuration 'awsvpcConfiguration={subnets=[<SUBNET_ID_A>],securityGroups=[<TASKS_SECURITY_GROUP_ID>],assignPublicIp=DISABLED}'
```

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

data "aws_vpc" "this" {
  id = var.vpc_id
}

locals {
  db_name = "haidr_tix"
  db_user = "haidr_tix"
  # One task definition and schedule per key of var.schedules; each runs
  # `haidr-tix scheduler run-once --job <key>`. The feed fills itself: indicators every
  # 4 h; publish hourly (auto-approval, then publication of the four haidr-* collections
  # to var.taxii_api_root_url); rescore applies recency decay and policy/exclusion
  # changes; audit-verify checks the hash chain (read-only). Exit code 75 (lock held) is
  # reported as success.
  job_names = keys(var.schedules)
}

# ------------------------------------------------------------------ security groups
resource "aws_security_group" "tasks" {
  name        = "${var.name}-tasks"
  description = "HAIDR-TIX tasks: egress HTTPS and PostgreSQL only"
  vpc_id      = var.vpc_id

  egress {
    description = "HTTPS to intelligence sources and the TAXII server"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    description = "PostgreSQL inside the VPC"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.this.cidr_block]
  }
}

resource "aws_security_group" "db" {
  name        = "${var.name}-db"
  description = "HAIDR-TIX PostgreSQL: only from HAIDR-TIX tasks"
  vpc_id      = var.vpc_id

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.tasks.id]
  }
}

# ---------------------------------------------------------------------------- RDS
resource "random_password" "db" {
  length  = 32
  special = false
}

resource "aws_db_subnet_group" "this" {
  name       = var.name
  subnet_ids = var.private_subnet_ids
}

resource "aws_db_instance" "this" {
  identifier                   = var.name
  engine                       = "postgres"
  engine_version               = "16"
  instance_class               = var.db_instance_class
  allocated_storage            = 20
  max_allocated_storage        = 100
  storage_encrypted            = true
  db_name                      = local.db_name
  username                     = local.db_user
  password                     = random_password.db.result
  db_subnet_group_name         = aws_db_subnet_group.this.name
  vpc_security_group_ids       = [aws_security_group.db.id]
  publicly_accessible          = false
  backup_retention_period      = 14
  deletion_protection          = true
  skip_final_snapshot          = false
  final_snapshot_identifier    = "${var.name}-final"
  performance_insights_enabled = true
  auto_minor_version_upgrade   = true
}

# --------------------------------------------------------------- Secrets Manager
resource "aws_secretsmanager_secret" "database_url" {
  name                    = "${var.name}/database-url"
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "database_url" {
  secret_id = aws_secretsmanager_secret.database_url.id
  # sslmode=require encrypts but does not authenticate the server: RDS certificates chain
  # to the Amazon RDS CAs, which are not in the image's system CA store. To verify, add
  # the RDS CA bundle to a derived image and set database_sslmode = "verify-full" and
  # database_sslrootcert.
  secret_string = "postgresql+psycopg://${local.db_user}:${random_password.db.result}@${aws_db_instance.this.address}:5432/${local.db_name}?sslmode=${var.database_sslmode}${var.database_sslrootcert == "" ? "" : "&sslrootcert=${var.database_sslrootcert}"}"
}

resource "aws_secretsmanager_secret" "taxii_password" {
  name                    = "${var.name}/taxii-writer-password"
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "taxii_password" {
  secret_id     = aws_secretsmanager_secret.taxii_password.id
  secret_string = var.taxii_writer_password == "" ? "unset" : var.taxii_writer_password
}

# Dashboard session secret and API key digests (used by the optional API service).
resource "random_password" "session" {
  length  = 48
  special = false
}

resource "aws_secretsmanager_secret" "session_secret" {
  name                    = "${var.name}/session-secret"
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "session_secret" {
  secret_id     = aws_secretsmanager_secret.session_secret.id
  secret_string = random_password.session.result
}

resource "aws_secretsmanager_secret" "api_keys" {
  name                    = "${var.name}/api-keys"
  description             = "API key digest file (SHA-256 digests only, never plain keys)"
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "api_keys" {
  secret_id     = aws_secretsmanager_secret.api_keys.id
  secret_string = var.api_keys_yaml == "" ? "keys: []" : var.api_keys_yaml
}

# ------------------------------------------------------------------------- IAM
data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${var.name}-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "read_secrets" {
  statement {
    actions = ["secretsmanager:GetSecretValue"]
    resources = [
      aws_secretsmanager_secret.database_url.arn,
      aws_secretsmanager_secret.taxii_password.arn,
      aws_secretsmanager_secret.session_secret.arn,
      aws_secretsmanager_secret.api_keys.arn,
    ]
  }
}

resource "aws_iam_role_policy" "read_secrets" {
  name   = "read-secrets"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.read_secrets.json
}

# Task role: the application needs no AWS API access.
resource "aws_iam_role" "task" {
  name               = "${var.name}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

# ---------------------------------------------------------------- CloudWatch
resource "aws_cloudwatch_log_group" "this" {
  name              = "/ecs/${var.name}"
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_metric_filter" "errors" {
  name           = "${var.name}-errors"
  log_group_name = aws_cloudwatch_log_group.this.name
  pattern        = "{ $.level = \"error\" }"
  metric_transformation {
    name      = "HaidrTixErrors"
    namespace = "HAIDR-TIX"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "errors" {
  alarm_name          = "${var.name}-errors"
  namespace           = "HAIDR-TIX"
  metric_name         = "HaidrTixErrors"
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 5
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_description   = "HAIDR-TIX logged 5+ errors in an hour (source failures, publication failures...)."
}

# -------------------------------------------------------------------------- ECS
resource "aws_ecs_cluster" "this" {
  name = var.name
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

locals {
  common_env = [
    { name = "HAIDR_TIX_ENVIRONMENT", value = "production" },
    { name = "HAIDR_TIX_DATA_DIR", value = "/var/lib/haidr-tix" },
    { name = "HAIDR_TIX_LOG_JSON", value = "true" },
  ]
  common_secrets = [
    { name = "HAIDR_TIX_DATABASE_URL", valueFrom = aws_secretsmanager_secret.database_url.arn },
  ]
  # TAXII writer settings and password: the publish task definition only.
  taxii_writer_env = [
    { name = "HAIDR_TIX_TAXII_DISCOVERY_URL", value = var.taxii_discovery_url },
    { name = "HAIDR_TIX_TAXII_API_ROOT_URL", value = var.taxii_api_root_url },
    { name = "HAIDR_TIX_TAXII_USERNAME", value = var.taxii_writer_username },
  ]
  taxii_writer_secrets = [
    { name = "HAIDR_TIX_TAXII_PASSWORD", valueFrom = aws_secretsmanager_secret.taxii_password.arn },
  ]
  log_config = {
    logDriver = "awslogs"
    options = {
      awslogs-group         = aws_cloudwatch_log_group.this.name
      awslogs-region        = var.region
      awslogs-stream-prefix = "haidr-tix"
    }
  }
  container_security = {
    user                   = "10001:10001"
    readonlyRootFilesystem = true
    linuxParameters        = { capabilities = { drop = ["ALL"] }, initProcessEnabled = true }
    mountPoints = [
      { sourceVolume = "data", containerPath = "/var/lib/haidr-tix" },
      { sourceVolume = "tmp", containerPath = "/tmp" },
    ]
  }
}

resource "aws_ecs_task_definition" "job" {
  for_each                 = toset(concat(local.job_names, ["migrate"]))
  family                   = "${var.name}-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }
  volume {
    name = "data"
  }
  volume {
    name = "tmp"
  }
  container_definitions = jsonencode([merge(local.container_security, {
    name      = "job"
    image     = var.image
    essential = true
    # Exit 75 = skipped (single-writer lock held) -> success.
    entryPoint = each.key == "migrate" ? null : ["/bin/sh", "-c"]
    command = each.key == "migrate" ? ["db", "upgrade"] : [
      "haidr-tix scheduler run-once --job ${each.key}; rc=$?; if [ $rc -eq 75 ]; then exit 0; fi; exit $rc"
    ]
    environment = concat(
      local.common_env,
      [{ name = "HAIDR_TIX_HEALTHCHECK_URL", value = "none" }],
      each.key == "publish" ? local.taxii_writer_env : [],
    )
    secrets          = concat(local.common_secrets, each.key == "publish" ? local.taxii_writer_secrets : [])
    logConfiguration = local.log_config
  })])
}

# ------------------------------------------------------ EventBridge Scheduler
data "aws_iam_policy_document" "scheduler_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  name               = "${var.name}-scheduler"
  assume_role_policy = data.aws_iam_policy_document.scheduler_assume.json
}

data "aws_iam_policy_document" "scheduler_run" {
  statement {
    actions   = ["ecs:RunTask"]
    resources = [for k in local.job_names : aws_ecs_task_definition.job[k].arn_without_revision]
  }
  statement {
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.execution.arn, aws_iam_role.task.arn]
  }
}

resource "aws_iam_role_policy" "scheduler_run" {
  name   = "run-tasks"
  role   = aws_iam_role.scheduler.id
  policy = data.aws_iam_policy_document.scheduler_run.json
}

resource "aws_scheduler_schedule" "job" {
  for_each                     = var.schedules
  name                         = "${var.name}-${each.key}"
  schedule_expression          = each.value
  schedule_expression_timezone = "UTC"
  flexible_time_window {
    mode = "OFF"
  }
  target {
    arn      = aws_ecs_cluster.this.arn
    role_arn = aws_iam_role.scheduler.arn
    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.job[each.key].arn_without_revision
      launch_type         = "FARGATE"
      task_count          = 1
      network_configuration {
        subnets          = var.private_subnet_ids
        security_groups  = [aws_security_group.tasks.id]
        assign_public_ip = false
      }
    }
    retry_policy {
      maximum_retry_attempts = 0
    }
  }
}

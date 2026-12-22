# Optional: API service behind an INTERNAL Application Load Balancer with HTTPS only
# (ACM certificate in var.api_certificate_arn; port 80 redirects to 443). Add AWS WAF
# before exposing anything publicly.

resource "aws_security_group" "alb" {
  count       = var.create_api_service ? 1 : 0
  name        = "${var.name}-alb"
  description = "Internal ALB for the HAIDR-TIX API"
  vpc_id      = var.vpc_id
  ingress {
    description = "HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.this.cidr_block]
  }
  ingress {
    description = "HTTP, redirected to HTTPS"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.this.cidr_block]
  }
  egress {
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.this.cidr_block]
  }
}

resource "aws_security_group_rule" "tasks_from_alb" {
  count                    = var.create_api_service ? 1 : 0
  type                     = "ingress"
  from_port                = 8000
  to_port                  = 8000
  protocol                 = "tcp"
  security_group_id        = aws_security_group.tasks.id
  source_security_group_id = aws_security_group.alb[0].id
}

resource "aws_lb" "api" {
  count                      = var.create_api_service ? 1 : 0
  name                       = "${var.name}-api"
  internal                   = true
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb[0].id]
  subnets                    = var.private_subnet_ids
  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "api" {
  count       = var.create_api_service ? 1 : 0
  name        = "${var.name}-api"
  port        = 8000
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = var.vpc_id
  health_check {
    path    = "/readyz"
    matcher = "200"
  }
}

resource "aws_lb_listener" "api" {
  count             = var.create_api_service ? 1 : 0
  load_balancer_arn = aws_lb.api[0].arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.api_certificate_arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api[0].arn
  }
  lifecycle {
    precondition {
      condition     = var.api_certificate_arn != ""
      error_message = "create_api_service = true needs api_certificate_arn (an ACM certificate for the API's DNS name)."
    }
  }
}

resource "aws_lb_listener" "api_redirect" {
  count             = var.create_api_service ? 1 : 0
  load_balancer_arn = aws_lb.api[0].arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_ecs_task_definition" "api" {
  count                    = var.create_api_service ? 1 : 0
  family                   = "${var.name}-api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn
  volume {
    name = "data"
  }
  volume {
    name = "tmp"
  }
  container_definitions = jsonencode([merge(local.container_security, {
    name      = "api"
    image     = var.image
    essential = true
    # ECS cannot mount a Secrets Manager value as a file, so the API key digests are
    # written to the task's writable /tmp volume before the API starts.
    entryPoint   = ["/bin/sh", "-c"]
    command      = ["umask 077 && printf '%s\\n' \"$HAIDR_TIX_API_KEYS_YAML\" > /tmp/api-keys.yaml && unset HAIDR_TIX_API_KEYS_YAML && exec haidr-tix serve --host 0.0.0.0 --port 8000"]
    portMappings = [{ containerPort = 8000, protocol = "tcp" }]
    environment = concat(local.common_env, [
      { name = "HAIDR_TIX_API_KEYS_FILE", value = "/tmp/api-keys.yaml" },
      # Trust X-Forwarded-For only from the ALB (its nodes live in the VPC; the tasks'
      # security group admits port 8000 from the ALB only), so login throttling sees the
      # real client.
      { name = "FORWARDED_ALLOW_IPS", value = data.aws_vpc.this.cidr_block },
    ])
    secrets = concat(local.common_secrets, [
      { name = "HAIDR_TIX_SESSION_SECRET", valueFrom = aws_secretsmanager_secret.session_secret.arn },
      { name = "HAIDR_TIX_API_KEYS_YAML", valueFrom = aws_secretsmanager_secret.api_keys.arn },
    ])
    logConfiguration = local.log_config
  })])
}

resource "aws_ecs_service" "api" {
  count           = var.create_api_service ? 1 : 0
  name            = "${var.name}-api"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.api[0].arn
  desired_count   = 2
  launch_type     = "FARGATE"
  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.tasks.id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.api[0].arn
    container_name   = "api"
    container_port   = 8000
  }
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
}

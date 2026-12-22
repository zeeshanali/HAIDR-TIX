output "cluster_arn" {
  value = aws_ecs_cluster.this.arn
}

output "db_endpoint" {
  value = aws_db_instance.this.address
}

output "migrate_task_definition" {
  value       = aws_ecs_task_definition.job["migrate"].arn
  description = "Run once per upgrade: aws ecs run-task --launch-type FARGATE --task-definition <this> ..."
}

output "api_internal_url" {
  value = var.create_api_service ? "http://${aws_lb.api[0].dns_name}" : null
}

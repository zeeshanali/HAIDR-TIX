variable "region" {
  type        = string
  description = "AWS region."
  default     = "eu-west-1"
}

variable "name" {
  type        = string
  description = "Name prefix for resources."
  default     = "haidr-tix"
}

variable "image" {
  type        = string
  description = "Container image, e.g. <account>.dkr.ecr.<region>.amazonaws.com/haidr-tix:0.1.0"
}

variable "vpc_id" {
  type        = string
  description = "Existing VPC id."
}

variable "private_subnet_ids" {
  type        = list(string)
  description = "Private subnets with outbound internet (NAT) for tasks and RDS."
}

variable "taxii_discovery_url" {
  type        = string
  description = "TAXII 2.1 discovery URL (HTTPS), e.g. https://taxii.example.org/taxii2/."
  default     = ""
}

variable "taxii_api_root_url" {
  type        = string
  description = "TAXII API root URL (HTTPS) the hourly publish job writes to, e.g. https://taxii.example.org/taxii2/<api-root-id>/. Empty: the job still auto-approves but skips publication."
  default     = ""
}

variable "taxii_writer_username" {
  type        = string
  description = "TAXII writer account name (write access to the haidr-* collections)."
  default     = "haidr-publisher"
}

variable "taxii_writer_password" {
  type        = string
  description = "TAXII writer password (stored in Secrets Manager; injected into the publish task only)."
  default     = ""
  sensitive   = true
}

variable "schedules" {
  type        = map(string)
  description = "EventBridge Scheduler cron expressions (UTC) per job."
  default = {
    indicators     = "cron(5 */4 * * ? *)"
    rules          = "cron(20 3 * * ? *)"
    publish        = "cron(25 * * * ? *)"
    expire         = "cron(35 1/4 * * ? *)"
    rescore        = "cron(50 2 * * ? *)"
    "audit-verify" = "cron(50 5 * * ? *)"
  }
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.micro"
}

variable "create_api_service" {
  type        = bool
  description = "Run the API as an ECS service behind an internal ALB."
  default     = false
}

variable "api_certificate_arn" {
  type        = string
  description = "ACM certificate ARN for the API's HTTPS listener (required when create_api_service = true)."
  default     = ""
}

variable "database_sslmode" {
  type        = string
  description = "libpq sslmode for the RDS connection. verify-full also needs database_sslrootcert: the RDS CA bundle is not in the image's system CA store."
  default     = "require"
  validation {
    condition     = contains(["require", "verify-ca", "verify-full"], var.database_sslmode)
    error_message = "database_sslmode must be require, verify-ca or verify-full."
  }
}

variable "database_sslrootcert" {
  type        = string
  description = "Path, inside the image, of the RDS CA bundle (global-bundle.pem) for verify-ca / verify-full. Empty: none."
  default     = ""
}

variable "log_retention_days" {
  type    = number
  default = 30
}

variable "api_keys_yaml" {
  description = "Content of the API key digest file from `haidr-tix api-keys create --file` (SHA-256 digests only). Pass via TF_VAR_api_keys_yaml."
  type        = string
  default     = ""
  sensitive   = true
}

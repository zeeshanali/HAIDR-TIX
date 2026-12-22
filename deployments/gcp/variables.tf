variable "project_id" {
  type = string
}

variable "region" {
  type    = string
  default = "europe-west1"
}

variable "name" {
  type    = string
  default = "haidr-tix"
}

variable "image" {
  type        = string
  description = "Container image, e.g. <region>-docker.pkg.dev/<project>/<repo>/haidr-tix:0.1.0"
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
  description = "TAXII writer password (Secret Manager; readable by the publish job's service account only)."
  default     = ""
  sensitive   = true
}

variable "schedules" {
  type        = map(string)
  description = "Cloud Scheduler cron expressions (UTC) per job."
  default = {
    indicators     = "5 */4 * * *"
    rules          = "20 3 * * *"
    publish        = "25 * * * *"
    expire         = "35 1-23/4 * * *"
    rescore        = "50 2 * * *"
    "audit-verify" = "50 5 * * *"
  }
}

variable "jobs_subnet_cidr" {
  type        = string
  description = "Subnet for the Cloud Run Jobs' Direct VPC egress (reaches Cloud SQL's private IP)."
  default     = "10.60.0.0/24"
}

variable "db_tier" {
  type    = string
  default = "db-custom-1-3840"
}

variable "alert_notification_channels" {
  type        = list(string)
  description = "Cloud Monitoring notification channel ids for job-failure alerts."
  default     = []
}

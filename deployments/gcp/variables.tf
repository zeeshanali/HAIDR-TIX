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
  type    = string
  default = ""
}

variable "taxii_writer_password" {
  type      = string
  default   = ""
  sensitive = true
}

variable "schedules" {
  type        = map(string)
  description = "Cloud Scheduler cron expressions (UTC) per job."
  default = {
    indicators     = "5 */4 * * *"
    rules          = "20 3 * * *"
    expire         = "35 1-23/4 * * *"
    rescore        = "50 2 * * *"
    "audit-verify" = "50 5 * * *"
  }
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

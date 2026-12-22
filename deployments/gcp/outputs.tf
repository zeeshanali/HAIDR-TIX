output "sql_connection_name" {
  value = google_sql_database_instance.this.connection_name
}

output "migrate_job" {
  value       = google_cloud_run_v2_job.job["migrate"].name
  description = "Run once per upgrade: gcloud run jobs execute <this> --region <region> --wait"
}

output "app_service_account" {
  description = "Service account email for the optional Cloud Run API service."
  value       = google_service_account.app.email
}

output "network" {
  description = "VPC network for Direct VPC egress (the optional Cloud Run API service needs it to reach Cloud SQL)."
  value       = google_compute_network.this.name
}

output "jobs_subnet" {
  description = "Subnet for Direct VPC egress."
  value       = google_compute_subnetwork.jobs.name
}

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

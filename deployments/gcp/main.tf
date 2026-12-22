locals {
  db_name = "haidr_tix"
  db_user = "haidr_tix"
  # One Cloud Run Job and schedule per key of var.schedules; each runs
  # `haidr-tix scheduler run-once --job <key>`. The feed fills itself: indicators every
  # 4 h; publish hourly (auto-approval, then publication of the four haidr-* collections
  # to var.taxii_api_root_url); rescore applies recency decay and policy/exclusion
  # changes; audit-verify checks the hash chain (read-only). Exit code 75 (lock held) is
  # reported as success.
  job_names = keys(var.schedules)
  # TAXII writer settings: the publish job only (its own service account reads the
  # writer password; the other jobs cannot).
  taxii_writer_env = {
    HAIDR_TIX_TAXII_DISCOVERY_URL = var.taxii_discovery_url
    HAIDR_TIX_TAXII_API_ROOT_URL  = var.taxii_api_root_url
    HAIDR_TIX_TAXII_USERNAME      = var.taxii_writer_username
  }
}

resource "google_project_service" "apis" {
  for_each           = toset(["run.googleapis.com", "cloudscheduler.googleapis.com", "sqladmin.googleapis.com", "secretmanager.googleapis.com", "monitoring.googleapis.com", "compute.googleapis.com", "servicenetworking.googleapis.com"])
  service            = each.key
  disable_on_destroy = false
}

# ------------------------------------------------------------ service accounts
resource "google_service_account" "app" {
  account_id   = "${var.name}-app"
  display_name = "HAIDR-TIX application"
}

resource "google_service_account" "publisher" {
  account_id   = "${var.name}-publisher"
  display_name = "HAIDR-TIX publish job (TAXII writer)"
}

resource "google_service_account" "scheduler" {
  account_id   = "${var.name}-scheduler"
  display_name = "HAIDR-TIX Cloud Scheduler invoker"
}

# ------------------------------------------------------------------- network
# Cloud SQL has a private IP only. The jobs reach it through Direct VPC egress on this
# subnet (private ranges only; public HTTPS to the sources leaves Cloud Run directly).
resource "google_compute_network" "this" {
  name                    = var.name
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "jobs" {
  name                     = "${var.name}-jobs"
  region                   = var.region
  network                  = google_compute_network.this.id
  ip_cidr_range            = var.jobs_subnet_cidr
  private_ip_google_access = true
}

# Private services access: the peering range Cloud SQL takes its private IP from.
resource "google_compute_global_address" "sql" {
  name          = "${var.name}-sql"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 20
  network       = google_compute_network.this.id
}

resource "google_service_networking_connection" "sql" {
  network                 = google_compute_network.this.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.sql.name]
}

# ------------------------------------------------------------------- Cloud SQL
resource "random_password" "db" {
  length  = 32
  special = false
}

resource "google_sql_database_instance" "this" {
  name             = var.name
  database_version = "POSTGRES_16"
  region           = var.region
  depends_on       = [google_project_service.apis, google_service_networking_connection.sql]
  settings {
    tier              = var.db_tier
    availability_type = "ZONAL"
    disk_autoresize   = true
    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      backup_retention_settings {
        retained_backups = 14
      }
    }
    ip_configuration {
      ipv4_enabled    = false # private IP only: no public endpoint
      private_network = google_compute_network.this.id
      ssl_mode        = "ENCRYPTED_ONLY"
    }
  }
  deletion_protection = true
}

resource "google_sql_database" "this" {
  name     = local.db_name
  instance = google_sql_database_instance.this.name
}

resource "google_sql_user" "this" {
  name     = local.db_user
  instance = google_sql_database_instance.this.name
  password = random_password.db.result
}

# --------------------------------------------------------------- Secret Manager
resource "google_secret_manager_secret" "database_url" {
  secret_id = "${var.name}-database-url"
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "database_url" {
  secret = google_secret_manager_secret.database_url.id
  # TLS is enforced by the server (ENCRYPTED_ONLY); sslmode=require does not authenticate
  # the server, whose certificate comes from the instance's own CA. To verify it, put
  # that CA (google_sql_database_instance.this.server_ca_cert) in the image and use
  # sslmode=verify-ca with sslrootcert.
  secret_data = "postgresql+psycopg://${local.db_user}:${random_password.db.result}@${google_sql_database_instance.this.private_ip_address}:5432/${local.db_name}?sslmode=require"
}

resource "google_secret_manager_secret" "taxii_password" {
  secret_id = "${var.name}-taxii-writer-password"
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "taxii_password" {
  secret      = google_secret_manager_secret.taxii_password.id
  secret_data = var.taxii_writer_password == "" ? "unset" : var.taxii_writer_password
}

resource "google_secret_manager_secret_iam_member" "app" {
  for_each = {
    "app-db"        = [google_secret_manager_secret.database_url.id, google_service_account.app.email]
    "publish-db"    = [google_secret_manager_secret.database_url.id, google_service_account.publisher.email]
    "publish-taxii" = [google_secret_manager_secret.taxii_password.id, google_service_account.publisher.email]
  }
  secret_id = each.value[0]
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${each.value[1]}"
}

# ------------------------------------------------------------- Cloud Run Jobs
resource "google_cloud_run_v2_job" "job" {
  for_each   = toset(concat(local.job_names, ["migrate"]))
  name       = "${var.name}-${each.key}"
  location   = var.region
  depends_on = [google_project_service.apis, google_secret_manager_secret_iam_member.app]

  template {
    parallelism = 1
    task_count  = 1
    template {
      service_account = each.key == "publish" ? google_service_account.publisher.email : google_service_account.app.email
      timeout         = each.key == "migrate" ? "900s" : "3600s"
      max_retries     = 0
      vpc_access {
        network_interfaces {
          network    = google_compute_network.this.id
          subnetwork = google_compute_subnetwork.jobs.id
        }
        egress = "PRIVATE_RANGES_ONLY"
      }
      containers {
        image = var.image
        # Exit 75 = skipped (single-writer lock held) -> success.
        command = each.key == "migrate" ? null : ["/bin/sh", "-c"]
        args = each.key == "migrate" ? ["db", "upgrade"] : [
          "haidr-tix scheduler run-once --job ${each.key}; rc=$?; if [ $rc -eq 75 ]; then exit 0; fi; exit $rc"
        ]
        resources {
          limits = { cpu = "1", memory = "1Gi" }
        }
        env {
          name  = "HAIDR_TIX_ENVIRONMENT"
          value = "production"
        }
        env {
          name  = "HAIDR_TIX_LOG_JSON"
          value = "true"
        }
        env {
          name  = "HAIDR_TIX_DATA_DIR"
          value = "/tmp/haidr-tix"
        }
        env {
          name  = "HAIDR_TIX_HEALTHCHECK_URL"
          value = "none"
        }
        dynamic "env" {
          for_each = each.key == "publish" ? local.taxii_writer_env : {}
          content {
            name  = env.key
            value = env.value
          }
        }
        env {
          name = "HAIDR_TIX_DATABASE_URL"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.database_url.secret_id
              version = "latest"
            }
          }
        }
        dynamic "env" {
          for_each = each.key == "publish" ? [google_secret_manager_secret.taxii_password.secret_id] : []
          content {
            name = "HAIDR_TIX_TAXII_PASSWORD"
            value_source {
              secret_key_ref {
                secret  = env.value
                version = "latest"
              }
            }
          }
        }
      }
    }
  }
}

# ------------------------------------------------------------ Cloud Scheduler
resource "google_cloud_run_v2_job_iam_member" "invoker" {
  for_each = toset(local.job_names)
  name     = google_cloud_run_v2_job.job[each.key].name
  location = var.region
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.scheduler.email}"
}

resource "google_cloud_scheduler_job" "job" {
  for_each  = var.schedules
  name      = "${var.name}-${each.key}"
  region    = var.region
  schedule  = each.value
  time_zone = "Etc/UTC"
  retry_config {
    retry_count = 0
  }
  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/projects/${var.project_id}/locations/${var.region}/jobs/${google_cloud_run_v2_job.job[each.key].name}:run"
    oauth_token {
      service_account_email = google_service_account.scheduler.email
    }
  }
  depends_on = [google_cloud_run_v2_job_iam_member.invoker]
}

# ------------------------------------------------------------ Cloud Monitoring
resource "google_monitoring_alert_policy" "job_failures" {
  display_name = "HAIDR-TIX job executions failed"
  combiner     = "OR"
  conditions {
    display_name = "Failed Cloud Run job executions"
    condition_threshold {
      filter          = "resource.type = \"cloud_run_job\" AND metric.type = \"run.googleapis.com/job/completed_execution_count\" AND metric.labels.result = \"failed\" AND resource.labels.job_name = starts_with(\"${var.name}-\")"
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period   = "3600s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }
  notification_channels = var.alert_notification_channels
  depends_on            = [google_project_service.apis]
}

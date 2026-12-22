# HAIDR-TIX on Google Cloud (deployment Option E).
# STATUS: `terraform fmt`, `validate` and tflint pass in CI; NOT integration-tested
# (never applied by the project).
# Applying creates PAID resources (Cloud SQL, Cloud Run, Cloud Scheduler, Secret Manager).
terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.30, < 7.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.6"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

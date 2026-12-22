# HAIDR-TIX on Google Cloud (deployment Option E).
# STATUS: NOT integration-tested; `terraform validate` has not been run by the project.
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

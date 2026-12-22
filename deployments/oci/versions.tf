# HAIDR-TIX on Oracle Cloud Infrastructure (Option G).
# Status: `terraform fmt`, `validate` and tflint pass in CI; NOT integration-tested (`plan`
# and `apply` have not been run by the project). Review every resource before applying in
# your own tenancy.

terraform {
  required_version = ">= 1.6"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0, < 8.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.6"
    }
  }
}

provider "oci" {
  region = var.region
  # Authentication comes from ~/.oci/config, an API key, instance principal or
  # Cloud Shell. Never put credentials or OCIDs in this repository.
}

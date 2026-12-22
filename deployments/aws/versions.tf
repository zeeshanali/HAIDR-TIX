# HAIDR-TIX on AWS (deployment Option D).
# STATUS: `terraform fmt`, `validate` and tflint pass in CI; NOT integration-tested
# (never applied by the project).
# Applying creates PAID resources (RDS, Fargate, NAT/ALB if enabled, CloudWatch).
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.60, < 7.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.6"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project   = "haidr-tix"
      Ecosystem = "https://haidr.net"
    }
  }
}

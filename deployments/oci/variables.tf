variable "region" {
  description = "OCI region identifier, e.g. eu-frankfurt-1."
  type        = string
}

variable "compartment_ocid" {
  description = "Compartment for every resource (<COMPARTMENT_OCID>). Pass via TF_VAR_compartment_ocid; never commit it."
  type        = string
}

variable "name" {
  description = "Prefix for resource display names."
  type        = string
  default     = "haidr-tix"
}

variable "image" {
  description = "Container image, pinned by version or digest."
  type        = string
  default     = "ghcr.io/zeeshanali/haidr-tix:0.1.0"
}

variable "vcn_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

variable "private_subnet_cidr" {
  type    = string
  default = "10.42.1.0/24"
}

variable "public_subnet_cidr" {
  type    = string
  default = "10.42.0.0/24"
}

variable "admin_allowlist_cidrs" {
  description = "CIDRs allowed to reach the public load balancer (HTTPS). Keep this narrow; empty means no public listener rule."
  type        = list(string)
  default     = []
}

variable "create_load_balancer" {
  description = "Create a public flexible load balancer with an HTTPS listener in front of the API."
  type        = bool
  default     = false
}

variable "certificate_ocid" {
  description = "OCI Certificates certificate OCID for the HTTPS listener (<CERTIFICATE_OCID>). Required when create_load_balancer = true."
  type        = string
  default     = ""
}

variable "psql_version" {
  type    = string
  default = "16"
}

variable "psql_shape" {
  description = "OCI Database with PostgreSQL shape. Check available shapes in your region."
  type        = string
  default     = "PostgreSQL.VM.Standard.E5.Flex"
}

variable "psql_ocpus" {
  type    = number
  default = 1
}

variable "psql_memory_gbs" {
  type    = number
  default = 16
}

variable "psql_admin_username" {
  type    = string
  default = "haidrtixadmin"
}

variable "psql_database" {
  description = "Database name in the connection URL. Create a dedicated database and least-privilege role after the first apply (see README)."
  type        = string
  default     = "postgres"
}

variable "backup_retention_days" {
  type    = number
  default = 14
}

variable "container_shape" {
  type    = string
  default = "CI.Standard.E4.Flex"
}

variable "taxii_discovery_url" {
  description = "TAXII 2.1 discovery URL (HTTPS), e.g. https://taxii.example.org/taxii2/."
  type        = string
  default     = ""
}

variable "taxii_api_root_url" {
  description = "TAXII API root URL (HTTPS) the hourly publish job writes to, e.g. https://taxii.example.org/taxii2/<api-root-id>/. Empty: the job still auto-approves but skips publication."
  type        = string
  default     = ""
}

variable "taxii_username" {
  description = "TAXII writer account name (write access to the haidr-* collections)."
  type        = string
  default     = "haidr-publisher"
}

variable "taxii_password" {
  description = "TAXII writer password. Pass via TF_VAR_taxii_password; it is stored in OCI Vault and given to the publish job only."
  type        = string
  default     = ""
  sensitive   = true
}

variable "database_sslmode" {
  description = "libpq sslmode for the PostgreSQL connection. verify-ca needs database_sslrootcert: the OCI PostgreSQL CA is not in the image's system CA store."
  type        = string
  default     = "require"
  validation {
    condition     = contains(["require", "verify-ca", "verify-full"], var.database_sslmode)
    error_message = "database_sslmode must be require, verify-ca or verify-full."
  }
}

variable "database_sslrootcert" {
  description = "Path, inside the image, of the OCI PostgreSQL CA certificate for verify-ca / verify-full. Empty: none."
  type        = string
  default     = ""
}

variable "schedules" {
  description = "Cron expressions (UTC) for the scheduled jobs. A STOP action runs a few minutes before each START so a finished container instance can be started again."
  type = map(object({
    start = string
    stop  = string
  }))
  default = {
    indicators     = { start = "5 */4 * * *", stop = "0 */4 * * *" }
    rules          = { start = "20 3 * * *", stop = "15 3 * * *" }
    publish        = { start = "25 * * * *", stop = "20 * * * *" }
    expire         = { start = "35 1-23/4 * * *", stop = "30 1-23/4 * * *" }
    rescore        = { start = "50 2 * * *", stop = "45 2 * * *" }
    "audit-verify" = { start = "50 5 * * *", stop = "45 5 * * *" }
  }
}

variable "alarm_email" {
  description = "Optional email for alarm notifications. Leave empty to subscribe later."
  type        = string
  default     = ""
}

variable "freeform_tags" {
  type = map(string)
  default = {
    "app" = "haidr-tix"
  }
}

variable "api_keys_yaml" {
  description = "Content of the API key digest file (from `haidr-tix api-keys create --file`). Contains SHA-256 digests only, never plain keys."
  type        = string
  default     = ""
  sensitive   = true
}

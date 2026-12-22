# HAIDR-TIX on OCI: Vault secrets, OCI Database with PostgreSQL, Container Instances for
# the API and the scheduled jobs, OCI Resource Scheduler, Logging and Monitoring.
# Status: NOT integration-tested.

locals {
  ad_name = data.oci_identity_availability_domains.ads.availability_domains[0].name

  # sslmode=require encrypts but does not authenticate the server: OCI Database with
  # PostgreSQL certificates come from a CA that is not in the image's system store. To
  # verify, add that CA certificate to a derived image and set database_sslmode =
  # "verify-ca" (the endpoint is addressed by IP) and database_sslrootcert.
  database_url = format(
    "postgresql+psycopg://%s:%s@%s:5432/%s?sslmode=%s%s",
    var.psql_admin_username,
    random_password.db.result,
    oci_psql_db_system.this.network_details[0].primary_db_endpoint_private_ip,
    var.psql_database,
    var.database_sslmode,
    var.database_sslrootcert == "" ? "" : "&sslrootcert=${var.database_sslrootcert}",
  )

  # Settings shared by every container. Secrets are read back from OCI Vault below.
  common_env = {
    HAIDR_TIX_ENVIRONMENT  = "production"
    HAIDR_TIX_LOG_JSON     = "true"
    HAIDR_TIX_DATABASE_URL = base64decode(data.oci_secrets_secretbundle.database_url.secret_bundle_content[0].content)
  }

  # TAXII writer settings: the publish job only. Without taxii_api_root_url the job
  # still auto-approves but skips publication.
  taxii_writer_env = var.taxii_api_root_url == "" ? {} : {
    HAIDR_TIX_TAXII_DISCOVERY_URL = var.taxii_discovery_url
    HAIDR_TIX_TAXII_API_ROOT_URL  = var.taxii_api_root_url
    HAIDR_TIX_TAXII_USERNAME      = var.taxii_username
    HAIDR_TIX_TAXII_PASSWORD      = base64decode(data.oci_secrets_secretbundle.taxii_password[0].secret_bundle_content[0].content)
  }

  # Each scheduled job runs `haidr-tix scheduler run-once --job <key>`. The feed fills
  # itself: indicators every 4 h; publish hourly (auto-approval, then publication of the
  # four haidr-* collections); rescore applies recency decay and policy/exclusion
  # changes; audit-verify checks the hash chain (read-only).
  # Exit code 75 means "skipped: another writer holds the lock" and is reported as success.
  job_script = "haidr-tix scheduler run-once --job %s; rc=$?; if [ $rc -eq 75 ]; then echo 'skipped: lock held'; exit 0; fi; exit $rc"
}

# --------------------------------------------------------------------------- OCI Vault
resource "oci_kms_vault" "this" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.name}-vault"
  vault_type     = "DEFAULT"
  freeform_tags  = var.freeform_tags
}

resource "oci_kms_key" "secrets" {
  compartment_id      = var.compartment_ocid
  display_name        = "${var.name}-secrets-key"
  management_endpoint = oci_kms_vault.this.management_endpoint
  protection_mode     = "SOFTWARE"
  key_shape {
    algorithm = "AES"
    length    = 32
  }
  freeform_tags = var.freeform_tags
}

resource "random_password" "db" {
  length           = 32
  special          = true
  override_special = "_-."
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 1
}

resource "random_password" "session" {
  length  = 48
  special = false
}

resource "oci_vault_secret" "db_password" {
  compartment_id = var.compartment_ocid
  vault_id       = oci_kms_vault.this.id
  key_id         = oci_kms_key.secrets.id
  secret_name    = "${var.name}-db-password"
  secret_content {
    content_type = "BASE64"
    content      = base64encode(random_password.db.result)
  }
  freeform_tags = var.freeform_tags
}

resource "oci_vault_secret" "database_url" {
  compartment_id = var.compartment_ocid
  vault_id       = oci_kms_vault.this.id
  key_id         = oci_kms_key.secrets.id
  secret_name    = "${var.name}-database-url"
  secret_content {
    content_type = "BASE64"
    content      = base64encode(local.database_url)
  }
  freeform_tags = var.freeform_tags
}

resource "oci_vault_secret" "session_secret" {
  compartment_id = var.compartment_ocid
  vault_id       = oci_kms_vault.this.id
  key_id         = oci_kms_key.secrets.id
  secret_name    = "${var.name}-session-secret"
  secret_content {
    content_type = "BASE64"
    content      = base64encode(random_password.session.result)
  }
  freeform_tags = var.freeform_tags
}

resource "oci_vault_secret" "taxii_password" {
  count          = var.taxii_api_root_url == "" ? 0 : 1
  compartment_id = var.compartment_ocid
  vault_id       = oci_kms_vault.this.id
  key_id         = oci_kms_key.secrets.id
  secret_name    = "${var.name}-taxii-password"
  secret_content {
    content_type = "BASE64"
    content      = base64encode(var.taxii_password)
  }
  freeform_tags = var.freeform_tags
}

# Read secrets back from Vault, so a new secret version (rotation) reaches the
# containers on the next `terraform apply`.
data "oci_secrets_secretbundle" "database_url" {
  secret_id = oci_vault_secret.database_url.id
}

data "oci_secrets_secretbundle" "session_secret" {
  secret_id = oci_vault_secret.session_secret.id
}

data "oci_secrets_secretbundle" "taxii_password" {
  count     = var.taxii_api_root_url == "" ? 0 : 1
  secret_id = oci_vault_secret.taxii_password[0].id
}

# ------------------------------------------------------------ OCI Database with PostgreSQL
resource "oci_psql_db_system" "this" {
  compartment_id              = var.compartment_ocid
  display_name                = "${var.name}-psql"
  db_version                  = var.psql_version
  shape                       = var.psql_shape
  instance_ocpu_count         = var.psql_ocpus
  instance_memory_size_in_gbs = var.psql_memory_gbs
  instance_count              = 1

  network_details {
    subnet_id = oci_core_subnet.private.id
    nsg_ids   = [oci_core_network_security_group.db.id]
  }

  storage_details {
    system_type           = "OCI_OPTIMIZED_STORAGE"
    is_regionally_durable = true
  }

  credentials {
    username = var.psql_admin_username
    password_details {
      password_type = "PLAIN_TEXT"
      password      = random_password.db.result
    }
  }

  management_policy {
    backup_policy {
      kind           = "DAILY"
      backup_start   = "02:00"
      retention_days = var.backup_retention_days
    }
  }

  freeform_tags = var.freeform_tags
}

# --------------------------------------------------------------------- Container Instances
# Security context shared by every container: non-root uid 10001, read-only root filesystem.
# The data directory is ephemeral; the registry state lives in PostgreSQL.

resource "oci_container_instances_container_instance" "api" {
  compartment_id           = var.compartment_ocid
  availability_domain      = local.ad_name
  display_name             = "${var.name}-api"
  shape                    = var.container_shape
  container_restart_policy = "ALWAYS"

  shape_config {
    ocpus         = 1
    memory_in_gbs = 4
  }

  vnics {
    subnet_id             = oci_core_subnet.private.id
    nsg_ids               = [oci_core_network_security_group.app.id]
    is_public_ip_assigned = false
  }

  volumes {
    name          = "data"
    volume_type   = "EMPTYDIR"
    backing_store = "EPHEMERAL_STORAGE"
  }

  volumes {
    name        = "tmp"
    volume_type = "EMPTYDIR"
  }

  # API key digests (never plain keys), created with `haidr-tix api-keys create --file`.
  dynamic "volumes" {
    for_each = var.api_keys_yaml == "" ? [] : [1]
    content {
      name        = "api-keys"
      volume_type = "CONFIGFILE"
      configs {
        file_name = "api-keys.yaml"
        data      = base64encode(var.api_keys_yaml)
      }
    }
  }

  containers {
    display_name = "api"
    image_url    = var.image
    arguments    = ["serve", "--host", "0.0.0.0", "--port", "8000"]
    environment_variables = merge(
      local.common_env,
      {
        HAIDR_TIX_SESSION_SECRET = base64decode(data.oci_secrets_secretbundle.session_secret.secret_bundle_content[0].content)
        # Trust X-Forwarded-For only from the load balancer's subnet, so login
        # throttling sees the real client.
        FORWARDED_ALLOW_IPS = var.public_subnet_cidr
      },
      var.api_keys_yaml == "" ? {} : { HAIDR_TIX_API_KEYS_FILE = "/etc/haidr-tix/api-keys.yaml" },
    )

    security_context {
      security_context_type          = "LINUX"
      run_as_user                    = 10001
      run_as_group                   = 10001
      is_non_root_user_check_enabled = true
      is_root_file_system_readonly   = true
    }

    health_checks {
      health_check_type        = "HTTP"
      port                     = 8000
      path                     = "/healthz"
      interval_in_seconds      = 30
      timeout_in_seconds       = 5
      failure_threshold        = 3
      initial_delay_in_seconds = 20
    }

    volume_mounts {
      volume_name = "data"
      mount_path  = "/var/lib/haidr-tix"
    }

    volume_mounts {
      volume_name = "tmp"
      mount_path  = "/tmp"
    }

    dynamic "volume_mounts" {
      for_each = var.api_keys_yaml == "" ? [] : [1]
      content {
        volume_name  = "api-keys"
        mount_path   = "/etc/haidr-tix"
        is_read_only = true
      }
    }
  }

  freeform_tags = var.freeform_tags
  depends_on    = [oci_container_instances_container_instance.migrate]
}

# One-shot migration: runs `db upgrade` when created. Start it again before each upgrade.
resource "oci_container_instances_container_instance" "migrate" {
  compartment_id           = var.compartment_ocid
  availability_domain      = local.ad_name
  display_name             = "${var.name}-migrate"
  shape                    = var.container_shape
  container_restart_policy = "NEVER"

  shape_config {
    ocpus         = 1
    memory_in_gbs = 2
  }

  vnics {
    subnet_id             = oci_core_subnet.private.id
    nsg_ids               = [oci_core_network_security_group.app.id]
    is_public_ip_assigned = false
  }

  volumes {
    name          = "data"
    volume_type   = "EMPTYDIR"
    backing_store = "EPHEMERAL_STORAGE"
  }

  containers {
    display_name          = "migrate"
    image_url             = var.image
    arguments             = ["db", "upgrade"]
    environment_variables = merge(local.common_env, { HAIDR_TIX_HEALTHCHECK_URL = "none" })

    security_context {
      security_context_type          = "LINUX"
      run_as_user                    = 10001
      run_as_group                   = 10001
      is_non_root_user_check_enabled = true
      is_root_file_system_readonly   = true
    }

    volume_mounts {
      volume_name = "data"
      mount_path  = "/var/lib/haidr-tix"
    }
  }

  freeform_tags = var.freeform_tags
}

# Scheduled jobs: one container instance per job, restart policy NEVER. OCI Resource
# Scheduler stops and then starts each instance on its schedule; every start runs the job
# once. Creating the instance also runs the job once.
resource "oci_container_instances_container_instance" "job" {
  for_each = var.schedules

  compartment_id           = var.compartment_ocid
  availability_domain      = local.ad_name
  display_name             = "${var.name}-job-${each.key}"
  shape                    = var.container_shape
  container_restart_policy = "NEVER"

  shape_config {
    ocpus         = 1
    memory_in_gbs = 4
  }

  vnics {
    subnet_id             = oci_core_subnet.private.id
    nsg_ids               = [oci_core_network_security_group.app.id]
    is_public_ip_assigned = false
  }

  volumes {
    name          = "data"
    volume_type   = "EMPTYDIR"
    backing_store = "EPHEMERAL_STORAGE"
  }

  volumes {
    name        = "tmp"
    volume_type = "EMPTYDIR"
  }

  containers {
    display_name          = "job-${each.key}"
    image_url             = var.image
    command               = ["/bin/sh", "-c"]
    arguments             = [format(local.job_script, each.key)]
    environment_variables = merge(local.common_env, { HAIDR_TIX_HEALTHCHECK_URL = "none" }, each.key == "publish" ? local.taxii_writer_env : {})

    security_context {
      security_context_type          = "LINUX"
      run_as_user                    = 10001
      run_as_group                   = 10001
      is_non_root_user_check_enabled = true
      is_root_file_system_readonly   = true
    }

    volume_mounts {
      volume_name = "data"
      mount_path  = "/var/lib/haidr-tix"
    }

    volume_mounts {
      volume_name = "tmp"
      mount_path  = "/tmp"
    }
  }

  freeform_tags = var.freeform_tags
  depends_on    = [oci_container_instances_container_instance.migrate]
}

# ----------------------------------------------------------------- OCI Resource Scheduler
resource "oci_resource_scheduler_schedule" "stop" {
  for_each = var.schedules

  compartment_id     = var.compartment_ocid
  display_name       = "${var.name}-${each.key}-stop"
  description        = "Stop the finished ${each.key} job container instance before the next run"
  action             = "STOP_RESOURCE"
  recurrence_type    = "CRON"
  recurrence_details = each.value.stop
  resources {
    id = oci_container_instances_container_instance.job[each.key].id
  }
  freeform_tags = var.freeform_tags
}

resource "oci_resource_scheduler_schedule" "start" {
  for_each = var.schedules

  compartment_id     = var.compartment_ocid
  display_name       = "${var.name}-${each.key}-start"
  description        = "Run the HAIDR-TIX ${each.key} job"
  action             = "START_RESOURCE"
  recurrence_type    = "CRON"
  recurrence_details = each.value.start
  resources {
    id = oci_container_instances_container_instance.job[each.key].id
  }
  freeform_tags = var.freeform_tags
}

# Resource Scheduler acts through a resource principal that needs permission to start
# and stop container instances in this compartment, and nothing else.
resource "oci_identity_policy" "scheduler" {
  compartment_id = var.compartment_ocid
  name           = "${var.name}-resource-scheduler"
  description    = "Allow OCI Resource Scheduler to start and stop HAIDR-TIX job container instances"
  statements = [
    "Allow any-user to manage compute-container-family in compartment id ${var.compartment_ocid} where all {request.principal.type='resourceschedule'}",
    "Allow any-user to use vnics in compartment id ${var.compartment_ocid} where all {request.principal.type='resourceschedule'}",
    "Allow any-user to use subnets in compartment id ${var.compartment_ocid} where all {request.principal.type='resourceschedule'}",
    "Allow any-user to use network-security-groups in compartment id ${var.compartment_ocid} where all {request.principal.type='resourceschedule'}",
  ]
  freeform_tags = var.freeform_tags
}

# ------------------------------------------------------------- OCI Logging and Monitoring
resource "oci_logging_log_group" "this" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.name}-logs"
  description    = "HAIDR-TIX logs (see README for collecting container output)"
  freeform_tags  = var.freeform_tags
}

resource "oci_ons_notification_topic" "alerts" {
  compartment_id = var.compartment_ocid
  name           = "${var.name}-alerts"
  freeform_tags  = var.freeform_tags
}

resource "oci_ons_subscription" "email" {
  count          = var.alarm_email == "" ? 0 : 1
  compartment_id = var.compartment_ocid
  topic_id       = oci_ons_notification_topic.alerts.id
  protocol       = "EMAIL"
  endpoint       = var.alarm_email
}

# Verify metric namespaces and names in the Metrics Explorer of your region before relying
# on these alarms.
resource "oci_monitoring_alarm" "psql_cpu" {
  compartment_id        = var.compartment_ocid
  metric_compartment_id = var.compartment_ocid
  display_name          = "${var.name}-postgresql-cpu-high"
  namespace             = "oci_postgresql"
  query                 = "CpuUtilization[5m]{resourceId = \"${oci_psql_db_system.this.id}\"}.mean() > 80"
  severity              = "WARNING"
  destinations          = [oci_ons_notification_topic.alerts.id]
  is_enabled            = true
  pending_duration      = "PT15M"
  body                  = "HAIDR-TIX PostgreSQL CPU above 80% for 15 minutes."
  freeform_tags         = var.freeform_tags
}

resource "oci_monitoring_alarm" "api_down" {
  compartment_id        = var.compartment_ocid
  metric_compartment_id = var.compartment_ocid
  display_name          = "${var.name}-api-no-cpu"
  namespace             = "oci_computecontainerinstance"
  query                 = "CpuUtilization[5m]{resourceId = \"${oci_container_instances_container_instance.api.id}\"}.absent()"
  severity              = "CRITICAL"
  destinations          = [oci_ons_notification_topic.alerts.id]
  is_enabled            = true
  pending_duration      = "PT10M"
  body                  = "HAIDR-TIX API container instance reports no metrics."
  freeform_tags         = var.freeform_tags
}

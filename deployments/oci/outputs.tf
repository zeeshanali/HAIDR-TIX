output "vcn_id" {
  value = oci_core_vcn.this.id
}

output "postgresql_private_ip" {
  value = oci_psql_db_system.this.network_details[0].primary_db_endpoint_private_ip
}

output "api_private_ip" {
  value = oci_container_instances_container_instance.api.vnics[0].private_ip
}

output "migrate_container_instance_id" {
  description = "Start this instance before each upgrade to run `db upgrade`."
  value       = oci_container_instances_container_instance.migrate.id
}

output "job_container_instance_ids" {
  value = { for k, v in oci_container_instances_container_instance.job : k => v.id }
}

output "load_balancer_ip" {
  value = var.create_load_balancer ? oci_load_balancer_load_balancer.this[0].ip_address_details[0].ip_address : null
}

output "vault_id" {
  value = oci_kms_vault.this.id
}

output "alerts_topic_id" {
  value = oci_ons_notification_topic.alerts.id
}

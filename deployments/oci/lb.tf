# Optional public HTTPS entry point: OCI flexible load balancer with a certificate from
# OCI Certificates, reachable only from var.admin_allowlist_cidrs. Attach an OCI WAF
# policy to it (see README). Disabled by default.

resource "oci_load_balancer_load_balancer" "this" {
  count                      = var.create_load_balancer ? 1 : 0
  compartment_id             = var.compartment_ocid
  display_name               = "${var.name}-lb"
  shape                      = "flexible"
  subnet_ids                 = [oci_core_subnet.public.id]
  is_private                 = false
  network_security_group_ids = [oci_core_network_security_group.lb.id]

  shape_details {
    minimum_bandwidth_in_mbps = 10
    maximum_bandwidth_in_mbps = 10
  }

  freeform_tags = var.freeform_tags

  lifecycle {
    precondition {
      condition     = var.certificate_ocid != ""
      error_message = "certificate_ocid is required when create_load_balancer = true."
    }
  }
}

resource "oci_load_balancer_backend_set" "api" {
  count            = var.create_load_balancer ? 1 : 0
  load_balancer_id = oci_load_balancer_load_balancer.this[0].id
  name             = "api"
  policy           = "ROUND_ROBIN"

  health_checker {
    protocol    = "HTTP"
    port        = 8000
    url_path    = "/readyz"
    return_code = 200
  }
}

resource "oci_load_balancer_backend" "api" {
  count            = var.create_load_balancer ? 1 : 0
  load_balancer_id = oci_load_balancer_load_balancer.this[0].id
  backendset_name  = oci_load_balancer_backend_set.api[0].name
  ip_address       = oci_container_instances_container_instance.api.vnics[0].private_ip
  port             = 8000
}

resource "oci_load_balancer_listener" "https" {
  count                    = var.create_load_balancer ? 1 : 0
  load_balancer_id         = oci_load_balancer_load_balancer.this[0].id
  name                     = "https"
  default_backend_set_name = oci_load_balancer_backend_set.api[0].name
  port                     = 443
  protocol                 = "HTTP"

  ssl_configuration {
    certificate_ids         = [var.certificate_ocid]
    protocols               = ["TLSv1.2", "TLSv1.3"]
    server_order_preference = "ENABLED"
    verify_peer_certificate = false
  }
}

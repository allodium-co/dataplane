# Customer-controlled perimeter NetworkPolicies and Ingresses across the
# platform namespaces (issuer, storage, compute). Owned directly by Terraform
# with no updater ownership label so in-cluster workload updates can never
# alter default-deny baselines, external CIDR allowlists, DNS or API-server
# egress, external metrics ingress, or public Ingress routing.

locals {
  perimeter_dns_ports = flatten([
    for p in var.cluster_dns.ports : [
      { port = p, protocol = "UDP" },
      { port = p, protocol = "TCP" },
    ]
  ])

  issuer_pod_labels = {
    "app.kubernetes.io/name"      = "allodium-issuer"
    "app.kubernetes.io/component" = "issuer"
  }

  idp_egress_cidrs = var.idp != null ? (var.idp.egress_cidrs != null ? var.idp.egress_cidrs : []) : []
  idp_egress_ports = var.idp != null ? (var.idp.egress_ports != null ? var.idp.egress_ports : []) : []
  idp_proxy_cidrs  = var.idp != null ? (var.idp.egress_proxy != null ? var.idp.egress_proxy.cidrs : []) : []
  idp_proxy_ports  = var.idp != null ? (var.idp.egress_proxy != null ? var.idp.egress_proxy.ports : []) : []

  issuer_host = "login.${var.dataplane_domain}"
  issuer_ingress_annotations = (
    local.issuer_tls_secret == "" && var.tls.cert_manager != null ? (
      var.tls.cert_manager.issuer_kind == "Issuer" ?
      { "cert-manager.io/issuer" = var.tls.cert_manager.issuer_name } :
      { "cert-manager.io/cluster-issuer" = var.tls.cert_manager.issuer_name }
    ) : {}
  )
  issuer_ingress_tls_secret = local.issuer_tls_secret != "" ? local.issuer_tls_secret : "allodium-issuer-tls"

  query_log_reader_labels = {
    "app.kubernetes.io/name"      = "query-log"
    "app.kubernetes.io/component" = "reader"
  }

  query_log_collector_labels = {
    "app.kubernetes.io/name"      = "query-log-collector"
    "app.kubernetes.io/component" = "collector"
  }

  gateway_pod_labels = {
    "app.kubernetes.io/name"      = "allodium-gateway"
    "app.kubernetes.io/component" = "gateway"
  }

  gateway_host           = "*.${var.dataplane_domain}"
  gateway_separate_tools = var.tools_domain != var.dataplane_domain
  gateway_tools_host     = "*.${var.tools_domain}"
  gateway_tls_secret     = var.tls.secret_name != "" ? var.tls.secret_name : "allodium-gateway-tls"
  gateway_ingress_annotations = merge(
    {
      "nginx.ingress.kubernetes.io/proxy-read-timeout" = "300"
      "nginx.ingress.kubernetes.io/proxy-send-timeout" = "300"
      "nginx.ingress.kubernetes.io/proxy-body-size"    = "16m"
    },
    var.tls.secret_name == "" && var.tls.cert_manager != null ? (
      var.tls.cert_manager.issuer_kind == "Issuer" ?
      { "cert-manager.io/issuer" = var.tls.cert_manager.issuer_name } :
      { "cert-manager.io/cluster-issuer" = var.tls.cert_manager.issuer_name }
    ) : {},
  )
}

# ── Issuer namespace perimeter ───────────────────────────────────────────────

resource "kubernetes_network_policy" "issuer_default_deny_egress" {
  metadata {
    name      = "default-deny-egress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Egress"]
  }
}

resource "kubernetes_network_policy" "issuer_default_deny_ingress" {
  metadata {
    name      = "default-deny-ingress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Ingress"]
  }
}

resource "kubernetes_network_policy" "issuer_dns_egress" {
  metadata {
    name      = "allow-issuer-dns-egress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.issuer_pod_labels
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.cluster_dns.namespace != "" ? var.cluster_dns.pod_labels : []
        content {
          namespace_selector {
            match_labels = {
              "kubernetes.io/metadata.name" = var.cluster_dns.namespace
            }
          }
          pod_selector {
            match_labels = to.value
          }
        }
      }

      dynamic "to" {
        for_each = var.cluster_dns.cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      dynamic "ports" {
        for_each = local.perimeter_dns_ports
        content {
          protocol = ports.value.protocol
          port     = ports.value.port
        }
      }
    }
  }
}

resource "kubernetes_network_policy" "issuer_idp_egress" {
  count = length(local.idp_egress_cidrs) > 0 || length(local.idp_proxy_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-issuer-idp-egress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.issuer_pod_labels
    }

    policy_types = ["Egress"]

    dynamic "egress" {
      for_each = length(local.idp_egress_cidrs) > 0 ? [1] : []
      content {
        dynamic "to" {
          for_each = local.idp_egress_cidrs
          content {
            ip_block {
              cidr = to.value
            }
          }
        }

        dynamic "ports" {
          for_each = local.idp_egress_ports
          content {
            protocol = "TCP"
            port     = ports.value
          }
        }
      }
    }

    dynamic "egress" {
      for_each = length(local.idp_proxy_cidrs) > 0 ? [1] : []
      content {
        dynamic "to" {
          for_each = local.idp_proxy_cidrs
          content {
            ip_block {
              cidr = to.value
            }
          }
        }

        dynamic "ports" {
          for_each = local.idp_proxy_ports
          content {
            protocol = "TCP"
            port     = ports.value
          }
        }
      }
    }
  }
}

resource "kubernetes_network_policy" "issuer_apiserver_egress" {
  count = length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-issuer-api-server-egress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.issuer_pod_labels
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "issuer_jwks_tls_init_apiserver_egress" {
  count = length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-issuer-jwks-tls-init-api-server-egress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"      = "issuer-jwks-tls-init"
        "app.kubernetes.io/component" = "jwks-tls-init"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "issuer_valkey_init_apiserver_egress" {
  count = length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-issuer-valkey-init-api-server-egress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"      = "issuer-valkey-init"
        "app.kubernetes.io/component" = "valkey-init"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "issuer_signing_key_init_apiserver_egress" {
  count = var.issuer_signing_key_secret_name == "" && length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-issuer-signing-key-init-api-server-egress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"      = "issuer-signing-key-init"
        "app.kubernetes.io/component" = "signing-key-init"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "issuer_sa_init_apiserver_egress" {
  count = length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-issuer-sa-init-api-server-egress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"      = "issuer-service-accounts-init"
        "app.kubernetes.io/component" = "service-accounts-init"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "issuer_signing_key_rotate_apiserver_egress" {
  count = var.issuer_signing_key_secret_name == "" && var.issuer_signing_key_rotation.enabled && length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-issuer-signing-key-rotate-api-server-egress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"      = "issuer-signing-key-rotate"
        "app.kubernetes.io/component" = "signing-key-rotate"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "issuer_public_ingress" {
  metadata {
    name      = "allow-issuer-public-ingress-perimeter"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.issuer_pod_labels
    }

    policy_types = ["Ingress"]

    ingress {
      from {
        namespace_selector {
          match_labels = {
            "kubernetes.io/metadata.name" = var.ingress_controller_namespace
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 8080
      }
    }
  }
}

resource "kubernetes_ingress_v1" "issuer" {
  metadata {
    name        = "issuer"
    namespace   = kubernetes_namespace.pl_issuer.metadata[0].name
    labels      = local.issuer_pod_labels
    annotations = local.issuer_ingress_annotations
  }

  spec {
    ingress_class_name = var.ingress_class_name

    tls {
      hosts       = [local.issuer_host]
      secret_name = local.issuer_ingress_tls_secret
    }

    rule {
      host = local.issuer_host

      http {
        path {
          path      = "/"
          path_type = "Prefix"

          backend {
            service {
              name = "issuer"

              port {
                name = "http"
              }
            }
          }
        }
      }
    }
  }

  depends_on = [
    helm_release.pl_issuer,
  ]
}

# ── Storage namespace perimeter ──────────────────────────────────────────────

resource "kubernetes_network_policy" "storage_query_log_reader_default_deny" {
  metadata {
    name      = "query-log-reader-default-deny-perimeter"
    namespace = kubernetes_namespace.pl_storage.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.query_log_reader_labels
    }

    policy_types = ["Ingress", "Egress"]
  }
}

resource "kubernetes_network_policy" "storage_query_log_reader_dns_egress" {
  metadata {
    name      = "allow-query-log-reader-dns-egress-perimeter"
    namespace = kubernetes_namespace.pl_storage.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.query_log_reader_labels
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.cluster_dns.namespace != "" ? var.cluster_dns.pod_labels : []
        content {
          namespace_selector {
            match_labels = {
              "kubernetes.io/metadata.name" = var.cluster_dns.namespace
            }
          }
          pod_selector {
            match_labels = to.value
          }
        }
      }

      dynamic "to" {
        for_each = var.cluster_dns.cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      dynamic "ports" {
        for_each = local.perimeter_dns_ports
        content {
          protocol = ports.value.protocol
          port     = ports.value.port
        }
      }
    }
  }
}

# ── Compute namespace perimeter ──────────────────────────────────────────────

resource "kubernetes_network_policy" "compute_default_deny_egress" {
  metadata {
    name      = "default-deny-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Egress"]
  }
}

resource "kubernetes_network_policy" "compute_default_deny_ingress" {
  metadata {
    name      = "default-deny-ingress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Ingress"]
  }
}

resource "kubernetes_network_policy" "compute_dns_egress" {
  metadata {
    name      = "allow-dns-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.cluster_dns.namespace != "" ? var.cluster_dns.pod_labels : []
        content {
          namespace_selector {
            match_labels = {
              "kubernetes.io/metadata.name" = var.cluster_dns.namespace
            }
          }
          pod_selector {
            match_labels = to.value
          }
        }
      }

      dynamic "to" {
        for_each = var.cluster_dns.cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      dynamic "ports" {
        for_each = local.perimeter_dns_ports
        content {
          protocol = ports.value.protocol
          port     = ports.value.port
        }
      }
    }
  }
}

# Cross-cluster installs specify control_plane_cidrs so the agent dials the
# external control-plane ingress/LB; co-located local harnesses pass an empty
# list and fall back to the in-cluster ingress-nginx namespace on TCP 443.
resource "kubernetes_network_policy" "compute_agent_gateway_egress" {
  metadata {
    name      = "allow-agent-gateway-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name" = "allodium-agent"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.control_plane_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      dynamic "to" {
        for_each = length(var.control_plane_cidrs) == 0 ? ["ingress-nginx"] : []
        content {
          namespace_selector {
            match_labels = {
              "kubernetes.io/metadata.name" = to.value
            }
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_object_store_egress_polaris" {
  count = length(var.object_store_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-object-store-egress-polaris-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"      = "polaris"
        "app.kubernetes.io/component" = "server"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.object_store_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      dynamic "ports" {
        for_each = local.object_store_ports
        content {
          protocol = "TCP"
          port     = ports.value
        }
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_object_store_egress_trino" {
  count = length(var.object_store_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-object-store-egress-trino-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        app = "trino-warehouse"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.object_store_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      dynamic "ports" {
        for_each = local.object_store_ports
        content {
          protocol = "TCP"
          port     = ports.value
        }
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_object_store_egress_spark_driver" {
  count = length(var.object_store_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-object-store-egress-spark-driver-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        app = "spark-cluster"
      }

      match_expressions {
        key      = "cluster-id"
        operator = "Exists"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.object_store_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      dynamic "ports" {
        for_each = local.object_store_ports
        content {
          protocol = "TCP"
          port     = ports.value
        }
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_object_store_egress_spark_executor" {
  count = length(var.object_store_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-object-store-egress-spark-executor-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "spark-role" = "executor"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.object_store_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      dynamic "ports" {
        for_each = local.object_store_ports
        content {
          protocol = "TCP"
          port     = ports.value
        }
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_object_store_egress_gateway" {
  count = length(var.object_store_cidrs) > 0 && local.retired_spark_key_secret_name != "" ? 1 : 0

  metadata {
    name      = "allow-object-store-egress-gateway-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.gateway_pod_labels
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.object_store_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      dynamic "ports" {
        for_each = local.object_store_ports
        content {
          protocol = "TCP"
          port     = ports.value
        }
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_agent_apiserver_egress" {
  count = length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-agent-apiserver-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name" = "allodium-agent"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_polaris_bootstrap_apiserver_egress" {
  count = length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-polaris-bootstrap-apiserver-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"      = "polaris"
        "app.kubernetes.io/component" = "bootstrap"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_spark_driver_apiserver_egress" {
  count = length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-spark-driver-apiserver-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        app = "spark-cluster"
      }

      match_expressions {
        key      = "cluster-id"
        operator = "Exists"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_gateway_apiserver_egress" {
  count = length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-gateway-apiserver-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.gateway_pod_labels
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_init_secrets_apiserver_egress" {
  count = length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-init-secrets-apiserver-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name" = "allodium-init-secrets"
      }
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.api_server_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 6443
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

# Pre-install/pre-upgrade Polaris schema bootstrap Job reaches Postgres in the
# storage namespace before the compute chart's regular NetworkPolicies are
# applied on a fresh install while default-deny-egress-perimeter is active.
resource "kubernetes_network_policy" "compute_polaris_schema_bootstrap_postgres_egress" {
  metadata {
    name      = "allow-polaris-schema-bootstrap-postgres-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        "app.kubernetes.io/name"      = "polaris"
        "app.kubernetes.io/component" = "schema-bootstrap"
      }
    }

    policy_types = ["Egress"]

    egress {
      to {
        namespace_selector {
          match_labels = {
            "kubernetes.io/metadata.name" = kubernetes_namespace.pl_storage.metadata[0].name
          }
        }

        pod_selector {
          match_labels = {
            "app.kubernetes.io/name" = "postgres"
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 5432
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_query_log_collector_egress" {
  count = length(var.query_log_egress) > 0 ? 1 : 0

  metadata {
    name      = "allow-query-log-collector-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.query_log_collector_labels
    }

    policy_types = ["Egress"]

    dynamic "egress" {
      for_each = var.query_log_egress
      content {
        dynamic "to" {
          for_each = egress.value.cidrs
          content {
            ip_block {
              cidr = to.value
            }
          }
        }

        dynamic "ports" {
          for_each = egress.value.ports
          content {
            protocol = "TCP"
            port     = ports.value
          }
        }
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_query_log_collector_metrics_ingress" {
  count = length(var.query_log_metrics_namespaces) > 0 ? 1 : 0

  metadata {
    name      = "allow-query-log-collector-metrics-ingress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.query_log_collector_labels
    }

    policy_types = ["Ingress"]

    ingress {
      from {
        namespace_selector {
          match_expressions {
            key      = "kubernetes.io/metadata.name"
            operator = "In"
            values   = var.query_log_metrics_namespaces
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 8888
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_gateway_public_ingress" {
  metadata {
    name      = "allow-gateway-public-ingress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.gateway_pod_labels
    }

    policy_types = ["Ingress"]

    ingress {
      from {
        namespace_selector {
          match_labels = {
            "kubernetes.io/metadata.name" = var.ingress_controller_namespace
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 8080
      }
    }
  }
}

resource "kubernetes_network_policy" "compute_tool_session_ingress_controller_egress" {
  metadata {
    name      = "allow-tool-session-ingress-controller-egress-perimeter"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        app = "tool-session"
      }
    }

    policy_types = ["Egress"]

    egress {
      to {
        namespace_selector {
          match_labels = {
            "kubernetes.io/metadata.name" = var.ingress_controller_namespace
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = 443
      }
    }
  }
}

resource "kubernetes_ingress_v1" "gateway" {
  metadata {
    name        = "gateway"
    namespace   = kubernetes_namespace.pl_compute.metadata[0].name
    labels      = local.gateway_pod_labels
    annotations = local.gateway_ingress_annotations
  }

  spec {
    ingress_class_name = var.ingress_class_name

    tls {
      hosts = local.gateway_separate_tools && var.tools_tls_secret_name == "" ? [
        local.gateway_host,
        local.gateway_tools_host,
      ] : [local.gateway_host]
      secret_name = local.gateway_tls_secret
    }

    dynamic "tls" {
      for_each = local.gateway_separate_tools && var.tools_tls_secret_name != "" ? [1] : []
      content {
        hosts       = [local.gateway_tools_host]
        secret_name = var.tools_tls_secret_name
      }
    }

    rule {
      host = local.gateway_host

      http {
        path {
          path      = "/"
          path_type = "Prefix"

          backend {
            service {
              name = "gateway"

              port {
                name = "http"
              }
            }
          }
        }
      }
    }

    dynamic "rule" {
      for_each = local.gateway_separate_tools ? [1] : []
      content {
        host = local.gateway_tools_host

        http {
          path {
            path      = "/"
            path_type = "Prefix"

            backend {
              service {
                name = "gateway"

                port {
                  name = "http"
                }
              }
            }
          }
        }
      }
    }
  }

  depends_on = [
    helm_release.pl_compute,
  ]
}

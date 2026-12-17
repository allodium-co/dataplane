# The identity, rights and network reach of the release applier. The module
# runs no pod as this ServiceAccount.
locals {
  updater_applier_pod_labels = {
    "app.kubernetes.io/name"      = "allodium-release-applier"
    "app.kubernetes.io/component" = "release-applier"
  }

  # An egress rule without peers allows every address, so a destination with no
  # peers is left out of this list and gets no rule at all.
  updater_applier_egress = [
    for destination in [
      {
        pod_peers = [
          for labels in var.cluster_dns.pod_labels : { namespace = var.cluster_dns.namespace, labels = labels }
          if var.cluster_dns.namespace != "" && length(labels) > 0
        ]
        cidrs = var.cluster_dns.cidrs
        ports = local.updater_dns_ports
      },
      {
        pod_peers = []
        cidrs     = var.api_server_cidrs
        ports     = [{ port = 6443, protocol = "TCP" }, { port = 443, protocol = "TCP" }]
      },
      {
        pod_peers = []
        cidrs     = var.updater_feed_url != "" ? var.updater_feed_cidrs : []
        ports     = [{ port = local.updater_feed_port, protocol = "TCP" }]
      },
    ] : destination
    if length(destination.pod_peers) + length(destination.cidrs) > 0
  ]
}

resource "kubernetes_service_account" "updater_applier" {
  metadata {
    name      = local.updater_applier_service_account_name
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_role" "updater_applier_own" {
  metadata {
    name      = "release-applier"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  dynamic "rule" {
    for_each = local.updater_rbac.applier_updater
    content {
      api_groups     = rule.value.apiGroups
      resources      = rule.value.resources
      resource_names = try(rule.value.resourceNames, null)
      verbs          = rule.value.verbs
    }
  }
}

resource "kubernetes_role_binding" "updater_applier_own" {
  metadata {
    name      = "release-applier"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.updater_applier_own.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.updater_applier.metadata[0].name
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }
}

resource "kubernetes_role" "updater_applier_platform" {
  for_each = local.updater_readonly_namespaces

  metadata {
    name      = "release-applier"
    namespace = each.value
  }

  dynamic "rule" {
    for_each = local.updater_rbac.applier_platform
    content {
      api_groups     = rule.value.apiGroups
      resources      = rule.value.resources
      resource_names = try(rule.value.resourceNames, null)
      verbs          = rule.value.verbs
    }
  }
}

# RBAC can't limit what the workloads written with these rights look like, so
# the account gets them only once the policies that do are in force.
resource "kubernetes_role_binding" "updater_applier_platform" {
  for_each = local.updater_readonly_namespaces

  metadata {
    name      = "release-applier"
    namespace = each.value
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.updater_applier_platform[each.key].metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.updater_applier.metadata[0].name
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  depends_on = [
    kubernetes_manifest.updater_applier_fence_policy_binding,
    kubernetes_manifest.updater_networkpolicy_fence_policy_binding,
    kubernetes_manifest.updater_self_digest_policy_binding,
  ]
}

resource "kubernetes_network_policy" "updater_applier_egress" {
  metadata {
    name      = "allow-applier-egress"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.updater_applier_pod_labels
    }

    policy_types = ["Egress"]

    dynamic "egress" {
      for_each = local.updater_applier_egress
      content {
        dynamic "to" {
          for_each = egress.value.pod_peers
          content {
            namespace_selector {
              match_labels = {
                "kubernetes.io/metadata.name" = to.value.namespace
              }
            }
            pod_selector {
              match_labels = to.value.labels
            }
          }
        }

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
            protocol = ports.value.protocol
            port     = ports.value.port
          }
        }
      }
    }
  }
}

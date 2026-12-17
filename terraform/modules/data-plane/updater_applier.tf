# The release applier, which installs and upgrades the platform charts from
# verified releases: its identity, rights, network reach and Deployment.
locals {
  updater_applier_pod_labels = {
    "app.kubernetes.io/name"      = "allodium-release-applier"
    "app.kubernetes.io/component" = "release-applier"
  }

  # An egress rule without peers allows every address, so a destination with no
  # peers is left out of these lists and gets no rule at all.
  updater_cluster_egress = [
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
    ] : destination
    if length(destination.pod_peers) + length(destination.cidrs) > 0
  ]
  updater_applier_egress = concat(local.updater_cluster_egress, [
    for destination in [
      {
        pod_peers = []
        cidrs     = var.updater_feed_cidrs
        ports     = [{ port = local.updater_feed_port, protocol = "TCP" }]
      },
    ] : destination
    if length(destination.cidrs) > 0
  ])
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

resource "kubernetes_deployment" "updater_applier" {
  metadata {
    name      = "release-applier"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
    labels    = local.updater_applier_pod_labels
  }

  spec {
    replicas = 1

    strategy {
      type = "Recreate"
    }

    selector {
      match_labels = local.updater_applier_pod_labels
    }

    template {
      metadata {
        labels      = local.updater_applier_pod_labels
        annotations = local.updater_pod_annotations
      }

      spec {
        service_account_name            = kubernetes_service_account.updater_applier.metadata[0].name
        automount_service_account_token = true

        dynamic "image_pull_secrets" {
          for_each = local.updater_image_pull_secrets
          content {
            name = image_pull_secrets.value.name
          }
        }

        security_context {
          run_as_non_root = true
          run_as_user     = 65532
          run_as_group    = 65532

          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name              = "release-applier"
          image             = local.updater_image
          image_pull_policy = "IfNotPresent"
          args              = ["apply"]

          port {
            name           = "metrics"
            container_port = 9090
            protocol       = "TCP"
          }

          dynamic "env" {
            for_each = local.updater_common_env
            content {
              name  = env.value.name
              value = env.value.value
            }
          }

          env {
            name  = "APPLIER_WATCH_PERIOD"
            value = var.updater_watch_period
          }

          env {
            name  = "APPLIER_ALLOW_UNENFORCED_SIGSUM"
            value = tostring(var.updater_allow_unenforced_sigsum)
          }

          env {
            name  = "APPLIER_AUTOMATIC_ROLLBACK"
            value = tostring(var.updater_automatic_rollback)
          }

          env {
            name  = "APPLIER_RESET_FLOOR_FOR_ROOT"
            value = var.updater_reset_floor_for_root
          }

          env {
            name  = "APPLIER_METRICS_ADDR"
            value = ":9090"
          }

          env {
            name = "APPLIER_POD_NAME"
            value_from {
              field_ref {
                field_path = "metadata.name"
              }
            }
          }

          volume_mount {
            name       = "pinned-root"
            mount_path = "/etc/allodium-updater"
            read_only  = true
          }

          dynamic "volume_mount" {
            for_each = length(var.updater_cosign_public_keys) > 0 ? [1] : []
            content {
              name       = "cosign-keys"
              mount_path = "/etc/allodium-updater-cosign"
              read_only  = true
            }
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            run_as_non_root            = true
            run_as_user                = 65532
            run_as_group               = 65532

            capabilities {
              drop = ["ALL"]
            }

            seccomp_profile {
              type = "RuntimeDefault"
            }
          }

          liveness_probe {
            http_get {
              path = "/healthz"
              port = 9090
            }
            initial_delay_seconds = 5
            period_seconds        = 15
          }

          readiness_probe {
            http_get {
              path = "/readyz"
              port = 9090
            }
            initial_delay_seconds = 3
            period_seconds        = 10
          }

          resources {
            requests = {
              cpu    = "50m"
              memory = "64Mi"
            }
            limits = {
              cpu    = "200m"
              memory = "256Mi"
            }
          }
        }

        volume {
          name = "pinned-root"
          config_map {
            name = kubernetes_config_map.updater_pinned_root.metadata[0].name
          }
        }

        dynamic "volume" {
          for_each = length(var.updater_cosign_public_keys) > 0 ? [1] : []
          content {
            name = "cosign-keys"
            config_map {
              name = kubernetes_config_map.updater_cosign_keys[0].metadata[0].name
            }
          }
        }
      }
    }
  }

  # The applier is ready once its first pass is over, and that pass may install
  # a whole release. What came of it is for await_install to report.
  wait_for_rollout = false

  depends_on = [
    kubernetes_manifest.updater_self_digest_policy,
    kubernetes_manifest.updater_self_digest_policy_binding,
    kubernetes_role_binding.updater_applier_platform,
  ]
}

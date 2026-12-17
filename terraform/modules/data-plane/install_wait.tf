# Makes an apply end only when a release is installed, or fail with the
# updater's own reason. A Job waits inside the cluster for a verdict, and the
# data source after it reads what the applier recorded.
locals {
  await_install_labels = {
    "app.kubernetes.io/name"      = "allodium-await-install"
    "app.kubernetes.io/component" = "await-install"
  }

  # A release is recorded as installed only after its watch period, which is the
  # updater's own five minutes unless an input says otherwise.
  updater_watch_minutes = var.updater_watch_period == "" ? 5 : ceil(sum([
    for part in regexall("([0-9]+)(h|m|s)", var.updater_watch_period) : tonumber(part[0]) * { h = 60, m = 1, s = 1 / 60 }[part[1]]
  ]))

  # Terraform has to outwait the command, or it gives up before the verdict.
  # The difference is room for scheduling, pulling the image and a retry.
  await_install_timeout_minutes     = 20 + local.updater_watch_minutes
  await_install_job_timeout_minutes = local.await_install_timeout_minutes + 10

  # Read before anything is changed. Once a release is recorded as applied it
  # stays recorded, through failed upgrades too.
  # The provider returns a field the object lacks as null, not as absent.
  release_applied_before = try(
    length(data.kubernetes_resources.platform_state_before.objects[0].status.applied.version) > 0, false
  )

  # Another value makes the Job run again: at every apply until a release is
  # installed, and not after. The Job carries it, for the next plan to read.
  await_install_waited_at = local.release_applied_before ? try(
    data.kubernetes_resources.await_install_before.objects[0].spec.template.metadata.annotations["allodium.io/waited-at"],
    "a release was installed already",
  ) : plantimestamp()
}

# Without its CRD this read fails with a message that names no remedy, so it
# waits for the check that does.
#
# Both reads name the namespace by its input: a reference to the resource would
# put them off to the apply whenever the namespace changes, and the Job would
# run again with nothing to wait for.
data "kubernetes_resources" "platform_state_before" {
  api_version    = "lakehouse.allodium.dev/v1alpha1"
  kind           = "PlatformState"
  namespace      = var.updater_namespace
  field_selector = "metadata.name=platform"

  depends_on = [
    terraform_data.install_checks,
  ]
}

data "kubernetes_resources" "await_install_before" {
  api_version    = "batch/v1"
  kind           = "Job"
  namespace      = var.updater_namespace
  field_selector = "metadata.name=await-install"
}

resource "kubernetes_service_account" "await_install" {
  metadata {
    name      = "await-install"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_role" "await_install" {
  metadata {
    name      = "await-install"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  dynamic "rule" {
    for_each = local.updater_rbac.install_wait
    content {
      api_groups     = rule.value.apiGroups
      resources      = rule.value.resources
      resource_names = try(rule.value.resourceNames, null)
      verbs          = rule.value.verbs
    }
  }
}

resource "kubernetes_role_binding" "await_install" {
  metadata {
    name      = "await-install"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.await_install.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.await_install.metadata[0].name
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }
}

resource "kubernetes_network_policy" "await_install_egress" {
  metadata {
    name      = "allow-await-install-egress"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.await_install_labels
    }

    policy_types = ["Egress"]

    dynamic "egress" {
      for_each = local.updater_cluster_egress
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

# Replaces the Job. Its annotation alone would not: the provider updates a Job in
# place when its pod template changes, which leaves the finished one as it is.
resource "terraform_data" "await_install_run" {
  input = local.await_install_waited_at
}

# The command exits 0 with any verdict, a failed install included: Terraform
# reads nothing after a failed Job in the same apply, and the reason would be
# lost. The postcondition below is what fails the apply.
resource "kubernetes_job_v1" "await_install" {
  metadata {
    name      = "await-install"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
    labels    = local.await_install_labels
  }

  spec {
    backoff_limit = 2

    template {
      metadata {
        labels = local.await_install_labels
        annotations = {
          "allodium.io/waited-at" = local.await_install_waited_at
        }
      }

      spec {
        service_account_name            = kubernetes_service_account.await_install.metadata[0].name
        automount_service_account_token = true
        restart_policy                  = "Never"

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
          name              = "await-install"
          image             = local.updater_image
          image_pull_policy = "IfNotPresent"
          args              = ["await-install"]

          env {
            name  = "VERIFIER_NAMESPACE"
            value = kubernetes_namespace.pl_updater.metadata[0].name
          }

          env {
            name  = "AWAIT_TIMEOUT"
            value = "${local.await_install_timeout_minutes}m"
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

          resources {
            requests = {
              cpu    = "10m"
              memory = "32Mi"
            }
            limits = {
              cpu    = "100m"
              memory = "128Mi"
            }
          }
        }
      }
    }
  }

  wait_for_completion = true

  timeouts {
    create = "${local.await_install_job_timeout_minutes}m"
    update = "${local.await_install_job_timeout_minutes}m"
  }

  lifecycle {
    replace_triggered_by = [
      terraform_data.await_install_run,
    ]
  }

  depends_on = [
    kubernetes_deployment.updater,
    kubernetes_deployment.updater_applier,
    kubernetes_role_binding.await_install,
    kubernetes_network_policy.await_install_egress,
  ]
}

data "kubernetes_resources" "platform_state" {
  api_version    = "lakehouse.allodium.dev/v1alpha1"
  kind           = "PlatformState"
  namespace      = kubernetes_namespace.pl_updater.metadata[0].name
  field_selector = "metadata.name=platform"

  depends_on = [
    kubernetes_job_v1.await_install,
  ]

  lifecycle {
    postcondition {
      condition = try(length(self.objects[0].status.applied.version) > 0, false)
      error_message = join(" ", [
        "No release is installed. The updater's state is",
        try(coalesce(self.objects[0].status.phase), "not recorded yet"),
        "(${try(coalesce(self.objects[0].status.reason), "no reason given")}):",
        "${trimsuffix(try(coalesce(self.objects[0].status.message), "the release applier recorded no message, see its log in namespace ${var.updater_namespace}"), ".")}.",
        "Fix what it names and apply again: an apply waits for the updater until a release is installed.",
        "After Failed, the updater tries the same release again only when its settings change or you ask for it:",
        "kubectl -n ${var.updater_namespace} annotate platformstate platform lakehouse.allodium.dev/retry=\"$(date +%s)\" --overwrite",
      ])
    }
  }
}

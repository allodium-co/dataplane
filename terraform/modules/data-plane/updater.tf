locals {
  updater_pod_labels = {
    "app.kubernetes.io/name"      = "allodium-release-verifier"
    "app.kubernetes.io/component" = "release-verifier"
  }

  updater_pinned_root_json = var.updater_pinned_root != "" ? var.updater_pinned_root : file("${path.module}/files/staging-root.json")

  # Which published release this copy of the module is, and the updater image
  # built with it. Both are null in git: the image's digest exists only once
  # the tagged commit is built, so the release workflow fills them in, in the
  # archive it publishes.
  module_release = jsondecode(file("${path.module}/files/release.json"))
  updater_image = (
    var.updater_image != "" ? var.updater_image :
    local.module_release.updater_image != null ? local.module_release.updater_image : ""
  )
  # Empty without an image, so that the plan fails on the precondition that
  # says what to do rather than on this expression.
  updater_image_digest = try(regex("@(sha256:[0-9a-f]{64})$", local.updater_image)[0], "")

  # The verifier checks only releases newer than the version it is told runs.
  # A dev feed offers the very release Helm installs, as 0.0.0-dev.<sequence>,
  # and that one must be checked too, so on that channel it is told the same
  # sequence as 0.0.0-base.<sequence>: "base" sorts below "dev" in semver. The
  # sequence stays in, because the verifier records the running images again
  # only when this version changes, which every install has to cause.
  updater_running_version = var.updater_channel == "dev" ? replace(var.chart_version, "-dev.", "-base.") : var.chart_version

  updater_feed_scheme = try(regex("^(https?)://", var.updater_feed_url)[0], "https")
  updater_feed_explicit_port = try(
    tonumber(regex("^https?://(?:\\[[0-9A-Fa-f:]+\\]|[^/:]+):([0-9]+)", var.updater_feed_url)[0]),
    null,
  )
  updater_feed_port = coalesce(local.updater_feed_explicit_port, local.updater_feed_scheme == "https" ? 443 : 80)

  updater_image_pull_secrets = [for s in kubernetes_secret.updater_image_pull : { name = s.metadata[0].name }]

  updater_readonly_namespaces = {
    issuer  = kubernetes_namespace.pl_issuer.metadata[0].name
    storage = kubernetes_namespace.pl_storage.metadata[0].name
    compute = kubernetes_namespace.pl_compute.metadata[0].name
  }

  updater_dns_ports = flatten([
    for p in var.cluster_dns.ports : [
      { port = p, protocol = "UDP" },
      { port = p, protocol = "TCP" },
    ]
  ])

  updater_image_digests_policy_base    = yamldecode(file("${path.module}/files/updater-image-digests-policy.yaml"))
  updater_image_digests_policy_name    = "allodium-updater-image-digests.${kubernetes_namespace.pl_updater.metadata[0].name}"
  updater_self_digest_policy_name      = "allodium-updater-self-digest.${kubernetes_namespace.pl_updater.metadata[0].name}"
  updater_allowlist_name               = "image-digest-allowlist"
  updater_applier_service_account_name = "release-applier"
}

resource "kubernetes_namespace" "pl_updater" {
  metadata {
    name = var.updater_namespace
    labels = {
      "allodium.io/data-plane"        = "true"
      "allodium.io/updater-namespace" = "true"
    }
  }

  lifecycle {
    precondition {
      condition     = var.updater_namespace != var.compute_namespace
      error_message = "updater_namespace and compute_namespace must differ. The release verifier must run in its own isolated namespace."
    }

    precondition {
      condition     = var.updater_namespace != var.storage_namespace
      error_message = "updater_namespace and storage_namespace must differ. The release verifier must run in its own isolated namespace."
    }

    precondition {
      condition     = var.updater_namespace != var.issuer_namespace
      error_message = "updater_namespace and issuer_namespace must differ. The release verifier must run in its own isolated namespace."
    }

    # Every updater object and install-config depend on this namespace, so a
    # plan of any of them fails here before anything is created.
    precondition {
      condition     = local.updater_image != ""
      error_message = "This copy of the module is not a published release, so it names no updater image. Use the release archive https://github.com/allodium-co/dataplane/releases/download/v<version>/allodium-data-plane-module-<version>.tar.gz as the module's source, or set updater_image."
    }

    precondition {
      condition     = (local.module_release.version == null) == (local.module_release.updater_image == null)
      error_message = "files/release.json must set version and updater_image together, or neither. This copy of the module was changed after it was released: use the release archive as published."
    }
  }
}

resource "kubernetes_secret" "updater_image_pull" {
  count = nonsensitive(length(var.image_registry_credentials) > 0) ? 1 : 0

  metadata {
    name      = "image-pull"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  type = "kubernetes.io/dockerconfigjson"

  data = {
    ".dockerconfigjson" = local.image_pull_dockerconfigjson
  }
}

resource "kubernetes_service_account" "updater" {
  metadata {
    name      = "release-verifier"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_role" "updater_own" {
  metadata {
    name      = "release-verifier"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  rule {
    api_groups = ["lakehouse.allodium.dev"]
    resources  = ["releases", "releases/status"]
    verbs      = ["get", "list", "watch", "create", "update", "patch", "delete"]
  }

  rule {
    api_groups = ["lakehouse.allodium.dev"]
    resources  = ["releaseapprovals"]
    verbs      = ["get", "list", "watch"]
  }

  rule {
    api_groups = [""]
    resources  = ["events"]
    verbs      = ["create", "patch"]
  }

  rule {
    api_groups     = ["lakehouse.allodium.dev"]
    resources      = ["imageallowlists"]
    resource_names = [local.updater_allowlist_name]
    verbs          = ["get", "update", "patch"]
  }

  rule {
    api_groups     = [""]
    resources      = ["configmaps"]
    resource_names = [local.install_config_name]
    verbs          = ["get"]
  }
}

resource "kubernetes_role_binding" "updater_own" {
  metadata {
    name      = "release-verifier"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.updater_own.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.updater.metadata[0].name
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }
}

# Strictly read-only access to ReleaseApproval CRs for the release-applier
# ServiceAccount; neither updater ServiceAccount may mutate admin approvals.
resource "kubernetes_role" "updater_applier_approvals" {
  metadata {
    name      = "release-applier-approvals"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  rule {
    api_groups = ["lakehouse.allodium.dev"]
    resources  = ["releaseapprovals"]
    verbs      = ["get", "list", "watch"]
  }
}

resource "kubernetes_role_binding" "updater_applier_approvals" {
  metadata {
    name      = "release-applier-approvals"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.updater_applier_approvals.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = local.updater_applier_service_account_name
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }
}

# Strictly read-only, non-Secret inventory access in the three platform
# namespaces so the release verifier can detect image drift and reconcile the
# allow-list without ever reading Secrets or mutating platform workloads.
resource "kubernetes_role" "updater_readonly" {
  for_each = local.updater_readonly_namespaces

  metadata {
    name      = "release-verifier-readonly"
    namespace = each.value
  }

  rule {
    api_groups = ["apps"]
    resources  = ["deployments", "statefulsets", "daemonsets"]
    verbs      = ["get", "list"]
  }

  rule {
    api_groups = [""]
    resources  = ["pods", "services", "configmaps", "persistentvolumeclaims"]
    verbs      = ["get", "list"]
  }

  rule {
    api_groups = ["policy"]
    resources  = ["poddisruptionbudgets"]
    verbs      = ["get", "list"]
  }

  rule {
    api_groups = ["networking.k8s.io"]
    resources  = ["ingresses"]
    verbs      = ["get", "list"]
  }

  rule {
    api_groups = ["batch"]
    resources  = ["jobs", "cronjobs"]
    verbs      = ["get", "list"]
  }
}

resource "kubernetes_role_binding" "updater_readonly" {
  for_each = local.updater_readonly_namespaces

  metadata {
    name      = "release-verifier-readonly"
    namespace = each.value
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.updater_readonly[each.key].metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.updater.metadata[0].name
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }
}

resource "kubernetes_config_map" "updater_pinned_root" {
  metadata {
    name      = "updater-pinned-root"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  data = {
    "root.json" = local.updater_pinned_root_json
  }
}

resource "kubernetes_config_map" "updater_cosign_keys" {
  count = length(var.updater_cosign_public_keys) > 0 ? 1 : 0

  metadata {
    name      = "updater-cosign-keys"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  data = {
    "keys.pem" = join("\n", var.updater_cosign_public_keys)
  }
}

# Initialised empty by Terraform and populated continuously by the release
# verifier with verified image digests per namespace and component.
resource "kubernetes_manifest" "updater_allowlist" {
  manifest = {
    apiVersion = "lakehouse.allodium.dev/v1alpha1"
    kind       = "ImageAllowList"
    metadata = {
      name      = local.updater_allowlist_name
      namespace = kubernetes_namespace.pl_updater.metadata[0].name
    }
    spec = {}
  }

  computed_fields = ["spec"]

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }

  lifecycle {
    ignore_changes = [manifest]
  }
}

resource "kubernetes_network_policy" "updater_default_deny_egress" {
  metadata {
    name      = "default-deny-egress"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Egress"]
  }
}

resource "kubernetes_network_policy" "updater_default_deny_ingress" {
  metadata {
    name      = "default-deny-ingress"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Ingress"]
  }
}

resource "kubernetes_network_policy" "updater_dns_egress" {
  metadata {
    name      = "allow-updater-dns-egress"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.updater_pod_labels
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
        for_each = local.updater_dns_ports
        content {
          protocol = ports.value.protocol
          port     = ports.value.port
        }
      }
    }
  }
}

resource "kubernetes_network_policy" "updater_apiserver_egress" {
  count = length(var.api_server_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-updater-apiserver-egress"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.updater_pod_labels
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

resource "kubernetes_network_policy" "updater_feed_egress" {
  count = var.updater_feed_url != "" && length(var.updater_feed_cidrs) > 0 ? 1 : 0

  metadata {
    name      = "allow-updater-feed-egress"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = local.updater_pod_labels
    }

    policy_types = ["Egress"]

    egress {
      dynamic "to" {
        for_each = var.updater_feed_cidrs
        content {
          ip_block {
            cidr = to.value
          }
        }
      }

      ports {
        protocol = "TCP"
        port     = local.updater_feed_port
      }
    }
  }
}

resource "kubernetes_manifest" "updater_image_digests_policy" {
  manifest = merge(local.updater_image_digests_policy_base, {
    metadata = merge(local.updater_image_digests_policy_base.metadata, {
      name = local.updater_image_digests_policy_name
    })
  })

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }
}

resource "kubernetes_manifest" "updater_image_digests_policy_binding" {
  manifest = {
    apiVersion = "admissionregistration.k8s.io/v1"
    kind       = "ValidatingAdmissionPolicyBinding"
    metadata = {
      name = local.updater_image_digests_policy_name
    }
    spec = {
      policyName        = local.updater_image_digests_policy_name
      validationActions = ["Audit", "Warn"]
      # Audit mode must never block pods if the ImageAllowList resource is absent
      # or the API server's parameter informer is still syncing; Deny arrives
      # with enforcing admission in U2.
      paramRef = {
        name                    = local.updater_allowlist_name
        namespace               = kubernetes_namespace.pl_updater.metadata[0].name
        parameterNotFoundAction = "Allow"
      }
      matchResources = {
        namespaceSelector = {
          matchLabels = {
            "allodium.io/data-plane" = "true"
            "allodium.io/updater"    = kubernetes_namespace.pl_updater.metadata[0].name
          }
        }
      }
    }
  }

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }

  depends_on = [
    kubernetes_manifest.updater_image_digests_policy,
    kubernetes_manifest.updater_allowlist,
  ]
}

resource "kubernetes_manifest" "updater_self_digest_policy" {
  manifest = yamldecode(templatefile("${path.module}/files/updater-self-digest-policy.yaml.tftpl", {
    updater_namespace    = kubernetes_namespace.pl_updater.metadata[0].name
    updater_image_digest = local.updater_image_digest
  }))

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }
}

resource "kubernetes_manifest" "updater_self_digest_policy_binding" {
  manifest = {
    apiVersion = "admissionregistration.k8s.io/v1"
    kind       = "ValidatingAdmissionPolicyBinding"
    metadata = {
      name = local.updater_self_digest_policy_name
    }
    spec = {
      policyName        = local.updater_self_digest_policy_name
      validationActions = ["Audit", "Warn"]
      matchResources = {
        namespaceSelector = {
          matchLabels = {
            "kubernetes.io/metadata.name" = kubernetes_namespace.pl_updater.metadata[0].name
          }
        }
      }
    }
  }

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }

  depends_on = [
    kubernetes_manifest.updater_self_digest_policy,
  ]
}

resource "kubernetes_deployment" "updater" {
  metadata {
    name      = "release-verifier"
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
    labels    = local.updater_pod_labels
  }

  spec {
    replicas = 1

    strategy {
      type = "Recreate"
    }

    selector {
      match_labels = local.updater_pod_labels
    }

    template {
      metadata {
        labels = local.updater_pod_labels
        annotations = merge(
          {
            "checksum/pinned-root" = sha256(local.updater_pinned_root_json)
          },
          length(var.updater_cosign_public_keys) > 0 ? {
            "checksum/cosign-keys" = sha256(join("\n", var.updater_cosign_public_keys))
          } : {},
        )
      }

      spec {
        service_account_name            = kubernetes_service_account.updater.metadata[0].name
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
          name              = "release-verifier"
          image             = local.updater_image
          image_pull_policy = "IfNotPresent"
          args              = ["run"]

          port {
            name           = "metrics"
            container_port = 9090
            protocol       = "TCP"
          }

          env {
            name  = "VERIFIER_NAMESPACE"
            value = kubernetes_namespace.pl_updater.metadata[0].name
          }

          env {
            name  = "VERIFIER_PINNED_ROOT"
            value = "/etc/allodium-updater/root.json"
          }

          env {
            name  = "VERIFIER_MIN_SEQUENCE"
            value = tostring(var.updater_min_sequence)
          }

          env {
            name  = "VERIFIER_CHANNEL"
            value = var.updater_channel
          }

          env {
            name  = "VERIFIER_UPDATE_POLICY"
            value = var.update_policy
          }

          env {
            name  = "VERIFIER_RELEASE_VERSION"
            value = var.release_version
          }

          env {
            name  = "VERIFIER_RING"
            value = var.updater_ring
          }

          env {
            name  = "VERIFIER_SOAK"
            value = var.updater_soak
          }

          env {
            name  = "VERIFIER_MINOR_SOAK"
            value = var.updater_minor_soak
          }

          dynamic "env" {
            for_each = length(var.updater_cosign_public_keys) > 0 ? [1] : []
            content {
              name  = "VERIFIER_COSIGN_PUBLIC_KEYS_FILE"
              value = "/etc/allodium-updater-cosign/keys.pem"
            }
          }

          env {
            name  = "VERIFIER_FEED_URL"
            value = var.updater_feed_url
          }

          env {
            name  = "VERIFIER_IMAGE_REGISTRY"
            value = var.updater_image_registry
          }

          env {
            name  = "VERIFIER_RUNNING_VERSION"
            value = local.updater_running_version
          }

          env {
            name  = "VERIFIER_POLL_INTERVAL"
            value = var.updater_poll_interval
          }

          env {
            name = "VERIFIER_PLATFORM_NAMESPACES"
            value = join(",", [
              kubernetes_namespace.pl_issuer.metadata[0].name,
              kubernetes_namespace.pl_storage.metadata[0].name,
              kubernetes_namespace.pl_compute.metadata[0].name,
            ])
          }

          env {
            name = "VERIFIER_NAMESPACE_MAP"
            value = join(",", [
              "issuer=${kubernetes_namespace.pl_issuer.metadata[0].name}",
              "storage=${kubernetes_namespace.pl_storage.metadata[0].name}",
              "compute=${kubernetes_namespace.pl_compute.metadata[0].name}",
            ])
          }

          env {
            name  = "VERIFIER_ALLOWLIST_NAME"
            value = local.updater_allowlist_name
          }

          env {
            name  = "VERIFIER_INSTALL_CONFIG_NAME"
            value = kubernetes_config_map.install_config.metadata[0].name
          }

          env {
            name  = "VERIFIER_EXTRA_ALLOWED_DIGESTS"
            value = join(",", var.updater_extra_allowed_digests)
          }

          env {
            name  = "VERIFIER_METRICS_ADDR"
            value = ":9090"
          }

          env {
            name = "VERIFIER_POD_NAME"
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

  depends_on = [
    helm_release.pl_issuer,
    helm_release.pl_storage,
    helm_release.pl_compute,
    kubernetes_role_binding.updater_own,
    kubernetes_role_binding.updater_readonly,
    kubernetes_config_map.updater_pinned_root,
    kubernetes_config_map.updater_cosign_keys,
    kubernetes_config_map.install_config,
    kubernetes_manifest.updater_allowlist,
    kubernetes_secret.updater_image_pull,
    kubernetes_network_policy.updater_default_deny_egress,
    kubernetes_network_policy.updater_default_deny_ingress,
    kubernetes_network_policy.updater_dns_egress,
    kubernetes_network_policy.updater_apiserver_egress,
    kubernetes_network_policy.updater_feed_egress,
    kubernetes_manifest.updater_image_digests_policy_binding,
    kubernetes_manifest.updater_self_digest_policy_binding,
  ]
}

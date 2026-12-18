locals {
  updater_pod_labels = {
    "app.kubernetes.io/name"      = "allodium-release-verifier"
    "app.kubernetes.io/component" = "release-verifier"
  }

  # As the applier computes it: the digest of the file the ConfigMap mounts.
  updater_pinned_root_fingerprint = "sha256:${sha256(var.updater_pinned_root)}"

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

  updater_feed_scheme = try(regex("^(https?)://", var.updater_feed_url)[0], "https")
  updater_feed_explicit_port = try(
    tonumber(regex("^https?://(?:\\[[0-9A-Fa-f:]+\\]|[^/:]+):([0-9]+)", var.updater_feed_url)[0]),
    null,
  )
  updater_feed_port = coalesce(local.updater_feed_explicit_port, local.updater_feed_scheme == "https" ? 443 : 80)

  updater_image_pull_secrets = [for s in kubernetes_secret.updater_image_pull : { name = s.metadata[0].name }]

  # What both processes have to be told alike: the verifier promotes a release by
  # these settings, and the applier checks it again by the same ones.
  updater_common_env = concat(
    [
      { name = "VERIFIER_NAMESPACE", value = kubernetes_namespace.pl_updater.metadata[0].name },
      { name = "VERIFIER_PINNED_ROOT", value = "/etc/allodium-updater/root.json" },
      { name = "VERIFIER_MIN_SEQUENCE", value = tostring(var.updater_min_sequence) },
      { name = "VERIFIER_CHANNEL", value = var.updater_channel },
      { name = "VERIFIER_UPDATE_POLICY", value = var.update_policy },
      { name = "VERIFIER_RELEASE_VERSION", value = var.release_version },
      { name = "VERIFIER_FEED_URL", value = var.updater_feed_url },
      { name = "VERIFIER_IMAGE_REGISTRY", value = var.updater_image_registry },
      { name = "VERIFIER_ALLOWLIST_NAME", value = local.updater_allowlist_name },
      { name = "VERIFIER_INSTALL_CONFIG_NAME", value = kubernetes_config_map.install_config.metadata[0].name },
      {
        name = "VERIFIER_NAMESPACE_MAP"
        value = join(",", [
          "issuer=${kubernetes_namespace.pl_issuer.metadata[0].name}",
          "storage=${kubernetes_namespace.pl_storage.metadata[0].name}",
          "compute=${kubernetes_namespace.pl_compute.metadata[0].name}",
        ])
      },
    ],
    length(var.updater_cosign_public_keys) > 0 ? [
      { name = "VERIFIER_COSIGN_PUBLIC_KEYS_FILE", value = "/etc/allodium-updater-cosign/keys.pem" },
    ] : [],
  )

  # Both processes read these only at start, so a change has to restart them.
  updater_pod_annotations = merge(
    {
      "checksum/pinned-root" = sha256(var.updater_pinned_root)
    },
    length(var.updater_cosign_public_keys) > 0 ? {
      "checksum/cosign-keys" = sha256(join("\n", var.updater_cosign_public_keys))
    } : {},
  )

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

  updater_image_digests_policy_base = yamldecode(templatefile("${path.module}/files/updater-image-digests-policy.yaml.tftpl", {
    compute_namespace          = kubernetes_namespace.pl_compute.metadata[0].name
    spark_service_accounts_cel = jsonencode(local.spark_service_account_names)
    spark_allowed_digests_cel  = jsonencode(var.updater_spark_allowed_digests)
  }))
  updater_image_digests_policy_name    = "allodium-updater-image-digests.${kubernetes_namespace.pl_updater.metadata[0].name}"
  updater_self_digest_policy_name      = "allodium-updater-self-digest.${kubernetes_namespace.pl_updater.metadata[0].name}"
  updater_allowlist_name               = "image-digest-allowlist"
  updater_applier_service_account_name = "release-applier"

  # The rules of every updater Role, as data, so that one file says what both
  # ServiceAccounts may do and the repository's tests and live check read it too.
  updater_rbac = jsondecode(file("${path.module}/files/updater-rbac.json"))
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

  dynamic "rule" {
    for_each = local.updater_rbac.verifier_updater
    content {
      api_groups     = rule.value.apiGroups
      resources      = rule.value.resources
      resource_names = try(rule.value.resourceNames, null)
      verbs          = rule.value.verbs
    }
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

# Strictly read-only, non-Secret inventory access in the three platform
# namespaces so the release verifier can detect image drift and reconcile the
# allow-list without ever reading Secrets or mutating platform workloads.
resource "kubernetes_role" "updater_readonly" {
  for_each = local.updater_readonly_namespaces

  metadata {
    name      = "release-verifier-readonly"
    namespace = each.value
  }

  dynamic "rule" {
    for_each = local.updater_rbac.verifier_platform
    content {
      api_groups     = rule.value.apiGroups
      resources      = rule.value.resources
      resource_names = try(rule.value.resourceNames, null)
      verbs          = rule.value.verbs
    }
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
    "root.json" = var.updater_pinned_root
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

  # Planning this needs its CRD, and the check says what to do without one.
  depends_on = [
    terraform_data.install_checks,
  ]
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
      policyName = local.updater_image_digests_policy_name
      # updater_admission_enforcement decides. Under Deny a missing list
      # refuses every pod rather than switching the policy off; under Warn,
      # the recovery setting, nothing is refused, not even with a broken list.
      validationActions = local.updater_admission_binding.validationActions
      paramRef = {
        name                    = local.updater_allowlist_name
        namespace               = kubernetes_namespace.pl_updater.metadata[0].name
        parameterNotFoundAction = local.updater_admission_binding.parameterNotFoundAction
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
    terraform_data.updater_admission_checks,
  ]
}

# Everything the two updater Deployments need, in one place, so that the policy
# naming the one digest this namespace admits is the last thing to change
# before them. An apply that stops on anything here leaves the policy and the
# Deployments on the same digest, and their pods can still restart.
# scripts/check-updater-digest-order.sh fails when a Deployment waits for
# something that is missing here.
#
# The updater creates pods that mount, pull with or run as what is listed, so
# each has to exist before the first release is applied.
resource "terraform_data" "updater_prerequisites" {
  depends_on = [
    terraform_data.install_checks,
    kubernetes_config_map.install_config,

    # The issuer, storage and compute namespaces.
    kubernetes_namespace.pl_issuer,
    kubernetes_namespace.pl_compute,
    kubernetes_namespace.pl_storage,
    kubernetes_secret.issuer_image_pull,
    kubernetes_service_account.issuer,
    kubernetes_service_account.issuer_key_rotator,
    kubernetes_service_account.issuer_key_init,
    kubernetes_service_account.issuer_jwks_tls_init,
    kubernetes_service_account.issuer_sa_init,
    kubernetes_service_account.issuer_valkey_init,
    kubernetes_service_account.gateway,
    kubernetes_cluster_role.issuer_tokenreview,
    kubernetes_cluster_role_binding.issuer_tokenreview,
    kubernetes_role.issuer_event_writer,
    kubernetes_role_binding.issuer_event_writer,
    kubernetes_role.issuer_key_rotator,
    kubernetes_role_binding.issuer_key_rotator,
    kubernetes_role_binding.issuer_key_rotator_cron,
    kubernetes_role.issuer_jwks_tls_init,
    kubernetes_role_binding.issuer_jwks_tls_init,
    kubernetes_role.issuer_jwks_ca_mirror,
    kubernetes_role_binding.issuer_jwks_ca_mirror,
    kubernetes_role.issuer_sa_init,
    kubernetes_role_binding.issuer_sa_init,
    kubernetes_role.issuer_key_init,
    kubernetes_role_binding.issuer_key_init,
    kubernetes_role.issuer_valkey_init,
    kubernetes_role_binding.issuer_valkey_init,
    kubernetes_config_map.issuer_idp_mapping,
    kubernetes_network_policy.issuer_default_deny_egress,
    kubernetes_network_policy.issuer_default_deny_ingress,
    kubernetes_network_policy.issuer_dns_egress,
    kubernetes_network_policy.issuer_idp_egress,
    kubernetes_network_policy.issuer_apiserver_egress,
    kubernetes_network_policy.issuer_jwks_tls_init_apiserver_egress,
    kubernetes_network_policy.issuer_valkey_init_apiserver_egress,
    kubernetes_network_policy.issuer_signing_key_init_apiserver_egress,
    kubernetes_network_policy.issuer_sa_init_apiserver_egress,
    kubernetes_network_policy.issuer_signing_key_rotate_apiserver_egress,
    kubernetes_network_policy.issuer_public_ingress,
    kubernetes_secret.postgres_admin,
    kubernetes_secret.storage_image_pull,
    kubernetes_service_account.postgres_role_secrets,
    kubernetes_role.postgres_role_secrets,
    kubernetes_role_binding.postgres_role_secrets,
    kubernetes_role.postgres_role_secrets_mirror,
    kubernetes_role_binding.postgres_role_secrets_mirror,
    kubernetes_network_policy.storage_query_log_reader_default_deny,
    kubernetes_network_policy.storage_query_log_reader_dns_egress,
    kubernetes_secret.agent_token,
    kubernetes_secret.spark_object_store_credentials,
    kubernetes_secret.control_plane_ca,
    kubernetes_config_map.tool_gateway_ca,
    kubernetes_secret.image_pull,
    kubernetes_service_account.agent,
    kubernetes_service_account.trino_warehouse,
    kubernetes_service_account.spark_driver,
    kubernetes_service_account.spark_executor,
    kubernetes_service_account.polaris_bootstrap,
    kubernetes_service_account.polaris_creds_init,
    kubernetes_service_account.trino_internal_init,
    kubernetes_service_account.gateway_mask_salt_init,
    kubernetes_service_account.gateway_valkey_init,
    kubernetes_role.agent_compute_manager,
    kubernetes_role_binding.agent_compute_manager,
    kubernetes_role.spark_driver,
    kubernetes_role_binding.spark_driver,
    kubernetes_role.trino_internal_init,
    kubernetes_role_binding.trino_internal_init,
    kubernetes_role.polaris_bootstrap,
    kubernetes_role_binding.polaris_bootstrap,
    kubernetes_role.polaris_creds_init,
    kubernetes_role_binding.polaris_creds_init,
    kubernetes_cluster_role.gateway_tokenreview,
    kubernetes_cluster_role_binding.gateway_tokenreview,
    kubernetes_role.gateway_mask_salt_init,
    kubernetes_role_binding.gateway_mask_salt_init,
    kubernetes_role.gateway_valkey_init,
    kubernetes_role_binding.gateway_valkey_init,
    kubernetes_priority_class.spark_executor,
    kubernetes_resource_quota.spark_executors,
    kubernetes_manifest.spark_admission_policy,
    kubernetes_manifest.spark_admission_policy_binding,
    kubernetes_network_policy.compute_default_deny_egress,
    kubernetes_network_policy.compute_default_deny_ingress,
    kubernetes_network_policy.compute_dns_egress,
    kubernetes_network_policy.compute_agent_gateway_egress,
    kubernetes_network_policy.compute_object_store_egress_polaris,
    kubernetes_network_policy.compute_object_store_egress_trino,
    kubernetes_network_policy.compute_object_store_egress_spark_driver,
    kubernetes_network_policy.compute_object_store_egress_spark_executor,
    kubernetes_network_policy.compute_object_store_egress_gateway,
    kubernetes_network_policy.compute_agent_apiserver_egress,
    kubernetes_network_policy.compute_polaris_bootstrap_apiserver_egress,
    kubernetes_network_policy.compute_spark_driver_apiserver_egress,
    kubernetes_network_policy.compute_gateway_apiserver_egress,
    kubernetes_network_policy.compute_init_secrets_apiserver_egress,
    kubernetes_network_policy.compute_polaris_schema_bootstrap_postgres_egress,
    kubernetes_network_policy.compute_query_log_collector_egress,
    kubernetes_network_policy.compute_query_log_collector_metrics_ingress,
    kubernetes_network_policy.compute_gateway_public_ingress,
    kubernetes_network_policy.compute_tool_session_ingress_controller_egress,

    # The verifier and the applier.
    kubernetes_role_binding.updater_own,
    kubernetes_role_binding.updater_readonly,
    kubernetes_role_binding.updater_applier_own,
    kubernetes_role.updater_applier_platform,
    kubernetes_config_map.updater_pinned_root,
    kubernetes_config_map.updater_cosign_keys,
    kubernetes_secret.updater_image_pull,
    kubernetes_network_policy.updater_default_deny_egress,
    kubernetes_network_policy.updater_default_deny_ingress,
    kubernetes_network_policy.updater_dns_egress,
    kubernetes_network_policy.updater_apiserver_egress,
    kubernetes_network_policy.updater_feed_egress,
    kubernetes_network_policy.updater_applier_egress,
    kubernetes_manifest.updater_allowlist,
    kubernetes_manifest.updater_image_digests_policy_binding,
    kubernetes_manifest.updater_applier_fence_policy_binding,
    kubernetes_manifest.updater_networkpolicy_fence_policy_binding,
    kubernetes_manifest.updater_pod_fence_policy_binding,
    kubernetes_manifest.updater_state_fence_policy_binding,
    kubernetes_manifest.updater_allowlist_fence_policy_binding,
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

  depends_on = [
    terraform_data.updater_prerequisites,
  ]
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
      validationActions = ["Deny"]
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
        labels      = local.updater_pod_labels
        annotations = local.updater_pod_annotations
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

          dynamic "env" {
            for_each = local.updater_common_env
            content {
              name  = env.value.name
              value = env.value.value
            }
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
    kubernetes_manifest.updater_self_digest_policy,
    kubernetes_manifest.updater_self_digest_policy_binding,
    kubernetes_role_binding.updater_applier_platform,
  ]
}

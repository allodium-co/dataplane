# Platform identities, RBAC, cluster-scoped Spark controls, and the IdP mapping
# ConfigMap are owned by Terraform rather than the platform Helm charts so the
# charts stay free of privilege-granting and cluster-scoped manifests.

locals {
  issuer_managed_signing_key  = var.issuer_signing_key_secret_name == ""
  issuer_key_rotation_enabled = local.issuer_managed_signing_key && var.issuer_signing_key_rotation.enabled

  issuer_jwks_ca_mirror_namespaces = {
    compute = kubernetes_namespace.pl_compute.metadata[0].name
    storage = kubernetes_namespace.pl_storage.metadata[0].name
  }

  spark_admission_policy_name = "allodium-spark-driver.${kubernetes_namespace.pl_compute.metadata[0].name}"

  # Every privileged ServiceAccount created for this install, keyed by
  # "<namespace>/<service_account>", with its namespace, ServiceAccount name,
  # and workload component label. Unprivileged allodium-spark-executor is
  # excluded.
  privileged_service_accounts = merge(
    {
      "${kubernetes_namespace.pl_issuer.metadata[0].name}/${kubernetes_service_account.issuer.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_issuer.metadata[0].name
        service_account = kubernetes_service_account.issuer.metadata[0].name
        component       = "issuer"
      }
      "${kubernetes_namespace.pl_issuer.metadata[0].name}/${kubernetes_service_account.issuer_jwks_tls_init.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_issuer.metadata[0].name
        service_account = kubernetes_service_account.issuer_jwks_tls_init.metadata[0].name
        component       = "jwks-tls-init"
      }
      "${kubernetes_namespace.pl_issuer.metadata[0].name}/${kubernetes_service_account.issuer_sa_init.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_issuer.metadata[0].name
        service_account = kubernetes_service_account.issuer_sa_init.metadata[0].name
        component       = "service-accounts-init"
      }
      "${kubernetes_namespace.pl_issuer.metadata[0].name}/${kubernetes_service_account.issuer_valkey_init.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_issuer.metadata[0].name
        service_account = kubernetes_service_account.issuer_valkey_init.metadata[0].name
        component       = "valkey-init"
      }
      "${kubernetes_namespace.pl_storage.metadata[0].name}/${kubernetes_service_account.postgres_role_secrets.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_storage.metadata[0].name
        service_account = kubernetes_service_account.postgres_role_secrets.metadata[0].name
        component       = "role-secrets"
      }
      "${kubernetes_namespace.pl_compute.metadata[0].name}/${kubernetes_service_account.agent.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_compute.metadata[0].name
        service_account = kubernetes_service_account.agent.metadata[0].name
        component       = "allodium-agent"
      }
      "${kubernetes_namespace.pl_compute.metadata[0].name}/${kubernetes_service_account.gateway.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_compute.metadata[0].name
        service_account = kubernetes_service_account.gateway.metadata[0].name
        component       = "gateway"
      }
      "${kubernetes_namespace.pl_compute.metadata[0].name}/${kubernetes_service_account.trino_warehouse.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_compute.metadata[0].name
        service_account = kubernetes_service_account.trino_warehouse.metadata[0].name
        component       = "trino-coordinator"
      }
      "${kubernetes_namespace.pl_compute.metadata[0].name}/${kubernetes_service_account.spark_driver.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_compute.metadata[0].name
        service_account = kubernetes_service_account.spark_driver.metadata[0].name
        component       = "driver"
      }
      "${kubernetes_namespace.pl_compute.metadata[0].name}/${kubernetes_service_account.polaris_bootstrap.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_compute.metadata[0].name
        service_account = kubernetes_service_account.polaris_bootstrap.metadata[0].name
        component       = "bootstrap"
      }
      "${kubernetes_namespace.pl_compute.metadata[0].name}/${kubernetes_service_account.polaris_creds_init.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_compute.metadata[0].name
        service_account = kubernetes_service_account.polaris_creds_init.metadata[0].name
        component       = "polaris-catalog-credentials-init"
      }
      "${kubernetes_namespace.pl_compute.metadata[0].name}/${kubernetes_service_account.trino_internal_init.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_compute.metadata[0].name
        service_account = kubernetes_service_account.trino_internal_init.metadata[0].name
        component       = "trino-internal-secret-init"
      }
      "${kubernetes_namespace.pl_compute.metadata[0].name}/${kubernetes_service_account.gateway_mask_salt_init.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_compute.metadata[0].name
        service_account = kubernetes_service_account.gateway_mask_salt_init.metadata[0].name
        component       = "gateway-mask-salt-init"
      }
      "${kubernetes_namespace.pl_compute.metadata[0].name}/${kubernetes_service_account.gateway_valkey_init.metadata[0].name}" = {
        namespace       = kubernetes_namespace.pl_compute.metadata[0].name
        service_account = kubernetes_service_account.gateway_valkey_init.metadata[0].name
        component       = "gateway-valkey-init"
      }
    },
    {
      for sa in kubernetes_service_account.issuer_key_rotator :
      "${kubernetes_namespace.pl_issuer.metadata[0].name}/${sa.metadata[0].name}" => {
        namespace       = kubernetes_namespace.pl_issuer.metadata[0].name
        service_account = sa.metadata[0].name
        component       = "signing-key-rotate"
      }
    },
    {
      for sa in kubernetes_service_account.issuer_key_init :
      "${kubernetes_namespace.pl_issuer.metadata[0].name}/${sa.metadata[0].name}" => {
        namespace       = kubernetes_namespace.pl_issuer.metadata[0].name
        service_account = sa.metadata[0].name
        component       = "signing-key-init"
      }
    },
  )
}

# ── Issuer namespace identities, RBAC, and IdP mapping ───────────────────────

resource "kubernetes_service_account" "issuer" {
  metadata {
    name      = "allodium-issuer"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "issuer_key_rotator" {
  count = local.issuer_key_rotation_enabled ? 1 : 0

  metadata {
    name      = "allodium-issuer-key-rotator"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "issuer_key_init" {
  count = local.issuer_managed_signing_key ? 1 : 0

  metadata {
    name      = "allodium-issuer-key-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "issuer_jwks_tls_init" {
  metadata {
    name      = "allodium-issuer-jwks-tls-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "issuer_sa_init" {
  metadata {
    name      = "allodium-issuer-sa-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "issuer_valkey_init" {
  metadata {
    name      = "allodium-issuer-valkey-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_cluster_role" "issuer_tokenreview" {
  metadata {
    name = "allodium-issuer-tokenreview.${kubernetes_namespace.pl_issuer.metadata[0].name}"
  }

  rule {
    api_groups = ["authentication.k8s.io"]
    resources  = ["tokenreviews"]
    verbs      = ["create"]
  }
}

resource "kubernetes_cluster_role_binding" "issuer_tokenreview" {
  metadata {
    name = "allodium-issuer-tokenreview.${kubernetes_namespace.pl_issuer.metadata[0].name}"
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role.issuer_tokenreview.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.issuer.metadata[0].name
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }
}

resource "kubernetes_role" "issuer_event_writer" {
  metadata {
    name      = "allodium-issuer-event-writer"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["events"]
    verbs      = ["create"]
  }
}

resource "kubernetes_role_binding" "issuer_event_writer" {
  metadata {
    name      = "allodium-issuer-event-writer"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.issuer_event_writer.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.issuer.metadata[0].name
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }
}

resource "kubernetes_role" "issuer_key_rotator" {
  count = local.issuer_managed_signing_key ? 1 : 0

  metadata {
    name      = "allodium-issuer-key-rotator"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["issuer-signing-keys"]
    verbs          = ["get", "update"]
  }
}

resource "kubernetes_role_binding" "issuer_key_rotator" {
  count = local.issuer_managed_signing_key ? 1 : 0

  metadata {
    name      = "allodium-issuer-key-rotator"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.issuer_key_rotator[0].metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.issuer.metadata[0].name
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }
}

resource "kubernetes_role_binding" "issuer_key_rotator_cron" {
  count = local.issuer_key_rotation_enabled ? 1 : 0

  metadata {
    name      = "allodium-issuer-key-rotator-cron"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.issuer_key_rotator[0].metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.issuer_key_rotator[0].metadata[0].name
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }
}

resource "kubernetes_role" "issuer_jwks_tls_init" {
  metadata {
    name      = "allodium-issuer-jwks-tls-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["issuer-jwks-tls-cert", "issuer-jwks-tls"]
    verbs          = ["get"]
  }
}

resource "kubernetes_role_binding" "issuer_jwks_tls_init" {
  metadata {
    name      = "allodium-issuer-jwks-tls-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.issuer_jwks_tls_init.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.issuer_jwks_tls_init.metadata[0].name
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }
}

resource "kubernetes_role" "issuer_jwks_ca_mirror" {
  for_each = local.issuer_jwks_ca_mirror_namespaces

  metadata {
    name      = "allodium-issuer-jwks-ca-mirror"
    namespace = each.value
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = [local.issuer_jwks_ca_secret_name]
    verbs          = ["get", "patch"]
  }
}

resource "kubernetes_role_binding" "issuer_jwks_ca_mirror" {
  for_each = local.issuer_jwks_ca_mirror_namespaces

  metadata {
    name      = "allodium-issuer-jwks-ca-mirror"
    namespace = each.value
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.issuer_jwks_ca_mirror[each.key].metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.issuer_jwks_tls_init.metadata[0].name
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }
}

resource "kubernetes_role" "issuer_sa_init" {
  metadata {
    name      = "allodium-issuer-sa-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["issuer-service-accounts"]
    verbs          = ["get", "patch"]
  }

  dynamic "rule" {
    for_each = length(var.idp_mapping.service_accounts) > 0 ? [1] : []
    content {
      api_groups     = [""]
      resources      = ["secrets"]
      resource_names = [for id in sort(keys(var.idp_mapping.service_accounts)) : "issuer-sa-secret-${id}"]
      verbs          = ["patch"]
    }
  }
}

resource "kubernetes_role_binding" "issuer_sa_init" {
  metadata {
    name      = "allodium-issuer-sa-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.issuer_sa_init.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.issuer_sa_init.metadata[0].name
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }
}

resource "kubernetes_role" "issuer_key_init" {
  count = local.issuer_managed_signing_key ? 1 : 0

  metadata {
    name      = "allodium-issuer-key-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["issuer-signing-keys"]
    verbs          = ["get", "update"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["issuer-signing-key"]
    verbs          = ["get"]
  }
}

resource "kubernetes_role_binding" "issuer_key_init" {
  count = local.issuer_managed_signing_key ? 1 : 0

  metadata {
    name      = "allodium-issuer-key-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.issuer_key_init[0].metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.issuer_key_init[0].metadata[0].name
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }
}

resource "kubernetes_role" "issuer_valkey_init" {
  metadata {
    name      = "allodium-issuer-valkey-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["issuer-valkey-tls-cert", "issuer-valkey-tls", "issuer-valkey-password", "issuer-valkey"]
    verbs          = ["get"]
  }
}

resource "kubernetes_role_binding" "issuer_valkey_init" {
  metadata {
    name      = "allodium-issuer-valkey-init"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.issuer_valkey_init.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.issuer_valkey_init.metadata[0].name
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }
}

# Data-plane-held IdP group/subject mapping and service-account bindings.
# Lives in issuer_namespace outside the agent's namespaced Role so neither the
# agent nor the control plane can modify it.
resource "kubernetes_config_map" "issuer_idp_mapping" {
  metadata {
    name      = "allodium-issuer-idp-mapping"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  data = {
    "mapping.json" = jsonencode({
      groups = var.idp_mapping.groups
      role_bindings = {
        by_group   = var.idp_mapping.role_bindings.by_group
        by_subject = var.idp_mapping.role_bindings.by_subject
      }
      catalog_admin_subjects = var.idp_mapping.catalog_admin_subjects
      service_accounts = {
        for id, sa in var.idp_mapping.service_accounts : id => {
          groups         = sa.groups
          allodium_roles = sa.allodium_roles
        }
      }
    })
  }
}

# ── Storage namespace identity and RBAC ──────────────────────────────────────

resource "kubernetes_service_account" "postgres_role_secrets" {
  metadata {
    name      = "allodium-postgres-role-secrets"
    namespace = kubernetes_namespace.pl_storage.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_role" "postgres_role_secrets" {
  metadata {
    name      = "allodium-postgres-role-secrets"
    namespace = kubernetes_namespace.pl_storage.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    resource_names = [
      local.role_secret_names.polaris,
      local.role_secret_names.query_log_writer,
      local.role_secret_names.query_log_reader,
      local.role_secret_names.query_log_maintainer,
      local.role_secret_names.access_rules_verifier,
    ]
    verbs = ["get"]
  }
}

resource "kubernetes_role_binding" "postgres_role_secrets" {
  metadata {
    name      = "allodium-postgres-role-secrets"
    namespace = kubernetes_namespace.pl_storage.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.postgres_role_secrets.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.postgres_role_secrets.metadata[0].name
    namespace = kubernetes_namespace.pl_storage.metadata[0].name
  }
}

resource "kubernetes_role" "postgres_role_secrets_mirror" {
  metadata {
    name      = "allodium-postgres-role-secrets-mirror"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    resource_names = [
      local.role_secret_names.polaris,
      local.role_secret_names.query_log_writer,
      local.role_secret_names.access_rules_verifier,
    ]
    verbs = ["get", "patch"]
  }
}

resource "kubernetes_role_binding" "postgres_role_secrets_mirror" {
  metadata {
    name      = "allodium-postgres-role-secrets-mirror"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.postgres_role_secrets_mirror.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.postgres_role_secrets.metadata[0].name
    namespace = kubernetes_namespace.pl_storage.metadata[0].name
  }
}

# ── Compute namespace identities, RBAC, and Spark controls ───────────────────

resource "kubernetes_service_account" "agent" {
  metadata {
    name      = "allodium-agent"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "gateway" {
  metadata {
    name      = "allodium-gateway"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  automount_service_account_token = false
}

# Warehouse coordinators run as this account so the gateway's verifier can
# identify them by a projected token. Holds no Role or RoleBinding.
resource "kubernetes_service_account" "trino_warehouse" {
  metadata {
    name      = "allodium-trino-warehouse"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "spark_driver" {
  metadata {
    name      = "allodium-spark-driver"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  automount_service_account_token = false
}

# Spark executors run tenant code. Holds no Role, no RoleBinding, and no
# automounted token.
resource "kubernetes_service_account" "spark_executor" {
  metadata {
    name      = "allodium-spark-executor"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "polaris_bootstrap" {
  metadata {
    name      = "allodium-polaris-bootstrap"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "polaris_creds_init" {
  metadata {
    name      = "allodium-polaris-creds-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "trino_internal_init" {
  metadata {
    name      = "allodium-trino-internal-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "gateway_mask_salt_init" {
  metadata {
    name      = "allodium-gateway-mask-salt-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  automount_service_account_token = false
}

resource "kubernetes_service_account" "gateway_valkey_init" {
  metadata {
    name      = "allodium-gateway-valkey-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  automount_service_account_token = false
}

# Namespace-scoped Role: the agent may only manage workloads in its own compute
# namespace. Zero Secret access, zero NetworkPolicy access, zero pods/exec, no
# ClusterRole.
resource "kubernetes_role" "agent_compute_manager" {
  metadata {
    name      = "allodium-agent-compute-manager"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  rule {
    api_groups = ["apps"]
    resources  = ["deployments"]
    verbs      = ["get", "list", "watch", "create", "delete", "patch", "update"]
  }

  rule {
    api_groups = [""]
    resources  = ["services"]
    verbs      = ["get", "list", "watch", "create", "delete", "patch", "update"]
  }

  rule {
    api_groups = [""]
    resources  = ["configmaps"]
    verbs      = ["get", "list", "watch", "create", "delete", "patch", "update"]
  }

  rule {
    api_groups = [""]
    resources  = ["pods"]
    verbs      = ["get", "list", "watch", "create", "delete"]
  }

  rule {
    api_groups = [""]
    resources  = ["persistentvolumeclaims"]
    verbs      = ["get", "create"]
  }

  rule {
    api_groups = ["keda.sh"]
    resources  = ["scaledobjects"]
    verbs      = ["create", "delete"]
  }

  rule {
    api_groups = ["lakehouse.allodium.dev"]
    resources  = ["clusterspecs"]
    verbs      = ["get", "list", "watch", "create", "delete", "patch", "update"]
  }

  rule {
    api_groups = ["lakehouse.allodium.dev"]
    resources  = ["clusterspecs/status"]
    verbs      = ["patch", "update"]
  }
}

resource "kubernetes_role_binding" "agent_compute_manager" {
  metadata {
    name      = "allodium-agent-compute-manager"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.agent_compute_manager.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.agent.metadata[0].name
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }
}

resource "kubernetes_role" "spark_driver" {
  metadata {
    name      = "allodium-spark-driver"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["pods"]
    verbs      = ["get", "list", "watch", "create", "delete", "deletecollection"]
  }
}

resource "kubernetes_role_binding" "spark_driver" {
  metadata {
    name      = "allodium-spark-driver"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.spark_driver.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.spark_driver.metadata[0].name
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }
}

resource "kubernetes_role" "trino_internal_init" {
  metadata {
    name      = "allodium-trino-internal-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["agent-trino-internal-secret"]
    verbs          = ["get", "patch"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["agent-trino-internal"]
    verbs          = ["get"]
  }
}

resource "kubernetes_role_binding" "trino_internal_init" {
  metadata {
    name      = "allodium-trino-internal-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.trino_internal_init.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.trino_internal_init.metadata[0].name
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }
}

resource "kubernetes_role" "polaris_bootstrap" {
  metadata {
    name      = "allodium-polaris-bootstrap"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["polaris-catalog-credentials"]
    verbs          = ["get", "patch"]
  }
}

resource "kubernetes_role_binding" "polaris_bootstrap" {
  metadata {
    name      = "allodium-polaris-bootstrap"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.polaris_bootstrap.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.polaris_bootstrap.metadata[0].name
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }
}

resource "kubernetes_role" "polaris_creds_init" {
  metadata {
    name      = "allodium-polaris-creds-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["polaris-catalog-credentials"]
    verbs          = ["get", "patch"]
  }
}

resource "kubernetes_role_binding" "polaris_creds_init" {
  metadata {
    name      = "allodium-polaris-creds-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.polaris_creds_init.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.polaris_creds_init.metadata[0].name
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }
}

resource "kubernetes_cluster_role" "gateway_tokenreview" {
  metadata {
    name = "allodium-gateway-tokenreview.${kubernetes_namespace.pl_compute.metadata[0].name}"
  }

  rule {
    api_groups = ["authentication.k8s.io"]
    resources  = ["tokenreviews"]
    verbs      = ["create"]
  }
}

resource "kubernetes_cluster_role_binding" "gateway_tokenreview" {
  metadata {
    name = "allodium-gateway-tokenreview.${kubernetes_namespace.pl_compute.metadata[0].name}"
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role.gateway_tokenreview.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.gateway.metadata[0].name
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }
}

resource "kubernetes_role" "gateway_mask_salt_init" {
  metadata {
    name      = "allodium-gateway-mask-salt-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["gateway-mask-salt-key"]
    verbs          = ["get", "patch"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["gateway-mask-salt"]
    verbs          = ["get"]
  }
}

resource "kubernetes_role_binding" "gateway_mask_salt_init" {
  metadata {
    name      = "allodium-gateway-mask-salt-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.gateway_mask_salt_init.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.gateway_mask_salt_init.metadata[0].name
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }
}

resource "kubernetes_role" "gateway_valkey_init" {
  metadata {
    name      = "allodium-gateway-valkey-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  rule {
    api_groups = [""]
    resources  = ["secrets"]
    verbs      = ["create"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["gateway-valkey-password", "gateway-valkey-tls-cert"]
    verbs          = ["get", "patch"]
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = ["gateway-valkey", "gateway-valkey-tls"]
    verbs          = ["get"]
  }

  rule {
    api_groups     = ["apps"]
    resources      = ["deployments"]
    resource_names = ["gateway-valkey"]
    verbs          = ["get", "patch"]
  }
}

resource "kubernetes_role_binding" "gateway_valkey_init" {
  metadata {
    name      = "allodium-gateway-valkey-init"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.gateway_valkey_init.metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.gateway_valkey_init.metadata[0].name
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }
}

# ── Cluster-scoped Spark controls and executor ResourceQuota ─────────────────

resource "kubernetes_priority_class" "spark_executor" {
  metadata {
    name = "allodium-spark-executors.${kubernetes_namespace.pl_compute.metadata[0].name}"
  }

  value             = 0
  global_default    = false
  preemption_policy = "Never"
  description       = "Spark executors of the Allodium tenant in namespace ${kubernetes_namespace.pl_compute.metadata[0].name}. Scopes the tenant's executor ResourceQuota; never preempts."
}

resource "kubernetes_resource_quota" "spark_executors" {
  metadata {
    name      = "allodium-spark-executor-quota"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  spec {
    scope_selector {
      match_expression {
        scope_name = "PriorityClass"
        operator   = "In"
        values     = [kubernetes_priority_class.spark_executor.metadata[0].name]
      }
    }

    hard = {
      pods              = tostring(var.spark_executor_quota.pods)
      "requests.cpu"    = var.spark_executor_quota.cpu
      "limits.cpu"      = var.spark_executor_quota.cpu
      "requests.memory" = var.spark_executor_quota.memory
      "limits.memory"   = var.spark_executor_quota.memory
    }
  }
}

resource "kubernetes_manifest" "spark_admission_policy" {
  manifest = yamldecode(templatefile("${path.module}/files/spark-admission-policy.yaml.tftpl", {
    policy_name                   = local.spark_admission_policy_name
    compute_namespace             = kubernetes_namespace.pl_compute.metadata[0].name
    spark_driver_sa               = kubernetes_service_account.spark_driver.metadata[0].name
    spark_executor_sa             = kubernetes_service_account.spark_executor.metadata[0].name
    spark_executor_priority_class = kubernetes_priority_class.spark_executor.metadata[0].name
  }))

  field_manager {
    name            = "allodium-dataplane-rbac"
    force_conflicts = true
  }
}

resource "kubernetes_manifest" "spark_admission_policy_binding" {
  manifest = {
    apiVersion = "admissionregistration.k8s.io/v1"
    kind       = "ValidatingAdmissionPolicyBinding"
    metadata = {
      name = local.spark_admission_policy_name
    }
    spec = {
      policyName        = local.spark_admission_policy_name
      validationActions = ["Deny"]
      matchResources = {
        namespaceSelector = {
          matchLabels = {
            "kubernetes.io/metadata.name" = kubernetes_namespace.pl_compute.metadata[0].name
          }
        }
      }
    }
  }

  field_manager {
    name            = "allodium-dataplane-rbac"
    force_conflicts = true
  }

  depends_on = [
    kubernetes_manifest.spark_admission_policy,
  ]
}

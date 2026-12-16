locals {
  install_config_name           = "install-config"
  install_config_schema_version = 1

  install_config_issuer = merge(
    {
      idpMappingConfigMap = kubernetes_config_map.issuer_idp_mapping.metadata[0].name
      idpMappingHash      = sha256(jsonencode(var.idp_mapping))
      serviceAccounts = {
        for id, sa in var.idp_mapping.service_accounts : id => {
          enabled   = sa.enabled
          expiresAt = sa.expires_at
        }
      }
      signingKey = {
        existingSecret = var.issuer_signing_key_secret_name
        rotation = {
          enabled     = var.issuer_signing_key_rotation.enabled
          schedule    = var.issuer_signing_key_rotation.schedule
          maxKeyAge   = var.issuer_signing_key_rotation.max_key_age
          publishWait = var.issuer_signing_key_rotation.publish_wait
          retireWait  = var.issuer_signing_key_rotation.retire_wait
        }
      }
    },
    var.idp != null ? {
      idp = {
        issuer   = var.idp.issuer
        clientId = var.idp.client_id
        clientSecretRef = {
          name = var.idp.client_secret_ref.name
          key  = var.idp.client_secret_ref.key
        }
        caBundle       = var.idp.ca_bundle
        preset         = var.idp.preset
        hostedDomain   = var.idp.hosted_domain
        subjectClaim   = var.idp.subject_claim
        usernameClaim  = var.idp.username_claim
        groupsClaim    = var.idp.groups_claim
        scopes         = var.idp.scopes
        egressProxyUrl = var.idp.egress_proxy != null ? var.idp.egress_proxy.url : ""
      }
    } : {},
  )

  install_config_gateway_tls = merge(
    {
      secretName      = var.tls.secret_name
      toolsSecretName = var.tools_tls_secret_name
    },
    var.tls.cert_manager != null ? {
      certManager = {
        issuerKind = var.tls.cert_manager.issuer_kind
        issuerName = var.tls.cert_manager.issuer_name
      }
    } : {},
  )

  # Non-secret install facts consumed identically by Helm and the release
  # verifier. Secrets appear only by name and key; images never appear here.
  install_config = {
    schemaVersion   = local.install_config_schema_version
    enabled         = true
    workspaceId     = var.workspace_id
    agentId         = local.agent_id
    domain          = var.dataplane_domain
    toolsDomain     = var.tools_domain
    workspaceOrigin = var.workspace_origin
    controlPlane = {
      url         = var.control_plane_endpoint
      tls         = true
      caSecretRef = local.control_plane_ca_ref
    }
    namespaces = {
      issuer            = kubernetes_namespace.pl_issuer.metadata[0].name
      storage           = kubernetes_namespace.pl_storage.metadata[0].name
      compute           = kubernetes_namespace.pl_compute.metadata[0].name
      ingressController = var.ingress_controller_namespace
    }
    storage = {
      className                   = var.storage_class
      postgresSize                = var.postgres_storage_size
      postgresHost                = local.postgres_host
      queryHistoryRetentionMonths = var.query_history_retention_months
    }
    objectStore = {
      endpoint          = var.s3_endpoint
      region            = var.s3_region
      warehouse         = local.warehouse
      credentialMode    = var.storage_credential_mode
      stsEndpoint       = local.sts_endpoint
      roleArn           = var.s3_role_arn
      credentialsSecret = kubernetes_secret.object_store_credentials.metadata[0].name
      # One-way SHA-256 digest only (never the credentials themselves), used as
      # a pod-template annotation to roll Polaris when object-store keys rotate.
      credentialsChecksum = nonsensitive(sha256("${var.s3_access_key}\n${var.s3_secret_key}"))
    }
    auth = {
      issuerUrl        = local.issuer_url
      jwksUri          = local.issuer_jwks_uri
      tokenUrl         = local.issuer_token_url
      audience         = trimspace(var.jwt_audience)
      requireAuth      = var.require_auth
      jwksCaSecretName = local.issuer_jwks_ca_secret_name
      jwksCaSecretKey  = "ca.crt"
    }
    catalog = {
      adminGroup    = var.catalog_admin_group
      dropWithPurge = var.drop_with_purge
    }
    spark = {
      enabled               = var.spark_enabled
      credentialsSecret     = local.spark_credentials_secret_name
      retiredKeySecret      = local.retired_spark_key_secret_name
      executorPriorityClass = kubernetes_priority_class.spark_executor.metadata[0].name
      executorQuota = {
        pods   = var.spark_executor_quota.pods
        cpu    = var.spark_executor_quota.cpu
        memory = var.spark_executor_quota.memory
      }
    }
    issuer = local.install_config_issuer
    gateway = {
      trustedProxyHops             = var.ingress_trusted_proxy_hops
      allowUnenforcedNetworkPolicy = var.allow_rules_without_network_policy_enforcement
      tls                          = local.install_config_gateway_tls
    }
    tools = {
      gatewayAddress     = var.tool_gateway_address
      gatewayCAConfigMap = local.tool_gateway_ca_name
    }
    queryLog = {
      collector = {
        extraExporters = var.query_log_exporters
        extraEnv = [
          for e in var.query_log_exporter_env : {
            name       = e.name
            secretName = e.secret_name
            secretKey  = e.secret_key
          }
        ]
        queueSize        = "${var.query_log_queue_size_gib}Gi"
        queueMaxBytes    = var.query_log_queue_size_gib * 1073741824 * 3 / 8
        storageClassName = var.query_log_storage_class != "" ? var.query_log_storage_class : var.storage_class
      }
    }
    secrets = {
      postgresAdmin       = kubernetes_secret.postgres_admin.metadata[0].name
      polarisDb           = local.role_secret_names.polaris
      queryLogWriter      = local.role_secret_names.query_log_writer
      queryLogReader      = local.role_secret_names.query_log_reader
      queryLogMaintainer  = local.role_secret_names.query_log_maintainer
      accessRulesVerifier = local.role_secret_names.access_rules_verifier
      imagePull = {
        issuer  = [for s in kubernetes_secret.issuer_image_pull : s.metadata[0].name]
        storage = [for s in kubernetes_secret.storage_image_pull : s.metadata[0].name]
        compute = [for s in kubernetes_secret.image_pull : s.metadata[0].name]
      }
    }
    serviceAccounts = {
      issuer                    = kubernetes_service_account.issuer.metadata[0].name
      issuerKeyInit             = var.issuer_signing_key_secret_name == "" ? kubernetes_service_account.issuer_key_init[0].metadata[0].name : ""
      issuerKeyRotator          = (var.issuer_signing_key_secret_name == "" && var.issuer_signing_key_rotation.enabled) ? kubernetes_service_account.issuer_key_rotator[0].metadata[0].name : ""
      issuerJwksTlsInit         = kubernetes_service_account.issuer_jwks_tls_init.metadata[0].name
      issuerValkeyInit          = kubernetes_service_account.issuer_valkey_init.metadata[0].name
      issuerServiceAccountsInit = kubernetes_service_account.issuer_sa_init.metadata[0].name
      postgresRoleSecrets       = kubernetes_service_account.postgres_role_secrets.metadata[0].name
      agent                     = kubernetes_service_account.agent.metadata[0].name
      gateway                   = kubernetes_service_account.gateway.metadata[0].name
      gatewayMaskSaltInit       = kubernetes_service_account.gateway_mask_salt_init.metadata[0].name
      gatewayValkeyInit         = kubernetes_service_account.gateway_valkey_init.metadata[0].name
      polarisBootstrap          = kubernetes_service_account.polaris_bootstrap.metadata[0].name
      polarisCredsInit          = kubernetes_service_account.polaris_creds_init.metadata[0].name
      trinoInternalInit         = kubernetes_service_account.trino_internal_init.metadata[0].name
      trinoWarehouse            = kubernetes_service_account.trino_warehouse.metadata[0].name
      sparkDriver               = kubernetes_service_account.spark_driver.metadata[0].name
      sparkExecutor             = kubernetes_service_account.spark_executor.metadata[0].name
    }
  }

  # Image overrides passed alongside install_config to Helm while helm_release
  # remains; never written into ConfigMap/install-config.
  helm_spark_image = merge(
    var.spark_image.repository != "" ? { repository = var.spark_image.repository } : {},
    var.spark_image.tag != "" ? { tag = var.spark_image.tag } : {},
    var.spark_image.digest != "" ? { digest = var.spark_image.digest } : {},
  )

  helm_images = merge(
    var.issuer_image != "" ? { issuer = { ref = var.issuer_image } } : {},
    var.query_log_image != "" ? { "query-log" = { ref = var.query_log_image } } : {},
    length(local.agent_image_values) > 0 ? { "allodium-agent" = local.agent_image_values } : {},
    length(local.helm_spark_image) > 0 ? { "spark-connect" = local.helm_spark_image } : {},
    lookup(var.tool_images, "marimo", "") != "" ? { marimo = { ref = var.tool_images["marimo"] } } : {},
  )

  # Identical values payload handed to all three umbrella Helm releases so Helm
  # and the release verifier render the exact same manifests by construction.
  helm_install_values = merge(
    {
      install = local.install_config
      global = merge(
        { install = local.install_config },
        length(local.helm_images) > 0 ? { images = local.helm_images } : {},
      )
    },
    length(local.helm_images) > 0 ? { images = local.helm_images } : {},
  )
}

# Terraform-owned ConfigMap holding this install's non-secret facts for the
# release verifier. Read-only to release-verifier; unwritable by both
# release-verifier and release-applier.
resource "kubernetes_config_map" "install_config" {
  metadata {
    name      = local.install_config_name
    namespace = kubernetes_namespace.pl_updater.metadata[0].name
    labels = {
      "app.kubernetes.io/part-of"    = "allodium-dataplane"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = merge(
    {
      schema_version = tostring(local.install_config_schema_version)
      handoff_ready  = "1"
      "install.json" = jsonencode(local.install_config)
      # The sum of the schema revisions of the CRDs the cluster has now, read
      # from the cluster so it never states more than was applied. A release
      # states the same sum over the CRDs it needs. It stays out of install.json
      # because no chart renders from it.
      crd_revision = tostring(sum(concat([0], values(local.installed_crd_revisions))))
    },
    # The release this module is, which a later release may require a minimum
    # of. A copy that is not a release leaves the key out, which reads as
    # unknown; chart_version can't stand in for it, since it names the charts
    # and not the module that installs them. It stays out of install.json
    # because no chart renders from it.
    local.module_release.version != null ? { module_version = local.module_release.version } : {},
  )
}

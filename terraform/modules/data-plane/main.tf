locals {
  namespace_labels = {
    "allodium.io/data-plane" = "true"
    "allodium.io/updater"    = var.updater_namespace
  }
  # Single-agent-per-workspace is the common case; agent_id only needs to
  # diverge from workspace_id when running multiple agent instances against
  # one workspace.
  agent_id = var.agent_id != "" ? var.agent_id : var.workspace_id

  # The control-plane CA for the agent's gRPC dial ONLY. Empty name keeps the
  # chart's default: system root CAs, nothing mounted.
  control_plane_ca_ref = {
    name = try(kubernetes_secret.control_plane_ca[0].metadata[0].name, "")
    key  = "ca.crt"
  }

  # In-cluster data-plane issuer identity and private-CA trust references.
  # Every verifier (gateway, Polaris, Trino + OPA, Spark Envoy, query-log
  # reader) points exclusively at the issuer's internal HTTPS JWKS endpoint and
  # trusts only the public issuer-jwks-ca-cert Secret mirrored in-cluster by
  # the issuer release's pre-install/pre-upgrade hook.
  issuer_url                 = "https://login.${var.dataplane_domain}"
  issuer_jwks_uri            = "https://issuer-jwks.${kubernetes_namespace.pl_issuer.metadata[0].name}.svc.cluster.local:8443/jwks.json"
  issuer_token_url           = "https://issuer-jwks.${kubernetes_namespace.pl_issuer.metadata[0].name}.svc.cluster.local:8443/oauth/token"
  issuer_jwks_ca_secret_name = "issuer-jwks-ca-cert"
  compute_issuer_jwks_ca_ref = {
    name = local.issuer_jwks_ca_secret_name
    key  = "ca.crt"
  }
  storage_issuer_jwks_ca_ref = {
    name = local.issuer_jwks_ca_secret_name
    key  = "ca.crt"
  }

  # Only non-empty overrides are passed, so an empty field keeps the chart's
  # default instead of overriding it with "".
  agent_image_values = merge(
    var.agent_image.repository != "" ? { repository = var.agent_image.repository } : {},
    var.agent_image.tag != "" ? { tag = var.agent_image.tag } : {},
    var.agent_image.digest != "" ? { digest = var.agent_image.digest } : {},
  )
  spark_image_values = merge(
    var.spark_image.repository != "" ? { sparkImageRepository = var.spark_image.repository } : {},
    var.spark_image.tag != "" ? { sparkImageTag = var.spark_image.tag } : {},
    var.spark_image.digest != "" ? { sparkImageDigest = var.spark_image.digest } : {},
  )
  # Only the image of each listed tool: Helm merges it into the chart's catalog
  # entry, which keeps the rest of the entry (port, sizes, ...). An empty map
  # passes no catalog key at all, so every tool keeps the image published with
  # the chart. Tool volumes use the same StorageClass as the module's other
  # PVCs: on a cluster with no default class, an unset one would leave every
  # tool session Pending.
  #
  # The kernel's token URL points at the in-cluster data-plane issuer's
  # internal HTTPS endpoint in issuer_namespace, and gateway address is always
  # passed so an empty one reaches the chart and means the kernel resolves
  # *.<dataplane_domain> itself. The CA ConfigMap is passed only when
  # tool_gateway_ca_bundle is set; otherwise the chart's default (system roots)
  # stays.
  tool_kernel_values = merge(
    {
      tokenURL       = local.issuer_token_url
      gatewayAddress = var.tool_gateway_address
    },
    local.tool_gateway_ca_name != "" ? { gatewayCAConfigMap = local.tool_gateway_ca_name } : {},
  )
  tool_gateway_ca_name = try(kubernetes_config_map.tool_gateway_ca[0].metadata[0].name, "")
  tool_catalog_values = {
    tools = merge(
      { kernel = local.tool_kernel_values },
      var.storage_class != "" ? { storageClassName = var.storage_class } : {},
      length(var.tool_images) > 0 ? { catalog = { for tool, image in var.tool_images : tool => { image = image } } } : {},
    )
  }

  postgres_host = "postgres.${kubernetes_namespace.pl_storage.metadata[0].name}.svc.cluster.local"

  # The query-log image runs in both namespaces: the storage chart's setup
  # and retention Jobs and its query-log reader, and the compute chart's
  # query-log service. Passed
  # only when set, so an empty query_log_image keeps the image each chart was
  # published with instead of overriding it with "".
  query_log_service_image_values = var.query_log_image != "" ? { image = var.query_log_image } : {}

  # The DNS servers every compute pod and the query-log reader may reach, as both charts'
  # networkPolicy.dns. One value for both releases, so the storage namespace
  # resolves names through the same servers as the compute namespace.
  cluster_dns_values = {
    namespace = var.cluster_dns.namespace
    podLabels = var.cluster_dns.pod_labels
    cidrs     = var.cluster_dns.cidrs
    ports     = var.cluster_dns.ports
  }

  # The pull Secrets' content for image_registry_credentials, and the Secrets
  # as the charts' imagePullSecrets lists: empty when the input is, and each
  # list is then left out of the values, so the charts keep their default of
  # none.
  image_pull_dockerconfigjson = jsonencode({
    auths = {
      for host, c in var.image_registry_credentials : host => {
        username = c.username
        password = c.password
        auth     = base64encode("${c.username}:${c.password}")
      }
    }
  })
  image_pull_secrets         = [for s in kubernetes_secret.image_pull : { name = s.metadata[0].name }]
  storage_image_pull_secrets = [for s in kubernetes_secret.storage_image_pull : { name = s.metadata[0].name }]
  issuer_image_pull_secrets  = [for s in kubernetes_secret.issuer_image_pull : { name = s.metadata[0].name }]
  issuer_tls_secret          = var.issuer_tls_secret_name != "" ? var.issuer_tls_secret_name : var.tls.secret_name

  # The storage chart's setup block: its image is the query-log image, and its
  # imagePullSecrets cover everything that runs it (the setup Job, the
  # retention CronJob and the query-log reader). The block is passed only when
  # one of them is set.
  postgres_setup = merge(
    var.query_log_image != "" ? { image = var.query_log_image } : {},
    length(local.storage_image_pull_secrets) > 0 ? { imagePullSecrets = local.storage_image_pull_secrets } : {},
  )
  postgres_setup_values = length(local.postgres_setup) > 0 ? { setup = local.postgres_setup } : {}

  # The namespace in tool_gateway_address when its host is an in-cluster
  # Service name, <service>.<namespace>.svc[.<cluster domain>]; empty for an
  # IP, any other host, or an empty address, none of which can be checked.
  tool_gateway_service_namespace = try(
    regex("^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?\\.([a-z0-9](?:[-a-z0-9]*[a-z0-9])?)\\.svc(?:\\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*:[0-9]+$", lower(var.tool_gateway_address))[0],
    "",
  )

  # Secret names for the five Postgres roles other than the admin. The storage
  # release's pre-install/pre-upgrade hook creates each Secret once inside the
  # cluster (leaving existing ones untouched) and mirrors only the three
  # compute-facing Secrets (polaris, query_log_writer, access_rules_verifier)
  # into the compute namespace. The module passes only these references, so no
  # generated role password ever enters Terraform state.
  role_secret_names = {
    polaris               = "polaris-db-password"
    query_log_writer      = "query-log-writer-password"
    query_log_reader      = "query-log-reader-password"
    query_log_maintainer  = "query-log-maintainer-password"
    access_rules_verifier = "access-rules-verifier-password"
  }

  # The port the object-store egress rule opens: s3_endpoint's explicit port,
  # else the scheme's default.
  s3_endpoint_parts = regex("^(https?)://(?:\\[[0-9A-Fa-f:]+\\]|[^:/]+)(?::([0-9]+))?$", var.s3_endpoint)
  object_store_port = tonumber(coalesce(local.s3_endpoint_parts[1], local.s3_endpoint_parts[0] == "https" ? "443" : "80"))

  # Polaris sends STS calls to the catalog's stsEndpoint and, without one, to
  # the S3 endpoint. AWS answers STS only at its own endpoint, so on AWS an
  # empty s3_sts_endpoint means the region's. Catalog-only mode calls no STS.
  s3_endpoint_aws_domain = try(regex("amazonaws\\.com(?:\\.cn)?", var.s3_endpoint), "")
  sts_endpoint = !local.vended ? "" : (
    var.s3_sts_endpoint != "" ? var.s3_sts_endpoint :
    local.s3_endpoint_is_aws ? "https://sts.${var.s3_region}.${local.s3_endpoint_aws_domain}" : ""
  )

  # A separate STS endpoint is reached at object_store_cidrs too (its host
  # must resolve within them), so its port joins the same egress rule. Empty
  # adds nothing: STS then answers at s3_endpoint, on its port.
  sts_endpoint_ports = [
    for e in compact([local.sts_endpoint]) : tonumber(coalesce(
      regex("^(https?)://(?:\\[[0-9A-Fa-f:]+\\]|[^:/]+)(?::([0-9]+))?$", e)[1],
      regex("^(https?)://", e)[0] == "https" ? "443" : "80",
    ))
  ]
  object_store_ports = distinct(concat([local.object_store_port], local.sts_endpoint_ports))

  # Vended: Polaris hands each query credentials scoped to its tables and the
  # warehouses hold no key. Polaris and the agent must agree on the mode (the
  # compute chart refuses to render otherwise), so both take it from here.
  vended = var.storage_credential_mode == "vended"

  # AWS STS vends scoped credentials only by assuming a role, unlike the
  # S3-compatible stores, which scope the caller's own key.
  s3_endpoint_is_aws = can(regex("^https?://([^/:]*\\.)?amazonaws\\.com(\\.cn)?(:[0-9]+)?$", var.s3_endpoint))

  warehouse = "s3://${var.s3_bucket}"

  # Spark's own object-store key, in a Secret that exists only while
  # spark_s3_access_key is set. count can't take a sensitive value, so
  # nonsensitive() reveals only whether a key is set, never the key.
  spark_key_set                 = nonsensitive(var.spark_s3_access_key != "")
  spark_credentials_secret_name = "spark-object-store-credentials"
  retired_spark_key_secret_name = !var.spark_enabled && local.spark_key_set ? local.spark_credentials_secret_name : ""

  # The query-log Collector's credentials, as Kubernetes EnvVars read from
  # the customer's Secrets by the kubelet. The values never pass through
  # Terraform state or the Collector's ConfigMap; exporters reference them as
  # ${env:NAME}.
  query_log_env = [
    for e in var.query_log_exporter_env : {
      name = e.name
      valueFrom = {
        secretKeyRef = { name = e.secret_name, key = e.secret_key }
      }
    }
  ]
}

resource "kubernetes_namespace" "pl_issuer" {
  metadata {
    name   = var.issuer_namespace
    labels = local.namespace_labels
  }

  lifecycle {
    precondition {
      condition     = var.issuer_namespace != var.compute_namespace
      error_message = "issuer_namespace and compute_namespace must differ. The issuer signing key must not share a namespace with the agent or your users' Trino and Spark pods."
    }

    precondition {
      condition     = var.issuer_namespace != var.storage_namespace
      error_message = "issuer_namespace and storage_namespace must differ. The issuer must run in its own isolated namespace."
    }

    precondition {
      condition     = var.issuer_tls_secret_name == "" || var.tls.secret_name != ""
      error_message = "issuer_tls_secret_name is used only with customer-managed TLS (tls.secret_name). With tls.cert_manager, leave issuer_tls_secret_name empty so cert-manager issues the certificate for login.<dataplane_domain>."
    }
  }
}

resource "kubernetes_namespace" "pl_storage" {
  metadata {
    name   = var.storage_namespace
    labels = local.namespace_labels
  }
}

resource "kubernetes_namespace" "pl_compute" {
  metadata {
    name   = var.compute_namespace
    labels = local.namespace_labels
  }

  lifecycle {
    # Checked here because it spans two variables, which a variable's own
    # validation can't do before Terraform 1.9.
    precondition {
      condition     = var.storage_namespace != var.compute_namespace
      error_message = "storage_namespace and compute_namespace must differ. Postgres must not share a namespace with the agent and your users' Trino and Spark pods."
    }
    # Browsers decide what is same-site from the registrable domain, so a
    # tools_domain inside or above dataplane_domain puts notebook JavaScript
    # on sign-in's site. Equal is the opt-out and passes. A sibling under the
    # same registrable domain is same-site too, but telling it apart needs the
    # Public Suffix List, which Terraform doesn't have.
    precondition {
      condition = var.tools_domain == var.dataplane_domain || !(
        endswith(var.tools_domain, ".${var.dataplane_domain}") ||
        endswith(var.dataplane_domain, ".${var.tools_domain}")
      )
      error_message = "tools_domain \"${var.tools_domain}\" is ${endswith(var.tools_domain, ".${var.dataplane_domain}") ? "a subdomain" : "a parent"} of dataplane_domain \"${var.dataplane_domain}\", so it is the same site as sign-in at login.${var.dataplane_domain}. Notebook pages run JavaScript from your users' content, and tools_domain keeps it on another site: use a domain under a different registrable domain, e.g. lakehouse.acme-tools.internal beside lakehouse.acme.internal, or set tools_domain = dataplane_domain to opt out knowingly (see the module's README.md, \"Tools domain\")."
    }

    precondition {
      condition     = var.tools_tls_secret_name == "" || var.tls.secret_name != ""
      error_message = "tools_tls_secret_name is used only with customer-managed TLS (tls.secret_name). With tls.cert_manager, leave tools_tls_secret_name empty: cert-manager issues one certificate for *.<dataplane_domain> and *.<tools_domain>."
    }

    # With the opt-out both wildcards are the same name, which one Secret
    # serves; a second Secret for it would leave the ingress controller to
    # pick between them.
    precondition {
      condition     = var.tools_tls_secret_name == "" || var.tools_domain != var.dataplane_domain
      error_message = "tools_tls_secret_name must be empty when tools_domain equals dataplane_domain: tool sessions are then served under *.<dataplane_domain>, with the certificate in tls.secret_name."
    }
  }
}

# Matches charts/allodium-agent's default controlPlaneTokenSecret (name:
# agent-token, key: token) so no chart value override is needed.
resource "kubernetes_secret" "agent_token" {
  metadata {
    name      = "agent-token"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  data = {
    token = var.enrollment_token
  }
}

# The only copy of s3_access_key in the cluster. Polaris reads it through
# secretKeyRef, and so does Trino in catalog_only mode; the charts get only
# the name. Spark never does: it has its own key, below, so retiring Spark's
# key never touches Polaris.
resource "kubernetes_secret" "object_store_credentials" {
  metadata {
    name      = "object-store-credentials"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  data = {
    access-key = var.s3_access_key
    secret-key = var.s3_secret_key
  }
}

# Spark's own object-store key, while spark_s3_access_key is set. With Spark
# on, only the Spark pods read it, through secretKeyRef. With Spark off it is
# the retired key: no Spark pod runs, and the gateway's verifier mounts it
# only to check, before it accepts a row or column rule, that the object
# store refuses it. User code on any Spark cluster could have copied the key,
# so stopping the clusters is not enough: the key itself has to be dead.
resource "kubernetes_secret" "spark_object_store_credentials" {
  count = local.spark_key_set ? 1 : 0

  metadata {
    name      = local.spark_credentials_secret_name
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  data = {
    access-key = var.spark_s3_access_key
    secret-key = var.spark_s3_secret_key
  }
}

# The control plane's CA bundle, when control_plane_endpoint uses certificates
# that are not publicly trusted. Lives in the compute namespace for the agent's
# gRPC dial only; verifiers trust the in-cluster issuer's private CA
# (issuer-jwks-ca) instead. Only public certificates go in here, never a
# private key.
resource "kubernetes_secret" "control_plane_ca" {
  count = var.control_plane_ca_bundle != "" ? 1 : 0

  metadata {
    name      = "control-plane-ca"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  data = {
    "ca.crt" = var.control_plane_ca_bundle
  }
}

# Pull credentials for the registries in image_registry_credentials, when it
# is set, for images served from a mirror that requires authentication. Lives
# in the compute namespace for the agent, the gateway, Valkey, the query-log
# Collector and service, and the Trino, Spark and tool pods the agent starts;
# the storage namespace gets the copy below. The agent only names it in the
# pods it starts: its Role grants no access to Secrets. Customer-filled, and
# never leaves the cluster.
#
# count can't take a sensitive value, so nonsensitive() reveals only whether
# any credentials are set, never which registries or what credentials.
resource "kubernetes_secret" "image_pull" {
  count = nonsensitive(length(var.image_registry_credentials) > 0) ? 1 : 0

  metadata {
    name      = "image-pull"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  type = "kubernetes.io/dockerconfigjson"

  data = {
    ".dockerconfigjson" = local.image_pull_dockerconfigjson
  }
}

# The same credentials in the storage namespace, for the storage chart's
# setup Job, retention CronJob and query-log reader, which run
# query_log_image. A copy, so no pod pulls with a Secret from another
# namespace (the kubelet can't).
resource "kubernetes_secret" "storage_image_pull" {
  count = nonsensitive(length(var.image_registry_credentials) > 0) ? 1 : 0

  metadata {
    name      = "image-pull"
    namespace = kubernetes_namespace.pl_storage.metadata[0].name
  }

  type = "kubernetes.io/dockerconfigjson"

  data = {
    ".dockerconfigjson" = local.image_pull_dockerconfigjson
  }
}

resource "kubernetes_secret" "issuer_image_pull" {
  count = nonsensitive(length(var.image_registry_credentials) > 0) ? 1 : 0

  metadata {
    name      = "image-pull"
    namespace = kubernetes_namespace.pl_issuer.metadata[0].name
  }

  type = "kubernetes.io/dockerconfigjson"

  data = {
    ".dockerconfigjson" = local.image_pull_dockerconfigjson
  }
}

resource "helm_release" "pl_issuer" {
  name       = "allodium-dataplane-issuer"
  repository = "oci://${var.chart_registry}"
  chart      = "allodium-dataplane-issuer"
  version    = var.chart_version
  namespace  = kubernetes_namespace.pl_issuer.metadata[0].name
  timeout    = 300
  # The issuer's init Jobs are release resources whose mirrored CA Secret
  # downstream storage and compute releases depend on before starting.
  wait_for_jobs = true

  values = [
    yamlencode(merge({
      domain                = var.dataplane_domain
      toolsDomain           = var.tools_domain
      workspaceOrigin       = var.workspace_origin
      workspaceId           = var.workspace_id
      serviceAccount        = kubernetes_service_account.issuer.metadata[0].name
      gatewayServiceAccount = kubernetes_service_account.gateway.metadata[0].name
      idpMappingConfigMap   = kubernetes_config_map.issuer_idp_mapping.metadata[0].name
      signingKey = {
        existingSecret        = var.issuer_signing_key_secret_name
        initServiceAccount    = var.issuer_signing_key_secret_name == "" ? kubernetes_service_account.issuer_key_init[0].metadata[0].name : ""
        rotatorServiceAccount = (var.issuer_signing_key_secret_name == "" && var.issuer_signing_key_rotation.enabled) ? kubernetes_service_account.issuer_key_rotator[0].metadata[0].name : ""
        rotation = {
          enabled     = var.issuer_signing_key_rotation.enabled
          schedule    = var.issuer_signing_key_rotation.schedule
          maxKeyAge   = var.issuer_signing_key_rotation.max_key_age
          publishWait = var.issuer_signing_key_rotation.publish_wait
          retireWait  = var.issuer_signing_key_rotation.retire_wait
        }
      }
      jwksTls = {
        caSecretName        = local.issuer_jwks_ca_secret_name
        mirrorCaToVerifiers = true
        initServiceAccount  = kubernetes_service_account.issuer_jwks_tls_init.metadata[0].name
      }
      valkey = {
        initServiceAccount = kubernetes_service_account.issuer_valkey_init.metadata[0].name
        persistence = {
          storageClassName = var.storage_class
        }
      }
      serviceAccountsInit = {
        serviceAccount = kubernetes_service_account.issuer_sa_init.metadata[0].name
      }
      idpMapping = var.idp_mapping
      ingress = {
        className = var.ingress_class_name
      }
      tls = {
        secretName = local.issuer_tls_secret
        certManager = var.tls.cert_manager == null ? null : {
          issuerKind = var.tls.cert_manager.issuer_kind
          issuerName = var.tls.cert_manager.issuer_name
        }
      }
      networkPolicy = {
        computeNamespace = kubernetes_namespace.pl_compute.metadata[0].name
        storageNamespace = kubernetes_namespace.pl_storage.metadata[0].name
        ingressController = {
          namespace = var.ingress_controller_namespace
        }
        dns = local.cluster_dns_values
        apiServer = {
          cidrs = var.api_server_cidrs
          ports = [6443, 443]
        }
      }
      }, var.idp != null ? {
      idp = {
        issuer   = var.idp.issuer
        clientId = var.idp.client_id
        clientSecretRef = {
          name = var.idp.client_secret_ref.name
          key  = var.idp.client_secret_ref.key
        }
        caBundle      = var.idp.ca_bundle
        preset        = var.idp.preset
        hostedDomain  = var.idp.hosted_domain
        subjectClaim  = var.idp.subject_claim
        usernameClaim = var.idp.username_claim
        groupsClaim   = var.idp.groups_claim
        scopes        = var.idp.scopes
        egressCidrs   = var.idp.egress_cidrs
        egressPorts   = var.idp.egress_ports
        egressProxy = var.idp.egress_proxy == null ? null : {
          url   = var.idp.egress_proxy.url
          cidrs = var.idp.egress_proxy.cidrs
          ports = var.idp.egress_proxy.ports
        }
      }
    } : {}, var.issuer_image != "" ? { image = var.issuer_image } : {}, length(local.issuer_image_pull_secrets) > 0 ? { imagePullSecrets = local.issuer_image_pull_secrets } : {}))
  ]

  # The issuer's JWKS TLS init hook mirrors the public CA Secret into
  # pl_compute and pl_storage, so all three namespaces must exist before it
  # runs.
  depends_on = [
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
  ]
}

# The CA that signed the gateway's *.<dataplane_domain> certificate, when that
# certificate is not publicly trusted, for the notebook kernels in tool pods.
# Lives in the compute namespace because the tool pods run there. A ConfigMap,
# not a Secret: it holds public certificates only (the variable refuses a
# private key), and the agent chart mounts it as a ConfigMap volume.
resource "kubernetes_config_map" "tool_gateway_ca" {
  count = var.tool_gateway_ca_bundle != "" ? 1 : 0

  metadata {
    name      = "tool-gateway-ca"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  data = {
    "ca.crt" = var.tool_gateway_ca_bundle
  }
}

# Postgres superuser (pgadmin) password, created in the storage namespace and
# referenced by name from the storage chart so no password ever appears in
# chart values or an install ConfigMap.
resource "kubernetes_secret" "postgres_admin" {
  metadata {
    name      = "postgres-admin-password"
    namespace = kubernetes_namespace.pl_storage.metadata[0].name
  }

  data = {
    password = var.postgres_password
  }
}

resource "helm_release" "pl_storage" {
  name       = "allodium-dataplane-storage"
  repository = "oci://${var.chart_registry}"
  chart      = "allodium-dataplane-storage"
  version    = var.chart_version
  namespace  = kubernetes_namespace.pl_storage.metadata[0].name
  # The setup Job waits up to five minutes for Postgres to accept
  # connections on a first install before it creates the roles and
  # databases, and the release must outlast that wait.
  timeout = 900
  # The role-secrets and setup Jobs are release resources that must finish
  # before compute starts.
  wait_for_jobs = true

  values = [
    yamlencode({
      "allodium-dataplane-postgres" = merge({
        persistence = {
          storageClassName = var.storage_class
          size             = var.postgres_storage_size
        }
        database = {
          name                = "lakehouse_db"
          adminUser           = "pgadmin"
          adminPasswordSecret = kubernetes_secret.postgres_admin.metadata[0].name
          createSecret        = false
        }
        # Generates missing role password Secrets inside the cluster and
        # mirrors only the three compute-facing ones (polaris, query_log_writer,
        # access_rules_verifier) into networkPolicy.clientNamespace, leaving
        # existing Secrets untouched across upgrades and reinstalls.
        roleSecrets = {
          create                  = true
          mirrorToClientNamespace = true
          serviceAccount          = kubernetes_service_account.postgres_role_secrets.metadata[0].name
        }
        polaris = {
          passwordSecret = local.role_secret_names.polaris
        }
        # The query-log reader's JWKS fetch goes only to the in-cluster issuer
        # in issuerNamespace on TCP 8443, and its lookups to the cluster DNS
        # servers (local.cluster_dns_values). No control-plane egress.
        networkPolicy = {
          clientNamespace = kubernetes_namespace.pl_compute.metadata[0].name
          issuerNamespace = kubernetes_namespace.pl_issuer.metadata[0].name
          dns             = local.cluster_dns_values
        }
        # The query history's partitions are monthly, and the chart's
        # retention CronJob drops a month only once all of it is older than
        # this; nothing else deletes rows.
        #
        # The query-log reader serves the history to browsers through the
        # gateway, which module installs always run, so it is always on. It
        # runs here, beside Postgres, so the compute namespace never holds
        # its SELECT credential. It verifies tokens exclusively against the
        # in-cluster data-plane issuer and its mirrored private CA.
        queryHistory = {
          retentionMonths          = var.query_history_retention_months
          writerPasswordSecret     = local.role_secret_names.query_log_writer
          readerPasswordSecret     = local.role_secret_names.query_log_reader
          maintainerPasswordSecret = local.role_secret_names.query_log_maintainer
          reader = {
            enabled     = true
            issuer      = local.issuer_url
            audience    = trimspace(var.jwt_audience)
            jwksUri     = local.issuer_jwks_uri
            caSecretRef = local.storage_issuer_jwks_ca_ref
          }
        }
        # The access-rule store's verifier role, whose password the setup
        # hook sets from this Secret on every install and upgrade; the
        # compute release's gateway connects as it.
        accessRules = {
          verifierPasswordSecret = local.role_secret_names.access_rules_verifier
        }
      }, local.postgres_setup_values)
    })
  ]

  # Both namespaces must exist before the storage release's pre-install hook
  # creates the role Secrets and mirrors the three compute-facing ones into
  # pl_compute. The query-log reader mounts the public issuer JWKS CA Secret
  # mirrored by pl_issuer's hook; installing before pl_issuer completes would
  # leave the pod stuck on a failed mount. Its pods pull with
  # storage_image_pull when that is set, and can't pull before it exists.
  depends_on = [
    helm_release.pl_issuer,
    kubernetes_namespace.pl_storage,
    kubernetes_namespace.pl_compute,
    kubernetes_secret.postgres_admin,
    kubernetes_secret.storage_image_pull,
    kubernetes_service_account.postgres_role_secrets,
    kubernetes_role.postgres_role_secrets,
    kubernetes_role_binding.postgres_role_secrets,
    kubernetes_role.postgres_role_secrets_mirror,
    kubernetes_role_binding.postgres_role_secrets_mirror,
    kubernetes_network_policy.storage_query_log_reader_default_deny,
    kubernetes_network_policy.storage_query_log_reader_dns_egress,
  ]
}

locals {
  # The schema revision of each CRD the agent this module installs was built
  # against, read from the copies the crds submodule applies. Read from inside
  # this module's own directory, so the module stands alone.
  crd_manifests = [
    for f in fileset("${path.module}/modules/crds/crds", "*.yaml") :
    yamldecode(file("${path.module}/modules/crds/crds/${f}"))
  ]
  required_crd_revisions = {
    for crd in local.crd_manifests :
    crd.metadata.name => tonumber(crd.metadata.annotations["lakehouse.allodium.dev/schema-revision"])
  }

  # The CRDs on the cluster whose revision is lower than required. A CRD with
  # no revision annotation, or one that isn't a number, predates revisions and
  # counts as 0. An absent CRD is not stale: the compute chart's crds/ installs
  # the current schema on the release's first install.
  installed_crd_revisions = {
    for name, found in data.kubernetes_resources.crd :
    name => try(tonumber(found.objects[0].metadata.annotations["lakehouse.allodium.dev/schema-revision"]), 0)
    if try(length(found.objects), 0) > 0
  }
  stale_crds = {
    for name, installed in local.installed_crd_revisions :
    name => { installed = installed, required = local.required_crd_revisions[name] }
    if installed < local.required_crd_revisions[name]
  }
}

# The CRDs are cluster-scoped and shared by every tenant on the cluster, so
# this module can't own them: destroying one tenant would delete every
# tenant's ClusterSpecs. Helm installs them on a first install only and never
# upgrades them, and an old schema silently prunes the fields a newer agent
# writes. So the module reads the revision on the cluster and refuses to
# upgrade over a stale schema (the precondition on pl_compute); the crds
# submodule is what upgrades them, once per cluster.
#
# A depends_on = [module.crds] on this module makes this read wait for the
# CRDs. When they change in the same run, the read, and so the check, moves
# from plan to apply time.
data "kubernetes_resources" "crd" {
  for_each = local.required_crd_revisions

  api_version    = "apiextensions.k8s.io/v1"
  kind           = "CustomResourceDefinition"
  field_selector = "metadata.name=${each.key}"
}

resource "helm_release" "pl_compute" {
  name       = "allodium-dataplane-compute"
  repository = "oci://${var.chart_registry}"
  chart      = "allodium-dataplane-compute"
  version    = var.chart_version
  namespace  = kubernetes_namespace.pl_compute.metadata[0].name
  timeout    = 600
  # The Polaris catalog bootstrap Job is a release resource. Its failure must
  # fail the apply, naming the Job, instead of surfacing as a timeout on
  # install or not at all on upgrade, where nothing else waits on it.
  wait_for_jobs = true

  values = [
    yamlencode({
      polaris = {
        bootstrap = {
          serviceAccount = kubernetes_service_account.polaris_bootstrap.metadata[0].name
        }
        catalogCredentials = {
          serviceAccount = kubernetes_service_account.polaris_creds_init.metadata[0].name
        }
        # In vended mode Polaris uses the key in credentialsSecret to request
        # credentials scoped to each query's tables, from stsEndpoint (empty:
        # STS at endpoint; see local.sts_endpoint for AWS) by assuming roleArn
        # where the store needs a role. Polaris reads the key only at start,
        # so credentialsChecksum, a hash and never the key, rolls it when
        # s3_access_key or s3_secret_key changes.
        s3 = {
          endpoint = var.s3_endpoint
          region   = var.s3_region
          credentialsSecret = {
            name = kubernetes_secret.object_store_credentials.metadata[0].name
          }
          credentialsChecksum = sha256("${var.s3_access_key}\n${var.s3_secret_key}")
          credentialVending   = local.vended
          stsEndpoint         = local.sts_endpoint
          roleArn             = var.s3_role_arn
        }
        # The Spark clusters' catalog principal exists only while Spark is
        # on. With Spark off the bootstrap Job removes it, with its roles and
        # credential, on every apply, and the rules API accepts no rule while
        # it exists. The chart refuses to render unless this equals the
        # agent's compute.spark.enabled below.
        spark = {
          principal = {
            enabled = var.spark_enabled
          }
        }
        catalog = {
          warehouse  = local.warehouse
          adminGroup = var.catalog_admin_group
        }
        dropWithPurge = var.drop_with_purge
        persistence = {
          type = "relational-jdbc"
          postgres = {
            host     = local.postgres_host
            port     = 5432
            database = "polaris_db"
            # Polaris's own role, which the storage chart's setup hook creates
            # as owner of polaris_db; never the superuser. The Secret itself is
            # generated inside the cluster by the storage release's hook.
            username       = "polaris"
            passwordSecret = local.role_secret_names.polaris
          }
        }
        waitForPostgres = {
          enabled = true
          host    = local.postgres_host
          port    = 5432
        }
        # Polaris verifies the user tokens the gateway forwards, from
        # catalog.<dataplane_domain> and, through Trino, from warehouse SQL,
        # exclusively against the in-cluster data-plane issuer and its private
        # CA; the chart refuses to render when Polaris and the agent disagree.
        oidc = {
          enabled     = true
          issuer      = local.issuer_url
          audience    = trimspace(var.jwt_audience)
          jwksUri     = local.issuer_jwks_uri
          caSecretRef = local.compute_issuer_jwks_ca_ref
        }
        # The gateway-identity-sync principal holds service_admin, and the
        # gateway's verifier is its only consumer. Always on: every module
        # install renders the gateway, since dataplane_domain is required,
        # and the chart refuses to render when the gateway's identity sync
        # and this principal disagree.
        identitySync = {
          principal = {
            enabled = true
          }
        }
      }
      "allodium-agent" = merge({
        enabled         = true
        controlPlaneUrl = var.control_plane_endpoint
        controlPlaneTls = true
        agentId         = local.agent_id
        workspaceId     = var.workspace_id
        k8sNamespace    = kubernetes_namespace.pl_compute.metadata[0].name
        serviceAccount = {
          name = kubernetes_service_account.agent.metadata[0].name
        }
        # The control-plane CA for the agent's gRPC dial only (decoupled from
        # compute.jwt.jwksCaSecretRef, which carries the issuer's private CA).
        controlPlaneTlsCaBundleSecretRef = local.control_plane_ca_ref
        # The agent serves the gateway its per-warehouse routes for this domain,
        # with this origin as their CORS origin. Helm can't hand them down
        # from the gateway block, so they repeat its values; the chart refuses
        # to render when the two differ.
        gatewayDomain          = var.dataplane_domain
        gatewayWorkspaceOrigin = var.workspace_origin
        # The domain the agent builds each tool session's hosts under
        # (t-<sid>, k-<sid>, and the kernel sign-in's tools-callback), as it
        # routes them through the gateway. It repeats the gateway block's
        # value for the same reason as gatewayDomain; the chart refuses to
        # render when the two differ.
        toolsDomain = var.tools_domain
        # The storage release's query-log reader, where the gateway routes
        # query-history reads. The chart refuses to render unless it names
        # the reader in networkPolicy.storageNamespace below.
        gatewayQueryLogUrl = "http://query-log-reader.${kubernetes_namespace.pl_storage.metadata[0].name}.svc.cluster.local:8080"
        # The tenant identity, shared by the auth gateway, which verifies
        # every browser request's token against it, and by the agent-spawned
        # Trino warehouses. Always complete here: the gateway always renders
        # (see gateway below), and the precondition on this release refuses
        # an incomplete identity. jwksJson is passed as a raw JSON string so
        # JWK fields are never coerced to YAML types. jwksUri takes precedence
        # over jwksJson when both are supplied: keys are fetched live from the
        # URI on each rotation rather than read from a static key-file baked
        # at deploy time.
        #
        # require_auth also fail-closes the Spark Connect gRPC path
        # (compute.spark.requireAuth): Spark Connect reuses this SAME tenant
        # identity (enforced by an Envoy jwt_authn sidecar, since Spark Connect
        # has no native JWKS validation), so one identity gets one auth switch
        # rather than a separate spark-specific toggle.
        #
        # The agent writes the object-store endpoint into the Trino
        # warehouses and Spark Connect clusters it starts. Warehouses
        # reference s3CredentialsSecret only when vendedCredentials is false,
        # and otherwise read files with the table-scoped credentials Polaris
        # vends. Spark clusters reference only Spark's own key,
        # spark.credentialsSecret, and the agent runs them only while
        # spark.enabled: with it off, it stops any running cluster and starts
        # none.
        compute = merge({
          s3Endpoint = var.s3_endpoint
          s3Region   = var.s3_region
          s3CredentialsSecret = {
            name = kubernetes_secret.object_store_credentials.metadata[0].name
          }
          vendedCredentials           = local.vended
          sparkServiceAccount         = kubernetes_service_account.spark_driver.metadata[0].name
          sparkExecutorServiceAccount = kubernetes_service_account.spark_executor.metadata[0].name
          sparkExecutorPriorityClass  = kubernetes_priority_class.spark_executor.metadata[0].name
          trinoInternalSecret = {
            serviceAccount = kubernetes_service_account.trino_internal_init.metadata[0].name
          }
          trinoRuleBundle = {
            serviceAccount = kubernetes_service_account.trino_warehouse.metadata[0].name
          }
          jwt = {
            issuer          = local.issuer_url
            audience        = trimspace(var.jwt_audience)
            jwksUri         = local.issuer_jwks_uri
            jwksCaSecretRef = local.compute_issuer_jwks_ca_ref
            requireAuth     = var.require_auth
          }
          spark = {
            enabled     = var.spark_enabled
            requireAuth = var.require_auth
            credentialsSecret = {
              name = local.spark_credentials_secret_name
            }
          }
          # The tenant-wide cap on Spark executors. Users' code in a driver
          # starts them through the API, so only a quota bounds the CPU and
          # memory that code can claim.
          sparkExecutorQuota = {
            pods   = var.spark_executor_quota.pods
            cpu    = var.spark_executor_quota.cpu
            memory = var.spark_executor_quota.memory
          }
        }, local.spark_image_values)
        # imagePullSecrets, when image_registry_credentials is set: the chart
        # hands it to everything it runs from a mirrorable image, and the
        # agent puts it on the Trino, Spark and tool pods it starts.
      }, length(local.agent_image_values) > 0 ? { image = local.agent_image_values } : {}, length(local.image_pull_secrets) > 0 ? { imagePullSecrets = local.image_pull_secrets } : {}, local.tool_catalog_values)
      # The data plane runs default-deny egress. Only the agent may dial the
      # control plane, ONLY at these CIDR(s) — the IP block(s) of
      # control_plane_endpoint (its ingress / load-balancer). Compute verifiers
      # fetch signing keys solely from the in-cluster issuer (issuerNamespace)
      # and have no egress to the control plane. Since NetworkPolicy is
      # CIDR-only (no FQDN), supply the CIDR(s) that control_plane_endpoint's
      # host resolves to. Empty falls back to an in-cluster namespace selector,
      # valid ONLY for a co-located same-cluster harness; off-cluster an empty
      # list silently blocks the agent from ever registering.
      #
      # objectStore opens the object store to the Polaris server, Trino
      # warehouses and, while Spark is on, Spark Connect clusters only, on
      # s3_endpoint's port and s3_sts_endpoint's when that is set. The
      # gateway gets it too, but only while a retired Spark key is
      # configured (see gateway.retiredSparkKey below).
      #
      # ingressController is the one namespace the gateway admits traffic from
      # and tool pods may reach on 443, so it must be where the controller
      # serving the gateway's Ingress runs (kube-system on RKE2, for one).
      #
      # dns is the one place every pod in the namespace may send to: the
      # cluster DNS servers in cluster_dns, on their own ports. It bounds
      # where lookups go, not which names are looked up, and the cluster
      # resolver forwards names it does not serve (see README.md, "Cluster
      # DNS").
      networkPolicy = {
        controlPlane = {
          cidrs = var.control_plane_cidrs
        }
        apiServer = {
          cidrs = var.api_server_cidrs
        }
        objectStore = {
          cidrs = var.object_store_cidrs
          ports = local.object_store_ports
        }
        storageNamespace = kubernetes_namespace.pl_storage.metadata[0].name
        issuerNamespace  = kubernetes_namespace.pl_issuer.metadata[0].name
        ingressController = {
          namespace = var.ingress_controller_namespace
        }
        dns = local.cluster_dns_values
      }
      # Browser access through the auth gateway at <name>.<dataplane_domain>,
      # and at t-<sid>.<tools_domain> for tool sessions: the gateway (Envoy
      # and the token verifier), its Valkey replay cache and the wildcard
      # Ingress for both domains. dataplane_domain is required, so module
      # installs always run the gateway, and warehouse coordinators then
      # admit traffic only from it and from warehouse pods. certManager is
      # null when the certificate comes from an existing Secret; the chart
      # treats an absent issuer as "not set". toolsSecretName empty serves
      # *.<tools_domain> from secretName, or from cert-manager's one
      # certificate for both names. The Ingress's annotations are
      # ingress-nginx's whatever the class, so another controller needs
      # equivalents of its own.
      gateway = {
        domain                     = var.dataplane_domain
        toolsDomain                = var.tools_domain
        workspaceOrigin            = var.workspace_origin
        serviceAccount             = kubernetes_service_account.gateway.metadata[0].name
        maskSaltInitServiceAccount = kubernetes_service_account.gateway_mask_salt_init.metadata[0].name
        valkey = {
          initServiceAccount = kubernetes_service_account.gateway_valkey_init.metadata[0].name
        }
        ingress = {
          className        = var.ingress_class_name
          trustedProxyHops = var.ingress_trusted_proxy_hops
        }
        tls = {
          secretName      = var.tls.secret_name
          toolsSecretName = var.tools_tls_secret_name
          certManager = var.tls.cert_manager == null ? null : {
            issuerKind = var.tls.cert_manager.issuer_kind
            issuerName = var.tls.cert_manager.issuer_name
          }
        }
        # The verifier's rules API, for a catalog's row filters and column
        # masks in the storage release's access_rules database. Always on:
        # it needs the gateway's identity sync, which module installs
        # always run (see polaris.identitySync above), and the storage
        # release always creates the store. It refuses to create rules
        # while the chart's NetworkPolicy canary reaches Polaris, unless
        # allow_rules_without_network_policy_enforcement is set, which is
        # for test clusters only.
        rules = {
          passwordSecret               = local.role_secret_names.access_rules_verifier
          allowUnenforcedNetworkPolicy = var.allow_rules_without_network_policy_enforcement
        }
        # With Spark off and a Spark key still given, that key is retired:
        # the verifier refuses row and column rules until the object store
        # refuses a request signed with it, the only way to know that a key
        # user code may have copied is dead. The chart mounts the Secret into
        # the verifier, and opens the gateway's egress to the object store,
        # only while this is set. Empty with Spark on or with no Spark key.
        retiredSparkKey = {
          secretName = local.retired_spark_key_secret_name
        }
      }
      # The query log: an OpenTelemetry Collector records every finished
      # Trino query. The chart keeps it on and points the agent's warehouses
      # at it by default, so neither is set here, and module installs always
      # record every query. Only the customer's own choices are passed: extra
      # destinations, the credentials and egress they need, who may scrape
      # the Collector's metrics, and its disk queue. By default the record
      # goes nowhere outside the cluster.
      #
      # The chart's query-log service stores every record in the
      # query_history database of this module's Postgres, connecting as the
      # INSERT-only role whose password Secret is generated inside the cluster
      # by the storage release's hook. Its image is passed only when
      # query_log_image is set. Reading the history back is the storage
      # release's query-log reader (see pl_storage), so this namespace holds no
      # credential that can read it.
      #
      # The queue's PVC takes the module's storage_class unless overridden:
      # on a cluster with no default class an unset one would leave the
      # Collector Pending, and Trino drops events it cannot deliver. Each of
      # the chart's two queuing exporters (debug, and the query-log service)
      # may hold three eighths of the volume, so together they stop taking
      # records, and Trino's events wait, before the disk is full.
      queryLog = {
        service = merge({
          postgres = {
            passwordSecret = local.role_secret_names.query_log_writer
          }
        }, local.query_log_service_image_values)
        collector = {
          extraExporters = var.query_log_exporters
          extraEnv       = local.query_log_env
          metrics = {
            allowFromNamespaces = var.query_log_metrics_namespaces
          }
          queue = {
            size             = "${var.query_log_queue_size_gib}Gi"
            maxBytes         = var.query_log_queue_size_gib * 1073741824 * 3 / 8
            storageClassName = var.query_log_storage_class != "" ? var.query_log_storage_class : var.storage_class
          }
        }
        networkPolicy = {
          extraEgress = var.query_log_egress
        }
      }
    })
  ]

  lifecycle {
    # Checked here because they span several variables, which a variable's own
    # validation can't do before Terraform 1.9.
    precondition {
      condition     = local.vended || (var.s3_sts_endpoint == "" && var.s3_role_arn == "")
      error_message = "s3_sts_endpoint and s3_role_arn are used only when storage_credential_mode is \"vended\": in catalog_only mode Polaris vends no credentials and the warehouses read files with the bucket-wide s3_access_key. Unset them, or use storage_credential_mode = \"vended\"."
    }
    precondition {
      condition     = !(local.vended && local.s3_endpoint_is_aws && var.s3_role_arn == "")
      error_message = "s3_endpoint is an AWS endpoint and storage_credential_mode is \"vended\", but s3_role_arn is empty. AWS STS vends credentials scoped to a table only by assuming a role: set s3_role_arn to an IAM role that can read and write s3_bucket and that s3_access_key may assume. For a store where Polaris cannot vend credentials, set storage_credential_mode = \"catalog_only\" instead; the warehouses then read files with the bucket-wide key, unscoped."
    }
    # Spark's key is its own, so it can be rotated or deleted at the object
    # store to retire Spark without breaking Polaris, which holds
    # s3_access_key. The messages name no key: these inputs are sensitive.
    precondition {
      condition     = !var.spark_enabled || (var.spark_s3_access_key != "" && var.spark_s3_secret_key != "")
      error_message = "spark_enabled is true, but spark_s3_access_key or spark_s3_secret_key is empty. Spark Connect clusters read and write the bucket with a key of their own: create a key with read and write access to s3_bucket and set both, or set spark_enabled = false."
    }
    precondition {
      condition     = (var.spark_s3_access_key == "") == (var.spark_s3_secret_key == "")
      error_message = "spark_s3_access_key and spark_s3_secret_key must be set together or both left empty. Set the secret key that belongs to spark_s3_access_key, or unset both."
    }
    precondition {
      condition     = var.spark_s3_access_key == "" || var.spark_s3_access_key != var.s3_access_key
      error_message = "spark_s3_access_key is the same key as s3_access_key. Spark needs a key of its own, so that retiring it at the object store leaves Polaris working: create a separate key with read and write access to s3_bucket for spark_s3_access_key. When upgrading from a release where Spark shared s3_access_key, rotate s3_access_key first and set the old key here, as the module README's \"Spark or row and column rules\" section describes."
    }
    # Tool pods may reach only the ingress controller's namespace, so a
    # kernel dialling a Service in any other namespace never reaches the
    # gateway. Only an in-cluster Service name says its namespace; an IP or
    # any other host passes unchecked.
    precondition {
      condition     = local.tool_gateway_service_namespace == "" || local.tool_gateway_service_namespace == var.ingress_controller_namespace
      error_message = "tool_gateway_address names a Service in namespace \"${local.tool_gateway_service_namespace}\", but ingress_controller_namespace is \"${var.ingress_controller_namespace}\". Tool pods may connect only to the ingress controller's namespace, so notebook kernels could not reach the gateway and every query from a notebook would fail. Point tool_gateway_address at your ingress controller's Service in that namespace, e.g. my-ingress-controller.kube-system.svc.cluster.local:443 with ingress_controller_namespace = \"kube-system\", or set it to \"\" if *.<dataplane_domain> resolves inside the cluster."
    }
    # Helm never upgrades the CRDs, so an upgrade over a stale schema would
    # run the new agent against CRDs that drop its new fields. See
    # data.kubernetes_resources.crd.
    precondition {
      condition     = length(local.stale_crds) == 0
      error_message = "The cluster's CRDs are older than this module needs: ${join("; ", [for name, r in local.stale_crds : "${name} has schema revision ${r.installed}, this module requires ${r.required}"])}. Upgrading over them would silently drop the fields the new agent uses. Apply this module's modules/crds submodule for the cluster first (once per cluster; on a cluster first installed by Helm, import the CRDs into it first, see modules/crds/README.md), and add depends_on = [module.crds] to this module so this check reads the CRDs after they are applied. Alternatively, whoever owns the cluster's CRDs applies them with: kubectl apply --server-side --force-conflicts --field-manager=allodium-dataplane-crds -f <the CRDs>."
    }
  }

  # The agent pod mounts control_plane_ca, and every tool pod the agent starts
  # mounts tool_gateway_ca, when each is set; installing before they exist
  # would leave those pods stuck on a failed mount. No pod pulling from a
  # mirror can pull before image_pull exists. Spark pods, and the gateway with
  # a retired Spark key, mount spark_object_store_credentials and can't start
  # before it exists. pl_issuer's hook creates and mirrors the public JWKS CA
  # Secret into pl_compute, and pl_storage's hooks create and mirror the three
  # compute Postgres role Secrets before pl_compute starts.
  depends_on = [
    helm_release.pl_issuer,
    helm_release.pl_storage,
    kubernetes_secret.agent_token,
    kubernetes_secret.spark_object_store_credentials,
    kubernetes_secret.control_plane_ca,
    kubernetes_config_map.tool_gateway_ca,
    kubernetes_secret.image_pull,
    kubernetes_service_account.agent,
    kubernetes_service_account.gateway,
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
  ]
}

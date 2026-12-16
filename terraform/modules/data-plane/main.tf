locals {
  namespace_labels = {
    "allodium.io/data-plane" = "true"
    "allodium.io/updater"    = var.updater_namespace
  }

  # Pod Security Admission level of each platform namespace. The issuer runs
  # entirely under restricted. Compute needs baseline because the Spark, Trino
  # and Polaris images don't meet restricted, and storage because the Postgres
  # image starts as root to take ownership of its data directory. The version
  # is pinned to the oldest supported Kubernetes, so a cluster upgrade can't
  # start refusing platform pods by tightening a level.
  pod_security_levels = {
    issuer  = "restricted"
    storage = "baseline"
    compute = "baseline"
  }
  pod_security_labels = {
    for ns, level in local.pod_security_levels : ns => {
      "pod-security.kubernetes.io/enforce"         = level
      "pod-security.kubernetes.io/enforce-version" = "v1.30"
    }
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

  # Only non-empty overrides are passed, so an empty field keeps the chart's
  # default instead of overriding it with "".
  agent_image_values = merge(
    var.agent_image.repository != "" ? { repository = var.agent_image.repository } : {},
    var.agent_image.tag != "" ? { tag = var.agent_image.tag } : {},
    var.agent_image.digest != "" ? { digest = var.agent_image.digest } : {},
  )
  tool_gateway_ca_name = try(kubernetes_config_map.tool_gateway_ca[0].metadata[0].name, "")

  postgres_host = "postgres.${kubernetes_namespace.pl_storage.metadata[0].name}.svc.cluster.local"

  # The pull Secrets' content for image_registry_credentials, when it is set.
  image_pull_dockerconfigjson = jsonencode({
    auths = {
      for host, c in var.image_registry_credentials : host => {
        username = c.username
        password = c.password
        auth     = base64encode("${c.username}:${c.password}")
      }
    }
  })
  issuer_tls_secret = var.issuer_tls_secret_name != "" ? var.issuer_tls_secret_name : var.tls.secret_name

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
}

resource "kubernetes_namespace" "pl_issuer" {
  metadata {
    name   = var.issuer_namespace
    labels = merge(local.namespace_labels, local.pod_security_labels["issuer"])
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
    labels = merge(local.namespace_labels, local.pod_security_labels["storage"])
  }
}

resource "kubernetes_namespace" "pl_compute" {
  metadata {
    name   = var.compute_namespace
    labels = merge(local.namespace_labels, local.pod_security_labels["compute"])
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
    yamlencode(local.helm_install_values)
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
    yamlencode(local.helm_install_values)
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
    yamlencode(local.helm_install_values)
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

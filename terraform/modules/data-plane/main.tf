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
  # trusts only the public issuer-jwks-ca-cert Secret, which a Job of the
  # issuer chart mirrors in-cluster.
  issuer_url                 = "https://login.${var.dataplane_domain}"
  issuer_jwks_uri            = "https://issuer-jwks.${kubernetes_namespace.pl_issuer.metadata[0].name}.svc.cluster.local:8443/jwks.json"
  issuer_token_url           = "https://issuer-jwks.${kubernetes_namespace.pl_issuer.metadata[0].name}.svc.cluster.local:8443/oauth/token"
  issuer_jwks_ca_secret_name = "issuer-jwks-ca-cert"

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

  # Secret names for the five Postgres roles other than the admin. A Job of the
  # storage chart creates each Secret once inside the cluster (leaving
  # existing ones untouched) and mirrors only the three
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
# setup Job, retention CronJob and query-log reader. A copy, so no pod pulls with a Secret from another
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

locals {
  # The schema revision of each CRD this module's updater and the releases it
  # installs need, read from the copies the crds submodule applies. Read from
  # inside this module's own directory, so the module stands alone.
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
  # counts as 0.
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
  absent_crds = [
    for name in keys(local.required_crd_revisions) :
    name if !contains(keys(local.installed_crd_revisions), name)
  ]
}

# The CRDs are cluster-scoped and shared by every tenant on the cluster, so
# this module can't own them: destroying one tenant would delete every
# tenant's ClusterSpecs. The updater doesn't install them either, since it has
# rights in this install's namespaces only. An old schema silently prunes the
# fields a newer agent or updater writes. So the module reads the revision on
# the cluster and refuses to go on over an absent or stale schema
# (install_checks); the crds submodule is what installs and upgrades them, once
# per cluster.
#
# A depends_on = [module.crds] on this module makes this read wait for the
# CRDs. When they change in the same run, the read, and so the check, moves
# from plan to apply time. That works for an upgrade of the CRDs, not for
# their first install: Terraform can't plan updater_allowlist before its CRD
# exists.
data "kubernetes_resources" "crd" {
  for_each = local.required_crd_revisions

  api_version    = "apiextensions.k8s.io/v1"
  kind           = "CustomResourceDefinition"
  field_selector = "metadata.name=${each.key}"
}

# What has to hold before anything that starts a pod is created. The namespaces
# don't wait for it, so they can be applied on their own first, to put the
# Secrets that tls.secret_name and idp.client_secret_ref name into them.
resource "terraform_data" "install_checks" {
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
    # The updater would keep its failed state to itself: without its CRDs it has
    # nowhere to record one, and over a stale schema the new fields are dropped
    # without an error. See data.kubernetes_resources.crd.
    precondition {
      condition     = length(local.absent_crds) == 0
      error_message = "The cluster lacks CRDs this module needs: ${join(", ", local.absent_crds)}. Apply this module's modules/crds submodule for the cluster first, once per cluster and on its own, since Terraform can't plan this module before they exist: terraform apply -target=module.crds when it is in the same root. CRDs that are already there must be imported into it, see modules/crds/README.md. Alternatively, whoever owns the cluster's CRDs applies the files in modules/crds/crds with: kubectl apply --server-side --force-conflicts --field-manager=allodium-dataplane-crds -f <the CRDs>."
    }
    precondition {
      condition     = length(local.stale_crds) == 0
      error_message = "The cluster's CRDs are older than this module needs: ${join("; ", [for name, r in local.stale_crds : "${name} has schema revision ${r.installed}, this module requires ${r.required}"])}. Upgrading over them would silently drop the fields the new agent and updater use. Apply this module's modules/crds submodule for the cluster first (once per cluster; CRDs that something else installed must be imported into it, see modules/crds/README.md), and add depends_on = [module.crds] to this module so this check reads the CRDs after they are applied. Alternatively, whoever owns the cluster's CRDs applies them with: kubectl apply --server-side --force-conflicts --field-manager=allodium-dataplane-crds -f <the CRDs>."
    }
    # The reset lifts the rollback protection recorded under other roots, so it
    # has to name the root it is meant for. A stale or mistyped fingerprint
    # would do nothing and say so only in the updater's status.
    precondition {
      condition     = var.updater_reset_floor_for_root == "" || var.updater_reset_floor_for_root == local.updater_pinned_root_fingerprint
      error_message = "updater_reset_floor_for_root is ${var.updater_reset_floor_for_root}, but the fingerprint of updater_pinned_root is ${local.updater_pinned_root_fingerprint}. Set it to that fingerprint only to move this install to an unrelated root with its own releases, and to \"\" otherwise."
    }
  }
}

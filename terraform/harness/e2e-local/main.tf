# terraform/harness/e2e-local — installs one tenant's data plane into the local
# kind cluster with the same module customers use, sourced from this checkout.
# Not shipped to customers. Run it only through scripts/tenant-tf.sh (make
# up-tenant, make down-tenant), which keeps one Terraform workspace per tenant.

terraform {
  required_version = ">= 1.7"
  required_providers {
    # The module uses no Helm. A tenant's state can still hold the releases it
    # installed, and Terraform needs their provider, in this major version and
    # configured, to take them out of the state.
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.12"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.27"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "kubernetes" {
  config_path    = var.kubeconfig_path
  config_context = var.kube_context
}

provider "helm" {
  kubernetes {
    config_path    = var.kubeconfig_path
    config_context = var.kube_context
  }
}

# Each tenant's Postgres password, generated once and kept in that tenant's
# Terraform workspace state, so every later apply passes the same one.
resource "random_password" "postgres" {
  length  = 32
  special = false
}

module "data_plane" {
  source = "../../modules/data-plane"

  release_version = var.release_version

  s3_endpoint   = var.s3_endpoint
  s3_region     = var.s3_region
  s3_access_key = var.s3_access_key
  s3_secret_key = var.s3_secret_key
  s3_bucket     = var.s3_bucket

  object_store_cidrs      = var.object_store_cidrs
  storage_credential_mode = var.storage_credential_mode

  spark_enabled       = var.spark_enabled
  spark_s3_access_key = var.spark_s3_access_key
  spark_s3_secret_key = var.spark_s3_secret_key

  postgres_password = random_password.postgres.result
  storage_class     = var.storage_class

  postgres_storage_size = "2Gi"

  storage_namespace = var.storage_namespace
  compute_namespace = var.compute_namespace
  issuer_namespace  = var.issuer_namespace
  updater_namespace = var.updater_namespace

  updater_image                 = var.updater_image
  updater_reset_floor_for_root  = var.updater_reset_floor_for_root
  updater_automatic_rollback    = var.updater_automatic_rollback
  updater_watch_period          = var.updater_watch_period
  updater_pinned_root           = var.updater_pinned_root
  updater_min_sequence          = var.updater_min_sequence
  update_policy                 = var.update_policy
  updater_feed_url              = var.updater_feed_url
  updater_feed_cidrs            = var.updater_feed_cidrs
  updater_poll_interval         = var.updater_poll_interval
  updater_channel               = var.updater_channel
  updater_ring                  = var.updater_ring
  updater_soak                  = var.updater_soak
  updater_minor_soak            = var.updater_minor_soak
  updater_image_registry        = var.updater_image_registry
  updater_extra_allowed_digests = var.updater_extra_allowed_digests
  updater_spark_allowed_digests = var.updater_spark_allowed_digests
  updater_admission_enforcement = var.updater_admission_enforcement

  # The local feed is signed under a throwaway dev root, and nothing it signs is
  # logged publicly.
  updater_allow_unenforced_sigsum = true

  control_plane_endpoint = var.control_plane_endpoint
  # The control plane runs in the same kind cluster: an empty list makes the
  # chart allow the in-cluster ingress namespace instead of CIDRs.
  control_plane_cidrs     = var.control_plane_cidrs
  control_plane_ca_bundle = var.control_plane_ca_bundle
  api_server_cidrs        = var.api_server_cidrs
  workspace_id            = var.workspace_id
  enrollment_token        = var.enrollment_token
  agent_id                = var.agent_id

  jwt_audience = var.jwt_audience
  require_auth = var.require_auth

  catalog_admin_group = var.catalog_admin_group
  idp_mapping         = var.idp_mapping

  # Test stacks only; see the variable.
  allow_rules_without_network_policy_enforcement = var.allow_rules_without_network_policy_enforcement

  dataplane_domain = var.dataplane_domain
  workspace_origin = var.workspace_origin
  tls              = var.tls
  idp              = var.idp

  # An empty tools_domain is the module's documented opt-out, tools served
  # beside sign-in under dataplane_domain, until the issued tfvars carry one.
  tools_domain = var.tools_domain != "" ? var.tools_domain : var.dataplane_domain

  # kind runs ingress-nginx-controller in ingress-nginx, the module's default
  # tool_gateway_address, so only the CA is passed.
  tool_gateway_ca_bundle = var.tool_gateway_ca_bundle
}

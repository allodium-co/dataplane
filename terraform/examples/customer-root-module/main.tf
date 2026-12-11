terraform {
  required_version = ">= 1.5"
  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.12"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.27"
    }
  }
}

provider "kubernetes" {
  config_path = var.kubeconfig_path
}

provider "helm" {
  kubernetes {
    config_path = var.kubeconfig_path
  }
}

# The cluster's CRDs, shared by every tenant on it. This example puts one
# tenant on its cluster, so it applies them too. With several tenants on one
# cluster, move this block to a cluster-level root applied before them, and
# never into a root applied once per tenant: destroying it deletes every
# tenant's ClusterSpecs. Keep its version equal to data_plane's.
module "crds" {
  source  = "allodium-co/allodium-dataplane/kubernetes//modules/crds"
  version = "0.1.0"
}

module "data_plane" {
  # TODO(ALL-159): resolves once the module is listed on the public Terraform
  # Registry. source/version can't reference a variable (Terraform requires
  # both to be static strings) — bump version alongside chart_version in
  # tfvars on upgrade; the two move together (see the module's README.md).
  source  = "allodium-co/allodium-dataplane/kubernetes"
  version = "0.1.0"

  chart_version = var.chart_version

  s3_endpoint   = var.s3_endpoint
  s3_access_key = var.s3_access_key
  s3_secret_key = var.s3_secret_key
  s3_region     = var.s3_region
  s3_bucket     = var.s3_bucket

  object_store_cidrs = var.object_store_cidrs

  postgres_password     = var.postgres_password
  postgres_storage_size = var.postgres_storage_size
  storage_class         = var.storage_class

  control_plane_endpoint  = var.control_plane_endpoint
  control_plane_cidrs     = var.control_plane_cidrs
  control_plane_ca_bundle = var.control_plane_ca_bundle
  api_server_cidrs        = var.api_server_cidrs
  workspace_id            = var.workspace_id
  enrollment_token        = var.enrollment_token
  agent_id                = var.agent_id

  jwt_issuer   = var.jwt_issuer
  jwt_audience = var.jwt_audience
  jwks_json    = var.jwks_json
  jwks_uri     = var.jwks_uri

  catalog_admin_group = var.catalog_admin_group

  dataplane_domain = var.dataplane_domain
  tools_domain     = var.tools_domain
  workspace_origin = var.workspace_origin
  tls              = var.tls

  # The module refuses to upgrade over CRDs older than it needs, and reads
  # them only after module.crds has applied them.
  depends_on = [module.crds]
}

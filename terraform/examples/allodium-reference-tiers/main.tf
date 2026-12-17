# terraform/examples/allodium-reference-tiers — Allodium's OWN dev/uat reference-tier
# examples (environment ladder: local kind -> dev k8s -> uat k8s -> prd k8s).
#
# Sources the data-plane module LOCALLY (same reasoning as terraform/harness/e2e-local)
# rather than by a pinned git ref, because these are repo-internal reference deploys run
# from a checkout of this repo (CI or a maintainer), not the external customer path. The
# external customer path is terraform/examples/customer-root-module, which pins the module
# by git ref since a customer has no checkout of this repo to source from.
#
# One root module, two tfvars files (dev.tfvars.example / uat.tfvars.example) — the module
# wiring is identical across tiers, only the values differ, so this deliberately does NOT
# duplicate a near-identical root module per tier. See README.md for which variables are
# expected to differ between tiers vs which are structural/fixed defaults.
#
# Not wired to a secrets backend of any kind: whoever runs this (Allodium's own CI or a
# maintainer) supplies the tfvars values however they manage secrets — that mechanism is
# out of scope here, same as for the customer path.

terraform {
  required_version = ">= 1.7"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.27"
    }
  }
}

provider "kubernetes" {
  config_path    = var.kubeconfig_path
  config_context = var.kube_context
}

# The cluster's CRDs, shared by every tenant on it. Each tier's cluster runs
# one tenant, the one this root installs, so this root applies them too. A
# tier that ever runs a second tenant on its cluster needs this block moved
# to a cluster-level root applied before every tenant: destroying it deletes
# every tenant's ClusterSpecs.
module "crds" {
  source = "../../modules/data-plane/modules/crds"
}

module "data_plane" {
  source = "../../modules/data-plane"

  release_version = var.release_version
  update_policy   = var.update_policy
  updater_image   = var.updater_image
  updater_channel = var.updater_channel

  updater_feed_url    = var.updater_feed_url
  updater_feed_cidrs  = var.updater_feed_cidrs
  updater_pinned_root = file("${path.module}/staging-root.json")

  # The staging root only warns about a release without a public log proof. A
  # production root requires the proof, and a tier pinned to one leaves this out.
  updater_allow_unenforced_sigsum = true

  s3_endpoint   = var.s3_endpoint
  s3_access_key = var.s3_access_key
  s3_secret_key = var.s3_secret_key
  s3_region     = var.s3_region
  s3_bucket     = var.s3_bucket

  object_store_cidrs = var.object_store_cidrs

  postgres_password     = var.postgres_password
  postgres_storage_size = var.postgres_storage_size
  storage_class         = var.storage_class

  control_plane_endpoint = var.control_plane_endpoint
  control_plane_cidrs    = var.control_plane_cidrs
  api_server_cidrs       = var.api_server_cidrs
  workspace_id           = var.workspace_id
  enrollment_token       = var.enrollment_token
  agent_id               = var.agent_id

  jwt_audience = var.jwt_audience

  catalog_admin_group = var.catalog_admin_group

  dataplane_domain = var.dataplane_domain
  tools_domain     = var.tools_domain
  workspace_origin = var.workspace_origin
  tls              = var.tls

  # The module refuses to install over CRDs older than it needs, and reads them
  # only after module.crds has applied them. On a new cluster, install them on
  # their own first, with terraform apply -target=module.crds: Terraform can't
  # plan the module before they exist.
  depends_on = [module.crds]
}

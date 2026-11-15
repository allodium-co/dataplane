# terraform/harness/e2e-local — HARNESS-ONLY terraform root for the e2e-published
# path (af9z.12). It provisions ONE tenant's data plane into the local kind
# cluster using the SAME data-plane module a customer uses, so the charts are
# pulled from PUBLISHED OCI (var.chart_registry@var.chart_version) and the agent
# runs the pinned published image — the production-fidelity provisioning path.
#
# NOT shipped to customers: the customer entrypoint is
# terraform/examples/customer-root-module (module pinned by git ref). This root
# sources the module LOCALLY so it tracks in-repo changes during the monorepo
# phase. Driven by scripts/e2e-published-tf.sh via the E2E_DEPLOY_CMD /
# E2E_DESTROY_CMD harness seams.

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
  config_path    = var.kubeconfig_path
  config_context = var.kube_context
}

provider "helm" {
  kubernetes {
    config_path    = var.kubeconfig_path
    config_context = var.kube_context
  }
}

module "data_plane" {
  source = "../../modules/data-plane"

  chart_registry = var.chart_registry
  chart_version  = var.chart_version

  agent_image = var.agent_image
  spark_image = var.spark_image

  s3_endpoint   = var.s3_endpoint
  s3_access_key = var.s3_access_key
  s3_secret_key = var.s3_secret_key
  s3_bucket     = var.s3_bucket

  object_store_cidrs = var.object_store_cidrs

  postgres_password = var.postgres_password
  storage_class     = var.storage_class

  storage_namespace = var.storage_namespace
  compute_namespace = var.compute_namespace

  control_plane_endpoint = var.control_plane_endpoint
  # Co-located harness: the control plane runs in the SAME kind cluster, so the
  # agent dials in-cluster service DNS and the empty list makes the chart fall back
  # to an in-cluster namespace selector. A real cross-cluster deploy sets this to
  # the CP ingress/LB CIDR instead (af9z.33).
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

  dataplane_domain = var.dataplane_domain
  workspace_origin = var.workspace_origin
  tls              = var.tls
}

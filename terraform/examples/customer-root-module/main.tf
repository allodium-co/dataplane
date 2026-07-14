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

module "data_plane" {
  # Module source ref can't reference a variable (Terraform requires it to be
  # a static string) — bump this tag alongside chart_version in tfvars on upgrade.
  source = "git::https://github.com/OWNER/REPO.git//terraform/modules/data-plane?ref=v0.1.0"

  chart_version = var.chart_version

  s3_endpoint   = var.s3_endpoint
  s3_access_key = var.s3_access_key
  s3_secret_key = var.s3_secret_key
  s3_region     = var.s3_region

  postgres_password     = var.postgres_password
  postgres_storage_size = var.postgres_storage_size
  storage_class         = var.storage_class

  control_plane_endpoint = var.control_plane_endpoint
  control_plane_cidrs    = var.control_plane_cidrs
  workspace_id           = var.workspace_id
  enrollment_token       = var.enrollment_token
  agent_id               = var.agent_id
}

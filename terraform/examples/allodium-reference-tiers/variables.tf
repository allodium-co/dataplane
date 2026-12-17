# This file mirrors terraform/modules/data-plane/variables.tf one-for-one (plus
# kube_context, which this root module needs but the module itself does not). Each
# variable below is tagged [tier-specific] or [structural] to make clear which ones a
# future dev/uat/prd tfvars file is expected to set explicitly per tier vs which ones can
# keep the module's own default across every tier. See README.md for the full table and
# rationale.

# Cluster access ---------------------------------------------------------------

variable "kubeconfig_path" {
  description = "[structural] Path to the kubeconfig for the cluster the data plane will be installed into. Same convention on every tier's machine/CI runner; only kube_context below actually selects the tier's cluster."
  type        = string
  default     = "~/.kube/config"
}

variable "kube_context" {
  description = "[tier-specific] kubeconfig context name for THIS tier's cluster (e.g. dev vs uat). Must be set per tfvars file — there is no sane shared default."
  type        = string
}

# Published artifacts ------------------------------------------------------------

variable "release_version" {
  description = "[tier-specific] Version of the release the updater installs first, and the only one it installs under update_policy manual. Dev typically tracks the newest pre-release under test; uat pins the release candidate being validated before it ships to prd; prd pins the released version."
  type        = string
}

variable "update_policy" {
  description = "[tier-specific] Which later releases the updater installs by itself: manual, approve, patch-auto or auto."
  type        = string
  default     = "patch-auto"
}

variable "updater_channel" {
  description = "[tier-specific] Release channel release_version is published on: stable, beta or dev."
  type        = string
  default     = "stable"
}

variable "updater_feed_url" {
  description = "[structural] Signed release feed the updater installs from: the public staging feed, whose root is staging-root.json beside this file."
  type        = string
  default     = "https://allodium-co.github.io/releases/staging"
}

variable "updater_feed_cidrs" {
  description = "[structural] CIDR(s) the updater_feed_url host resolves to, as published at https://allodium-co.github.io/releases/staging/egress-cidrs.json."
  type        = list(string)
  default = [
    "185.199.108.153/32",
    "185.199.109.153/32",
    "185.199.110.153/32",
    "185.199.111.153/32",
    "192.30.252.153/32",
    "192.30.252.154/32",
    "2606:50c0:8000::153/128",
    "2606:50c0:8001::153/128",
    "2606:50c0:8002::153/128",
    "2606:50c0:8003::153/128",
  ]
}

variable "updater_image" {
  description = "[tier-specific] Digest-pinned release-verifier image of the release this checkout is at, e.g. ghcr.io/allodium-co/dataplane/release-verifier@sha256:<64 hex>. Required because this root sources the module from the checkout, and only a released module names its own image. Find the digest with `docker buildx imagetools inspect ghcr.io/allodium-co/dataplane/release-verifier:<version>`."
  type        = string
}

# Object store -------------------------------------------------------------------

variable "s3_endpoint" {
  description = "[tier-specific] URL of this tier's S3-compatible object store, scheme://host[:port]. Each tier gets its own bucket/endpoint so dev/uat data never mixes with prd."
  type        = string
}

variable "s3_bucket" {
  description = "[tier-specific] Existing bucket that holds this tier's tables."
  type        = string
}

variable "object_store_cidrs" {
  description = "[tier-specific] CIDR(s) this tier's s3_endpoint host resolves to. NetworkPolicy is CIDR-only (no FQDN), so Polaris, Trino and Spark may reach the object store only at these CIDRs."
  type        = list(string)
}

variable "s3_access_key" {
  description = "[tier-specific] S3 access key for this tier's bucket."
  type        = string
  sensitive   = true
}

variable "s3_secret_key" {
  description = "[tier-specific] S3 secret key for this tier's bucket."
  type        = string
  sensitive   = true
}

variable "s3_region" {
  description = "[structural] S3 region. Defaults the same across tiers unless a tier's bucket genuinely lives in a different region."
  type        = string
  default     = "us-east-1"
}

# Postgres -------------------------------------------------------------------------

variable "postgres_password" {
  description = "[tier-specific] Postgres admin password for this tier's storage stack."
  type        = string
  sensitive   = true
}

variable "postgres_storage_size" {
  description = "[tier-specific] Postgres PVC size. Dev typically runs smaller (no production-scale data); uat sizes closer to prd so storage behavior under load is representative."
  type        = string
  default     = "50Gi"
}

variable "storage_class" {
  description = "[structural] Kubernetes StorageClass for PVCs (empty = cluster default). Only becomes tier-specific if dev/uat/prd clusters live on different storage backends."
  type        = string
  default     = ""
}

# Control-plane wire-up ------------------------------------------------------------

variable "control_plane_endpoint" {
  description = "[tier-specific] gRPC endpoint of the control-plane agent server this tier's data plane dials. Comes from the allodium-<workspace>.auto.tfvars downloaded for this tier's workspace — not hand-edited here."
  type        = string
}

variable "control_plane_cidrs" {
  description = "[tier-specific] CIDR(s) this tier's control_plane_endpoint DNS name resolves to — its ingress/load-balancer IP block. The data plane runs default-deny egress and NetworkPolicy is CIDR-only (no FQDN), so the agent may dial home only to these CIDRs. Each tier's control plane typically lives at a different address, so this shape differs per tier even though its structure (a list of CIDRs) is fixed."
  type        = list(string)
}

variable "api_server_cidrs" {
  description = "[tier-specific] CIDR(s) of this tier's cluster's Kubernetes API server endpoints, which the agent and the Polaris bootstrap Job may reach. NetworkPolicy matches the endpoint addresses, not the kubernetes Service ClusterIP: list each IP from `kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[*].addresses[*].ip}'` as /32 (or /128), or the control-plane / API load-balancer CIDR on a managed cluster. A wrong value blocks the agent from the API."
  type        = list(string)
}

variable "workspace_id" {
  description = "[tier-specific] Workspace ID issued for this tier's reference deployment. From the downloaded allodium-<workspace>.auto.tfvars file."
  type        = string
}

variable "enrollment_token" {
  description = "[tier-specific] One-time enrollment credential for this tier's workspace. From the downloaded allodium-<workspace>.auto.tfvars file."
  type        = string
  sensitive   = true
}

variable "agent_id" {
  description = "[structural] Stable identifier for this agent instance. Leave blank to default to workspace_id; only becomes tier-specific if a tier runs multiple agent instances against one workspace."
  type        = string
  default     = ""
}

# Tenant identity --------------------------------------------------------------------

variable "jwt_audience" {
  description = "[tier-specific] Audience this tier's workspace access tokens carry for the data plane. From the downloaded allodium-<workspace>.auto.tfvars file."
  type        = string
}

variable "catalog_admin_group" {
  description = "[tier-specific] Deprecated, and removed in a later release: leave empty. Holders of the catalog:admin role, granted in the accounts app, administer this tier's catalog. Still honoured beside that role until then: when set in this tier's tfvars, the members of this IdP group also get the catalog's catalog_admin role."
  type        = string
  default     = ""
}

# Browser access -------------------------------------------------------------------

variable "dataplane_domain" {
  description = "[tier-specific] Parent domain this tier's data-plane services are served under; each service is reached at <name>.<dataplane_domain>. Each tier gets its own domain and wildcard certificate."
  type        = string
}

variable "tools_domain" {
  description = "[tier-specific] Parent domain this tier's tool sessions (notebooks) are served under, under a different registrable domain from dataplane_domain so notebook JavaScript never shares a site with sign-in. Each tier gets its own; DNS for *.<tools_domain> points at the same ingress, and this tier's certificate covers it too."
  type        = string
}

variable "workspace_origin" {
  description = "[tier-specific] Exact https origin of this tier's workspace UI in the control plane; the gateway accepts cross-origin requests from it only."
  type        = string
}

variable "tls" {
  description = "[tier-specific] Source of the certificate for *.<dataplane_domain> and *.<tools_domain>; TLS is mandatory. Set exactly one of secret_name (an existing kubernetes.io/tls Secret in the allodium-dataplane-compute namespace) or cert_manager (a cert-manager issuer)."
  type = object({
    secret_name = optional(string, "")
    cert_manager = optional(object({
      issuer_kind = optional(string, "ClusterIssuer")
      issuer_name = string
    }), null)
  })
}

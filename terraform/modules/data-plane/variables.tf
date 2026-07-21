# For which of these variables are expected to differ between Allodium's own dev/uat/prd
# reference tiers vs which stay fixed/structural across all of them, see the table in
# ../../examples/allodium-reference-tiers/README.md. (Customers filling in their own
# ../../examples/customer-root-module instead just need every variable below filled in
# once, tiering doesn't apply to a single customer install.)

variable "chart_registry" {
  description = "OCI registry + path hosting the published data-plane charts, no oci:// prefix (e.g. ghcr.io/OWNER/REPO/charts)"
  type        = string
  default     = "ghcr.io/OWNER/REPO/charts"
}

variable "chart_version" {
  description = "Pinned semver version of the published allodium-dataplane-compute/allodium-dataplane-storage charts to install"
  type        = string
}

variable "s3_endpoint" {
  description = "S3-compatible object store endpoint (e.g. https://s3.example.com)"
  type        = string
}

variable "s3_access_key" {
  description = "S3 access key"
  type        = string
  sensitive   = true
}

variable "s3_secret_key" {
  description = "S3 secret key"
  type        = string
  sensitive   = true
}

variable "s3_region" {
  description = "S3 region"
  type        = string
  default     = "us-east-1"
}

variable "postgres_password" {
  description = "Postgres admin password"
  type        = string
  sensitive   = true
}

variable "postgres_storage_size" {
  description = "Postgres PVC size"
  type        = string
  default     = "50Gi"
}

variable "storage_class" {
  description = "Kubernetes StorageClass for PVCs (empty = cluster default)"
  type        = string
  default     = ""
}

variable "control_plane_endpoint" {
  description = "gRPC endpoint of the hosted control plane agent server"
  type        = string
}

variable "control_plane_cidrs" {
  description = "CIDR(s) the control_plane_endpoint's DNS name resolves to — its ingress / load-balancer IP block. The data plane runs default-deny egress and NetworkPolicy is CIDR-only (no FQDN), so the agent may dial home only to these CIDRs. Required for cross-cluster (the control plane is in a separate cluster); pass an empty list ONLY for a co-located same-cluster harness (falls back to an in-cluster namespace selector)."
  type        = list(string)
}

variable "workspace_id" {
  description = "Workspace ID issued by the control plane at provisioning (ws-XXXXXXXXXX)"
  type        = string
}

variable "agent_id" {
  description = "Stable identifier for this agent instance. Defaults to workspace_id; override only when running multiple agent instances against one workspace"
  type        = string
  default     = ""
}

variable "enrollment_token" {
  description = "One-time enrollment credential issued by the control plane; seeded into the agent's auth Secret so it can dial home and register"
  type        = string
  sensitive   = true
}

# Query-path JWT identity for agent-spawned Trino warehouses. Carries the tenant's
# TenantSpec.identity.* (issuer/audience/jwks) into the agent so it can validate
# JWTs on the direct data-plane query path. Onboarding/control-plane populates
# these from the same identity data the TenantSpec models (see al-5om.10, which
# generates tfvars matching these exact names — do NOT rename without updating it).
# All default to a no-auth posture so existing tenants render exactly as today.
variable "jwt_issuer" {
  description = "OIDC issuer (iss) the agent-spawned Trino warehouse validates JWTs against. Empty = no query-path JWT identity configured (today's default)."
  type        = string
  default     = ""
}

variable "jwt_audience" {
  description = "Expected JWT audience (aud) for agent-spawned Trino warehouses. Empty = no audience check (today's default)."
  type        = string
  default     = ""
}

variable "jwks_json" {
  description = "Raw JWKS document as a JSON string (RFC 7517 `{\"keys\":[...]}`), PUBLIC keys only. Passed through verbatim as a string so JWK fields (e.g. `n`) are never coerced to YAML types. Empty = no verification keys (today's default)."
  type        = string
  default     = ""
}

variable "jwks_uri" {
  description = "HTTPS URL of the tenant's JWKS endpoint (e.g. https://keycloak.example.com/realms/TENANT/protocol/openid-connect/certs). When set, Trino fetches keys live from this URI on each key-rotation event rather than reading a static file baked at deploy time. Takes precedence over jwks_json when both are supplied. Empty = no live JWKS URI configured (today's default)."
  type        = string
  default     = ""

  validation {
    condition     = var.jwks_uri == "" || can(regex("^https://", var.jwks_uri))
    error_message = "jwks_uri must be empty or an https:// URL"
  }
}

variable "require_auth" {
  description = "Fail closed: when true, both agent-spawned Trino warehouse creation AND agent-spawned Spark Connect cluster creation fail if no JWT identity is set, so a production data plane can never start an unauthenticated warehouse or Spark Connect endpoint. Drives both compute.jwt.requireAuth (Trino) and compute.spark.requireAuth (Spark Connect gRPC, fronted by the Envoy jwt_authn sidecar) since both reuse the same tenant identity. Defaults false to stay backward compatible with tenants that don't set identity (today's no-auth rendering)."
  type        = bool
  default     = false
}

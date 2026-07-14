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

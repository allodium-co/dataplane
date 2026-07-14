variable "kubeconfig_path" {
  description = "Path to the kubeconfig for the cluster the data plane will be installed into"
  type        = string
  default     = "~/.kube/config"
}

variable "chart_version" {
  description = "Pinned semver version of the published data-plane charts to install (also used to pin the module source ref)"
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
  description = "gRPC endpoint of the hosted control plane agent server (from your downloaded allodium-<workspace>.auto.tfvars)"
  type        = string
}

variable "control_plane_cidrs" {
  description = "CIDR(s) the control-plane gRPC endpoint resolves to — its ingress / load-balancer IP block. The data plane runs default-deny egress and NetworkPolicy is CIDR-only (no FQDN), so the agent may dial home only to these CIDRs. Set this to the IP block your control_plane_endpoint DNS name resolves to, e.g. [\"203.0.113.10/32\"]."
  type        = list(string)
}

variable "workspace_id" {
  description = "Workspace ID issued at provisioning (from your downloaded allodium-<workspace>.auto.tfvars)"
  type        = string
}

variable "enrollment_token" {
  description = "One-time enrollment credential (from your downloaded allodium-<workspace>.auto.tfvars)"
  type        = string
  sensitive   = true
}

variable "agent_id" {
  description = "Stable identifier for this agent instance. Leave blank to default to workspace_id; set only for multiple agent instances against one workspace"
  type        = string
  default     = ""
}

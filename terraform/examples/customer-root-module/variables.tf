variable "kubeconfig_path" {
  description = "Path to the kubeconfig for the cluster the data plane will be installed into"
  type        = string
  default     = "~/.kube/config"
}

variable "release_version" {
  description = "Version of the data-plane release to install first, e.g. 1.2.3. The updater installs later releases by itself, within what update_policy allows"
  type        = string
}

variable "update_policy" {
  description = "Which later releases the updater installs by itself: patch-auto (patches; every other release waits for your approval), auto (all), approve (none without your approval) or manual (only release_version)"
  type        = string
  default     = "patch-auto"
}

variable "updater_feed_url" {
  description = "Base URL of the signed release feed the updater installs from"
  type        = string
}

variable "updater_feed_cidrs" {
  description = "CIDR(s) the updater_feed_url host resolves to, published in the feed's egress-cidrs.json. The updater may reach the feed only at these"
  type        = list(string)
}

variable "updater_pinned_root_file" {
  description = "Path to the feed's 1.root.json, which every release is verified against. Download it once, compare its SHA-256 with the published one, and keep it with this configuration"
  type        = string
  default     = "root.json"
}

variable "s3_endpoint" {
  description = "URL of your S3-compatible object store, scheme://host[:port] (e.g. https://s3.example.com)"
  type        = string
}

variable "s3_bucket" {
  description = "Existing bucket that holds this data plane's tables"
  type        = string
}

variable "object_store_cidrs" {
  description = "CIDR(s) the s3_endpoint host resolves to"
  type        = list(string)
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

variable "api_server_cidrs" {
  description = "CIDR(s) of your cluster's Kubernetes API server endpoints, which the agent and the Polaris bootstrap Job may reach. NetworkPolicy matches the endpoint addresses, not the kubernetes Service ClusterIP: list each IP from `kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[*].addresses[*].ip}'` as /32 (IPv4) or /128 (IPv6), or the control-plane / API load-balancer CIDR on a managed cluster, e.g. [\"10.0.0.12/32\"]. A wrong value blocks the agent from the API."
  type        = list(string)
}

variable "control_plane_ca_bundle" {
  description = "PEM CA certificate(s) to trust for the control plane's endpoints (the warehouses' JWKS fetch from Keycloak and the agent's gRPC connection); a heredoc in tfvars, or TF_VAR_control_plane_ca_bundle=\"$(cat ca.pem)\". Trusted in addition to the system root CAs for those connections, so include only the CAs that are not publicly trusted (a private issuer, or a TLS-intercepting proxy's CA). Leave empty when the control plane uses publicly trusted certificates and no proxy intercepts TLS."
  type        = string
  default     = ""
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

variable "jwt_audience" {
  description = "Audience your users' access tokens carry for this data plane (from your downloaded allodium-<workspace>.auto.tfvars)"
  type        = string
}

variable "catalog_admin_group" {
  description = "Deprecated, and removed in a later release: leave empty. Holders of the catalog:admin role, granted in the accounts app, administer the catalog. Still honoured beside that role until then: when set, the members of this IdP group also get the catalog's catalog_admin role."
  type        = string
  default     = ""
}

variable "dataplane_domain" {
  description = "Parent domain the data-plane services are served under, e.g. lakehouse.acme.internal. Each service is reached at <name>.<dataplane_domain>; point DNS for *.<dataplane_domain> at your cluster's ingress."
  type        = string
}

variable "tools_domain" {
  description = "Parent domain your users' notebooks and other tools are served under, under a different registrable domain from dataplane_domain, e.g. lakehouse.acme-tools.internal beside lakehouse.acme.internal. Notebook output runs JavaScript from user content; a separate site keeps it away from sign-in. Point DNS for *.<tools_domain> at the same ingress. A subdomain or parent of dataplane_domain is refused; set it equal to dataplane_domain only to opt out (see the module's README.md, \"Tools domain\")."
  type        = string
}

variable "workspace_origin" {
  description = "Exact origin of your workspace UI in the hosted control plane, e.g. https://acme.app.allodium.io. Must be https, with no path or trailing slash."
  type        = string
}

variable "tls" {
  description = "Source of the certificate for *.<dataplane_domain> and *.<tools_domain>; TLS is mandatory. Set exactly one of secret_name (an existing kubernetes.io/tls Secret in the allodium-dataplane-compute namespace whose certificate covers both) or cert_manager (a cert-manager issuer that issues it)."
  type = object({
    secret_name = optional(string, "")
    cert_manager = optional(object({
      issuer_kind = optional(string, "ClusterIssuer")
      issuer_name = string
    }), null)
  })
}

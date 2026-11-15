# Kind/local access ------------------------------------------------------------

variable "kubeconfig_path" {
  description = "Path to the kubeconfig for the local kind cluster"
  type        = string
  default     = "~/.kube/config"
}

variable "kube_context" {
  description = "kubeconfig context for the local kind cluster"
  type        = string
  default     = "kind-allodium"
}

# Published artifacts ----------------------------------------------------------

variable "chart_registry" {
  description = "OCI registry + path hosting the PUBLISHED data-plane charts, no oci:// prefix (e.g. ghcr.io/allodium-co/dataplane/charts)"
  type        = string
}

variable "chart_version" {
  description = "Pinned semver of the published allodium-dataplane-{compute,storage} charts to install"
  type        = string
}

# Object store: an external S3-compatible store, as in a customer install ------

variable "s3_endpoint" {
  description = "Object store URL, scheme://host[:port], e.g. http://192.168.1.50:9000 for a store on the LAN"
  type        = string
}

variable "s3_access_key" {
  description = "Object store access key"
  type        = string
  sensitive   = true
}

variable "s3_secret_key" {
  description = "Object store secret key"
  type        = string
  sensitive   = true
}

variable "s3_bucket" {
  description = "Existing bucket for this tenant's tables"
  type        = string
}

variable "object_store_cidrs" {
  description = "CIDR(s) the s3_endpoint host resolves to, e.g. [\"192.168.1.50/32\"]"
  type        = list(string)
}

variable "postgres_password" {
  description = "Data-plane Postgres admin password (dev default)"
  type        = string
  default     = "s3cr3t"
  sensitive   = true
}

variable "storage_class" {
  description = "Kubernetes StorageClass for PVCs (empty = kind default 'standard')"
  type        = string
  default     = ""
}

variable "storage_namespace" {
  description = "Namespace for the storage chart (Postgres); must differ from compute_namespace"
  type        = string
  default     = "allodium-dataplane-storage"
}

variable "compute_namespace" {
  description = "Namespace for the compute chart (Polaris, the agent); must differ from storage_namespace"
  type        = string
  default     = "allodium-dataplane-compute"
}

# Images (empty = the images published with chart_version) -------------------

variable "agent_image" {
  description = "Agent image override, e.g. { repository = \"localhost/allodium-agent\", tag = \"latest\" } for a kind-loaded build. Empty fields keep the published image."
  type = object({
    repository = optional(string, "")
    tag        = optional(string, "")
  })
  default  = {}
  nullable = false
}

variable "spark_image" {
  description = "Spark Connect image override, e.g. { repository = \"localhost/spark-connect\", tag = \"4.0.0\" } for a kind-loaded build. Empty fields keep the published image."
  type = object({
    repository = optional(string, "")
    tag        = optional(string, "")
  })
  default  = {}
  nullable = false
}

# Wire contract — supplied by the harness tfvars the control plane issues --------

variable "control_plane_endpoint" {
  description = "gRPC endpoint of the (local) control-plane agent server; from the downloaded tfvars"
  type        = string
}

variable "workspace_id" {
  description = "Workspace ID issued at provisioning; from the downloaded tfvars"
  type        = string
}

variable "enrollment_token" {
  description = "One-time enrollment credential; from the downloaded tfvars"
  type        = string
  sensitive   = true
}

variable "agent_id" {
  description = "Agent instance id; defaults to workspace_id"
  type        = string
  default     = ""
}

variable "control_plane_cidrs" {
  description = "CP gateway egress CIDR(s). Empty for the co-located harness (in-cluster namespace selector); a real cross-cluster run would set the CP ingress/LB CIDR."
  type        = list(string)
  default     = []
}

variable "api_server_cidrs" {
  description = "Kubernetes API server endpoint CIDR(s) of the kind cluster, each endpoint IP as /32 or /128. scripts/e2e-published-tf.sh derives them from the kubernetes Endpoints when E2E_API_SERVER_CIDRS is unset."
  type        = list(string)
}

variable "control_plane_ca_bundle" {
  description = "PEM CA bundle the data plane trusts for the control plane's endpoints (agent gRPC, Keycloak JWKS). Empty = system root CAs; a local run with a mkcert-issued Keycloak cert sets it to the agent-gateway cert plus mkcert's rootCA.pem."
  type        = string
  default     = ""
}

# Tenant identity — from the harness tfvars the control plane issues ------------
# The module always runs the browser auth gateway, which can't start without an
# identity to verify tokens against. The control plane's tfvars carries all four
# for the workspace's own realm, so issuer and audience have no default here: a
# guessed realm would install a gateway that rejects every real token.

variable "jwt_issuer" {
  description = "Token issuer of the workspace's realm, e.g. https://keycloak.localhost/realms/<realm>; from the downloaded tfvars"
  type        = string
}

variable "jwt_audience" {
  description = "Audience the workspace's access tokens carry; from the downloaded tfvars"
  type        = string
}

variable "jwks_json" {
  description = "Static JWKS of the workspace's realm (PUBLIC keys); from the downloaded tfvars. Empty when jwks_uri is set."
  type        = string
  default     = ""
}

variable "jwks_uri" {
  description = "Live JWKS endpoint of the workspace's realm, e.g. https://keycloak.localhost/realms/<realm>/protocol/openid-connect/certs; from the downloaded tfvars. Empty when jwks_json is set."
  type        = string
  default     = ""
}

# Browser access (defaults match deployments/data-plane/local) -----------------

variable "dataplane_domain" {
  description = "Parent domain the data-plane services are served under. lakehouse.localhost resolves to loopback in browsers with no DNS setup."
  type        = string
  default     = "lakehouse.localhost"
}

variable "workspace_origin" {
  description = "Origin of the local workspace UI. Plain http is accepted only because the host is under .localhost."
  type        = string
  default     = "http://app.localhost"
}

variable "tls" {
  description = "Certificate source for *.<dataplane_domain>. The default Secret is created by scripts/local-dataplane-cert.sh (run after apply) with a locally trusted mkcert certificate."
  type = object({
    secret_name = optional(string, "")
    cert_manager = optional(object({
      issuer_kind = optional(string, "ClusterIssuer")
      issuer_name = string
    }), null)
  })
  default = { secret_name = "lakehouse-localhost-tls" }
}

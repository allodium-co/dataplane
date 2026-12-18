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

# Release ----------------------------------------------------------------------

variable "release_version" {
  description = "Version of the release the updater installs first, and the only one it installs under update_policy manual, e.g. 0.0.0-dev.1700000000 for a local dev release"
  type        = string
}

# Object store: an external S3-compatible store, as in a customer install ------

variable "s3_endpoint" {
  description = "Object store URL, scheme://host[:port], e.g. http://192.168.1.50:9000 for a store on the LAN"
  type        = string
}

variable "s3_region" {
  description = "Region the object store expects in signed requests"
  type        = string
  default     = "us-east-1"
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

variable "storage_credential_mode" {
  description = "How the warehouses get access to table files: vended (Polaris vends table-scoped credentials; needs STS on the store) or catalog_only (warehouses use the bucket-wide key). Set TF_VAR_storage_credential_mode=catalog_only to prove the mode for stores without STS."
  type        = string
  default     = "vended"
}

variable "spark_enabled" {
  description = "Whether the tenant may run Spark Connect clusters; row and column rules can't be created while true. Set TF_VAR_spark_enabled=true, with a Spark key below, to run Spark."
  type        = bool
  default     = false
}

variable "spark_s3_access_key" {
  description = "Spark's own object-store access key, different from s3_access_key. Required when spark_enabled; with spark_enabled false, a key set here is Spark's retired key and rules are refused until the store refuses it."
  type        = string
  default     = ""
  sensitive   = true
}

variable "spark_s3_secret_key" {
  description = "Secret key for spark_s3_access_key; set both or neither"
  type        = string
  default     = ""
  sensitive   = true
}

variable "storage_class" {
  description = "Kubernetes StorageClass for PVCs (empty = kind default 'standard')"
  type        = string
  default     = ""
}

variable "storage_namespace" {
  description = "Namespace for the storage chart (Postgres), e.g. tenant-acme-storage; must differ from compute_namespace"
  type        = string
}

variable "compute_namespace" {
  description = "Namespace for the compute chart (Polaris, the agent), e.g. tenant-acme-compute; must differ from storage_namespace and issuer_namespace"
  type        = string
}

variable "issuer_namespace" {
  description = "Namespace for the issuer chart (in-cluster token issuer), e.g. tenant-acme-issuer; must differ from compute_namespace and storage_namespace"
  type        = string
}

variable "updater_namespace" {
  description = "Namespace for the updater, e.g. tenant-acme-updater; must differ from compute_namespace, storage_namespace, and issuer_namespace"
  type        = string
  default     = "allodium-dataplane-updater"
}

# Updater ----------------------------------------------------------------------

variable "updater_image" {
  description = "Digest-pinned image for the release verifier and the release applier (repository@sha256:<64 hex>). scripts/tenant-tf.sh resolves local kind builds to their digest ref. The module in this checkout names no image of its own, so a plan without one is refused."
  type        = string
  default     = ""
  nullable    = false
}

variable "updater_pinned_root" {
  description = "Content of the feed's TUF root.json, which every release is verified against."
  type        = string
  nullable    = false
}

variable "updater_reset_floor_for_root" {
  description = "Fingerprint of updater_pinned_root (sha256:<64 hex>), to move a tenant to an unrelated root that starts at lower versions. Empty: none."
  type        = string
  default     = ""
  nullable    = false
}

variable "updater_automatic_rollback" {
  description = "Whether the updater puts the previous release back when an upgrade fails."
  type        = bool
  default     = true
  nullable    = false
}

variable "updater_watch_period" {
  description = "How long a release must stay healthy before it counts as installed, as a Go duration. Empty keeps the updater's own."
  type        = string
  default     = ""
  nullable    = false
}

variable "updater_min_sequence" {
  description = "Minimum acceptable release sequence number for the release verifier."
  type        = number
  default     = 1
  nullable    = false
}

variable "update_policy" {
  description = "Which verified releases the updater installs by itself: manual, approve, patch-auto or auto."
  type        = string
  default     = "patch-auto"
  nullable    = false
}

variable "updater_feed_url" {
  description = "Base URL of the signed TUF release feed the updater installs from."
  type        = string
  nullable    = false
}

variable "updater_feed_cidrs" {
  description = "CIDR(s) updater_feed_url's host resolves to."
  type        = list(string)
  nullable    = false
}

variable "updater_channel" {
  description = "Release channel the release verifier tracks: stable, beta or dev."
  type        = string
  default     = "stable"
  nullable    = false
}

variable "updater_ring" {
  description = "Rollout ring of the tenant: early, standard or late."
  type        = string
  default     = "standard"
  nullable    = false
}

variable "updater_soak" {
  description = "Soak duration for patches and for releases that need approval, as a Go duration."
  type        = string
  default     = "72h"
  nullable    = false
}

variable "updater_minor_soak" {
  description = "Soak duration for every other release, as a Go duration."
  type        = string
  default     = "168h"
  nullable    = false
}

variable "updater_image_registry" {
  description = "Registry and path the releases' first-party images are run from. Empty is the published one."
  type        = string
  default     = ""
  nullable    = false
}

variable "updater_poll_interval" {
  description = "Poll and drift-scan interval for the release verifier (short in the local harness so drift surfaces quickly)."
  type        = string
  default     = "15s"
  nullable    = false
}

variable "updater_extra_allowed_digests" {
  description = "Optional extra allowed sha256 image digests for the release verifier allow-list."
  type        = list(string)
  default     = []
  nullable    = false
}

variable "updater_spark_allowed_digests" {
  description = "Optional sha256 digests of a Spark image no release lists, admitted for the Spark driver and executor ServiceAccounts only."
  type        = list(string)
  default     = []
  nullable    = false
}

variable "updater_admission_enforcement" {
  description = "\"Deny\" or \"Warn\": how admission treats a pod whose image no promoted release lists."
  type        = string
  default     = "Deny"
  nullable    = false
}

# Wire contract — from the tfvars the control plane issues ----------------------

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
  description = "Control-plane egress CIDR(s). Empty for the co-located kind cluster (in-cluster namespace selector)."
  type        = list(string)
  default     = []
}

variable "api_server_cidrs" {
  description = "Kubernetes API server endpoint CIDR(s) of the kind cluster, each endpoint IP as /32 or /128. scripts/tenant-tf.sh derives them from the kubernetes Endpoints."
  type        = list(string)
}

variable "control_plane_ca_bundle" {
  description = "PEM CA bundle the agent trusts for its gRPC connection to the control plane, in addition to the system root CAs. Empty = system root CAs only. scripts/tenant-tf.sh sets it to the controlplane's agent-gateway cert plus mkcert's rootCA.pem."
  type        = string
  default     = ""
}

variable "tool_gateway_ca_bundle" {
  description = "PEM CA the notebook kernels in tool pods trust for the gateway's *.<dataplane_domain> certificate. Empty = system root CAs. scripts/tenant-tf.sh sets it to mkcert's rootCA.pem, which issues the local *.<dataplane_domain> certificate (scripts/local-dataplane-cert.sh)."
  type        = string
  default     = ""
}

# Tenant identity — from the tfvars the control plane issues --------------------

variable "jwt_audience" {
  description = "Audience the workspace's access tokens carry; from the downloaded tfvars"
  type        = string
}

variable "require_auth" {
  description = "Refuse to start Trino warehouses and Spark Connect clusters without the identity; from the downloaded tfvars"
  type        = bool
  default     = false
}

# The shared kind stack runs kindnet, which polices some pods some of the
# time and fails open for the rest, so the gateway's NetworkPolicy canary
# can reach Polaris there at any moment and the rules API would refuse row
# filters and column masks at random, failing the rules journeys. A cluster
# whose network plugin enforces it, such as the Cilium lockdown cluster,
# must set TF_VAR_allow_rules_without_network_policy_enforcement=false for
# its install, or the refusal is off there too and the canary's check goes
# unexercised.
variable "allow_rules_without_network_policy_enforcement" {
  description = "Accept row filters and column masks though the cluster does not enforce NetworkPolicy: true for the kindnet stack, false on a cluster whose network plugin enforces it."
  type        = bool
  default     = true
}

variable "catalog_admin_group" {
  description = "IdP group that administers the catalog. Not in the downloaded tfvars: it is the customer's own input, and scripts/tenant-tf.sh passes CATALOG_ADMIN_GROUP (default lakehouse-admins)."
  type        = string
}

variable "idp_mapping" {
  description = "Optional data-plane IdP group/subject mapping and service-account bindings passed through to the data-plane module."
  type = object({
    groups = optional(map(string), {})
    role_bindings = optional(object({
      by_group   = optional(map(list(string)), {})
      by_subject = optional(map(list(string)), {})
    }), {})
    catalog_admin_subjects = optional(list(string), [])
    service_accounts = optional(map(object({
      groups         = optional(list(string), [])
      allodium_roles = optional(list(string), [])
      enabled        = optional(bool, true)
      expires_at     = optional(string, "")
    })), {})
  })
  default  = {}
  nullable = false
}

# Browser access ---------------------------------------------------------------

variable "dataplane_domain" {
  description = "Parent domain the data-plane services are served under; from the downloaded tfvars"
  type        = string
}

variable "tools_domain" {
  description = "Parent domain the tool sessions are served under; from the downloaded tfvars when the control plane issues one. Empty (the default) passes dataplane_domain, the module's opt-out, so the local stack serves tools beside sign-in until the issued tfvars carry a tools domain. scripts/tenant-tf.sh adds *.<tools_domain> to the local certificate when it differs."
  type        = string
  default     = ""
}

variable "workspace_origin" {
  description = "Origin of the workspace UI; from the downloaded tfvars"
  type        = string
}

variable "tls" {
  description = "Certificate source for *.<dataplane_domain> and *.<tools_domain>. scripts/tenant-tf.sh names a Secret and fills it with scripts/local-dataplane-cert.sh after apply, with one certificate for both."
  type = object({
    secret_name = optional(string, "")
    cert_manager = optional(object({
      issuer_kind = optional(string, "ClusterIssuer")
      issuer_name = string
    }), null)
  })
}

variable "idp" {
  description = "Optional upstream OIDC identity provider passed through to the data-plane module's issuer chart."
  type = object({
    issuer    = string
    client_id = string
    client_secret_ref = object({
      name = string
      key  = optional(string, "client-secret")
    })
    ca_bundle      = optional(string, "")
    preset         = optional(string, "generic")
    hosted_domain  = optional(string, "")
    subject_claim  = optional(string, "")
    username_claim = optional(string, "")
    groups_claim   = optional(string, "")
    scopes         = optional(string, "openid profile email")
    egress_cidrs   = optional(list(string), [])
    egress_ports   = optional(list(number), [443])
    egress_proxy = optional(object({
      url   = string
      cidrs = list(string)
      ports = list(number)
    }), null)
  })
  default  = null
  nullable = true
}

# This module installs the published allodium-dataplane-compute and
# allodium-dataplane-storage Helm charts (OCI, chart_registry + chart_version)
# into the cluster your kubernetes/helm providers point at, plus the
# allodium-agent auth Secret the agent token lives in. See README.md for what
# it installs, how to call it, and the full input/output reference.

variable "chart_registry" {
  description = "OCI registry + path hosting the published data-plane charts, no oci:// prefix (e.g. ghcr.io/allodium-co/dataplane/charts)"
  type        = string
  default     = "ghcr.io/allodium-co/dataplane/charts"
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
  description = "CIDR(s) of the control plane's public endpoints — the ingress / load-balancer IP block(s) that control_plane_endpoint's DNS name and, when jwks_uri is set, the JWKS (Keycloak) host resolve to. The data plane runs default-deny egress and NetworkPolicy is CIDR-only (no FQDN), so the agent may dial home, and Trino warehouse coordinators and Spark Connect drivers may fetch the JWKS, only to these CIDRs. List every address involved: if Keycloak is served from a different IP than the gRPC endpoint, include both. Required for cross-cluster (the control plane is in a separate cluster); pass an empty list ONLY for a co-located same-cluster harness (falls back to an in-cluster namespace selector)."
  type        = list(string)
}

variable "control_plane_ca_bundle" {
  description = "PEM-encoded CA certificate(s) the data plane trusts for the control plane's endpoints: the Trino warehouses' live JWKS fetch from Keycloak (jwks_uri) and the agent's gRPC connection to control_plane_endpoint. It REPLACES the default root CAs for those connections, so it must include every CA in those certificate chains. Leave empty when the control plane uses publicly trusted certificates. When set, the module stores it in a Secret in the compute namespace."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.control_plane_ca_bundle == "" || strcontains(var.control_plane_ca_bundle, "-----BEGIN CERTIFICATE-----")
    error_message = "control_plane_ca_bundle must be empty or contain at least one PEM certificate (-----BEGIN CERTIFICATE-----)."
  }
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
# these from the same identity data the TenantSpec models (the control plane's
# tfvars generator emits tfvars matching these exact names — do NOT rename without updating it).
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

# Browser access. The browser reaches each data-plane service directly at
# https://<name>.<dataplane_domain>, through an auth gateway that serves every
# name under one wildcard certificate for *.<dataplane_domain>. These three
# inputs are passed to the compute chart's gateway block, which validates
# them; no object is rendered from them until the gateway ships.

variable "dataplane_domain" {
  description = "Parent domain the data-plane services are served under, e.g. lakehouse.acme.internal. Each service is reached at <name>.<dataplane_domain> under one wildcard certificate for *.<dataplane_domain> (see tls). A lowercase DNS name of at least two labels, with no wildcard, scheme, port, path or trailing dot."
  type        = string
  nullable    = false

  validation {
    # Each label is 1-63 chars of [a-z0-9-] with no leading or trailing
    # hyphen; at least two labels so the wildcard *.<dataplane_domain> is
    # never a bare top-level name.
    condition     = length(var.dataplane_domain) <= 253 && can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", var.dataplane_domain))
    error_message = "dataplane_domain must be a lowercase DNS name of at least two labels (e.g. lakehouse.acme.internal): each label 1-63 characters of a-z, 0-9 and '-', not starting or ending with '-', at most 253 characters in total, with no wildcard, scheme, port, path or trailing dot."
  }
}

variable "workspace_origin" {
  description = "Exact origin of your workspace UI in the hosted control plane, e.g. https://acme.app.allodium.io. The gateway accepts cross-origin browser requests from this origin only. Format scheme://host[:port], with no path, trailing slash or query. The scheme must be https. The only exception is http for localhost or a *.localhost host: browsers treat those as loopback secure contexts, so the exception is usable for local development and cannot serve a real deployment."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z]+://[^/?#]+$", var.workspace_origin))
    error_message = "workspace_origin must be an origin of the form scheme://host[:port] (e.g. https://acme.app.allodium.io), with no path, trailing slash, query or fragment."
  }

  validation {
    condition = (
      can(regex("^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$", var.workspace_origin)) ||
      can(regex("^http://([a-z0-9]([a-z0-9.-]*[a-z0-9])?\\.)?localhost(:[0-9]{1,5})?$", var.workspace_origin))
    )
    error_message = "workspace_origin must use https with a lowercase host (e.g. https://acme.app.allodium.io). Plain http is accepted only for localhost or a *.localhost host, for local development."
  }
}

variable "tls" {
  description = <<-EOT
    Source of the certificate for *.<dataplane_domain>. TLS is mandatory; there is no plaintext option. Set exactly one of:
      secret_name  - an existing kubernetes.io/tls Secret in the allodium-dataplane-compute namespace that holds a certificate for *.<dataplane_domain>.
      cert_manager - a cert-manager issuer (issuer_kind Issuer or ClusterIssuer, default ClusterIssuer; issuer_name required) that will issue that certificate.
    Example: { secret_name = "lakehouse-tls" } or { cert_manager = { issuer_name = "acme-ca" } }.
  EOT
  type = object({
    secret_name = optional(string, "")
    cert_manager = optional(object({
      issuer_kind = optional(string, "ClusterIssuer")
      issuer_name = string
    }), null)
  })
  nullable = false

  validation {
    condition     = (var.tls.secret_name != "") != (var.tls.cert_manager != null)
    error_message = "tls must set exactly one certificate source: secret_name (an existing kubernetes.io/tls Secret) or cert_manager (a cert-manager issuer). TLS is mandatory, so setting neither is not allowed."
  }

  validation {
    condition     = var.tls.secret_name == "" || (length(var.tls.secret_name) <= 253 && can(regex("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$", var.tls.secret_name)))
    error_message = "tls.secret_name must be a valid Kubernetes Secret name: lowercase a-z, 0-9, '-' and '.', starting and ending with an alphanumeric character, at most 253 characters."
  }

  validation {
    condition     = var.tls.cert_manager == null ? true : contains(["Issuer", "ClusterIssuer"], var.tls.cert_manager.issuer_kind)
    error_message = "tls.cert_manager.issuer_kind must be Issuer or ClusterIssuer."
  }

  validation {
    condition     = var.tls.cert_manager == null ? true : var.tls.cert_manager.issuer_name != ""
    error_message = "tls.cert_manager.issuer_name must name the cert-manager issuer that issues the certificate for *.<dataplane_domain>."
  }
}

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
  description = "URL of your S3-compatible object store, as scheme://host[:port] with no path, e.g. https://s3.eu-west-1.amazonaws.com or http://10.0.20.15:9000. Use http only for a store reached over a private network: credentials and table data then cross it unencrypted. Clients use path-style addressing (scheme://host/bucket)."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^https?://(\\[[0-9A-Fa-f:]+\\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)(:[0-9]{1,5})?$", var.s3_endpoint))
    error_message = "s3_endpoint must be an http:// or https:// URL with a host and optional port, and no path or trailing slash, e.g. https://s3.eu-west-1.amazonaws.com or http://10.0.20.15:9000."
  }

  validation {
    condition     = try(tonumber(regex(":([0-9]+)$", var.s3_endpoint)[0]) >= 1 && tonumber(regex(":([0-9]+)$", var.s3_endpoint)[0]) <= 65535, true)
    error_message = "The port in s3_endpoint must be between 1 and 65535."
  }
}

variable "s3_region" {
  description = "Region the object store expects in signed requests, e.g. eu-west-1. Most S3-compatible stores accept the default. Must not be empty."
  type        = string
  default     = "us-east-1"
  nullable    = false

  validation {
    condition     = can(regex("^\\S+$", var.s3_region))
    error_message = "s3_region must be a region name without whitespace, e.g. us-east-1 or eu-west-1; it must not be empty. Most S3-compatible stores accept us-east-1, the default."
  }
}

variable "s3_access_key" {
  description = "Access key ID for the object store, with read and write access to s3_bucket. Polaris always uses it. The Trino warehouses use it only when storage_credential_mode is catalog_only; in vended mode Polaris uses it to request credentials scoped to each table, so it must also be allowed to call STS AssumeRole on the store. The Spark Connect clusters never use it: they have their own key, spark_s3_access_key. Changing it restarts Polaris, which interrupts catalog requests for a few seconds."
  type        = string
  sensitive   = true
  nullable    = false

  validation {
    condition     = var.s3_access_key != ""
    error_message = "s3_access_key must be set."
  }
}

variable "s3_secret_key" {
  description = "Secret access key for s3_access_key."
  type        = string
  sensitive   = true
  nullable    = false

  validation {
    condition     = var.s3_secret_key != ""
    error_message = "s3_secret_key must be set."
  }
}

variable "s3_bucket" {
  description = "Existing bucket that holds this data plane's tables. The catalog's warehouse location is s3://<s3_bucket>. Use one bucket per data plane, e.g. acme-lakehouse."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.s3_bucket))
    error_message = "s3_bucket must be a valid S3 bucket name: 3-63 characters of a-z, 0-9, '.' and '-', starting and ending with a letter or digit."
  }
}

# How the Trino warehouses get access to table files. The rules that span
# several inputs (an AWS endpoint needs s3_role_arn; catalog_only takes
# neither s3_sts_endpoint nor s3_role_arn) are preconditions on the compute
# release in main.tf, because a variable's own validation can't read another
# variable before Terraform 1.9.
variable "storage_credential_mode" {
  description = "How the Trino warehouses get access to table files. \"vended\" (the default): the warehouses hold no object-store key; for each query Polaris vends short-lived credentials scoped to the tables it reads (read-only for a user with TABLE_READ_DATA, read-write with write privileges), so a user's catalog grants decide which files they can read as well as which tables they can load. It needs STS AssumeRole on the store: S3-compatible stores such as MinIO, RustFS and Ceph usually answer STS at s3_endpoint (else set s3_sts_endpoint), and AWS needs s3_role_arn. \"catalog_only\": for stores without STS, such as Cloudflare R2 or Backblaze B2. It is weaker: Polaris still decides which tables each user can load, but the warehouses read files with the bucket-wide s3_access_key, so file reads are not scoped per table or per user. Spark Connect clusters, when spark_enabled, read files with their own bucket-wide key, spark_s3_access_key, in both modes."
  type        = string
  default     = "vended"
  nullable    = false

  validation {
    condition     = contains(["vended", "catalog_only"], var.storage_credential_mode)
    error_message = "storage_credential_mode must be \"vended\" (Polaris vends table-scoped credentials; needs STS on the store) or \"catalog_only\" (for stores without STS; warehouses read files with the bucket-wide key)."
  }
}

variable "s3_sts_endpoint" {
  description = "STS endpoint Polaris calls to vend credentials, when the store's STS does not answer at s3_endpoint. Only used when storage_credential_mode is vended. Same shape as s3_endpoint: scheme://host[:port] with no path, e.g. https://sts.example.com. Its host must resolve to an address within object_store_cidrs; its port is opened alongside s3_endpoint's. Empty (the default): on AWS the region's STS endpoint, https://sts.<s3_region>.amazonaws.com, whose addresses must then be in object_store_cidrs; elsewhere s3_endpoint, where S3-compatible stores usually serve STS."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.s3_sts_endpoint == "" || can(regex("^https?://(\\[[0-9A-Fa-f:]+\\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?)(:[0-9]{1,5})?$", var.s3_sts_endpoint))
    error_message = "s3_sts_endpoint must be empty or an http:// or https:// URL with a host and optional port, and no path or trailing slash, e.g. https://sts.example.com or http://10.0.20.15:9000."
  }

  validation {
    condition     = try(tonumber(regex(":([0-9]+)$", var.s3_sts_endpoint)[0]) >= 1 && tonumber(regex(":([0-9]+)$", var.s3_sts_endpoint)[0]) <= 65535, true)
    error_message = "The port in s3_sts_endpoint must be between 1 and 65535."
  }
}

variable "s3_role_arn" {
  description = "ARN of the IAM role Polaris assumes to vend table-scoped credentials, e.g. arn:aws:iam::123456789012:role/acme-lakehouse-polaris. Required on AWS when storage_credential_mode is vended: AWS STS issues scoped credentials only by assuming a role. The role must be able to read and write s3_bucket, and s3_access_key must be allowed to assume it. Only used in vended mode; leave empty for S3-compatible stores that do not need one."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.s3_role_arn == "" || can(regex("^arn:aws[a-zA-Z-]*:iam::[0-9]{12}:role/.+$", var.s3_role_arn))
    error_message = "s3_role_arn must be empty or an IAM role ARN, e.g. arn:aws:iam::123456789012:role/acme-lakehouse-polaris."
  }
}

variable "object_store_cidrs" {
  description = "CIDR(s) the s3_endpoint host resolves to. The data plane runs default-deny egress and NetworkPolicy is CIDR-only (no FQDN), so the Polaris server, Trino warehouses and Spark Connect clusters may reach the object store only at these CIDRs, on the port in s3_endpoint (443 for https, 80 for http when none is given) and, when set, the port in s3_sts_endpoint, whose host must resolve within them too. List each address as /32 (IPv4) or /128 (IPv6), e.g. [\"10.0.20.15/32\"], or the provider's published ranges for a hosted store."
  type        = list(string)
  nullable    = false

  validation {
    condition     = length(var.object_store_cidrs) > 0
    error_message = "object_store_cidrs must list at least one CIDR: without it nothing in the data plane can reach the object store."
  }

  validation {
    condition     = alltrue([for c in var.object_store_cidrs : can(cidrhost(c, 0))])
    error_message = "Each object_store_cidrs entry must be an IPv4 or IPv6 CIDR, e.g. 10.0.20.15/32 or fd00::15/128."
  }
}

variable "postgres_password" {
  description = "Password of the Postgres admin (superuser) role, pgadmin. Only the storage chart's setup Job connects with it, to create and update the service roles; Polaris and the query-log service each connect as their own role with a generated password, and nothing in the compute namespace holds this one. Postgres takes it once, when it initialises its volume; to change it, set the new password on the pgadmin role first, then apply, or the setup Job fails every storage upgrade."
  type        = string
  sensitive   = true
}

variable "postgres_storage_size" {
  description = "Postgres PVC size"
  type        = string
  default     = "50Gi"
}

variable "storage_class" {
  description = "Kubernetes StorageClass for PVCs: Postgres, the issuer's Valkey AOF volume, the query-log Collector queue and the per-user tool volumes (empty = cluster default)"
  type        = string
  default     = ""
}

variable "storage_namespace" {
  description = "Namespace the module creates for the allodium-dataplane-storage chart (Postgres). Must differ from compute_namespace: only Polaris, in the compute namespace, may reach Postgres. A DNS-1123 label, e.g. allodium-dataplane-storage."
  type        = string
  default     = "allodium-dataplane-storage"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", var.storage_namespace))
    error_message = "storage_namespace must be a DNS-1123 label: 1-63 characters of a-z, 0-9 and '-', starting and ending with a letter or digit."
  }
}

variable "compute_namespace" {
  description = "Namespace the module creates for the allodium-dataplane-compute chart (Polaris, the agent, the auth gateway, and the Trino warehouses and Spark Connect clusters your users create). Must differ from storage_namespace and issuer_namespace. A DNS-1123 label, e.g. allodium-dataplane-compute."
  type        = string
  default     = "allodium-dataplane-compute"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", var.compute_namespace))
    error_message = "compute_namespace must be a DNS-1123 label: 1-63 characters of a-z, 0-9 and '-', starting and ending with a letter or digit."
  }
}

variable "issuer_namespace" {
  description = "Namespace the module creates for the allodium-dataplane-issuer chart (the in-cluster token issuer, its ES256 signing key, and its private-CA JWKS endpoint). Must differ from compute_namespace and storage_namespace so the signing key stays outside the agent's namespaced Role and away from user workloads. A DNS-1123 label, e.g. allodium-dataplane-issuer."
  type        = string
  default     = "allodium-dataplane-issuer"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", var.issuer_namespace))
    error_message = "issuer_namespace must be a DNS-1123 label: 1-63 characters of a-z, 0-9 and '-', starting and ending with a letter or digit."
  }
}

variable "issuer_tls_secret_name" {
  description = "Optional kubernetes.io/tls Secret in issuer_namespace holding the certificate for login.<dataplane_domain> when using customer-managed TLS (tls.secret_name). Empty (the default) reuses tls.secret_name in issuer_namespace. Leave empty when using tls.cert_manager, which requests its own certificate in issuer_namespace."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.issuer_tls_secret_name == "" || (length(var.issuer_tls_secret_name) <= 253 && can(regex("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$", var.issuer_tls_secret_name)))
    error_message = "issuer_tls_secret_name must be empty or a valid Kubernetes Secret name: lowercase a-z, 0-9, '-' and '.', starting and ending with an alphanumeric character, at most 253 characters."
  }
}

variable "issuer_signing_key_secret_name" {
  description = "Optional existing Secret in issuer_namespace holding the issuer's ES256 P-256 signing key under active.pem (and optional *.pub.pem overlap keys during rotation). Empty (the default) lets the issuer generate, preserve and rotate Secret/issuer-signing-keys in-cluster with zero private keys in Helm releases or Terraform state."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.issuer_signing_key_secret_name == "" || (length(var.issuer_signing_key_secret_name) <= 253 && can(regex("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$", var.issuer_signing_key_secret_name)))
    error_message = "issuer_signing_key_secret_name must be empty or a valid Kubernetes Secret name: lowercase a-z, 0-9, '-' and '.', starting and ending with an alphanumeric character, at most 253 characters."
  }
}

variable "issuer_signing_key_rotation" {
  description = "Automatic in-cluster ES256 signing key rotation for the issuer-managed signing key (ignored when issuer_signing_key_secret_name is set). enabled turns the CronJob on or off; schedule is a 5-field cron expression; max_key_age is how long an active key signs before rotation starts; publish_wait is the minimum wait after publishing the next public key before switching (covering Trino's 15m JwkService poll and other verifiers' caches plus kubelet propagation); retire_wait is the minimum wait after switching before retiring the old public key (covering the 65m machine token lifetime plus propagation and skew)."
  type = object({
    enabled      = optional(bool, true)
    schedule     = optional(string, "*/10 * * * *")
    max_key_age  = optional(string, "2160h")
    publish_wait = optional(string, "20m")
    retire_wait  = optional(string, "75m")
  })
  default  = {}
  nullable = false

  validation {
    condition     = !var.issuer_signing_key_rotation.enabled || trimspace(var.issuer_signing_key_rotation.schedule) != ""
    error_message = "issuer_signing_key_rotation.schedule must not be empty when rotation is enabled."
  }

  validation {
    condition     = can(regex("^([0-9]+(h|m|s))+$", var.issuer_signing_key_rotation.max_key_age)) && can(regex("[1-9]", var.issuer_signing_key_rotation.max_key_age))
    error_message = "issuer_signing_key_rotation.max_key_age must be a positive Go duration such as \"2160h\" or \"720h\"."
  }

  validation {
    condition     = can(regex("^([0-9]+(h|m|s))+$", var.issuer_signing_key_rotation.publish_wait)) && can(regex("[1-9]", var.issuer_signing_key_rotation.publish_wait))
    error_message = "issuer_signing_key_rotation.publish_wait must be a positive Go duration such as \"20m\"."
  }

  validation {
    condition     = can(regex("^([0-9]+(h|m|s))+$", var.issuer_signing_key_rotation.retire_wait)) && can(regex("[1-9]", var.issuer_signing_key_rotation.retire_wait))
    error_message = "issuer_signing_key_rotation.retire_wait must be a positive Go duration such as \"75m\"."
  }
}

variable "issuer_image" {
  description = "Image for the data-plane token issuer, as one full reference, for a mirror or a locally built image, e.g. registry.example.com/allodium/issuer@sha256:<digest> or localhost/allodium-issuer:<tag>. Empty (the default) keeps the image published with this chart version."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = !can(regex("\\s", var.issuer_image))
    error_message = "issuer_image must be empty or an image reference without whitespace, e.g. registry.example.com/allodium/issuer@sha256:<digest>."
  }
}

# Customer-held mapping from upstream IdP groups and subjects to Allodium
# Polaris groups, data-plane roles, catalog admin, and service-account
# bindings. Stored in a ConfigMap in issuer_namespace (outside the agent's
# Role) so neither the control plane nor the agent can modify it.
variable "idp_mapping" {
  description = <<-EOT
    Data-plane-held mapping from upstream IdP groups and subjects to Allodium Polaris principal roles (groups), data-plane roles (allodium_roles), catalog administrators (catalog_admin_subjects), and service-account bindings (service_accounts). Rendered into ConfigMap issuer-idp-mapping in issuer_namespace, outside the agent's Role so neither the control plane nor the agent can write it. Empty by default (fail closed: unmapped IdP groups grant no Polaris group and no role, upstream privilege claims are ignored, and unmapped svc-* service accounts are refused).
  EOT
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

  validation {
    condition     = alltrue([for k in keys(var.idp_mapping.groups) : trimspace(k) != ""])
    error_message = "Each key in idp_mapping.groups must be a non-empty upstream IdP group name or ID."
  }

  validation {
    condition     = alltrue([for g in values(var.idp_mapping.groups) : can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", g))])
    error_message = "Each Allodium group name in idp_mapping.groups must be 1-64 characters of letters, digits, '.', '_' and '-', starting with a letter or digit."
  }

  validation {
    condition     = alltrue([for g in values(var.idp_mapping.groups) : !contains(["service_admin", "ALL", "trino-catalog-reader", "spark-catalog-writer"], g)])
    error_message = "idp_mapping.groups must not map to reserved Polaris or data-plane principal role names: service_admin, ALL, trino-catalog-reader, spark-catalog-writer."
  }

  validation {
    condition = alltrue(concat(
      [for k in keys(var.idp_mapping.role_bindings.by_group) : trimspace(k) != ""],
      flatten([
        for roles in values(var.idp_mapping.role_bindings.by_group) : [
          for r in roles : contains(["workspace:viewer", "compute:user", "compute:monitor", "compute:manager", "spark:user", "workspace:admin", "catalog:admin"], r)
        ]
      ]),
    ))
    error_message = "idp_mapping.role_bindings.by_group keys must be non-empty and every role must be a known data-plane role (workspace:viewer, compute:user, compute:monitor, compute:manager, spark:user, workspace:admin, catalog:admin)."
  }

  validation {
    condition = alltrue(concat(
      [for k in keys(var.idp_mapping.role_bindings.by_subject) : trimspace(k) != ""],
      flatten([
        for roles in values(var.idp_mapping.role_bindings.by_subject) : [
          for r in roles : contains(["workspace:viewer", "compute:user", "compute:monitor", "compute:manager", "spark:user", "workspace:admin", "catalog:admin"], r)
        ]
      ]),
    ))
    error_message = "idp_mapping.role_bindings.by_subject keys must be non-empty and every role must be a known data-plane role (workspace:viewer, compute:user, compute:monitor, compute:manager, spark:user, workspace:admin, catalog:admin)."
  }

  validation {
    condition     = alltrue([for s in var.idp_mapping.catalog_admin_subjects : trimspace(s) != ""])
    error_message = "Each entry in idp_mapping.catalog_admin_subjects must be a non-empty upstream IdP subject (sub/oid)."
  }

  validation {
    condition     = alltrue([for id in keys(var.idp_mapping.service_accounts) : length(id) <= 63 && can(regex("^svc-[a-z0-9]([a-z0-9-]*[a-z0-9])?$", id))])
    error_message = "Each key in idp_mapping.service_accounts must be a valid service account client ID: svc-<name> with lowercase letters, digits and '-', at most 63 characters, ending with a letter or digit."
  }

  validation {
    condition = alltrue(flatten([
      for sa in values(var.idp_mapping.service_accounts) : [
        for g in sa.groups : can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", g)) && !contains(["service_admin", "ALL", "trino-catalog-reader", "spark-catalog-writer"], g)
      ]
    ]))
    error_message = "Each group in idp_mapping.service_accounts must be 1-64 characters of letters, digits, '.', '_' and '-', starting with a letter or digit, and must not be a reserved name (service_admin, ALL, trino-catalog-reader, spark-catalog-writer)."
  }

  validation {
    condition = alltrue(flatten([
      for sa in values(var.idp_mapping.service_accounts) : [
        for r in sa.allodium_roles : contains(["workspace:viewer", "compute:user", "compute:monitor", "compute:manager", "spark:user", "workspace:admin", "catalog:admin"], r)
      ]
    ]))
    error_message = "Each role in idp_mapping.service_accounts must be a known data-plane role."
  }

  validation {
    condition = alltrue(flatten([
      for sa in values(var.idp_mapping.service_accounts) : [
        for r in sa.allodium_roles : !contains(["workspace:admin", "catalog:admin"], r)
      ]
    ]))
    error_message = "idp_mapping.service_accounts must not grant workspace:admin or catalog:admin to a service account."
  }

  validation {
    condition = alltrue([
      for sa in values(var.idp_mapping.service_accounts) :
      trimspace(sa.expires_at) == "" || can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", trimspace(sa.expires_at)))
    ])
    error_message = "idp_mapping.service_accounts expires_at must be empty or an RFC3339 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)."
  }
}

variable "idp" {
  description = <<-EOT
    Upstream OIDC identity provider the data-plane issuer signs users in through.
    Null (the default) leaves interactive sign-in off (endpoints fail closed) while keeping the issuer's signing key, Valkey and internal JWKS running.
    When set:
      issuer            - Exact HTTPS OIDC issuer URL (e.g. https://login.microsoftonline.com/<tenant>/v2.0).
      client_id         - Confidential OIDC client ID registered at the upstream IdP with redirect URI https://login.<dataplane_domain>/oidc/callback.
      client_secret_ref - Reference { name, key } to a pre-existing Kubernetes Secret in issuer_namespace holding the client secret. Never defaulted; the module never reads or stores the secret value.
      ca_bundle         - Optional PEM CA bundle (public certificates only, never a private key) trusted for the upstream IdP or TLS-intercepting proxy, appended to system roots.
      preset            - Optional claim preset: "generic" (default), "entra", "okta", or "google".
      hosted_domain     - Required when preset is "google": exact Google Workspace hosted domain (hd claim in the ID token). Personal Gmail accounts (no hd) and other domains are refused.
      subject_claim     - Optional claim override for the stable user subject (defaults to "oid" for entra, "sub" otherwise).
      username_claim    - Optional claim override for preferred_username.
      groups_claim      - Optional claim override for upstream groups (defaults to "groups").
      scopes            - Optional space-separated OIDC scopes requested from the upstream IdP (defaults to "openid profile email").
      egress_cidrs      - Optional IPv4/IPv6 CIDRs the issuer may dial directly to reach the upstream IdP.
      egress_ports      - Optional TCP ports for egress_cidrs (defaults to [443]).
      egress_proxy      - Optional { url, cidrs, ports } for an HTTP/HTTPS egress proxy through which the issuer reaches the upstream IdP.
  EOT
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

  validation {
    condition     = var.idp == null ? true : can(regex("^https://[^\\s]+$", var.idp.issuer))
    error_message = "idp.issuer must be an https:// URL without whitespace."
  }

  validation {
    condition     = var.idp == null ? true : (trimspace(var.idp.client_id) != "" && !can(regex("\\s", var.idp.client_id)))
    error_message = "idp.client_id must be non-empty and contain no whitespace."
  }

  validation {
    condition     = var.idp == null ? true : (length(var.idp.client_secret_ref.name) <= 253 && can(regex("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$", var.idp.client_secret_ref.name)))
    error_message = "idp.client_secret_ref.name must be a valid Kubernetes Secret name in issuer_namespace."
  }

  validation {
    condition     = var.idp == null ? true : can(regex("^[-._a-zA-Z0-9]{1,253}$", var.idp.client_secret_ref.key))
    error_message = "idp.client_secret_ref.key must be a valid Secret data key (1-253 characters of letters, digits, '-', '_' and '.')."
  }

  validation {
    condition     = var.idp == null ? true : (var.idp.ca_bundle == "" || strcontains(var.idp.ca_bundle, "-----BEGIN CERTIFICATE-----"))
    error_message = "idp.ca_bundle must be empty or contain at least one PEM certificate (-----BEGIN CERTIFICATE-----)."
  }

  validation {
    condition     = var.idp == null ? true : !strcontains(var.idp.ca_bundle, "PRIVATE KEY")
    error_message = "idp.ca_bundle must hold public CA certificates only, never a private key."
  }

  validation {
    condition     = var.idp == null ? true : contains(["generic", "entra", "okta", "google"], var.idp.preset)
    error_message = "idp.preset must be one of generic, entra, okta, or google."
  }

  validation {
    condition     = var.idp == null ? true : (var.idp.preset != "google" || trimspace(var.idp.hosted_domain) != "")
    error_message = "idp.hosted_domain is required when idp.preset is \"google\": every Google account shares https://accounts.google.com, so a hosted domain is required to refuse personal Gmail accounts and other Workspace domains."
  }

  validation {
    condition     = var.idp == null ? true : (var.idp.hosted_domain == "" || (length(var.idp.hosted_domain) <= 253 && can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", var.idp.hosted_domain))))
    error_message = "idp.hosted_domain must be empty or a lowercase DNS domain of at least two labels (e.g. acme.com)."
  }

  validation {
    condition     = var.idp == null ? true : alltrue([for c in var.idp.egress_cidrs : can(cidrhost(c, 0))])
    error_message = "Each idp.egress_cidrs entry must be a valid IPv4 or IPv6 CIDR."
  }

  validation {
    condition     = var.idp == null ? true : (length(var.idp.egress_ports) > 0 && alltrue([for p in var.idp.egress_ports : p >= 1 && p <= 65535 && floor(p) == p]))
    error_message = "idp.egress_ports must list at least one TCP port between 1 and 65535."
  }

  validation {
    condition = var.idp == null ? true : (
      var.idp.egress_proxy == null ? true : (
        can(regex("^https?://[^\\s]+$", var.idp.egress_proxy.url)) &&
        length(var.idp.egress_proxy.cidrs) > 0 &&
        alltrue([for c in var.idp.egress_proxy.cidrs : can(cidrhost(c, 0))]) &&
        length(var.idp.egress_proxy.ports) > 0 &&
        alltrue([for p in var.idp.egress_proxy.ports : p >= 1 && p <= 65535 && floor(p) == p])
      )
    )
    error_message = "idp.egress_proxy must specify an http:// or https:// url, at least one valid CIDR in cidrs, and at least one port (1-65535) in ports."
  }

  validation {
    condition     = var.idp == null ? true : (length(var.idp.egress_cidrs) > 0 || var.idp.egress_proxy != null)
    error_message = "idp must specify egress_cidrs or egress_proxy so the issuer can reach the upstream IdP under default-deny egress."
  }
}

variable "control_plane_endpoint" {
  description = "host:port of the control plane's agent gateway, as issued in the tfvars file. The agent always dials it over TLS, trusting the system roots or control_plane_ca_bundle."
  type        = string
}

variable "control_plane_cidrs" {
  description = "CIDR(s) of the control plane's agent-gateway gRPC endpoint — the ingress / load-balancer IP block(s) that control_plane_endpoint's DNS name resolves to. The data plane runs default-deny egress and NetworkPolicy is CIDR-only (no FQDN), so ONLY the agent may dial home to these CIDRs. Verifiers (gateway, Polaris, Trino coordinators, Spark Connect drivers, query-log reader) fetch JWKS from the in-cluster issuer in issuer_namespace and never get egress to control_plane_cidrs. Required for cross-cluster (the control plane is in a separate cluster); pass an empty list ONLY for a co-located same-cluster harness (falls back to an in-cluster namespace selector)."
  type        = list(string)
}

variable "api_server_cidrs" {
  description = "CIDR(s) of your cluster's Kubernetes API server endpoints. The data plane runs default-deny egress, and the agent (its reconciler and usage reporter), the Polaris bootstrap Job, Spark Connect drivers (to start their executors), the auth gateway (to check warehouse identity tokens) and the data-plane issuer (to check gateway TokenReviews, initialize service accounts and emit break-glass Warning Events in issuer_namespace) need the Kubernetes API, so they may reach it only at these CIDRs, on ports 6443 and 443. NetworkPolicy matches the address after the kubernetes Service is translated to its endpoints, so list the endpoint addresses, NOT the kubernetes Service ClusterIP. Find them with `kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[*].addresses[*].ip}'` and list each as /32 (IPv4) or /128 (IPv6), e.g. [\"10.0.0.12/32\"]. On a managed cluster whose control plane addresses can change, list the narrowest range that holds only the API endpoint (e.g. GKE's control-plane range, or subnets dedicated to EKS's control-plane network interfaces). Never a range shared with nodes or other workloads: drivers run users' code, which could reach anything listening on those ports in it. A wrong value blocks the agent from the API, so it cannot run any workload."
  type        = list(string)
  nullable    = false

  validation {
    condition     = length(var.api_server_cidrs) > 0
    error_message = "api_server_cidrs must list at least one CIDR: the agent, the Polaris bootstrap Job, Spark Connect drivers, the auth gateway and the data-plane issuer cannot reach the Kubernetes API without it. Find the API server endpoint addresses with: kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[*].addresses[*].ip}'"
  }

  validation {
    condition     = alltrue([for c in var.api_server_cidrs : can(cidrhost(c, 0))])
    error_message = "Each api_server_cidrs entry must be an IPv4 or IPv6 CIDR, e.g. 10.0.0.12/32 or fd00::12/128."
  }
}

variable "control_plane_ca_bundle" {
  description = "PEM-encoded CA certificate(s) the agent trusts for its gRPC connection to control_plane_endpoint. It is trusted IN ADDITION to the system root CAs for that connection, never instead of them, so it only needs CAs that are not publicly trusted (a private issuer, or a TLS-intercepting proxy's CA). Decoupled from the in-cluster issuer's private CA (issuer-jwks-ca), which verifiers trust exclusively for JWKS fetches. Leave empty when control_plane_endpoint uses publicly trusted certificates and no proxy intercepts TLS. When set, the module stores it in a Secret in the compute namespace."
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

# The tenant audience: the data-plane auth gateway, Polaris, Trino warehouses,
# Spark Connect drivers and query-log reader verify every token against the
# in-cluster issuer URL (https://login.<dataplane_domain>), its internal HTTPS
# JWKS endpoint (https://issuer-jwks.<issuer_namespace>.svc.cluster.local:8443/jwks.json),
# and this workspace audience.
variable "jwt_audience" {
  description = "Audience (aud) the tenant's access tokens must carry for this data plane. The auth gateway, Polaris, Trino warehouses, Spark Connect drivers and query-log reader reject tokens without it. From the allodium-<workspace>.auto.tfvars file the control plane issues."
  type        = string
  nullable    = false

  validation {
    condition     = trimspace(var.jwt_audience) != ""
    error_message = "jwt_audience must be set: the data-plane auth gateway rejects every access token that does not carry this audience. Use the value from the allodium-<workspace>.auto.tfvars file the control plane issues."
  }
}

variable "require_auth" {
  description = "Fail closed: when true, both agent-spawned Trino warehouse creation AND agent-spawned Spark Connect cluster creation fail if no JWT identity is set, so a production data plane can never start an unauthenticated warehouse or Spark Connect endpoint. Drives both compute.jwt.requireAuth (Trino) and compute.spark.requireAuth (Spark Connect gRPC, fronted by the Envoy jwt_authn sidecar) since both reuse the same tenant identity. This module requires the identity, so it is always passed; the switch is a fail-closed guard on the agent's side and defaults false."
  type        = bool
  default     = false
}

# Whether Spark runs is a choice between Spark and row and column rules: a
# Spark cluster holds a key that opens the whole bucket and a catalog
# principal that can write every table, and any user code on a driver can
# read both, so no row filter or column mask holds while Spark runs. The
# rules that span these inputs and s3_access_key are preconditions on the
# compute release in main.tf, because a variable's own validation can't read
# another variable before Terraform 1.9.
variable "spark_enabled" {
  description = "Whether your users may run Spark Connect clusters in this data plane. A data plane runs Spark or has row and column rules, never both: while true, the rules API refuses to create a rule. Setting it to false stops every running Spark cluster, losing the jobs running on it, and refuses new ones; the next apply removes Spark's catalog principal. Requires spark_s3_access_key and spark_s3_secret_key when true."
  type        = bool
  default     = false
  nullable    = false
}

variable "spark_s3_access_key" {
  description = "Access key ID the Spark Connect clusters read and write s3_bucket with, kept separate from s3_access_key so it can be retired without touching Polaris. Required when spark_enabled is true, and must differ from s3_access_key. With spark_enabled = false, a key still set here is Spark's retired key: the data plane refuses row and column rules until the object store refuses it, so rotate or delete it at the store before you remove it here. Empty (the default): no Spark key."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false
}

variable "spark_s3_secret_key" {
  description = "Secret access key for spark_s3_access_key. Set both or neither."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false
}

variable "spark_executor_quota" {
  description = "Cap on the executor pods that all Spark Connect clusters in this data plane hold at once: at most `pods` executors, `cpu` CPU and `memory` memory between them. It covers the whole tenant, not each cluster. Your users' code in the Spark drivers starts these executors, so the cap bounds the compute that code can claim on your cluster and your cloud bill. When it is reached, Kubernetes refuses further executors, and Spark jobs run with fewer executors or wait for running ones to finish, and the cluster's status says the quota is full. A cluster whose single executor needs more CPU or memory than the whole quota is refused, with a status saying so. Spark drivers, Trino warehouses and tool sessions are not counted. Every executor sets its CPU and memory requests equal to its limits. cpu and memory are Kubernetes quantities. Example: { pods = 50, cpu = \"100\", memory = \"400Gi\" }."
  type = object({
    pods   = optional(number, 20)
    cpu    = optional(string, "40")
    memory = optional(string, "160Gi")
  })
  default  = {}
  nullable = false

  validation {
    condition     = var.spark_executor_quota.pods >= 1 && floor(var.spark_executor_quota.pods) == var.spark_executor_quota.pods
    error_message = "spark_executor_quota.pods must be a whole number of at least 1, e.g. 20."
  }

  validation {
    condition     = can(regex("^([0-9]+(\\.[0-9]+)?|[0-9]+m)$", var.spark_executor_quota.cpu)) && try(tonumber(trimsuffix(var.spark_executor_quota.cpu, "m")) > 0, false)
    error_message = "spark_executor_quota.cpu must be a Kubernetes CPU quantity above zero: whole or decimal cores, or millicores with an 'm' suffix, e.g. \"40\", \"12.5\" or \"500m\"."
  }

  validation {
    condition     = can(regex("^[0-9]+(\\.[0-9]+)?(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)?$", var.spark_executor_quota.memory)) && try(tonumber(regex("^[0-9.]+", var.spark_executor_quota.memory)) > 0, false)
    error_message = "spark_executor_quota.memory must be a Kubernetes memory quantity above zero: a number with an optional suffix Ki, Mi, Gi, Ti, Pi, Ei, k, M, G, T, P or E, e.g. \"160Gi\" or \"512Mi\"."
  }
}

variable "agent_image" {
  description = "Image for the Allodium agent. Leave all fields empty to use the digest-pinned image published with this chart version. Set repository to pull from a mirror (without a tag or digest), digest to pin a specific sha256:<64 hex> digest, or tag to override with a tag; an empty field keeps its default. Example: { repository = \"registry.example.com/allodium/allodium-agent\", digest = \"sha256:<64 hex>\" }."
  type = object({
    repository = optional(string, "")
    tag        = optional(string, "")
    digest     = optional(string, "")
  })
  default  = {}
  nullable = false

  validation {
    condition     = var.agent_image.repository == "" || can(regex("^[A-Za-z0-9._-]+(:[0-9]+/[a-z0-9]+([._-]+[a-z0-9]+)*)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)*$", var.agent_image.repository))
    error_message = "agent_image.repository must be empty or an image repository without a tag or digest, e.g. registry.example.com/allodium/allodium-agent or registry.example.com:5000/allodium/allodium-agent."
  }

  validation {
    condition     = var.agent_image.tag == "" || can(regex("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$", var.agent_image.tag))
    error_message = "agent_image.tag must be empty or a valid image tag: up to 128 characters of letters, digits, '_', '.' and '-', not starting with '.' or '-'."
  }

  validation {
    condition     = var.agent_image.digest == "" || can(regex("^sha256:[a-f0-9]{64}$", var.agent_image.digest))
    error_message = "agent_image.digest must be empty or a digest of the form sha256:<64 lowercase hex>."
  }
}

variable "spark_image" {
  description = "Image for the Spark Connect clusters the agent spawns. Leave all fields empty to use the digest-pinned image published with this chart version. Set repository to pull from a mirror (without a tag or digest), digest to pin a specific sha256:<64 hex> digest, or tag to override with a tag; an empty field keeps its default. Example: { repository = \"registry.example.com/allodium/spark-connect\", digest = \"sha256:<64 hex>\" }."
  type = object({
    repository = optional(string, "")
    tag        = optional(string, "")
    digest     = optional(string, "")
  })
  default  = {}
  nullable = false

  validation {
    condition     = var.spark_image.repository == "" || can(regex("^[A-Za-z0-9._-]+(:[0-9]+/[a-z0-9]+([._-]+[a-z0-9]+)*)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)*$", var.spark_image.repository))
    error_message = "spark_image.repository must be empty or an image repository without a tag or digest, e.g. registry.example.com/allodium/spark-connect or registry.example.com:5000/allodium/spark-connect."
  }

  validation {
    condition     = var.spark_image.tag == "" || can(regex("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$", var.spark_image.tag))
    error_message = "spark_image.tag must be empty or a valid image tag: up to 128 characters of letters, digits, '_', '.' and '-', not starting with '.' or '-'."
  }

  validation {
    condition     = var.spark_image.digest == "" || can(regex("^sha256:[a-f0-9]{64}$", var.spark_image.digest))
    error_message = "spark_image.digest must be empty or a digest of the form sha256:<64 lowercase hex>."
  }
}

variable "tool_images" {
  description = "Images for the per-user tool sessions the agent starts, keyed by tool (marimo is the one tool today), each pinned by digest as repository@sha256:<digest>. Leave empty to use the images published with this chart version; list a tool only to pull from a mirror or run a different build. The agent's tool catalog accepts digests only, so a session always runs exactly the image named here. Example: { marimo = \"registry.example.com/allodium/marimo@sha256:<64 hex>\" }."
  type        = map(string)
  default     = {}
  nullable    = false

  validation {
    condition     = alltrue([for tool in keys(var.tool_images) : can(regex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", tool))])
    error_message = "Each tool_images key must be a tool name: a DNS label of 1-63 characters of a-z, 0-9 and '-', starting and ending with a letter or digit, e.g. marimo."
  }

  validation {
    condition     = alltrue([for image in values(var.tool_images) : can(regex("^[^@\\s]+@sha256:[a-f0-9]{64}$", image))])
    error_message = "Each tool_images value must be an image pinned by digest, repository@sha256:<64 lowercase hex>, e.g. registry.example.com/allodium/marimo@sha256:<digest>. Tags are refused: the agent's tool catalog accepts digests only."
  }
}

# The rule that this address's namespace match ingress_controller_namespace
# spans two variables, so it is a precondition on the compute release in
# main.tf.
variable "tool_gateway_address" {
  description = "host:port a notebook kernel in a tool session dials for the gateway's public names (wh-<id>.<dataplane_domain>, catalog.<dataplane_domain>), sending the real name as SNI and Host. *.<dataplane_domain> usually does not resolve inside the cluster, so this is normally the ingress controller's in-cluster Service on 443. The port must be 443: the data plane is served on 443 only, and tool pods may reach the ingress controller on no other port. Tool pods may reach only ingress_controller_namespace, so the Service must run there: an in-cluster Service name, <service>.<namespace>.svc[.<cluster domain>], whose namespace is not ingress_controller_namespace is refused at plan. Set it when your controller's Service has another name or namespace, e.g. \"my-ingress-controller.kube-system.svc.cluster.local:443\" with ingress_controller_namespace = \"kube-system\". Empty: the kernel resolves *.<dataplane_domain> itself."
  type        = string
  default     = "ingress-nginx-controller.ingress-nginx.svc.cluster.local:443"
  nullable    = false

  validation {
    # The shape the agent chart accepts: a DNS name or a bracketed IPv6
    # address, then a port of 1-65535. try() keeps a malformed value from
    # erroring inside the condition instead of failing it.
    condition = var.tool_gateway_address == "" || (
      can(regex("^(\\[[0-9A-Fa-f:.]+\\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?):[0-9]{1,5}$", var.tool_gateway_address)) &&
      try(tonumber(regex(":([0-9]{1,5})$", var.tool_gateway_address)[0]) >= 1, false) &&
      try(tonumber(regex(":([0-9]{1,5})$", var.tool_gateway_address)[0]) <= 65535, false)
    )
    error_message = "tool_gateway_address must be empty or host:port with a port of 1-65535 and no scheme or path, e.g. ingress-nginx-controller.ingress-nginx.svc.cluster.local:443 or [fd00::10]:443."
  }

  validation {
    # The data plane is served on 443 only, and the tool pods' egress
    # policy opens the ingress controller's namespace on 443 alone, which
    # a controller's Service normally maps 443 to 443.
    condition     = var.tool_gateway_address == "" || try(tonumber(regex(":([0-9]{1,5})$", var.tool_gateway_address)[0]) == 443, false)
    error_message = "tool_gateway_address must use port 443, e.g. ingress-nginx-controller.ingress-nginx.svc.cluster.local:443: the data plane is served over HTTPS on 443 only, and tool pods may reach the ingress controller on no other port."
  }
}

variable "tool_gateway_ca_bundle" {
  description = "PEM CA certificate(s) that signed the certificate served for *.<dataplane_domain> (see tls), for a certificate that does not chain to a public root (a private or self-signed issuer). Mounted read-only into the tool containers only, where the notebook kernel trusts it for its calls to the gateway; other connections are unaffected. Leave empty when that certificate is publicly trusted: the kernel then uses the system roots. Public certificates only, never a private key. When set, the module stores it in a ConfigMap in the compute namespace."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.tool_gateway_ca_bundle == "" || strcontains(var.tool_gateway_ca_bundle, "-----BEGIN CERTIFICATE-----")
    error_message = "tool_gateway_ca_bundle must be empty or contain at least one PEM certificate (-----BEGIN CERTIFICATE-----)."
  }

  validation {
    condition     = !strcontains(var.tool_gateway_ca_bundle, "PRIVATE KEY")
    error_message = "tool_gateway_ca_bundle must hold public CA certificates only, never a private key: the module stores it in a ConfigMap readable in the compute namespace."
  }
}

# Browser access. The browser reaches each data-plane service directly at
# https://<name>.<dataplane_domain>, and each tool session at
# https://t-<sid>.<tools_domain>, through an auth gateway that serves every
# name under wildcard certificates for both domains. These inputs are passed
# to the compute chart's gateway block, which validates them and renders the
# gateway from them; dataplane_domain, tools_domain and workspace_origin also
# go to the agent, which serves the gateway its routes. The rules that span
# two of them (tools_domain against dataplane_domain, tools_tls_secret_name
# against tls) are preconditions on the compute namespace in main.tf, because
# a variable's own validation can't read another variable before
# Terraform 1.9.

variable "dataplane_domain" {
  description = "Parent domain the data-plane services are served under, e.g. lakehouse.acme.internal. Each service (the warehouses, the catalog, the query log and sign-in at login.<dataplane_domain>) is reached at https://<name>.<dataplane_domain>, over HTTPS on port 443 only, under one wildcard certificate for *.<dataplane_domain> (see tls). Tool sessions such as notebooks are served under tools_domain instead. A lowercase DNS name of at least two labels, with no wildcard, scheme, port, path or trailing dot."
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

# A separate site for the pages that run JavaScript from user content, so
# that script never shares a site with sign-in at login.<dataplane_domain>.
# Equal to dataplane_domain is the documented opt-out.
variable "tools_domain" {
  description = "Parent domain the tool sessions (notebooks, and every other tool) are served under, e.g. lakehouse.acme-tools.internal beside a dataplane_domain of lakehouse.acme.internal. Each session is reached at https://t-<sid>.<tools_domain>, its kernel sign-in at https://k-<sid>.<tools_domain> and https://tools-callback.<tools_domain>, over HTTPS on port 443 only, under a wildcard certificate for *.<tools_domain> (see tls and tools_tls_secret_name); point DNS for *.<tools_domain> at the same ingress as *.<dataplane_domain>. Notebook output runs JavaScript from your users' content, so it must be under a different registrable domain from dataplane_domain: a subdomain or parent of dataplane_domain is refused at plan, and a sibling under the same registrable domain (tools.acme.com beside lakehouse.acme.com) is the same site too, which the module cannot detect. Set it equal to dataplane_domain to opt out and serve tools beside sign-in; see README.md, \"Tools domain\", for what that gives up. Same format as dataplane_domain."
  type        = string
  nullable    = false

  validation {
    condition     = length(var.tools_domain) <= 253 && can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", var.tools_domain))
    error_message = "tools_domain must be a lowercase DNS name of at least two labels (e.g. lakehouse.acme-tools.internal): each label 1-63 characters of a-z, 0-9 and '-', not starting or ending with '-', at most 253 characters in total, with no wildcard, scheme, port, path or trailing dot."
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
    Source of the certificate for *.<dataplane_domain> and *.<tools_domain>. TLS is mandatory; there is no plaintext option. Set exactly one of:
      secret_name  - an existing kubernetes.io/tls Secret in the compute namespace (compute_namespace) that holds a certificate for *.<dataplane_domain>, and for *.<tools_domain> too unless tools_tls_secret_name names a Secret for it.
      cert_manager - a cert-manager issuer (issuer_kind Issuer or ClusterIssuer, default ClusterIssuer; issuer_name required) that will issue one certificate for both names. For an ACME issuer such as Let's Encrypt, wildcards need a DNS-01 solver for both domains.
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

variable "tools_tls_secret_name" {
  description = "Optional kubernetes.io/tls Secret in compute_namespace holding the certificate for *.<tools_domain> when using customer-managed TLS (tls.secret_name). Empty (the default) reuses tls.secret_name, whose certificate must then cover *.<tools_domain> as well as *.<dataplane_domain>. Leave empty when using tls.cert_manager, whose one certificate covers both, and when tools_domain equals dataplane_domain, which one wildcard certificate serves."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.tools_tls_secret_name == "" || (length(var.tools_tls_secret_name) <= 253 && can(regex("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$", var.tools_tls_secret_name)))
    error_message = "tools_tls_secret_name must be empty or a valid Kubernetes Secret name: lowercase a-z, 0-9, '-' and '.', starting and ending with an alphanumeric character, at most 253 characters."
  }
}

# The ingress controller in front of the gateway. Under the compute chart's
# default-deny lockdown the gateway admits traffic only from the controller's
# namespace, and tool pods may reach only that namespace, so a wrong value
# drops every browser request and cuts notebook kernels off from SQL.
variable "ingress_controller_namespace" {
  description = "Namespace your ingress controller's pods run in. The gateway admits traffic only from this namespace, and tool pods may connect to it (on 443) and nowhere else outside the data plane, so it must be where the controller that serves *.<dataplane_domain> runs, or every browser request is dropped. The gateway admits traffic from every pod in this namespace, and tool pods may open port 443 to every pod in it, not only the controller's: prefer a namespace that holds only the ingress controller, as the default ingress-nginx does, over a shared one such as kube-system. tool_gateway_address must name a Service in it. A DNS-1123 label, e.g. ingress-nginx, or kube-system on RKE2."
  type        = string
  default     = "ingress-nginx"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", var.ingress_controller_namespace))
    error_message = "ingress_controller_namespace must be a namespace name: a DNS-1123 label of 1-63 characters of a-z, 0-9 and '-', starting and ending with a letter or digit, e.g. ingress-nginx or kube-system."
  }
}

variable "ingress_class_name" {
  description = "IngressClass of the controller that serves the gateway's wildcard Ingress for *.<dataplane_domain>, e.g. nginx. The Ingress carries ingress-nginx annotations (request timeouts, body size): another controller ignores them, so configure equivalents on it, and it must set X-Forwarded-Proto: https on the requests it forwards (see README.md, \"Ingress controller\")."
  type        = string
  default     = "nginx"
  nullable    = false

  validation {
    condition     = length(var.ingress_class_name) <= 253 && can(regex("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$", var.ingress_class_name))
    error_message = "ingress_class_name must be an IngressClass name: lowercase a-z, 0-9, '-' and '.', starting and ending with a letter or digit, at most 253 characters, e.g. nginx."
  }
}

# The gateway takes the client address from X-Forwarded-For, this many
# entries back. It is sound only while nothing but the ingress controller can
# connect to the gateway, which the default-deny lockdown enforces.
variable "ingress_trusted_proxy_hops" {
  description = "Number of proxies in front of the gateway that each append the address they received a request from to X-Forwarded-For, your ingress controller included: 1 for ingress-nginx alone, 2 for an L7 load balancer that appends in front of a controller that also appends. The gateway takes the client address that many entries back and records it as the client in its decisions and access log. Too low a count records a proxy as every client; too high lets a client choose its own address. At least 1, because the gateway needs the X-Forwarded-Proto your controller sets. The client address is trustworthy only while the gateway admits nothing but your ingress controller's namespace and every proxy in front preserves the source address (see README.md, \"Ingress controller\"). A whole number from 1 to 10."
  type        = number
  default     = 1
  nullable    = false

  validation {
    condition     = floor(var.ingress_trusted_proxy_hops) == var.ingress_trusted_proxy_hops && var.ingress_trusted_proxy_hops >= 1 && var.ingress_trusted_proxy_hops <= 10
    error_message = "ingress_trusted_proxy_hops must be a whole number from 1 to 10: the number of proxies in front of the gateway that append to X-Forwarded-For, your ingress controller included (1 for ingress-nginx alone). 0 is refused because the gateway would then replace your controller's X-Forwarded-Proto: https with http, and warehouses would hand browsers http URLs."
  }
}

# The one destination every compute-namespace pod, and the storage
# namespace's query-log reader, may send to under default-deny egress. NetworkPolicy reads an empty pod selector
# as every pod in the namespace, so no label set may be empty. pod_labels is
# a list so that the charts replace their default with it rather than merge
# into it.
variable "cluster_dns" {
  description = "Where the data plane's pods may send DNS lookups. Every pod in the compute namespace, and the query-log reader in the storage namespace, runs default-deny egress and may reach only these DNS servers on these ports: the pods in namespace that carry any one of the label sets in pod_labels, and the addresses in cidrs. Setting pod_labels replaces the default list, so keep { \"k8s-app\" = \"kube-dns\" } in it when you add a set. The default is the kube-dns/CoreDNS pods in kube-system on port 53; find yours with `kubectl -n kube-system get pods --show-labels`. ports is the DNS pods' own port, not the Service's: NetworkPolicy sees the pod after the Service is translated to it, so on OpenShift, whose DNS pods (namespace openshift-dns, label dns.operator.openshift.io/daemonset-dns = default) listen on 5353, set ports = [5353]. With NodeLocal DNSCache, add its pods' labels to pod_labels, e.g. [{ \"k8s-app\" = \"kube-dns\" }, { \"k8s-app\" = \"node-local-dns\" }] where your CNI sees them as pods (Cilium), or its link-local address to cidrs, e.g. [\"169.254.20.10/32\"], where it runs on the host network (Calico and the like), plus the kube-dns Service's ClusterIP when kube-proxy runs in iptables mode, where the cache answers on that address too. Your cluster resolver forwards names it does not serve upstream, so user code can still send data out encoded in lookup names; see README.md, \"Cluster DNS\"."
  type = object({
    namespace  = optional(string, "kube-system")
    pod_labels = optional(list(map(string)), [{ "k8s-app" = "kube-dns" }])
    cidrs      = optional(list(string), [])
    ports      = optional(list(number), [53])
  })
  default  = {}
  nullable = false

  validation {
    condition     = can(regex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", var.cluster_dns.namespace))
    error_message = "cluster_dns.namespace must be a namespace name: a DNS-1123 label of 1-63 characters of a-z, 0-9 and '-', starting and ending with a letter or digit, e.g. kube-system or openshift-dns."
  }

  validation {
    condition     = length(var.cluster_dns.pod_labels) > 0 && alltrue([for l in var.cluster_dns.pod_labels : length(l) > 0])
    error_message = "cluster_dns.pod_labels must list at least one label set, and each set must name at least one label, e.g. [{ \"k8s-app\" = \"kube-dns\" }]: an empty set would let every pod in the data plane reach every pod in cluster_dns.namespace."
  }

  validation {
    condition     = alltrue([for c in var.cluster_dns.cidrs : can(cidrhost(c, 0))])
    error_message = "Each cluster_dns.cidrs entry must be an IPv4 or IPv6 CIDR, e.g. 169.254.20.10/32 or fd00::a/128."
  }

  validation {
    condition     = length(var.cluster_dns.ports) > 0 && alltrue([for p in var.cluster_dns.ports : p >= 1 && p <= 65535 && floor(p) == p])
    error_message = "cluster_dns.ports must list at least one port, each a whole number between 1 and 65535, e.g. [53], or [5353] on OpenShift."
  }
}

# Set by the customer, never issued by the control plane: catalog access is
# the customer's to decide (docs/TRUST-BOUNDARY.md).
variable "catalog_admin_group" {
  description = "Deprecated, and removed in a later release: leave empty. Grant catalog:admin in idp_mapping.catalog_admin_subjects or idp_mapping.role_bindings instead so catalog administration is controlled solely by the data-plane-held mapping. This input is still honoured beside that role until then. When set, it names an IdP group whose members, matched exactly against the groups claim of their access tokens, also get the catalog's catalog_admin role: they can create and drop namespaces and tables, read and write them, and grant other principal roles access to the catalog. It manages the catalog, not Polaris itself: members cannot create principals. 1-64 characters of letters, digits, '.', '_' and '-', starting with a letter or digit, e.g. lakehouse-admins. Changing or clearing it does not take the role from the old group (see README.md). Empty (the default): no admin group."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.catalog_admin_group == "" || can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", var.catalog_admin_group))
    error_message = "catalog_admin_group must be empty or the name of an IdP group: 1-64 characters of letters, digits, '.', '_' and '-', starting with a letter or digit, e.g. lakehouse-admins."
  }

  validation {
    # The group's principal role is marked for the gateway's identity sync,
    # which would then hand these roles to the group's members.
    condition     = !contains(["service_admin", "ALL", "trino-catalog-reader", "spark-catalog-writer"], var.catalog_admin_group)
    error_message = "catalog_admin_group must not be service_admin, ALL, trino-catalog-reader or spark-catalog-writer: those names are Polaris or data-plane principal roles, and the group's members would get them."
  }
}

# What a DROP does to your data is your policy; the default is what SQL
# engines need to drop a table at all.
variable "drop_with_purge" {
  description = "Whether a DROP TABLE may purge: remove the catalog entry and delete the dropped table's files. Trino asks to purge on every DROP TABLE, so false makes Polaris refuse every DROP TABLE sent through a warehouse (and dbt, which drops on every table rebuild, fails). Views are not affected: a DROP VIEW always works and deletes the view's current metadata file. Who may drop is decided by Polaris grants either way. One catalog can override it with its own property polaris.config.drop-with-purge.enabled (see README.md)."
  type        = bool
  default     = true
  nullable    = false
}

# Test clusters only. The default is the only safe value on a customer
# cluster: row filters and column masks rest on NetworkPolicy being enforced.
variable "allow_rules_without_network_policy_enforcement" {
  description = "For test clusters whose network plugin does not enforce NetworkPolicy only (such as kind's default, kindnet); never set it on a cluster that holds real data. Row filters and column masks hold only while Polaris admits nothing but the catalog's own clients, which a NetworkPolicy enforces. The gateway checks that it is enforced, with a canary pod that Polaris must not admit, and refuses to create row filters or column masks while the canary gets through. true makes it accept them anyway: nothing then enforces the policies they depend on, so any pod in the compute namespace can reach Polaris, and every protected table's files are reachable around the rules. Read only by the gateway at start-up; nothing in the workspace or the control plane can change it."
  type        = bool
  default     = false
  nullable    = false
}

# The query log. Every finished Trino query is recorded by an OpenTelemetry
# Collector in the compute namespace, always: no input turns it off. By
# default the record goes nowhere outside the cluster. These inputs add
# destinations (exporters, the credentials they read from your Secrets, and
# the egress they need), let your Prometheus scrape the Collector's own
# metrics, and size its disk queue. They go to the compute chart's queryLog
# block, which renders the Collector from them.

variable "query_log_exporters" {
  description = <<-EOT
    Extra destinations for the query log, as { <exporter ID> = <config> }, added to the Collector's one pipeline beside its own. Each key is an OpenTelemetry Collector exporter ID, type[/name], e.g. "otlp_http/siem" or "splunk_hec/audit", of an exporter in the opentelemetry-collector-contrib distribution; "debug" and "otlp_http/query-log" are the Collector's own and are refused. Each config is passed to the Collector as given. Add
      sending_queue = { enabled = true, storage = "file_storage/queue" }
    to queue on the Collector's disk like its own exporters do; without it, records waiting for the destination are held in memory and lost on a restart. The config lands in a ConfigMap: never put a credential in it. Reference an environment variable from query_log_exporter_env as $${env:NAME} instead, with the $ doubled in an HCL string ("$$${env:NAME}") so Terraform passes it through rather than interpolating it. Each destination also needs its addresses in query_log_egress. Every record carries the query's text, so each destination receives your users' SQL. Empty (the default): the record goes nowhere outside the cluster.
  EOT
  type        = any
  default     = {}
  nullable    = false

  validation {
    condition     = can(keys(var.query_log_exporters))
    error_message = "query_log_exporters must be a map of exporter ID to exporter config, e.g. { \"otlp_http/siem\" = { endpoint = \"https://siem.example.com:4318\" } }."
  }

  validation {
    # The Collector's component ID: a type of letters, digits and '_' starting
    # with a letter, then an optional /name without spaces or another '/'.
    condition     = alltrue([for id in try(keys(var.query_log_exporters), []) : can(regex("^[a-zA-Z][0-9a-zA-Z_]{0,62}(/[^/\\s]+)?$", id))])
    error_message = "Each query_log_exporters key must be an OpenTelemetry Collector exporter ID, type[/name], e.g. otlp_http/siem or splunk_hec/audit: the type starts with a letter and holds letters, digits and '_', the name has no spaces or '/'."
  }

  validation {
    condition     = length(setintersection(toset(try(keys(var.query_log_exporters), [])), toset(["debug", "otlp_http/query-log"]))) == 0
    error_message = "query_log_exporters must not use the IDs debug or otlp_http/query-log: the Collector renders those itself. Give yours another name, e.g. debug/custom."
  }
}

variable "query_log_exporter_env" {
  description = "Environment variables for the query-log Collector, each read from a key of a Secret you create in compute_namespace, so query_log_exporters can reference a credential as \"$${env:NAME}\" without it landing in a ConfigMap. Each entry is { name, secret_name, secret_key }, e.g. [{ name = \"SPLUNK_HEC_TOKEN\", secret_name = \"splunk-hec\", secret_key = \"token\" }]. The Secret must exist before the Collector starts, or its pod does not start; the module neither creates nor reads it."
  type = list(object({
    name        = string
    secret_name = string
    secret_key  = string
  }))
  default  = []
  nullable = false

  validation {
    # The Collector expands ${env:NAME} only for names of this shape.
    condition     = alltrue([for e in var.query_log_exporter_env : can(regex("^[A-Za-z_][A-Za-z0-9_]*$", e.name))])
    error_message = "Each query_log_exporter_env name must be an environment variable name the Collector can expand: letters, digits and '_', not starting with a digit, e.g. SPLUNK_HEC_TOKEN."
  }

  validation {
    condition     = length(distinct([for e in var.query_log_exporter_env : e.name])) == length(var.query_log_exporter_env)
    error_message = "Each query_log_exporter_env name must be unique."
  }

  validation {
    condition     = alltrue([for e in var.query_log_exporter_env : length(e.secret_name) <= 253 && can(regex("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$", e.secret_name))])
    error_message = "Each query_log_exporter_env secret_name must be a valid Kubernetes Secret name: lowercase a-z, 0-9, '-' and '.', starting and ending with an alphanumeric character, at most 253 characters."
  }

  validation {
    condition     = alltrue([for e in var.query_log_exporter_env : can(regex("^[-._a-zA-Z0-9]{1,253}$", e.secret_key))])
    error_message = "Each query_log_exporter_env secret_key must be a Secret data key: 1-253 characters of letters, digits, '-', '_' and '.'."
  }
}

variable "query_log_egress" {
  description = "Where the query-log Collector may connect to reach the destinations in query_log_exporters, as a list of { cidrs, ports } (TCP), e.g. [{ cidrs = [\"198.51.100.20/32\"], ports = [443] }]. The data plane runs default-deny egress and NetworkPolicy is CIDR-only (no FQDN), so list the addresses each destination's host resolves to. Only the Collector gets this egress. Empty (the default): the Collector reaches nothing outside the compute namespace."
  type = list(object({
    cidrs = list(string)
    ports = list(number)
  }))
  default  = []
  nullable = false

  validation {
    # An egress rule with no addresses or no ports allows every address or
    # every port, so neither list may be empty.
    condition     = alltrue([for r in var.query_log_egress : length(r.cidrs) > 0 && length(r.ports) > 0])
    error_message = "Each query_log_egress entry must list at least one CIDR and one port: an empty list would open the Collector's egress to every address or every port."
  }

  validation {
    condition     = alltrue(flatten([for r in var.query_log_egress : [for c in r.cidrs : can(cidrhost(c, 0))]]))
    error_message = "Each query_log_egress CIDR must be an IPv4 or IPv6 CIDR, e.g. 198.51.100.20/32 or fd00::20/128."
  }

  validation {
    condition     = alltrue(flatten([for r in var.query_log_egress : [for p in r.ports : p >= 1 && p <= 65535 && floor(p) == p]]))
    error_message = "Each query_log_egress port must be a whole number between 1 and 65535."
  }
}

variable "query_log_metrics_namespaces" {
  description = "Namespaces whose pods may scrape the query-log Collector's own metrics on port 8888, e.g. [\"monitoring\"] for the namespace your Prometheus runs in. Those metrics count refused, failed and queued records, which is how you alert on dropped events (see README.md, \"Query log\"). Only the metrics port is opened, never the port that takes events. Empty (the default): nothing may scrape them."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for n in var.query_log_metrics_namespaces : can(regex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", n))])
    error_message = "Each query_log_metrics_namespaces entry must be a namespace name: a DNS-1123 label of 1-63 characters of a-z, 0-9 and '-', starting and ending with a letter or digit."
  }
}

variable "query_log_queue_size_gib" {
  description = "Size in GiB of the PersistentVolumeClaim the query-log Collector queues records on while a destination is unreachable or the Collector restarts. At least 2. The chart's own exporters may each fill three eighths of it; once they are full, Trino's events wait and are dropped after about five minutes. Size it for the longest destination outage you want to ride out, and add room for any queue you give an exporter in query_log_exporters."
  type        = number
  default     = 2
  nullable    = false

  validation {
    condition     = var.query_log_queue_size_gib >= 2 && floor(var.query_log_queue_size_gib) == var.query_log_queue_size_gib
    error_message = "query_log_queue_size_gib must be a whole number of GiB, at least 2."
  }
}

variable "query_log_storage_class" {
  description = "StorageClass for the query-log Collector's queue volume. Empty (the default): storage_class, the class of the module's other PVCs, which is the cluster default when that is empty too."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.query_log_storage_class == "" || (length(var.query_log_storage_class) <= 253 && can(regex("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$", var.query_log_storage_class)))
    error_message = "query_log_storage_class must be empty or a StorageClass name: lowercase a-z, 0-9, '-' and '.', starting and ending with an alphanumeric character, at most 253 characters."
  }
}

variable "query_history_retention_months" {
  description = "How many months of query history the data plane's Postgres keeps. Rows are stored in one partition per calendar month (UTC) of when they were stored, and leave only when a whole month's partition expires: a row is kept at least this many months and at most about one month longer, measured from when it was stored, not when its query ran. A whole number from 1 to 120."
  type        = number
  default     = 12
  nullable    = false

  validation {
    condition     = var.query_history_retention_months >= 1 && var.query_history_retention_months <= 120 && floor(var.query_history_retention_months) == var.query_history_retention_months
    error_message = "query_history_retention_months must be a whole number of months from 1 to 120."
  }
}

variable "query_log_image" {
  description = "Image for the query-log service and the storage chart's Postgres setup and retention Jobs, as one full reference, for a mirror or a locally built image, e.g. registry.example.com/allodium/query-log@sha256:<digest> or localhost/allodium-query-log:<tag>. Empty (the default) keeps the image published with this chart version."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = !can(regex("\\s", var.query_log_image))
    error_message = "query_log_image must be empty or an image reference without whitespace, e.g. registry.example.com/allodium/query-log@sha256:<digest>."
  }
}

# Pull credentials for a mirror. The module creates both namespaces itself,
# so a customer can't put a pull Secret in them beforehand; the module writes
# one into each instead. Customer-filled, and they never leave the cluster.
variable "image_registry_credentials" {
  description = <<-EOT
    Credentials for registries that require authentication to pull, as { <registry> = { username, password } }. Each key is the registry host with an optional port, exactly as it appears at the start of an image reference, with no scheme, path or trailing slash, e.g. registry.example.com or registry.example.com:5000. They are used for every image the module installs, or the agent starts, that comes from that registry: agent_image, spark_image, tool_images and query_log_image when they point at it. The credentials are stored in Terraform state, and in a kubernetes.io/dockerconfigjson Secret named image-pull in each of the two namespaces. Prefer a read-only token scoped to pulls. Example:
      { "registry.example.com" = { username = "allodium-pull", password = var.registry_token } }
    Empty (the default): images are pulled without credentials.
  EOT
  type = map(object({
    username = string
    password = string
  }))
  default   = {}
  nullable  = false
  sensitive = true

  validation {
    # A DNS name or IPv4 address (both are dot-separated labels of letters,
    # digits and '-'), then an optional port.
    condition     = alltrue([for host in keys(var.image_registry_credentials) : can(regex("^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(:[0-9]{1,5})?$", host))])
    error_message = "Each image_registry_credentials key must be a registry host with an optional port, as it appears at the start of an image reference, with no scheme, path or trailing slash, e.g. registry.example.com or registry.example.com:5000."
  }

  validation {
    condition     = alltrue([for host in keys(var.image_registry_credentials) : try(tonumber(regex(":([0-9]{1,5})$", host)[0]) >= 1 && tonumber(regex(":([0-9]{1,5})$", host)[0]) <= 65535, true)])
    error_message = "The port in each image_registry_credentials key must be between 1 and 65535."
  }

  validation {
    condition     = alltrue([for c in values(var.image_registry_credentials) : c.username != "" && c.password != ""])
    error_message = "Each image_registry_credentials entry must set a non-empty username and password."
  }
}

# Read-only release verifier and audit-mode image-digest admission policies.

variable "updater_namespace" {
  description = "Namespace the module creates for the read-only release verifier (its Release CRs, pinned TUF root, and ImageAllowList resource). Must differ from compute_namespace, storage_namespace, and issuer_namespace. A DNS-1123 label, e.g. allodium-dataplane-updater."
  type        = string
  default     = "allodium-dataplane-updater"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", var.updater_namespace))
    error_message = "updater_namespace must be a DNS-1123 label: 1-63 characters of a-z, 0-9 and '-', starting and ending with a letter or digit."
  }
}

variable "updater_image" {
  description = "Digest-pinned image reference for the read-only release verifier (repository@sha256:<64 lowercase hex>), to pull it from a mirror or run a local build. Empty (the default) uses the image built with this module's release; a copy of the module that is not a published release has none, and refuses to plan until this is set. The updater namespace admission policy permits pods running only this digest."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.updater_image == "" || can(regex("^[^@\\s]+@sha256:[0-9a-f]{64}$", var.updater_image))
    error_message = "updater_image must be empty or pinned by a lowercase sha256 digest (repository@sha256:<64 hex>)."
  }

  validation {
    condition     = !can(regex("@sha256:0{64}$", var.updater_image))
    error_message = "updater_image must name a real digest. The all-zeros digest is a placeholder that no registry can serve."
  }
}

variable "updater_pinned_root" {
  description = "Optional JSON-encoded signed TUF root metadata pinned for release verification. Empty (the default) uses the published staging root bundled with this module (files/staging-root.json, matching https://allodium-co.github.io/releases/staging/metadata/1.root.json)."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.updater_pinned_root == "" || (can(jsondecode(var.updater_pinned_root)) && try(jsondecode(var.updater_pinned_root).signed._type == "root", false))
    error_message = "updater_pinned_root must be empty or valid TUF root JSON with signed._type == \"root\"."
  }
}

variable "updater_min_sequence" {
  description = "Minimum acceptable release sequence number for rollback protection. Must be a whole number of at least 1."
  type        = number
  default     = 1
  nullable    = false

  validation {
    condition     = var.updater_min_sequence >= 1 && floor(var.updater_min_sequence) == var.updater_min_sequence
    error_message = "updater_min_sequence must be a whole number of at least 1."
  }
}

variable "update_policy" {
  description = "Which verified releases the verifier promotes: manual (default; only release_version, without a soak), approve (every release needs a ReleaseApproval), patch-auto (a patch of the installed version, such as 1.2.5 to 1.2.6, promotes itself after updater_soak; any other release needs a ReleaseApproval), or auto (a patch after updater_soak, any other release after updater_minor_soak plus the ring delay). Under every policy, a release with an irreversible or contract migration that the install does not have yet needs a ReleaseApproval. A release that needs approval also waits updater_soak plus the ring delay, unless the approval sets skipSoak; a patch ignores the ring delay. A lower version than the installed one is never promoted. A first install takes only release_version, under every policy and without a soak; only approve also makes it wait for a ReleaseApproval."
  type        = string
  default     = "manual"
  nullable    = false

  validation {
    condition     = contains(["manual", "approve", "patch-auto", "auto"], var.update_policy)
    error_message = "update_policy must be one of manual, approve, patch-auto, or auto."
  }
}

variable "release_version" {
  description = "Explicit release semver version to verify and promote when update_policy is \"manual\", and for a first install under every policy (e.g. \"1.2.3\" or \"1.2.3-rc.1\"). It cannot be lower than the installed version. Empty (the default) leaves manual mode and a first install in verify-only observation without promoting candidates to the image allow-list."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.release_version == "" || can(regex("^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$", var.release_version))
    error_message = "release_version must be empty or a semver version such as \"1.2.3\" or \"1.2.3-rc.1\"."
  }
}

variable "updater_ring" {
  description = "Rollout ring for automatic soak delays: early, standard (default), or late. Manifests may declare additional ring delay hours per ring."
  type        = string
  default     = "standard"
  nullable    = false

  validation {
    condition     = contains(["early", "standard", "late"], var.updater_ring)
    error_message = "updater_ring must be one of early, standard, or late."
  }
}

variable "updater_soak" {
  description = "How long a verified release waits before it is promoted, when it is a patch of the installed version or needs approval. A ReleaseApproval with skipSoak set ends the wait. Not applied in manual mode or to a first install. A non-negative Go duration (e.g. \"72h\", \"0s\")."
  type        = string
  default     = "72h"
  nullable    = false

  validation {
    condition     = can(regex("^([0-9]+(h|m|s))+$", var.updater_soak))
    error_message = "updater_soak must be a non-negative Go duration such as \"72h\", \"30m\", or \"0s\"."
  }
}

variable "updater_minor_soak" {
  description = "How long any other verified release waits before it is promoted: a release that is not a patch and needs no approval, which only auto mode has. The ring delay comes on top. A non-negative Go duration (e.g. \"168h\", \"0s\")."
  type        = string
  default     = "168h"
  nullable    = false

  validation {
    condition     = can(regex("^([0-9]+(h|m|s))+$", var.updater_minor_soak))
    error_message = "updater_minor_soak must be a non-negative Go duration such as \"168h\" or \"0s\"."
  }
}

variable "updater_cosign_public_keys" {
  description = "Optional list of PEM-encoded PKIX public keys (ECDSA P-256/P-384 or Ed25519) used to verify customer cosignatures on ReleaseApproval resources. When non-empty, every promoted release must carry a valid cosignature from one of these keys. Keep the ReleaseApproval of the installed release: its cosignature is checked again whenever changed settings are applied."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition = alltrue([
      for k in var.updater_cosign_public_keys :
      strcontains(k, "-----BEGIN PUBLIC KEY-----") && strcontains(k, "-----END PUBLIC KEY-----")
    ])
    error_message = "Each updater_cosign_public_keys entry must be a PEM-encoded PUBLIC KEY block (-----BEGIN PUBLIC KEY----- ... -----END PUBLIC KEY-----)."
  }
}

variable "updater_feed_url" {
  description = "Optional HTTP(S) base URL of the signed TUF release feed the verifier polls. Empty (the default) runs the verifier in offline mode (allow-list reconciliation and drift scanning only) so installs never silently dial the staging feed. For the public staging feed, set \"https://allodium-co.github.io/releases/staging\" alongside updater_feed_cidrs."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.updater_feed_url == "" || can(regex("^https?://[^\\s]+$", var.updater_feed_url))
    error_message = "updater_feed_url must be empty or an http:// or https:// URL without whitespace."
  }
}

variable "updater_feed_cidrs" {
  description = "Optional IPv4/IPv6 CIDR blocks the release verifier and the release applier may dial to reach updater_feed_url under default-deny egress. Empty (the default) opens no outbound feed egress. For the public staging feed (https://allodium-co.github.io/releases/staging), use the CIDRs published at https://allodium-co.github.io/releases/staging/egress-cidrs.json."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for c in var.updater_feed_cidrs : can(cidrhost(c, 0))])
    error_message = "Each updater_feed_cidrs entry must be a valid IPv4 or IPv6 CIDR, e.g. 198.51.100.10/32 or fd00::10/128."
  }
}

variable "updater_channel" {
  description = "Release channel the verifier tracks: stable (default), beta, or dev."
  type        = string
  default     = "stable"
  nullable    = false

  validation {
    condition     = contains(["stable", "beta", "dev"], var.updater_channel)
    error_message = "updater_channel must be one of stable, beta, or dev."
  }
}

variable "updater_image_registry" {
  description = "Registry and path the verified releases' first-party images are run from, with no scheme or trailing slash, e.g. registry.example.com/allodium. Set it when agent_image, spark_image, query_log_image and issuer_image come from a mirror: the verifier compares what a release would run against the cluster, and reports every image as a change when the two name different registries. Empty (the default) is ghcr.io/allodium-co/dataplane."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.updater_image_registry == "" || can(regex("^[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[a-z0-9._-]+)*$", var.updater_image_registry))
    error_message = "updater_image_registry must be empty or a registry host with an optional port and path, with no scheme or trailing slash, e.g. registry.example.com:5000/allodium."
  }
}

variable "updater_poll_interval" {
  description = "How often the release verifier polls the feed and scans platform namespaces for image drift, as a positive Go duration (e.g. \"5m\", \"30s\")."
  type        = string
  default     = "5m"
  nullable    = false

  validation {
    condition     = can(regex("^([0-9]+(h|m|s))+$", var.updater_poll_interval)) && can(regex("[1-9]", var.updater_poll_interval))
    error_message = "updater_poll_interval must be a positive Go duration such as \"5m\" or \"30s\"."
  }
}

variable "updater_extra_allowed_digests" {
  description = "Optional list of extra sha256 image digests (sha256:<64 lowercase hex>) written into the ImageAllowList resource under spec.extra."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for d in var.updater_extra_allowed_digests : can(regex("^sha256:[0-9a-f]{64}$", d))])
    error_message = "Each updater_extra_allowed_digests entry must have the form sha256:<64 lowercase hex>."
  }
}

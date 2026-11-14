locals {
  # Single-agent-per-workspace is the common case; agent_id only needs to
  # diverge from workspace_id when running multiple agent instances against
  # one workspace.
  agent_id = var.agent_id != "" ? var.agent_id : var.workspace_id
}

resource "kubernetes_namespace" "pl_storage" {
  metadata { name = "allodium-dataplane-storage" }
}

resource "kubernetes_namespace" "pl_compute" {
  metadata { name = "allodium-dataplane-compute" }
}

# Matches charts/allodium-agent's default controlPlaneTokenSecret (name:
# agent-token, key: token) so no chart value override is needed.
resource "kubernetes_secret" "agent_token" {
  metadata {
    name      = "agent-token"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  data = {
    token = var.enrollment_token
  }
}

# The control plane's CA bundle, when it uses certificates that are not
# publicly trusted. Lives in the compute namespace because both consumers do:
# the agent mounts it for its gRPC connection, and the Trino warehouse
# coordinators the agent spawns mount it to trust Keycloak for the live JWKS
# fetch. Only public certificates go in here, never a private key.
resource "kubernetes_secret" "control_plane_ca" {
  count = var.control_plane_ca_bundle != "" ? 1 : 0

  metadata {
    name      = "control-plane-ca"
    namespace = kubernetes_namespace.pl_compute.metadata[0].name
  }

  data = {
    "ca.crt" = var.control_plane_ca_bundle
  }
}

resource "helm_release" "pl_storage" {
  name       = "allodium-dataplane-storage"
  repository = "oci://${var.chart_registry}"
  chart      = "allodium-dataplane-storage"
  version    = var.chart_version
  namespace  = kubernetes_namespace.pl_storage.metadata[0].name
  timeout    = 300

  values = [
    yamlencode({
      "allodium-dataplane-postgres" = {
        persistence = {
          storageClassName = var.storage_class
          size             = var.postgres_storage_size
        }
        database = {
          name          = "lakehouse_db"
          adminUser     = "pgadmin"
          adminPassword = var.postgres_password
          createSecret  = true
        }
      }
    })
  ]

  depends_on = [kubernetes_namespace.pl_storage]
}

resource "helm_release" "pl_compute" {
  name       = "allodium-dataplane-compute"
  repository = "oci://${var.chart_registry}"
  chart      = "allodium-dataplane-compute"
  version    = var.chart_version
  namespace  = kubernetes_namespace.pl_compute.metadata[0].name
  timeout    = 600

  values = [
    yamlencode({
      polaris = {
        s3 = {
          endpoint  = var.s3_endpoint
          accessKey = var.s3_access_key
          secretKey = var.s3_secret_key
          region    = var.s3_region
        }
        persistence = {
          type = "relational-jdbc"
          postgres = {
            host           = "postgres.allodium-dataplane-storage.svc.cluster.local"
            port           = 5432
            database       = "polaris_db"
            username       = "pgadmin"
            passwordSecret = "polaris-db-secret"
          }
        }
        waitForPostgres = {
          enabled = true
          host    = "postgres.allodium-dataplane-storage.svc.cluster.local"
          port    = 5432
        }
      }
      "allodium-agent" = {
        enabled         = true
        controlPlaneUrl = var.control_plane_endpoint
        agentId         = local.agent_id
        workspaceId     = var.workspace_id
        # Empty name keeps the chart's default: system root CAs, nothing
        # mounted. The key matches the data key of control_plane_ca above.
        controlPlaneTlsCaBundleSecretRef = {
          name = try(kubernetes_secret.control_plane_ca[0].metadata[0].name, "")
          key  = "ca.crt"
        }
        # Query-path JWT identity for agent-spawned Trino warehouses. Defaults
        # keep today's no-auth rendering when the tenant sets no identity: empty
        # issuer/audience/jwksJson/jwksUri and requireAuth=false. jwksJson is
        # passed as a raw JSON string so JWK fields are never coerced to YAML
        # types. jwksUri takes precedence over jwksJson when both are supplied —
        # Trino fetches keys live from the URI on each rotation rather than
        # reading a static key-file baked at deploy time.
        #
        # require_auth also fail-closes the Spark Connect gRPC path
        # (compute.spark.requireAuth): Spark Connect reuses this SAME tenant
        # identity (enforced by an Envoy jwt_authn sidecar, since Spark Connect
        # has no native JWKS validation), so one identity gets one auth switch
        # rather than a separate spark-specific toggle.
        compute = {
          jwt = {
            issuer      = var.jwt_issuer
            audience    = var.jwt_audience
            jwksJson    = var.jwks_json
            jwksUri     = var.jwks_uri
            requireAuth = var.require_auth
          }
          spark = {
            requireAuth = var.require_auth
          }
        }
      }
      # The data plane runs default-deny egress. The agent may dial the control
      # plane, and Trino warehouse coordinators and Spark Connect drivers may
      # fetch the JWKS from its Keycloak (only when jwks_uri is set), ONLY at
      # these CIDR(s) — the IP
      # block(s) of the control plane's public endpoints (its ingress /
      # load-balancer). Since NetworkPolicy is CIDR-only (no FQDN), supply the
      # CIDR(s) that control_plane_endpoint's and jwks_uri's hosts resolve to.
      # Empty falls back to an in-cluster namespace selector, valid ONLY for a
      # co-located same-cluster harness; off-cluster an empty list silently
      # blocks the agent from ever registering.
      networkPolicy = {
        controlPlane = {
          cidrs = var.control_plane_cidrs
        }
      }
      # Browser access through the auth gateway at <name>.<dataplane_domain>.
      # The chart validates this block at render time and renders nothing
      # from it yet. certManager is null when the certificate comes from an
      # existing Secret; the chart treats an absent issuer as "not set".
      gateway = {
        domain          = var.dataplane_domain
        workspaceOrigin = var.workspace_origin
        tls = {
          secretName = var.tls.secret_name
          certManager = var.tls.cert_manager == null ? null : {
            issuerKind = var.tls.cert_manager.issuer_kind
            issuerName = var.tls.cert_manager.issuer_name
          }
        }
      }
    })
  ]

  # The agent pod mounts control_plane_ca when it is set; installing before
  # the Secret exists would leave the pod stuck on a failed mount.
  depends_on = [helm_release.pl_storage, kubernetes_secret.agent_token, kubernetes_secret.control_plane_ca]
}

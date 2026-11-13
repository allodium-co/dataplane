# Allodium data plane — Terraform module

Installs the Allodium data plane into a Kubernetes cluster you control: the
storage and compute Helm charts (published to a public OCI registry), the
namespaces they live in, and the Secret that seeds the reconciler agent's
control-plane credential.

## What it installs

- Two namespaces: one for storage, one for compute.
- The `allodium-dataplane-storage` chart (Postgres) into the storage
  namespace.
- The `allodium-dataplane-compute` chart (the Polaris catalog and the
  reconciler agent) into the compute namespace. The agent runs the Trino
  warehouses and Spark Connect clusters your users create; none are installed
  by default.
- A Kubernetes Secret holding the one-time enrollment token the agent uses to
  register with your control-plane workspace.
- Only when `control_plane_ca_bundle` is set: a Secret `control-plane-ca`
  (key `ca.crt`) in the compute namespace holding that CA bundle.

Both charts are pulled from an OCI registry (`chart_registry`) at a pinned
version (`chart_version`) — never a local chart tree, so this module has no
filesystem dependency on anything outside itself.

## Usage

```hcl
module "data_plane" {
  source  = "allodium-co/allodium-dataplane/kubernetes"
  version = "0.1.0"

  chart_version = "0.1.0"

  s3_endpoint   = var.s3_endpoint
  s3_access_key = var.s3_access_key
  s3_secret_key = var.s3_secret_key

  postgres_password = var.postgres_password

  control_plane_endpoint = var.control_plane_endpoint
  control_plane_cidrs    = ["203.0.113.10/32"]
  workspace_id           = var.workspace_id
  enrollment_token       = var.enrollment_token

  dataplane_domain = "lakehouse.acme.internal"
  workspace_origin = "https://acme.app.allodium.io"
  tls              = { secret_name = "lakehouse-tls" }
}
```

This module does not configure the `helm` or `kubernetes` providers itself —
configure both yourself, pointed at the cluster you want the data plane
installed into, before calling the module. For example:

```hcl
provider "kubernetes" {
  config_path = "~/.kube/config"
}

provider "helm" {
  kubernetes {
    config_path = "~/.kube/config"
  }
}
```

## Inputs

### Required

| Name | Description |
|---|---|
| `chart_version` | Pinned semver of the published `allodium-dataplane-compute`/`allodium-dataplane-storage` charts to install. Moves together with this module's own `version` — see below. |
| `s3_endpoint` | S3-compatible object store endpoint (e.g. `https://s3.example.com`). |
| `s3_access_key` | S3 access key. Sensitive. |
| `s3_secret_key` | S3 secret key. Sensitive. |
| `postgres_password` | Postgres admin password for the storage chart. Sensitive. |
| `control_plane_endpoint` | gRPC endpoint of your hosted control-plane agent server. |
| `control_plane_cidrs` | CIDR(s) of the control plane's public endpoints: what `control_plane_endpoint`'s DNS name resolves to and, when `jwks_uri` is set, what its (Keycloak) host resolves to. Required for a cross-cluster install; pass `[]` only for a co-located same-cluster harness. See "Egress" below. |
| `workspace_id` | Workspace ID issued by the control plane at provisioning. |
| `enrollment_token` | One-time enrollment credential issued by the control plane. Sensitive. |
| `dataplane_domain` | Parent domain the services are served under (e.g. `lakehouse.acme.internal`); each is reached at `<name>.<dataplane_domain>`. Lowercase DNS name of at least two labels, no wildcard, scheme, port, path or trailing dot. See "Domain and TLS" below. |
| `workspace_origin` | Exact origin of your workspace UI in the hosted control plane (e.g. `https://acme.app.allodium.io`), the only origin the gateway accepts cross-origin requests from. `https://host[:port]`, no path or trailing slash. `http` is accepted only for `localhost` and `*.localhost`, which browsers treat as loopback, so it cannot serve a real deployment. |
| `tls` | Source of the certificate for `*.<dataplane_domain>`: exactly one of `secret_name` or `cert_manager = { issuer_kind, issuer_name }`. See "Domain and TLS" below. |

### Optional

| Name | Default | Description |
|---|---|---|
| `chart_registry` | `ghcr.io/allodium-co/dataplane/charts` | OCI registry + path hosting the published charts, no `oci://` prefix. One value is right for every install; override only to pull from a private mirror. |
| `s3_region` | `us-east-1` | S3 region. |
| `postgres_storage_size` | `50Gi` | Postgres PVC size. |
| `storage_class` | `""` (cluster default) | Kubernetes StorageClass for PVCs. |
| `agent_id` | `""` (defaults to `workspace_id`) | Stable identifier for this agent instance; override only when running multiple agent instances against one workspace. |
| `jwt_issuer`, `jwt_audience`, `jwks_json`, `jwks_uri` | `""` | Query-path JWT identity for agent-spawned Trino warehouses and Spark Connect clusters. Leave all empty for no-auth (today's default). `jwks_json` is a raw JSON string (RFC 7517), PUBLIC keys only; `jwks_uri` takes precedence over `jwks_json` when both are set. |
| `control_plane_ca_bundle` | `""` | PEM CA certificate(s) the data plane trusts for the control plane's endpoints: the Trino warehouses' live JWKS fetch from Keycloak (`jwks_uri`) and the agent's gRPC connection. It **replaces** the default root CAs for those connections, so include every CA in those certificate chains. Leave empty when the control plane uses publicly trusted certificates. |
| `require_auth` | `false` | Fail closed: when `true`, agent-spawned Trino warehouse and Spark Connect cluster creation both fail unless a JWT identity is configured above. |

None of these defaults embed a secret — every credential-shaped input has no
default and is marked sensitive.

## Outputs

| Name | Description |
|---|---|
| `storage_namespace` | Namespace the storage chart is installed into. |
| `compute_namespace` | Namespace the compute chart (and the agent) is installed into. |
| `storage_release_name` | Helm release name for the storage chart. |
| `compute_release_name` | Helm release name for the compute chart. |
| `chart_version` | Chart version actually deployed. |

No secret or credential value is exposed as an output.

## Egress

The data plane runs default-deny egress. The agent is allowed to dial out
only to the CIDR(s) in `control_plane_cidrs` — the IP block your
`control_plane_endpoint` DNS name resolves to (its ingress / load-balancer).
When `jwks_uri` is set, the coordinators of the Trino warehouses the agent
runs may also reach those same CIDR(s), on the same port, to fetch the JWKS
from the control plane's Keycloak; workers stay blocked. If the `jwks_uri`
host resolves to a different address than `control_plane_endpoint`, add its
CIDR to `control_plane_cidrs` too. Because the NetworkPolicy this module
configures is CIDR-only, not FQDN-based, an incorrect or stale CIDR here
silently blocks the agent from ever registering, or fails every
authenticated query. Leaving `control_plane_cidrs` empty falls back to an
in-cluster namespace selector, which only works when the control plane runs
in the same cluster — never in a real cross-cluster install.

## Domain and TLS

Your browser reaches each data-plane service directly at
`https://<name>.<dataplane_domain>`, so the data plane needs one wildcard
certificate for `*.<dataplane_domain>`. TLS is mandatory: there is no
plaintext option. Provide the certificate in one of two ways through `tls`:

- `secret_name`: an existing `kubernetes.io/tls` Secret in the
  `allodium-dataplane-compute` namespace that holds a certificate (and key)
  for `*.<dataplane_domain>`. You create and rotate it.
- `cert_manager`: the name and kind (`ClusterIssuer`, the default, or
  `Issuer`) of a cert-manager issuer in your cluster that issues the
  certificate.

```hcl
tls = { secret_name = "lakehouse-tls" }
# or
tls = { cert_manager = { issuer_kind = "ClusterIssuer", issuer_name = "letsencrypt" } }
```

Point DNS for `*.<dataplane_domain>` at your cluster's ingress. In this
release the chart only validates these inputs; the services are served
under the domain once the data-plane gateway ships, and the DNS record is
used from then on.

## Versioning

This module and the charts it installs are released together under one
version number: module `0.1.0` is built and tested against charts `0.1.0`.
Set `chart_version` to the same value as the module's `version`, and bump
both together when you upgrade.

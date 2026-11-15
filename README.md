# Allodium Data Plane

The customer-auditable data plane for the Allodium lakehouse platform: the compute
and storage engines a tenant runs, the reconciler **agent** that converges them to
desired state, the Helm charts that deploy them, and the Terraform module that installs
the whole stack into a customer's own Kubernetes cluster.

Everything here is **source-available** (Apache-2.0). Nothing vendor-private lives in
this repo — no billing/cost internals, no provisioning or enrollment mechanics, no
control-plane application code. The data plane speaks only the versioned
[wire contract](https://github.com/allodium-co/contract) to whatever control plane it is
pointed at; it has **no code dependency** on the control plane.

## What's here

```
internal/  cmd/            ← the data-plane agent (Go module github.com/allodium-co/dataplane)
  internal/app/            ← WorkloadManager port — the documented engine-swap seam
  internal/executor/       ← Trino / Spark executors behind that port
  cmd/agent/main.go        ← agent entrypoint
charts/
  polaris/                 ← Apache Polaris Iceberg REST catalog
  allodium-agent/          ← the reconciler agent (spawns Trino warehouses and Spark Connect clusters)
  allodium-dataplane-postgres/
  keda/                    ← cluster infra
deployments/common/
  allodium-dataplane-compute/   ← umbrella: polaris + agent (published to OCI)
  allodium-dataplane-storage/   ← umbrella: dataplane-postgres (published to OCI)
deployments/data-plane/         ← base (public defaults) + local (kind dev) values
images/spark-connect/           ← Spark Connect image the agent spawns clusters from
terraform/
  modules/data-plane/                    ← the customer install module (consumes published OCI charts)
  examples/customer-root-module/         ← copy-and-fill customer root module
  examples/allodium-reference-tiers/     ← Allodium's own dev/uat reference-tier tfvars
  harness/e2e-local/                     ← repo-internal e2e harness (not customer/reference-facing)
test/integration/               ← Trino/Iceberg integration + CRD schema tests
```

## Architecture & trust

- [TARGET-ARCHITECTURE.md](TARGET-ARCHITECTURE.md) — data-plane agent internals,
  authorization, onboarding, and the reconcile model. (Boundary invariant is
  [docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md)'s job.)
- [docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md) — the public trust guarantee: what can
  and cannot cross from the data plane into the control plane.
- [docs/EXTENSION.md](docs/EXTENSION.md) — how to swap or add a compute engine (fork the
  `WorkloadManager` port; there is no plugin system by design).

## Install (customer)

The data plane installs into your own Kubernetes cluster via Terraform against the
**published** OCI charts and agent image — no source build required:

```hcl
module "allodium_data_plane" {
  source = "github.com/allodium-co/dataplane//terraform/modules/data-plane"
  # control_plane_url, tenant_id, enrollment_token, object-store config, chart version …
}
```

See [`terraform/examples/customer-root-module/`](terraform/examples/customer-root-module/)
for a complete, fillable example. The agent dials the `control_plane_url` you provide and
converges the tenant's compute to the desired state pushed over the wire contract.

## Local development

The root `Makefile` is the local-kind inner loop for hacking on the agent and charts
(`up-tenant`, `down-tenant`, `build-dataplane-images`, `seed-*`, `verify-*`, `e2e-*`).
This repo does **not** own the shared local-kind cluster — the
[control plane repo](https://github.com/allodium-co/controlplane) creates and owns it
(`make cluster`) along with the cluster-scoped shared infra (Calico, ingress-nginx, KEDA,
monitoring). Check both repos out side by side, bring the cluster up from
the control-plane repo first, then run this repo's `make up-tenant TENANT=<name>` against
it. Real deploys are Terraform against published artifacts, not `make`.

Object storage is an external S3-compatible store, never part of the data plane.
Locally that is RustFS on a NAS. Each tenant's settings live outside the repo in
`~/.config/allodium/s3/<tenant>.env` (`S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET`,
`S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_FORCE_PATH_STYLE`). Scripts that touch
the store (`seed-data`, `verify-egress-lockdown`) read them from the environment:

```bash
set -a; . ~/.config/allodium/s3/<tenant>.env; set +a
```

`up-tenant` also runs `controlplane-ca-secret`, which copies **only** the
public cert (never the private key) written by the controlplane repo's
`agent-gateway-tls-setup` — read straight off the sibling checkout's
gitignored `.tls/agent-gateway/tls.crt` — into this tenant namespace as the
`controlplane-ingress-ca` Secret (`ca.crt` key). Kubernetes Secrets are namespace-scoped,
so this is the only way the agent pod here can trust controlplane's local-kind ingress
cert; it's local-kind-only and never a network transfer. This step is **required**, not
best-effort — the local values overlay always sets
`allodium-agent.controlPlaneTlsCaBundleSecretRef.name`, which the chart mounts
unconditionally, so `up-tenant` fails fast with a clear error if the controlplane repo
hasn't run its TLS setup yet (bring the cluster up from the controlplane repo first, per
above). See `allodium-agent.controlPlaneTls*` in
`deployments/data-plane/local/allodium-dataplane-compute-values.yaml`.

## Contract dependency

The agent imports the wire contract as a released Go module:

```
require github.com/allodium-co/contract vX.Y.Z
```

Additive-only, N/N-1/N-2 agent support window — see the contract repo's
`docs/version-compatibility.md`.

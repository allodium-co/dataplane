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
  trino/                   ← SQL query engine
  spark/                   ← Spark Connect gRPC server
  allodium-agent/          ← the reconciler agent
  allodium-dataplane-postgres/
  keda/ minio/             ← dev/runtime infra (minio is dev-only; customers bring their own S3)
deployments/common/
  allodium-dataplane-compute/   ← umbrella: polaris + trino + spark + agent (published to OCI)
  allodium-dataplane-storage/   ← umbrella: dataplane-postgres (published to OCI)
deployments/data-plane/         ← base (public defaults) + local (kind dev) values
terraform/
  modules/data-plane/           ← the customer install module (consumes published OCI charts)
  examples/customer-root-module/← copy-and-fill customer root module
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

The `make` harness (`make/`) is the local-kind inner loop for hacking on the agent and
charts. `make help` lists the grouped targets; `make check-plane-isolation` asserts this
plane's loop never reaches into control-plane source. Real deploys are Terraform against
published artifacts, not `make`.

## Contract dependency

The agent imports the wire contract as a released Go module:

```
require github.com/allodium-co/contract vX.Y.Z
```

Additive-only, N/N-1/N-2 agent support window — see the contract repo's
`docs/version-compatibility.md`.

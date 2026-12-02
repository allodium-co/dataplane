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
images/spark-connect/           ← Spark Connect image the agent spawns clusters from
terraform/
  modules/data-plane/                    ← the customer install module (consumes published OCI charts)
  examples/customer-root-module/         ← copy-and-fill customer root module
  examples/allodium-reference-tiers/     ← Allodium's own dev/uat reference-tier tfvars
  harness/e2e-local/                     ← repo-internal root for local installs (make up-tenant, e2e)
test/integration/               ← Trino/Iceberg integration + CRD schema tests
test/symptom/                   ← symptom tests against a real API server via envtest (`make envtest` fetches the binaries)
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
(`make cluster`) along with the cluster-scoped shared infra (ingress-nginx, KEDA,
monitoring). Check both repos out side by side and bring the cluster and control plane
up from the control-plane repo first.

The shared stack's CNI is kindnet, which does not enforce NetworkPolicy reliably: it
fails open, so a "blocked" result there proves nothing, and `make verify-egress-lockdown`
on it shows only that required egress still works. The egress lockdown is proven on a
throwaway kind cluster whose CNI enforces it, by `make verify-lockdown` in the control-plane
repo; `DATAPLANE_REF=origin/<branch>` points it at a pushed branch of this repo. It never
touches the shared stack.

A local tenant installs the way a customer's does: `terraform apply` of the data-plane
module, through `terraform/harness/e2e-local`, with the tfvars file the control plane
issues for the workspace. Create the workspace in the accounts UI, download its
`allodium-<ws>.auto.tfvars`, build the images, then:

```bash
make build-dataplane-images
make up-tenant TENANT=<name> TFVARS=~/Downloads/allodium-<ws>.auto.tfvars
make down-tenant TENANT=<name>
```

`up-tenant` pushes the charts from your working tree to a local OCI registry
(`make push-local-charts`) and installs them with the locally built images into
`tenant-<name>-storage` and `tenant-<name>-compute`. Each tenant has its own Terraform
workspace. The control-plane CA bundle is built from the controlplane checkout's
public `agent-gateway` certificate and mkcert's root CA, and the gateway's TLS
certificate is issued with mkcert for the workspace's `dataplane_domain`.

The images are tagged with the checkout's commit (`<short sha>`, or `<short sha>-dirty`
with uncommitted changes), so building changes nothing that runs. `up-tenant` deploys
that tag and fails fast if it was not built; `IMAGE_TAG=<tag>` deploys another
checkout's build. Tags pile up, so clear the stale ones now and then:

```bash
make prune-dataplane-images            # DRY_RUN=1 lists what it would remove
make -C ../controlplane podman-reclaim
```

Object storage is an external S3-compatible store, never part of the data plane.
Locally that can be any S3-compatible store you run, such as RustFS. Each tenant's settings live outside the repo in
`~/.config/allodium/s3/<tenant>.env` (`S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET`,
`S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_FORCE_PATH_STYLE`). `up-tenant` and
`down-tenant` read it themselves. Other scripts that touch the store (`seed-data`,
`verify-egress-lockdown`) read it from the environment:

```bash
set -a; . ~/.config/allodium/s3/<tenant>.env; set +a
```

### Vended credentials after the host sleeps

With credential vending on (the default), Polaris caches each STS credential it
vends for up to 30 minutes, but it times that on the node's monotonic clock,
which stands still while the laptop, and with it the VM that runs kind, is
asleep. The store expires the credential after an hour of wall-clock time. So
after the host has slept for more than about half an hour, Polaris can hand out
credentials the store has already expired. Queries on tables used shortly
before the sleep, and creates that reuse such a table's location (dropping a
table and creating it again under the same name), then fail with
`ExpiredToken` or, once the store has deleted the expired key (RustFS does
within two minutes), `InvalidAccessKeyId` ("The Access Key Id you provided
does not exist in our records"). The errors stop by themselves within 30
minutes of awake time, once those entries age out. To clear them at once,
restart Polaris:

```bash
kubectl --context kind-allodium -n tenant-<name>-compute rollout restart deploy/polaris
```

Polaris signs the tokens it issues with a key it generates at startup, so the
restart also invalidates them. Stop and start any running Spark cluster, which
holds one. A warehouse sends each user's own token to Polaris and uses its
Polaris-issued one only to set up the catalog, so restart it only if its
catalog calls start failing.

## Contract dependency

The agent imports the wire contract as a released Go module:

```
require github.com/allodium-co/contract vX.Y.Z
```

Additive-only, N/N-1/N-2 agent support window — see the contract repo's
`docs/version-compatibility.md`.

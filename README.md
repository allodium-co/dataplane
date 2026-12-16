# Allodium Data Plane

The part of the Allodium lakehouse platform that runs in your own Kubernetes
cluster: the query engines, the catalog, access control and the query log,
plus the agent that keeps them in the state you asked for. Your data, your
queries and their results stay in your cluster.

It is open source under the [Apache 2.0 licence](LICENSE), so you can read
and audit everything you install. The data plane talks to Allodium's hosted
control plane only through the public [wire contract](https://github.com/allodium-co/contract).
The control plane, pricing and billing, and tenant provisioning are not in this
repository; they are Allodium's hosted service.

## What runs in your cluster

- **The agent.** It receives the desired state of your compute from the control
  plane (warehouse sizes, Spark clusters, notebook sessions) and makes the
  cluster match it. It is the only component that talks to the control plane,
  over one outbound gRPC connection, and it accepts a fixed schema, never raw
  Kubernetes manifests.
- **Trino warehouses** for SQL, and **Spark Connect clusters** for Spark.
- **Apache Polaris**, the Iceberg catalog, with its own PostgreSQL.
- **Access control.** The gateway checks the token on every request to a
  warehouse, the catalog or the query log. Trino enforces the row filters and
  column masks you write as rules on your tables.
- **The query log.** Every finished query is recorded in your PostgreSQL, under
  a retention you set. It never reaches the control plane.
- **Notebooks**, run as sessions in your cluster.

Your object storage is any S3-compatible store you already run. It is not part
of the data plane.

## What you trust us with

[docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md) says exactly what crosses from
your cluster to the control plane, what never does, and what you trust Allodium
with. Where it and the code disagree, the code wins and the difference is a bug.

## Install

The control plane gives you a variables file when you create a workspace. Apply
the Terraform module with it:

```hcl
module "allodium_data_plane" {
  source = "https://github.com/allodium-co/dataplane/releases/download/vX.Y.Z/allodium-data-plane-module-X.Y.Z.tar.gz"
  # control_plane_url, tenant_id, enrollment_token, object-store config, chart version …
}
```

[terraform/examples/customer-root-module](terraform/examples/customer-root-module/)
is a complete example to copy and fill in. The module installs the published
charts and images, so nothing is built from source.

## Versions

Each release is a `vX.Y.Z` tag. It publishes the `allodium-agent`,
`spark-connect`, `marimo`, and `query-log` images to
`ghcr.io/allodium-co/dataplane` and the charts to
`oci://ghcr.io/allodium-co/dataplane/charts`, all under the same version. It
also publishes the Terraform module, as a signed archive on its GitHub Release;
the module's [README](terraform/modules/data-plane/README.md#verifying-the-module-archive)
says how to pin and verify it. Releases up to `v0.3.0` have no module archive.
The module in this repository is not a release: it refuses to plan until you set
`updater_image`.

Every image a published chart renders — both Allodium's images and upstream images
(Trino, Polaris, Postgres, Envoy, Valkey, OPA, OpenTelemetry Collector,
alpine/curl, busybox) — is pinned by `sha256` digest. The releases so far are
release candidates for the pilot.

### Verifying releases

Every Allodium-published image (`allodium-agent`, `spark-connect`, `marimo`,
`query-log`) is signed keyless with [Cosign](https://docs.sigstore.dev/)
through GitHub Actions OIDC, and carries signed SPDX JSON SBOM (`spdxjson`) and
SLSA v1.0 build provenance (`slsaprovenance1`) attestations in GHCR.

All four images of a release `vX.Y.Z` share the same Sigstore certificate
issuer and identity:

- **OIDC issuer:** `https://token.actions.githubusercontent.com`
- **Certificate identity:** `https://github.com/allodium-co/dataplane/.github/workflows/publish-charts.yml@refs/tags/vX.Y.Z`

Verify an image's signature, SBOM, and build provenance by digest:

```bash
IMAGE="ghcr.io/allodium-co/dataplane/allodium-agent@sha256:<digest>"
IDENTITY="https://github.com/allodium-co/dataplane/.github/workflows/publish-charts.yml@refs/tags/vX.Y.Z"
ISSUER="https://token.actions.githubusercontent.com"

cosign verify \
  --certificate-oidc-issuer="$ISSUER" \
  --certificate-identity="$IDENTITY" \
  "$IMAGE"

cosign verify-attestation \
  --type spdxjson \
  --certificate-oidc-issuer="$ISSUER" \
  --certificate-identity="$IDENTITY" \
  "$IMAGE"

cosign verify-attestation \
  --type slsaprovenance1 \
  --certificate-oidc-issuer="$ISSUER" \
  --certificate-identity="$IDENTITY" \
  "$IMAGE"
```

The agent speaks a released version of the [wire contract](https://github.com/allodium-co/contract).
The control plane supports the current agent release and the two before it; the
contract's `docs/version-compatibility.md` has the rules.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, follow
[SECURITY.md](SECURITY.md), not a public issue.

# Customer root module example

A standalone `terraform apply` that provisions the data plane against the
published OCI charts and agent image — no checkout of this repo required
beyond this directory.

## Use

```bash
cp terraform.tfvars.example terraform.tfvars
# fill in terraform.tfvars with your S3/Postgres/chart settings
# then download allodium-<workspace>.auto.tfvars from the accounts portal and
# drop it into this directory unchanged
terraform init
terraform apply
```

Two tfvars files are auto-loaded together: `terraform.tfvars` (infra
settings you supply — S3, Postgres, chart version, the catalog admin group) and
`allodium-<workspace>.auto.tfvars` (workspace and tenant identity, including
the `jwt_issuer` / `jwt_audience` / `jwks_uri` the auth gateway verifies
tokens against — issued and
downloaded from the accounts portal, applies unchanged). `chart_version`
pins the Helm chart version pulled from the OCI registry; the `data-plane`
module itself is sourced from the Terraform Registry with its own `version`
pin in `main.tf`, and the two move together — bump both when upgrading.

## Cluster CRDs

`main.tf` also applies the cluster's CRDs with the module's `modules/crds`
submodule, and the data-plane module depends on it, so each upgrade applies
the new CRD schemas before the new agent. The CRDs are shared by every tenant
on the cluster: this layout fits one tenant per cluster. If you run several
tenants on one cluster, move `module "crds"` into a separate, cluster-level
root and apply it before any tenant's. On a cluster first installed with
module version 0.1.0, import the CRDs once before the first apply; see the
module's `modules/crds/README.md` and its "Cluster CRDs and upgrades"
section.

## Images

The agent container image is pinned to the chart you install — the published
`allodium-agent` chart's `appVersion` matches its `chart_version`, so the agent
image tag tracks the chart automatically; you never set an image tag by hand.
The image is published to a public GHCR package, so the pull needs no vendor
credentials. If you mirror it into a private registry instead, set
`allodium-agent.imagePullSecrets` on the compute chart and pre-create the
matching `docker-registry` Secret (see the chart's `values.yaml`).

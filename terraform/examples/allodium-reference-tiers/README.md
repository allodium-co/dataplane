# Allodium reference tiers (dev / uat)

Reference Terraform root for Allodium's own dev-k8s and uat-k8s environments, per the
environment ladder:

```
local kind  -> fast iterations (inner loop; terraform/harness/e2e-local)
dev k8s     -> verify real k8s, E2E, workload, usage/billing tests
uat k8s     -> production-like, no real customers (billing does not produce real invoices)
prd k8s     -> production
```

This directory covers the **dev** and **uat** rungs. `local kind` is
`terraform/harness/e2e-local` (driven by `scripts/tenant-tf.sh` through `make up-tenant`,
not meant to be run by hand). `prd` isn't included here — when a prd reference deploy is needed, add
`prd.tfvars.example` alongside `dev.tfvars.example` / `uat.tfvars.example`; the module
wiring in `main.tf` does not need to change.

## Why one root module, two tfvars files

`terraform/examples/customer-root-module` is the external customer path: it pins the
`data-plane` module by git ref because a customer has no checkout of this repo to source
from. Dev and uat are repo-internal reference deploys instead — they're run from a
checkout of this repo (by CI or a maintainer), so `main.tf` here sources the module
**locally** (`../../modules/data-plane`), same reasoning as
`terraform/harness/e2e-local`. Since the module wiring is identical across dev and uat
and only the values differ, this is one root module with two example tfvars files rather
than two near-duplicate root modules.

## Use

```bash
cp dev.tfvars.example dev.tfvars   # or uat.tfvars.example -> uat.tfvars
# fill in dev.tfvars with this tier's S3/Postgres/chart/cluster settings
# then download allodium-<workspace>.auto.tfvars for this tier's workspace from the
# accounts portal and drop it into this directory unchanged
terraform init
terraform apply -var-file=dev.tfvars
```

As with the customer example, `allodium-<workspace>.auto.tfvars` (workspace identity —
`control_plane_endpoint`, `workspace_id`, `enrollment_token`, and the tenant identity
`jwt_issuer`, `jwt_audience`, `jwks_uri` (and optionally `jwks_json`)) is auto-loaded by Terraform
alongside the tier's own tfvars file; it is downloaded per-tier from the accounts portal,
not hand-edited.

No secrets backend is prescribed or wired here. However dev/uat tfvars values are
supplied at apply time (plain file, CI-injected, or otherwise) is entirely up to whoever
runs this — same as the customer path.

## Which variables differ per tier vs stay fixed

Every variable in `variables.tf` is tagged `[tier-specific]` or `[structural]` inline; the
short version:

| Variable | Tier-specific? | Why |
| --- | --- | --- |
| `kube_context` | yes | selects this tier's cluster |
| `chart_version` | yes | dev floats on the newest pre-release build; uat pins the release candidate; prd pins the shipped release |
| `s3_endpoint`, `s3_access_key`, `s3_secret_key`, `s3_bucket` | yes | each tier has its own bucket/credentials so data never mixes across tiers |
| `object_store_cidrs` | yes | follows each tier's `s3_endpoint` |
| `postgres_password` | yes | per-tier credential |
| `postgres_storage_size` | yes | dev runs smaller; uat sizes closer to prd |
| `control_plane_endpoint`, `workspace_id`, `enrollment_token` | yes | one workspace per tier, issued via that tier's `*.auto.tfvars` |
| `jwt_issuer`, `jwt_audience`, `jwks_uri` (and optionally `jwks_json`) | yes | each tier's workspace has its own tenant identity, issued in the same `*.auto.tfvars`; required, because the auth gateway verifies every browser request against it |
| `catalog_admin_group` | yes | set in each tier's own tfvars, never issued by the control plane: catalog access is decided on the data-plane side |
| `control_plane_cidrs` | yes | each tier's control plane resolves to a different address |
| `api_server_cidrs` | yes | each tier's cluster has its own API server endpoints |
| `dataplane_domain`, `workspace_origin`, `tls` | yes | each tier has its own domain, wildcard certificate and workspace UI origin |
| `kubeconfig_path` | structural | same path convention on every runner; `kube_context` is what actually changes cluster |
| `chart_registry` | structural | same OCI registry for every tier |
| `s3_region` | structural | same default unless a tier's bucket genuinely lives elsewhere |
| `storage_class` | structural | same default unless dev/uat/prd clusters use different storage backends |
| `agent_id` | structural | defaults to `workspace_id`; only set per-instance if a tier runs multiple agents against one workspace |

## Images

Same as the customer path: the agent container image is pinned to the chart you
install — `allodium-agent`'s `appVersion` matches its `chart_version`, so the agent image
tag tracks the chart automatically. No image tag is set by hand in any tier.

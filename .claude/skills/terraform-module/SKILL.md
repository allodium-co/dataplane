---
name: terraform-module
description: The customer-facing Terraform module (terraform/modules/data-plane), its three root configurations, how values flow from variables through the updater into the charts, the public-registry shape it must have, and how to validate without touching any cluster. Use before changing anything under terraform/ in the dataplane repo.
---

# Terraform in dataplane

## Roots

| Path | Who runs it | Sources the module from |
|---|---|---|
| `terraform/modules/data-plane` | The module itself | — |
| `terraform/examples/customer-root-module` | Customers copy and fill it | The Registry address `allodium-co/allodium-dataplane/kubernetes`, which won't resolve until the module is listed (ALL-159) |
| `terraform/examples/allodium-reference-tiers` | Allodium's dev/uat, from a checkout | `../../modules/data-plane` |
| `terraform/harness/e2e-local` | `scripts/tenant-tf.sh` only (`make up-tenant`, `down-tenant`), one Terraform workspace per tenant | `../../modules/data-plane` |

The module runs no Helm and reads no chart. It creates the namespaces, RBAC,
perimeter NetworkPolicies, Ingresses, Secrets and admission policies, and the
updater: the Deployments `release-verifier` (`updater.tf`) and `release-applier`
(`updater_applier.tf`), one image. The updater installs the platform from the
signed release `release_version` names in `updater_feed_url`, and upgrades it as
`update_policy` allows. The Job `await-install` (`install_wait.tf`) makes an apply
end only when a release is installed, or fail with the updater's reason.

`make up-tenant` signs the working tree's charts and the local images as a dev
release and passes its feed and root through the harness's variables
(`scripts/up-tenant.sh`). A chart change reaches a customer only in a signed
release. A change to the module, its rights or its policies reaches one only when
they apply a newer module version, so a release whose charts need it must say so
in its `requires`.

## Version and updater image

The module in git is not a release. `files/release.json` holds
`{"version": null, "updater_image": null}`, and the release workflow fills both
in, in the archive it publishes (`scripts/module-release.sh`; see
`release-pipeline`). Never commit values there. Without an image, a precondition
on `kubernetes_namespace.pl_updater` refuses the plan, so any root or check
that plans the module from a checkout must pass `updater_image`. A stamped
module writes its version to ConfigMap `install-config` as `module_version`; an
unstamped one leaves the key out.

`variables.tf` must stay valid on its own, without the module's locals: another
repo plans that file alone.

## Values flow

A customer-settable knob goes through this chain:

`variables.tf` → `install_config.tf` `local.install_config` → `install.json` in
the ConfigMap `install-config` → `internal/installconfig` (Go), which the updater
renders with → the charts' `install` value (`global.install` in a subchart) →
templates.

The keys have to match what the Go types and the templates read.
`terraform validate` doesn't check them. `scripts/check-install-config.sh` (tf
section) checks the ConfigMap the module plans, and
`scripts/check-install-render.sh` (helm section) renders the packaged charts with
it. Neither notices a key that no template reads, so grep the charts for it. The
`helm-charts` skill lists the other layers. No secret and no image goes into
`install_config`: Secrets appear by name, and the signed release names the images.

A change to `install.json` makes the updater install the current release again,
with every Job. Anything that must not cause that stays out of it.

Variable conventions, matching `variables.tf`:
- `description` says what it is and where the value comes from, with an
  example.
- Credentials get `sensitive = true`.
- Give a default only when one value is right for every customer. Required
  inputs like `workspace_id` and `enrollment_token` get none.
- Validate cheap-to-check inputs with a `validation` block (CIDR shape, semver).

## Registry shape

The module ships as-is to a public mirror and the Terraform Registry (ALL-158,
ALL-159), so `terraform/modules/data-plane` must stand alone as a module root:

- `README.md` (the Registry renders it), `main.tf`, `variables.tf`,
  `outputs.tf` (even a minimal one), and `versions.tf` holding the
  `terraform {}` block with `required_providers` and `required_version`.
- No relative path that escapes the module dir. In the mirror it's the repo
  root and nothing is above it.
- Nothing private: no internal hostnames, no `allodium-reference-tiers`
  values, no links to the private dataplane repo that a customer can't open.
- Examples go in `examples/` of the mirror. The customer example's `source` is
  the Registry address plus a `version`.

`required_version` is `>= 1.7`, and CI pins the 1.7 line. Don't use syntax newer
than that (no `ephemeral`, no 1.8+ features) unless you also raise
`required_version` everywhere it is set and CI's `terraform_version` pins.

## Validating

```bash
.claude/scripts/gate.sh tf
```

The gate runs `fmt -check` and then `init -backend=false` + `validate` on every
root, in a temp copy of `terraform/`. Don't run `terraform init` in the tree
itself, because it leaves `.terraform/` and an untracked
`.terraform.lock.hcl` behind. To format, run:

```bash
terraform fmt -recursive terraform
```

`examples/customer-root-module` is in the gate's `TF_SKIP` list because its
module source can't be downloaded yet. When a change gives it a source that
resolves, remove it from `TF_SKIP` in `.claude/scripts/gate.sh` in the same
change.

Never run `plan` or `apply`: they need a cluster and credentials. Validate is
as far as an agent goes.

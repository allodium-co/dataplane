# Allodium data plane — cluster CRDs

Applies the CustomResourceDefinitions the Allodium data plane needs:
`clusterspecs.lakehouse.allodium.dev`, `tenantspecs.lakehouse.allodium.dev`,
`releases.lakehouse.allodium.dev`, `imageallowlists.lakehouse.allodium.dev`,
`releaseapprovals.lakehouse.allodium.dev`, and
`platformstates.lakehouse.allodium.dev`. The reconciler agent stores the
warehouses and Spark Connect clusters your users create as ClusterSpecs and
TenantSpecs. The updater, which installs and upgrades the data plane, stores the
releases it checked as Releases, the images it allows as an ImageAllowList, and
what it installed as a PlatformState. An admin's approval of a release is a
ReleaseApproval.

The CRDs are cluster-scoped and shared by every tenant on the cluster, so they
are not part of a tenant's install. Apply this module **once per cluster**,
before the data-plane module of any tenant, and apply it again with each new
module version so the CRDs' schemas keep up with the agent and the updater.
Nothing else installs or upgrades them: not the data-plane module, not the
updater, and not a chart. Whoever owns the cluster's CRDs can apply the files in
`crds/` with `kubectl` instead of using this module.

Each CRD carries a `lakehouse.allodium.dev/schema-revision` annotation. The
revision increases whenever the CRD changes, so the revision installed on a
cluster tells you which schema it has. A release of the data plane needs at
least the sum of these revisions that its own CRDs add up to.

## Usage

Keep this module and every tenant's module on the same version, and make
each tenant depend on it, so a tenant reads the CRDs only after they are
applied. Both come from the same module archive, which each release publishes on
its GitHub Release:

```hcl
module "crds" {
  source = "https://github.com/allodium-co/dataplane/releases/download/vX.Y.Z/allodium-data-plane-module-X.Y.Z.tar.gz//modules/crds?checksum=sha256:<digest>"
}

module "data_plane" {
  source = "https://github.com/allodium-co/dataplane/releases/download/vX.Y.Z/allodium-data-plane-module-X.Y.Z.tar.gz?checksum=sha256:<digest>"

  # ... the tenant's inputs ...

  depends_on = [module.crds]
}
```

On a cluster without the CRDs, apply this module on its own first. Terraform
can't plan the data-plane module before they exist:

```sh
terraform apply -target=module.crds
terraform apply
```

With `depends_on`, one `terraform apply` is enough after that, also when a newer
version changes the CRDs.

If each tenant has its own Terraform root, keep this module in a separate,
cluster-level root and apply it first.

The module configures no provider. Configure the `kubernetes` provider
yourself, pointed at the cluster. It reads the cluster at plan time, so the
cluster must already exist when you plan.

## Requirements

- The credentials the `kubernetes` provider uses must be able to get, create,
  patch and delete `customresourcedefinitions` (`apiextensions.k8s.io`),
  which are cluster-scoped.

## Inputs

None.

## Outputs

| Name | Description |
|---|---|
| `crd_names` | Names of the CRDs this module applies. |
| `schema_revisions` | Schema revision of each applied CRD, by CRD name. |

## When the CRDs are already on the cluster

`kubernetes_manifest` refuses to create an object that already exists. So when
something else installed the CRDs, such as `kubectl apply`, or this module in a
root whose state is lost, import each one before the first apply:

```sh
for crd in clusterspecs tenantspecs releases imageallowlists releaseapprovals platformstates; do
  terraform import "module.crds.kubernetes_manifest.crd[\"$crd.lakehouse.allodium.dev\"]" \
    "apiVersion=apiextensions.k8s.io/v1,kind=CustomResourceDefinition,name=$crd.lakehouse.allodium.dev"
done
```

Import only those that `kubectl get crd` lists. With Terraform 1.7 or newer you
can declare the imports in your root module instead, and let the next apply do
them:

```hcl
import {
  for_each = toset([
    "clusterspecs", "tenantspecs", "releases",
    "imageallowlists", "releaseapprovals", "platformstates",
  ])

  to = module.crds.kubernetes_manifest.crd["${each.key}.lakehouse.allodium.dev"]
  id = "apiVersion=apiextensions.k8s.io/v1,kind=CustomResourceDefinition,name=${each.key}.lakehouse.allodium.dev"
}
```

The apply then takes over the fields something else set and upgrades the
schemas in place. The resources of these kinds are kept.

## Destroying or removing this module

Destroying this module deletes the CRDs, and Kubernetes then deletes every
object of these kinds on the cluster, for every tenant. The agents lose the
record of the warehouses and Spark Connect clusters they run, and the updaters
the record of what they installed. The `helm.sh/resource-policy: keep`
annotation on the CRDs does not prevent this; only Helm reads it. Destroy this
module only when you are removing the data plane from the cluster entirely,
after every tenant.

To stop managing the CRDs with Terraform but keep them on the cluster, drop
them from state before you remove the module from your configuration:

```sh
terraform state rm module.crds
```

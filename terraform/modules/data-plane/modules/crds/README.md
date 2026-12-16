# Allodium data plane — cluster CRDs

Applies the CustomResourceDefinitions the Allodium data plane needs:
`clusterspecs.lakehouse.allodium.dev`, `tenantspecs.lakehouse.allodium.dev`,
`releases.lakehouse.allodium.dev`, `imageallowlists.lakehouse.allodium.dev`,
`releaseapprovals.lakehouse.allodium.dev`, and
`platformstates.lakehouse.allodium.dev`.
The reconciler agent stores the warehouses and Spark Connect clusters your
users create as ClusterSpecs and TenantSpecs, while the release verifier stores
verified releases and its admission allow-list as Releases and ImageAllowLists.
An admin's approval of a release is a ReleaseApproval, and the updater records
what it applied in a PlatformState.

The CRDs are cluster-scoped and shared by every tenant on the cluster, so
they are not part of a tenant's install. Apply this module **once per
cluster**, before the data-plane module of any tenant, and apply it again
with each new module version so the CRDs' schemas keep up with the agent.
Helm installs CRDs only when a chart is first installed and never upgrades
them; this module is what upgrades them.

Each CRD carries a `lakehouse.allodium.dev/schema-revision` annotation. The
revision increases whenever the CRD changes, so the revision installed on a
cluster tells you which schema it has. A release of the data plane needs at
least the sum of these revisions that its own CRDs add up to.

## Usage

Keep this module and every tenant's module on the same version, and make
each tenant depend on it, so a tenant reads the CRDs only after they are
applied:

```hcl
module "crds" {
  source  = "allodium-co/allodium-dataplane/kubernetes//modules/crds"
  version = "0.2.0"
}

module "data_plane" {
  source  = "allodium-co/allodium-dataplane/kubernetes"
  version = "0.2.0"

  # ... the tenant's inputs ...

  depends_on = [module.crds]
}
```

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

## Upgrading a cluster first installed by Helm

On a cluster installed by module version 0.1.0, or by a plain
`helm install` of the charts, the CRDs already exist. `kubernetes_manifest`
refuses to create an object that already exists, so import each CRD into
Terraform state once, before the first apply:

```sh
terraform import 'module.crds.kubernetes_manifest.crd["clusterspecs.lakehouse.allodium.dev"]' \
  'apiVersion=apiextensions.k8s.io/v1,kind=CustomResourceDefinition,name=clusterspecs.lakehouse.allodium.dev'
terraform import 'module.crds.kubernetes_manifest.crd["tenantspecs.lakehouse.allodium.dev"]' \
  'apiVersion=apiextensions.k8s.io/v1,kind=CustomResourceDefinition,name=tenantspecs.lakehouse.allodium.dev'
```

Or declare the imports in your root module and let the next apply do them:

```hcl
import {
  to = module.crds.kubernetes_manifest.crd["clusterspecs.lakehouse.allodium.dev"]
  id = "apiVersion=apiextensions.k8s.io/v1,kind=CustomResourceDefinition,name=clusterspecs.lakehouse.allodium.dev"
}

import {
  to = module.crds.kubernetes_manifest.crd["tenantspecs.lakehouse.allodium.dev"]
  id = "apiVersion=apiextensions.k8s.io/v1,kind=CustomResourceDefinition,name=tenantspecs.lakehouse.allodium.dev"
}
```

The apply then takes over the fields Helm or `kubectl` set and upgrades the
schemas in place. Existing ClusterSpecs and TenantSpecs are kept.

## Destroying or removing this module

Destroying this module deletes the CRDs, and Kubernetes then deletes every
ClusterSpec and TenantSpec on the cluster, for every tenant. The agents lose
the record of the warehouses and Spark Connect clusters they run. The
`helm.sh/resource-policy: keep` annotation on the CRDs does not prevent
this; it only stops Helm from deleting them. Destroy this module only when
you are removing the data plane from the cluster entirely, after every
tenant.

To stop managing the CRDs with Terraform but keep them on the cluster, drop
them from state before you remove the module from your configuration:

```sh
terraform state rm module.crds
```

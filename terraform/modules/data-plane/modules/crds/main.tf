locals {
  # The CRDs the data-plane charts ship, decoded once so the resource and the
  # outputs read the same objects. Keyed by the CRD's name, which is its
  # identity on the cluster: a schema bump updates the object in place, and
  # renaming or splitting the files can't plan a destroy, which would delete
  # every ClusterSpec on the cluster.
  crds = {
    for f in fileset("${path.module}/crds", "*.yaml") :
    yamldecode(file("${path.module}/crds/${f}")).metadata.name => yamldecode(file("${path.module}/crds/${f}"))
  }
}

# The CRDs are cluster-scoped and shared by every tenant on the cluster, so
# this module is applied once per cluster, before any tenant's data-plane
# module, and never per tenant. Destroying it deletes the CRDs, and with them
# every ClusterSpec and TenantSpec on the cluster, for all tenants.
#
# Server-side apply under its own field manager. force_conflicts takes over
# fields another manager already owns: on a cluster first installed by Helm,
# or patched with kubectl, those managers own every field, and without it
# each schema upgrade would stop on a conflict.
resource "kubernetes_manifest" "crd" {
  for_each = local.crds

  manifest = each.value

  field_manager {
    name            = "allodium-dataplane-crds"
    force_conflicts = true
  }
}

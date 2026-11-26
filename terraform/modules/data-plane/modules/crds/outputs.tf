# Both outputs wait for the apply, so anything that reads them sees the CRDs
# already on the cluster.

output "crd_names" {
  description = "Names of the CustomResourceDefinitions this module applies."
  value       = [for f, crd in local.crds : crd.metadata.name]
  depends_on  = [kubernetes_manifest.crd]
}

output "schema_revisions" {
  description = "Schema revision of each applied CRD (the lakehouse.allodium.dev/schema-revision annotation), by CRD name."
  value = {
    for f, crd in local.crds :
    crd.metadata.name => crd.metadata.annotations["lakehouse.allodium.dev/schema-revision"]
  }
  depends_on = [kubernetes_manifest.crd]
}

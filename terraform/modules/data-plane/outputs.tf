output "storage_namespace" {
  description = "Kubernetes namespace the allodium-dataplane-storage chart (Postgres) is installed into."
  value       = kubernetes_namespace.pl_storage.metadata[0].name
}

output "compute_namespace" {
  description = "Kubernetes namespace the allodium-dataplane-compute chart (Polaris, the agent) is installed into."
  value       = kubernetes_namespace.pl_compute.metadata[0].name
}

output "issuer_namespace" {
  description = "Kubernetes namespace the allodium-dataplane-issuer chart (in-cluster token issuer) is installed into."
  value       = kubernetes_namespace.pl_issuer.metadata[0].name
}

output "storage_release_name" {
  description = "Helm release name for the allodium-dataplane-storage chart."
  value       = helm_release.pl_storage.name
}

output "compute_release_name" {
  description = "Helm release name for the allodium-dataplane-compute chart."
  value       = helm_release.pl_compute.name
}

output "issuer_release_name" {
  description = "Helm release name for the allodium-dataplane-issuer chart."
  value       = helm_release.pl_issuer.name
}

output "chart_version" {
  description = "Chart version deployed to both namespaces (echoes var.chart_version)."
  value       = helm_release.pl_compute.version
}

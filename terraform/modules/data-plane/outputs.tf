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

output "installed_release" {
  description = "Version of the release the updater has installed, as recorded in its PlatformState. During an upgrade, and after a failed one, this is the release before it."
  value       = try(coalesce(data.kubernetes_resources.platform_state.objects[0].status.applied.version), "")
}

output "updater_namespace" {
  description = "Kubernetes namespace the updater (the release verifier and the release applier) is installed into."
  value       = kubernetes_namespace.pl_updater.metadata[0].name
}

output "updater_allowlist_name" {
  description = "Name of the ImageAllowList resource in updater_namespace holding the verified image-digest allow-list."
  value       = local.updater_allowlist_name
}

output "updater_install_config_name" {
  description = "Name of the ConfigMap in updater_namespace holding the non-secret install facts the updater renders the platform charts from."
  value       = kubernetes_config_map.install_config.metadata[0].name
}

output "updater_admission_policy_name" {
  description = "Name of the cluster-scoped audit-mode ValidatingAdmissionPolicy checking platform image digests for this install."
  value       = local.updater_image_digests_policy_name
}

output "updater_applier_fence_policy_name" {
  description = "Name of the cluster-scoped enforcing ValidatingAdmissionPolicy fencing mutations by the release applier for this install."
  value       = local.updater_applier_fence_policy_name
}

output "updater_pod_fence_policy_name" {
  description = "Name of the cluster-scoped audit-mode ValidatingAdmissionPolicy checking every pod in the platform namespaces of this install."
  value       = local.updater_pod_fence_policy_name
}

output "updater_networkpolicy_fence_policy_name" {
  description = "Name of the cluster-scoped enforcing ValidatingAdmissionPolicy restricting the release applier to pod-to-pod NetworkPolicies of an allowed shape."
  value       = local.updater_networkpolicy_fence_policy_name
}

output "updater_state_fence_policy_name" {
  description = "Name of the cluster-scoped enforcing ValidatingAdmissionPolicy that lets only the release applier write its PlatformState record, and lets nobody delete it while its namespace stays."
  value       = local.updater_state_fence_policy_name
}

output "updater_allowlist_fence_policy_name" {
  description = "Name of the cluster-scoped enforcing ValidatingAdmissionPolicy that lets only the release verifier change the spec of the image allow-list, and lets nobody delete it while its namespace stays."
  value       = local.updater_allowlist_fence_policy_name
}

output "privileged_service_accounts" {
  description = "Map of privileged ServiceAccounts created for this install, keyed by <namespace>/<service_account>, with namespace, service_account, and component."
  value       = local.privileged_service_accounts
}

output "issuer_idp_mapping_configmap" {
  description = "Name of the ConfigMap in issuer_namespace holding the IdP group/subject mapping."
  value       = kubernetes_config_map.issuer_idp_mapping.metadata[0].name
}

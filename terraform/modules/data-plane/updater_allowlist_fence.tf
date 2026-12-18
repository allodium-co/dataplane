# Terraform-owned enforcing ValidatingAdmissionPolicy that lets only the release
# verifier ServiceAccount change the spec of the image allow-list in this
# install's updater namespace, and lets nobody delete it while that namespace
# stays.
locals {
  updater_allowlist_fence_policy_name = "allodium-updater-allowlist-fence.${kubernetes_namespace.pl_updater.metadata[0].name}"
  updater_verifier_username           = "system:serviceaccount:${kubernetes_namespace.pl_updater.metadata[0].name}:${kubernetes_service_account.updater.metadata[0].name}"

  updater_allowlist_fence_policy_manifest = yamldecode(templatefile("${path.module}/files/updater-allowlist-fence-policy.yaml.tftpl", {
    policy_name       = local.updater_allowlist_fence_policy_name
    verifier_username = local.updater_verifier_username
  }))
}

resource "kubernetes_manifest" "updater_allowlist_fence_policy" {
  manifest = local.updater_allowlist_fence_policy_manifest

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }
}

resource "kubernetes_manifest" "updater_allowlist_fence_policy_binding" {
  manifest = {
    apiVersion = "admissionregistration.k8s.io/v1"
    kind       = "ValidatingAdmissionPolicyBinding"
    metadata = {
      name = local.updater_allowlist_fence_policy_name
    }
    spec = {
      policyName        = local.updater_allowlist_fence_policy_name
      validationActions = ["Deny"]
      matchResources = {
        namespaceSelector = {
          matchExpressions = [
            {
              key      = "kubernetes.io/metadata.name"
              operator = "In"
              values   = [kubernetes_namespace.pl_updater.metadata[0].name]
            }
          ]
        }
      }
    }
  }

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }

  # The binding is created after the allow-list and, on destroy, removed before
  # it: the fence refuses to delete the list while its namespace stays, and
  # Terraform deletes the list before the namespace.
  depends_on = [
    kubernetes_manifest.updater_allowlist_fence_policy,
    kubernetes_manifest.updater_allowlist,
  ]
}

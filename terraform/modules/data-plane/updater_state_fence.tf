# Terraform-owned enforcing ValidatingAdmissionPolicy that lets only the release
# applier ServiceAccount write its record, the PlatformState in this install's
# updater namespace, and lets nobody delete it while that namespace stays.
locals {
  updater_state_fence_policy_name = "allodium-updater-state-fence.${kubernetes_namespace.pl_updater.metadata[0].name}"

  updater_state_fence_policy_manifest = yamldecode(templatefile("${path.module}/files/updater-state-fence-policy.yaml.tftpl", {
    policy_name      = local.updater_state_fence_policy_name
    applier_username = local.updater_applier_username
  }))
}

resource "kubernetes_manifest" "updater_state_fence_policy" {
  manifest = local.updater_state_fence_policy_manifest

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }
}

resource "kubernetes_manifest" "updater_state_fence_policy_binding" {
  manifest = {
    apiVersion = "admissionregistration.k8s.io/v1"
    kind       = "ValidatingAdmissionPolicyBinding"
    metadata = {
      name = local.updater_state_fence_policy_name
    }
    spec = {
      policyName        = local.updater_state_fence_policy_name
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

  depends_on = [
    kubernetes_manifest.updater_state_fence_policy,
  ]
}

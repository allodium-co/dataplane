# Terraform-owned enforcing ValidatingAdmissionPolicy restricting the release
# applier ServiceAccount to updater-owned, pod-to-pod NetworkPolicies of an
# allowed shape across this install's three platform namespaces.
locals {
  updater_networkpolicy_fence_policy_name = "allodium-updater-networkpolicy-fence.${kubernetes_namespace.pl_updater.metadata[0].name}"

  updater_networkpolicy_allowed_namespaces = [
    for ns in [
      kubernetes_namespace.pl_issuer.metadata[0].name,
      kubernetes_namespace.pl_storage.metadata[0].name,
      kubernetes_namespace.pl_compute.metadata[0].name,
    ] : ns if ns != "kube-system"
  ]

  updater_networkpolicy_fence_policy_manifest = yamldecode(templatefile("${path.module}/files/updater-networkpolicy-fence-policy.yaml.tftpl", {
    policy_name            = local.updater_networkpolicy_fence_policy_name
    applier_username       = local.updater_applier_username
    allowed_namespaces_cel = jsonencode(local.updater_networkpolicy_allowed_namespaces)
  }))
}

resource "kubernetes_manifest" "updater_networkpolicy_fence_policy" {
  manifest = local.updater_networkpolicy_fence_policy_manifest

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }
}

resource "kubernetes_manifest" "updater_networkpolicy_fence_policy_binding" {
  manifest = {
    apiVersion = "admissionregistration.k8s.io/v1"
    kind       = "ValidatingAdmissionPolicyBinding"
    metadata = {
      name = local.updater_networkpolicy_fence_policy_name
    }
    spec = {
      policyName        = local.updater_networkpolicy_fence_policy_name
      validationActions = ["Deny"]
      matchResources = {
        namespaceSelector = {
          matchExpressions = [
            {
              key      = "kubernetes.io/metadata.name"
              operator = "In"
              values = [
                kubernetes_namespace.pl_issuer.metadata[0].name,
                kubernetes_namespace.pl_storage.metadata[0].name,
                kubernetes_namespace.pl_compute.metadata[0].name,
              ]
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
    kubernetes_manifest.updater_networkpolicy_fence_policy,
  ]
}

# Terraform-owned ValidatingAdmissionPolicy checking every pod in this
# install's platform namespaces, whoever creates it, against the shared
# pod-spec fence CEL library.
locals {
  updater_pod_fence_policy_name = "allodium-updater-pod-fence.${kubernetes_namespace.pl_updater.metadata[0].name}"

  updater_pod_fence_base = yamldecode(templatefile("${path.module}/files/updater-pod-fence-policy.yaml.tftpl", {
    policy_name = local.updater_pod_fence_policy_name
  }))

  updater_pod_fence_policy_manifest = merge(local.updater_pod_fence_base, {
    spec = merge(local.updater_pod_fence_base.spec, {
      variables   = concat(local.updater_pod_fence_base.spec.variables, local.pod_spec_fence_cel.variables)
      validations = concat(local.updater_pod_fence_base.spec.validations, local.pod_spec_fence_cel.validations)
    })
  })
}

resource "kubernetes_manifest" "updater_pod_fence_policy" {
  manifest = local.updater_pod_fence_policy_manifest

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }
}

resource "kubernetes_manifest" "updater_pod_fence_policy_binding" {
  manifest = {
    apiVersion = "admissionregistration.k8s.io/v1"
    kind       = "ValidatingAdmissionPolicyBinding"
    metadata = {
      name = local.updater_pod_fence_policy_name
    }
    spec = {
      policyName = local.updater_pod_fence_policy_name
      # Follows updater_admission_enforcement, like the image-digests binding.
      # A missing parameter is a failure under failurePolicy Fail, not a
      # violation that validationActions could soften, so Warn has to allow
      # it too for a broken list not to block the recovery.
      validationActions = local.updater_admission_binding.validationActions
      paramRef = {
        name                    = local.updater_allowlist_name
        namespace               = kubernetes_namespace.pl_updater.metadata[0].name
        parameterNotFoundAction = local.updater_admission_binding.parameterNotFoundAction
      }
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
    kubernetes_manifest.updater_pod_fence_policy,
    kubernetes_manifest.updater_allowlist,
    terraform_data.updater_admission_checks,
  ]
}

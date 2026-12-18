# Terraform-owned enforcing ValidatingAdmissionPolicy fencing mutations by the
# release applier ServiceAccount across this install's platform namespaces.
locals {
  updater_applier_fence_policy_name = "allodium-updater-applier-fence.${kubernetes_namespace.pl_updater.metadata[0].name}"
  updater_applier_username          = "system:serviceaccount:${kubernetes_namespace.pl_updater.metadata[0].name}:${local.updater_applier_service_account_name}"

  issuer_signing_key_secret_names   = distinct(compact([var.issuer_signing_key_secret_name, "issuer-signing-keys", "issuer-signing-key"]))
  privileged_sa_allow_keys          = { for k, v in local.privileged_service_accounts : k => "${v.namespace}__${v.component}" }
  allowed_projected_token_audiences = ["allodium-issuer-machine", "allodium-rule-bundle"]

  # The release verifier renders first-party images as <registry>/<name>, with
  # this default when updater_image_registry is empty, so the issuer's pods run
  # from exactly this repository.
  first_party_image_registry = var.updater_image_registry != "" ? var.updater_image_registry : "ghcr.io/allodium-co/dataplane"
  issuer_image_repository    = "${local.first_party_image_registry}/issuer"

  pod_spec_fence_cel = yamldecode(templatefile("${path.module}/files/pod-spec-fence-cel.yaml.tftpl", {
    issuer_namespace                 = kubernetes_namespace.pl_issuer.metadata[0].name
    signing_key_secrets_cel          = jsonencode(local.issuer_signing_key_secret_names)
    privileged_sa_cel_map            = jsonencode(local.privileged_sa_allow_keys)
    allowed_token_audiences_cel      = jsonencode(local.allowed_projected_token_audiences)
    spark_driver_service_account_key = local.spark_driver_service_account_key
    spark_allowed_digests_cel        = jsonencode(var.updater_spark_allowed_digests)
    issuer_repository                = local.issuer_image_repository
  }))

  updater_applier_fence_base = yamldecode(templatefile("${path.module}/files/updater-applier-fence-policy.yaml.tftpl", {
    policy_name          = local.updater_applier_fence_policy_name
    applier_username     = local.updater_applier_username
    issuer_namespace     = kubernetes_namespace.pl_issuer.metadata[0].name
    storage_namespace    = kubernetes_namespace.pl_storage.metadata[0].name
    compute_namespace    = kubernetes_namespace.pl_compute.metadata[0].name
    issuer_release_name  = "allodium-dataplane-issuer"
    storage_release_name = "allodium-dataplane-storage"
    compute_release_name = "allodium-dataplane-compute"
  }))

  updater_applier_fence_policy_manifest = merge(local.updater_applier_fence_base, {
    spec = merge(local.updater_applier_fence_base.spec, {
      variables   = concat(local.updater_applier_fence_base.spec.variables, local.pod_spec_fence_cel.variables)
      validations = concat(local.updater_applier_fence_base.spec.validations, local.pod_spec_fence_cel.validations)
    })
  })
}

resource "kubernetes_manifest" "updater_applier_fence_policy" {
  manifest = local.updater_applier_fence_policy_manifest

  field_manager {
    name            = "allodium-dataplane-updater"
    force_conflicts = true
  }

  lifecycle {
    # The fence refuses any pod that reads a signing-key Secret into a variable,
    # and the issuer reads the client secret that way. Sharing one Secret would
    # only show when a release is applied, so the plan refuses it.
    precondition {
      condition     = var.idp == null ? true : !contains(local.issuer_signing_key_secret_names, var.idp.client_secret_ref.name)
      error_message = "idp.client_secret_ref.name must not name the Secret that holds the issuer's signing key (issuer_signing_key_secret_name, issuer-signing-keys or issuer-signing-key). Keep the identity provider's client secret in a Secret of its own."
    }
  }
}

resource "kubernetes_manifest" "updater_applier_fence_policy_binding" {
  manifest = {
    apiVersion = "admissionregistration.k8s.io/v1"
    kind       = "ValidatingAdmissionPolicyBinding"
    metadata = {
      name = local.updater_applier_fence_policy_name
    }
    spec = {
      policyName        = local.updater_applier_fence_policy_name
      validationActions = ["Deny"]
      paramRef = {
        name                    = local.updater_allowlist_name
        namespace               = kubernetes_namespace.pl_updater.metadata[0].name
        parameterNotFoundAction = "Deny"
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
    kubernetes_manifest.updater_applier_fence_policy,
    kubernetes_manifest.updater_allowlist,
  ]
}

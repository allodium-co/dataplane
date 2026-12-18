# How the image-digests and pod fence bindings enforce, and the plan-time check
# that guards the switch to Deny: it must not leave a running platform pod
# unable to restart. Once Deny is in force, a pod whose release was revoked is
# meant to keep running until its next restart, so later plans don't check.
locals {
  # The same file the repository's tests bind the policies with.
  updater_admission_binding = jsondecode(file("${path.module}/files/updater-admission-enforcement.json"))[var.updater_admission_enforcement]

  spark_service_account_names = [
    kubernetes_service_account.spark_driver.metadata[0].name,
    kubernetes_service_account.spark_executor.metadata[0].name,
  ]
  spark_driver_service_account_key = "${kubernetes_namespace.pl_compute.metadata[0].name}/${kubernetes_service_account.spark_driver.metadata[0].name}"

  # What the cluster holds now, read at plan time. The provider returns a field
  # an object lacks as null, not as absent.
  updater_admission_pod_objects = flatten([
    for ns in sort(keys(data.kubernetes_resources.updater_admission_pods)) :
    data.kubernetes_resources.updater_admission_pods[ns].objects
  ])
  updater_admission_allowlist_spec = try(data.kubernetes_resources.updater_admission_allowlist.objects[0].spec, {})
  # A list without spec.extra reads as a null list, which compact and flatten
  # refuse.
  updater_admission_extra = try(local.updater_admission_allowlist_spec.extra, null) == null ? [] : try(local.updater_admission_allowlist_spec.extra, [])
  # The validationActions of the live image-digests binding; none before it
  # exists.
  updater_admission_live_actions = compact(flatten([try(data.kubernetes_resources.updater_admission_live_binding.objects[0].spec.validationActions, [])]))

  updater_admission_switching_to_deny = var.updater_admission_enforcement == "Deny" && !contains(local.updater_admission_live_actions, "Deny")

  # Each running pod as the two policies see it. A pod that has finished or is
  # being deleted is not started again, so it can't be refused.
  updater_admission_running_pods = [
    for p in local.updater_admission_pod_objects : {
      namespace = p.metadata.namespace
      name      = p.metadata.name
      component = try(coalesce(
        try(p.metadata.labels["app.kubernetes.io/component"], null),
        try(p.metadata.labels["app.kubernetes.io/name"], null),
        try(p.metadata.labels["spark-role"], null),
      ), "default")
      service_account = try(coalesce(try(p.spec.serviceAccountName, null), try(p.spec.serviceAccount, null)), "")
      # A tag-only image has no digest and is never on the list.
      digests = [
        for image in concat(
          try([for c in p.spec.containers : c.image], []),
          try([for c in p.spec.initContainers : c.image], []),
          try([for c in p.spec.ephemeralContainers : c.image], []),
        ) : try(regex("^[^@\\s]+@(sha256:[0-9a-f]{64})$", image)[0], "")
      ]
    }
    if !contains(["Succeeded", "Failed"], try(coalesce(p.status.phase, ""), "")) && try(p.metadata.deletionTimestamp, null) == null
  ]

  # The rules of files/updater-image-digests-policy.yaml.tftpl and of the
  # privileged-ServiceAccount rule in files/pod-spec-fence-cel.yaml.tftpl.
  updater_admission_refused_pods = [
    for p in local.updater_admission_running_pods : "${p.namespace}/${p.name}"
    if anytrue([
      for d in p.digests : d == "" || !contains(concat(
        compact(flatten([try(local.updater_admission_allowlist_spec.verified["${p.namespace}__${p.component}"], [])])),
        local.updater_admission_extra,
        p.namespace == var.compute_namespace && contains(local.spark_service_account_names, p.service_account) ? var.updater_spark_allowed_digests : [],
      ), d)
      ]) || (
      contains(keys(local.privileged_service_accounts), "${p.namespace}/${p.service_account}") && anytrue([
        for d in p.digests : !contains(concat(
          compact(flatten([try(local.updater_admission_allowlist_spec.verified[local.privileged_sa_allow_keys["${p.namespace}/${p.service_account}"]], [])])),
          "${p.namespace}/${p.service_account}" == local.spark_driver_service_account_key ? var.updater_spark_allowed_digests : [],
        ), d)
      ])
    )
  ]
}

# The reads name their namespace, and the binding, by the inputs: a reference to the namespace
# resource would put them off to the apply whenever the namespace changes, and
# the check with them. A namespace that doesn't exist yet has no pods.
data "kubernetes_resources" "updater_admission_pods" {
  for_each = toset([var.issuer_namespace, var.storage_namespace, var.compute_namespace])

  api_version = "v1"
  kind        = "Pod"
  namespace   = each.key
}

data "kubernetes_resources" "updater_admission_live_binding" {
  api_version    = "admissionregistration.k8s.io/v1"
  kind           = "ValidatingAdmissionPolicyBinding"
  field_selector = "metadata.name=allodium-updater-image-digests.${var.updater_namespace}"
}

# Without its CRD this read fails with a message that names no remedy, so it
# waits for the check that does.
data "kubernetes_resources" "updater_admission_allowlist" {
  api_version    = "lakehouse.allodium.dev/v1alpha1"
  kind           = "ImageAllowList"
  namespace      = var.updater_namespace
  field_selector = "metadata.name=${local.updater_allowlist_name}"

  depends_on = [
    terraform_data.install_checks,
  ]
}

# The bindings wait for this, so a plan that would switch them to Deny over
# pods they would refuse at their next restart fails before anything changes.
# A plan that keeps Deny in force isn't checked. A fresh install has no pods
# and passes: the release verifier lists the release before the applier starts
# any of its pods.
resource "terraform_data" "updater_admission_checks" {
  lifecycle {
    precondition {
      condition     = !local.updater_admission_switching_to_deny || length(local.updater_admission_refused_pods) == 0
      error_message = "updater_admission_enforcement is \"Deny\" and admission does not refuse yet, but running pods in the platform namespaces use image digests the image allow-list does not hold for them, so admission would refuse them at their next restart: ${join(", ", slice(local.updater_admission_refused_pods, 0, min(5, length(local.updater_admission_refused_pods))))}${length(local.updater_admission_refused_pods) > 5 ? " and ${length(local.updater_admission_refused_pods) - 5} more" : ""}. Wait until the release verifier lists the installed release (kubectl get imageallowlist -n ${var.updater_namespace} -o yaml shows it under spec.verified), or set updater_admission_enforcement = \"Warn\" and apply."
    }
  }
}

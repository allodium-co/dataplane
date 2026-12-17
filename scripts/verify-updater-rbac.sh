#!/usr/bin/env bash
# verify-updater-rbac.sh — live check of what the updater's ServiceAccounts,
# release-verifier, release-applier and await-install, may and may not do on a
# cluster.
#
# It authenticates as each account with a short-lived token of its own and checks:
#   - every right in terraform/modules/data-plane/files/updater-rbac.json is held;
#   - Secrets, RBAC, impersonation, tokens, pods, the updater's own objects and
#     cluster-scoped objects are out of reach, as is the other tenant;
#   - the updater namespace refuses a pod with any image but the pinned one;
#   - only Kubernetes itself, cluster administrators and the subjects named in
#     TRUSTED_SUBJECTS can act as the applier or as await-install.
# It changes nothing: it creates access reviews, dry-run pods and tokens.
#
# Usage: scripts/verify-updater-rbac.sh <tenant> [other-tenant]
#        make verify-updater-rbac TENANT=acme [OTHER_TENANT=globex]
#
# Optional env:
#   OTHER_TENANT         second tenant, for the isolation checks (default: another
#                        updater namespace found on the cluster)
#   ALLOW_SINGLE_TENANT  1 skips the isolation checks when there is no other tenant
#   TRUSTED_SUBJECTS     subjects that may act as the applier because whoever runs
#                        the cluster trusts them like an administrator, such as an
#                        operator that creates tokens in every namespace. Comma
#                        separated, as this check names them:
#                        "ServiceAccount external-secrets/external-secrets"
#   UPDATER_NS, ISSUER_NS, STORAGE_NS, COMPUTE_NS
#                        the tenant's namespaces (default: tenant-<tenant>-<role>)
#   KUBE_CONTEXT         kubectl context (default: current context)
#
# Requires kubectl, jq, and a context that is cluster administrator.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE_FILES="$REPO_ROOT/terraform/modules/data-plane/files"
RBAC_JSON="$MODULE_FILES/updater-rbac.json"
SELF_DIGEST_POLICY="$MODULE_FILES/updater-self-digest-policy.yaml.tftpl"

VERIFIER="release-verifier"
APPLIER="release-applier"
WAITER="await-install"
PROBES_PER_REQUEST=250
FAILURES=0

kctl() {
  if [ -n "${KUBE_CONTEXT:-}" ]; then
    kubectl --context "$KUBE_CONTEXT" "$@"
  else
    kubectl "$@"
  fi
}

pass() { printf "  \033[32mPASS\033[0m  %s\n" "$*"; }
fail() { printf "  \033[31mFAIL\033[0m  %s\n" "$*" >&2; FAILURES=$((FAILURES + 1)); }
note() { printf "  NOTE  %s\n" "$*"; }
section() { echo "" && echo "── $* ──"; }
die() { echo "verify-updater-rbac: $*" >&2; exit 1; }

# Prints PASS, FAIL and NOTE lines from a file of "<level><tab><text>".
report() {
  local level text
  while IFS=$'\t' read -r level text; do
    case "$level" in
      SECTION) section "$text" ;;
      PASS) pass "$text" ;;
      NOTE) note "$text" ;;
      *) fail "$text" ;;
    esac
  done <"$1"
}

# ── Pure logic: JSON in, JSON or report lines out, no cluster ────────────────

# Every probe, as one JSON array. stdin: updater-rbac.json. $1: the tenants, as
# [{updater, platform: {issuer, storage, compute}}]; the first one is checked in
# full, a second one only for isolation.
build_probes() {
  jq --argjson tenants "$1" --arg verifier "$VERIFIER" --arg applier "$APPLIER" --arg waiter "$WAITER" '
    def split_resource: split("/") | {resource: .[0], subresource: (.[1] // "")};
    def probe($section; $as; $expect; $ns; $group; $resource; $name; $verb):
      ($resource | split_resource)
        + {section: $section, as: $as, expect: $expect, ns: $ns, group: $group, name: $name, verb: $verb};
    def granted($section; $as; $ns; $rules):
      $rules[] as $r | $r.apiGroups[] as $g | $r.resources[] as $res
        | ($r.resourceNames // [""])[] as $name | $r.verbs[] as $verb
        | probe($section; $as; "yes"; $ns; $g; $res; $name; $verb);
    def denied($section; $as; $namespaces; $group; $resources; $verbs):
      $namespaces[] as $ns | $resources[] as $res | $verbs[] as $verb
        | probe($section; $as; "no"; $ns; $group; ($res | split(":")[0]); ($res | split(":")[1] // ""); $verb);

    . as $rbac
    | $tenants[0] as $t
    | [$t.platform[]] as $platform
    | ([$t.updater] + $platform) as $own
    | ["create", "update", "patch", "delete"] as $write
    | (["get", "list", "watch"] + $write) as $all
    | "\($t.updater)/\($verifier)" as $v
    | "\($t.updater)/\($applier)" as $a
    | "\($t.updater)/\($waiter)" as $w
    | "lakehouse.allodium.dev" as $crd
    | [
        granted("01 Allowed in the updater namespace"; $v; $t.updater; $rbac.verifier_updater),
        granted("01 Allowed in the updater namespace"; $a; $t.updater; $rbac.applier_updater),
        granted("01 Allowed in the updater namespace"; $w; $t.updater; $rbac.install_wait),
        ($platform[] as $ns
          | granted("02 Allowed in the platform namespaces"; $v; $ns; $rbac.verifier_platform),
            granted("02 Allowed in the platform namespaces"; $a; $ns; $rbac.applier_platform)),

        (($v, $a) as $as
          | denied("03 Denied: Secrets"; $as; $own + ["allodium-controlplane", "kube-system", ""]; ""; ["secrets"]; $all),
            denied("04 Denied: RBAC, impersonation and tokens"; $as; $own + [""]; "rbac.authorization.k8s.io";
              ["roles", "rolebindings"]; $write + ["bind", "escalate"]),
            denied("04 Denied: RBAC, impersonation and tokens"; $as; [""]; "rbac.authorization.k8s.io";
              ["clusterroles", "clusterrolebindings"]; $write + ["bind", "escalate"]),
            denied("04 Denied: RBAC, impersonation and tokens"; $as; $own + ["kube-system", ""]; ""; ["serviceaccounts"]; ["impersonate"]),
            denied("04 Denied: RBAC, impersonation and tokens"; $as; [""]; ""; ["users", "groups"]; ["impersonate"]),
            denied("04 Denied: RBAC, impersonation and tokens"; $as; $own + ["kube-system", ""]; ""; ["serviceaccounts/token"]; ["create"]),
            denied("04 Denied: RBAC, impersonation and tokens"; $as; $own; ""; ["serviceaccounts"]; $write),
            denied("05 Denied: pods"; $as; $own; ""; ["pods"]; ["create"]),
            denied("05 Denied: pods"; $as; $own; ""; ["pods/exec", "pods/attach"]; ["get", "create"]),
            denied("05 Denied: pods"; $as; $own; ""; ["pods/log"]; ["get"]),
            denied("05 Denied: pods"; $as; $own; ""; ["pods/ephemeralcontainers"]; ["update", "patch"]),
            denied("06 Denied: cluster-scoped objects"; $as; [""]; ""; ["nodes", "namespaces"]; ["get", "list"] + $write),
            denied("06 Denied: cluster-scoped objects"; $as; [""]; "rbac.authorization.k8s.io"; ["clusterroles"]; ["get", "list"]),
            denied("06 Denied: cluster-scoped objects"; $as; [""]; "admissionregistration.k8s.io";
              ["validatingadmissionpolicies", "validatingadmissionpolicybindings"]; ["get", "list"] + $write),
            denied("06 Denied: cluster-scoped objects"; $as; [""]; "apiextensions.k8s.io"; ["customresourcedefinitions"]; ["get", "list"] + $write),
            denied("07 Denied: workloads in the updater namespace"; $as; [$t.updater]; "apps";
              ["deployments", "statefulsets", "daemonsets", "replicasets"]; $write),
            denied("07 Denied: workloads in the updater namespace"; $as; [$t.updater]; "batch"; ["jobs", "cronjobs"]; $write),
            denied("07 Denied: workloads in the updater namespace"; $as; [$t.updater]; "networking.k8s.io"; ["networkpolicies"]; $write),
            denied("07 Denied: workloads in the updater namespace"; $as; [$t.updater]; ""; ["pods", "services", "configmaps"]; $write),
            denied("08 Denied: what decides a release"; $as; [$t.updater]; ""; ["configmaps:install-config"]; ["list", "watch"] + $write),
            denied("08 Denied: what decides a release"; $as; [$t.updater]; ""; ["configmaps:updater-pinned-root"]; $all),
            denied("08 Denied: what decides a release"; $as; [$t.updater]; $crd; ["releaseapprovals"]; $write)),

        denied("08 Denied: what decides a release"; $a; [$t.updater]; $crd;
          ["releases", "releases/status", "imageallowlists", "imageallowlists:image-digest-allowlist"]; $write),
        denied("08 Denied: what decides a release"; $a; [$t.updater]; $crd; ["platformstates", "platformstates:platform"]; ["update", "patch", "delete"]),
        denied("09 Denied to the applier in the platform namespaces"; $a; $platform; "apps";
          ["deployments/scale", "statefulsets/scale", "replicasets/scale", "deployments/status", "statefulsets/status"]; ["get", "update", "patch"]),
        denied("09 Denied to the applier in the platform namespaces"; $a; $platform; "batch"; ["jobs/status", "cronjobs/status"]; ["get", "update", "patch"]),
        denied("09 Denied to the applier in the platform namespaces"; $a; $platform; "";
          ["pods/status", "services/status", "persistentvolumeclaims/status"]; ["get", "update", "patch"]),
        denied("09 Denied to the applier in the platform namespaces"; $a; $platform; "policy"; ["poddisruptionbudgets/status"]; ["get", "update", "patch"]),
        denied("09 Denied to the applier in the platform namespaces"; $a; $platform; "networking.k8s.io"; ["ingresses"]; $all),
        denied("09 Denied to the applier in the platform namespaces"; $a; $platform; "networking.k8s.io"; ["ingresses/status"]; ["update", "patch"]),
        denied("09 Denied to the applier in the platform namespaces"; $a; $platform; ""; ["persistentvolumeclaims"]; ["update", "patch", "delete"]),

        denied("08 Denied: what decides a release"; $v; [$t.updater]; $crd; ["releases", "releases/status"]; ["delete", "deletecollection"]),
        denied("08 Denied: what decides a release"; $v; [$t.updater]; $crd; ["imageallowlists"]; ["list", "watch", "create", "delete"]),
        denied("08 Denied: what decides a release"; $v; [$t.updater]; $crd; ["imageallowlists:other-allowlist"]; ["get", "update", "patch", "delete"]),
        denied("08 Denied: what decides a release"; $v; [$t.updater]; $crd; ["platformstates:platform"]; $write),
        denied("08 Denied: what decides a release"; $v; [$t.updater]; $crd; ["platformstates/status"]; ["update", "patch"]),
        denied("08 Denied: what decides a release"; $v; [$t.updater]; ""; ["configmaps:image-digest-allowlist"]; ["get", "update", "patch", "delete"]),
        denied("10 Denied to the verifier in the platform namespaces"; $v; $platform; "apps";
          ["deployments", "statefulsets", "daemonsets", "replicasets"]; $write),
        denied("10 Denied to the verifier in the platform namespaces"; $v; $platform; "apps"; ["deployments/scale", "statefulsets/scale"]; ["update", "patch"]),
        denied("10 Denied to the verifier in the platform namespaces"; $v; $platform; "batch"; ["jobs", "cronjobs"]; $write),
        denied("10 Denied to the verifier in the platform namespaces"; $v; $platform; "networking.k8s.io"; ["networkpolicies", "ingresses"]; $write),
        denied("10 Denied to the verifier in the platform namespaces"; $v; $platform; "policy"; ["poddisruptionbudgets"]; $write),
        denied("10 Denied to the verifier in the platform namespaces"; $v; $platform; ""; ["pods", "services", "configmaps", "persistentvolumeclaims"]; $write),

        (if ($tenants | length) < 2 then empty else
          ([$tenants[0], $tenants[1]], [$tenants[1], $tenants[0]]) as [$from, $to]
          | ($verifier, $applier, $waiter) as $account
          | ([$to.updater] + [$to.platform[]]) as $theirs
          | ["get", "list", "create", "patch", "delete"] as $verbs
          | denied("11 Denied: the other tenant"; "\($from.updater)/\($account)"; $theirs; "apps"; ["deployments"]; $verbs),
            denied("11 Denied: the other tenant"; "\($from.updater)/\($account)"; $theirs; ""; ["configmaps", "secrets"]; $verbs),
            denied("11 Denied: the other tenant"; "\($from.updater)/\($account)"; $theirs; $crd; ["platformstates", "releases"]; $verbs)
        end)
      ]
    # await-install gets every question the other two get, and no for an answer
    # except to its own one right.
    | [.[] | select(.as == $w and .expect == "yes") | del(.section, .expect)] as $its_own
    | . + [.[] | select((.as == $v or .as == $a) and (.section | startswith("11 ") | not))
        | . + {section: "12 Denied to await-install: everything else", as: $w, expect: "no"}
        | select(del(.section, .expect) as $probe | $its_own | index([$probe]) == null)]
    | unique'
}

# The accounts the probes run as. stdin: the probes.
probe_accounts() { jq -r '[.[].as] | unique[]'; }

# A List of SelfSubjectAccessReviews for one slice of one account's probes.
# stdin: the probes. $1: account, $2: first probe, $3: number of probes.
access_reviews() {
  jq --arg as "$1" --argjson from "$2" --argjson count "$3" '
    map(select(.as == $as))[$from:$from + $count]
    | {apiVersion: "v1", kind: "List", items: map({
        apiVersion: "authorization.k8s.io/v1",
        kind: "SelfSubjectAccessReview",
        spec: {resourceAttributes: {namespace: .ns, verb, group, resource, subresource, name}}
      })}'
}

# Report lines for one account. stdin: the probes. $1: account, $2: file with
# the answered reviews. A probe passes only on an explicit yes or no: a missing
# answer, or one with an evaluation error, is a failure whatever was expected.
judge_answers() {
  jq -r --arg as "$1" --slurpfile answers "$2" '
    def key: [.namespace // .ns // "", .verb, .group // "", .resource, .subresource // "", .name // ""] | tojson;
    def where: if . == "" then "cluster-wide" else "-n \(.)" end;
    def what:
      .resource + (if .subresource == "" then "" else "/\(.subresource)" end)
      + (if .group == "" then "" else ".\(.group)" end)
      + (if .name == "" then "" else " \(.name)" end);
    ([$answers[] | if .kind == "List" then .items[] else . end
      | {key: (.spec.resourceAttributes | key), value: (
          if (.status.evaluationError // "") != "" then "error: \(.status.evaluationError)"
          elif .status.allowed == true then "yes"
          elif .status.allowed == false then "no"
          else "error: no verdict" end)}]
      | from_entries) as $said
    | map(select(.as == $as) | . + {got: ($said[key] // "error: the API server did not answer")})
    | (map(select(.got == .expect)) | group_by([.section, .ns, .group, .resource, .subresource, .name, .expect])[]
        | "\(.[0].section)\tPASS\t\($as): \(map(.verb) | join(",")) \(.[0] | what) \(.[0].ns | where) → \(.[0].got)"),
      (.[] | select(.got != .expect)
        | "\(.section)\tFAIL\t\($as): \(.verb) \(what) \(.ns | where) → \(.got)  (expected: \(.expect))")'
}

# Report lines for probes of a resource the API server doesn't have. An access
# review answers "no" for those, which would look like a denial. stdin: the
# probes. $1: file with the APIResourceLists.
judge_resources() {
  jq -r --slurpfile lists "$1" '
    ([$lists[] | (.groupVersion | if contains("/") then split("/")[0] else "" end) as $group
      | .resources[] | "\($group) \(.name)"]) as $known
    | [.[] | select(.verb != "impersonate" or .resource == "serviceaccounts")
        | "\(.group) \(.resource)\(if .subresource == "" then "" else "/\(.subresource)" end)"]
    | unique - $known
    | .[] | "FAIL\tthe API server has no resource \(split(" ") | .[1] + (if .[0] == "" then "" else ".\(.[0])" end)), so its probes prove nothing"'
}

# Report lines for every subject that can act as the applier or as await-install
# in the updater namespace: one check, since being in one namespace they share
# most of the ways. $1: file with that namespace's Roles and RoleBindings,
# $2: file with the ClusterRoles and ClusterRoleBindings, $3: the updater namespace.
# $4: the trusted subjects, comma separated. "strict" permissions fail for anyone
# but Kubernetes itself, cluster administrators and those; the others are
# roundabout ways, which are listed to judge.
judge_applier_impostors() {
  jq -nr --slurpfile own "$1" --slurpfile cluster "$2" --arg ns "$3" --arg trusted "$4" --arg applier "$APPLIER" --arg waiter "$WAITER" '
    def covers($wanted): (. // []) | any(. == "*" or . == $wanted);
    def covers_resource($wanted):
      ($wanted | split("/")[1] // "") as $sub
      | (. // []) | any(. == "*" or . == $wanted or ($sub != "" and . == "*/\($sub)"));
    def names_reach($names): (.resourceNames // []) as $only
      | ($names == null) or ($only == []) or any($only[]; . as $n | any($names[]; . == $n));

    [$applier, $waiter] as $accounts
    | ($accounts | map("system:serviceaccount:\($ns):\(.)")) as $usernames
    | ($accounts | join(" or ")) as $either
    | [
        {g: "", r: "pods", v: ["create"]},
        (("deployments", "replicasets", "statefulsets", "daemonsets") | {g: "apps", r: ., v: ["create", "update", "patch"]}),
        {g: "", r: "replicationcontrollers", v: ["create", "update", "patch"]},
        (("jobs", "cronjobs") | {g: "batch", r: ., v: ["create", "update", "patch"]}),
        {g: "", r: "serviceaccounts/token", v: ["create"], names: $accounts},
        {g: "", r: "serviceaccounts", v: ["impersonate"], names: $accounts},
        {g: "", r: "users", v: ["impersonate"], names: $usernames, cluster_only: true},
        {g: "", r: "groups", v: ["impersonate"], cluster_only: true},
        (("pods/exec", "pods/attach") | {g: "", r: ., v: ["get", "create"]}),
        {g: "", r: "pods/ephemeralcontainers", v: ["update", "patch"]}
      ] as $strict
    | [
        {g: "", r: "secrets", v: ["create", "update", "patch"], why: "a token Secret for either account, with help from someone who can read it"},
        {g: "", r: "nodes/proxy", v: ["get", "create"], why: "exec through the kubelet", cluster_only: true},
        (("roles", "clusterroles") | {g: "rbac.authorization.k8s.io", r: ., v: ["bind", "escalate"], why: "granting itself more"})
      ] as $roundabout
    | def holds($permissions; $cluster_wide):
        . as $rules | [$permissions[] | . as $p
          | select($cluster_wide or ($p.cluster_only | not))
          | [$p.v[] | . as $verb | select(any($rules[];
              (.apiGroups | covers($p.g)) and (.resources | covers_resource($p.r)) and (.verbs | covers($verb)) and names_reach($p.names)))]
          | select(. != []) | "\(join(",")) \($p.r)\(if $p.why then " (\($p.why))" else "" end)"];
      # Kubernetes writes a lasting token into a Secret that names an account, so
      # creating one and reading it back is a token for that account.
      def makes_token_secrets:
        . as $rules
        | def may($verb): any($rules[]; (.apiGroups | covers("")) and (.resources | covers_resource("secrets"))
            and (.verbs | covers($verb)) and ($verb == "create" or (.resourceNames // []) == []));
        if may("create") and (may("get") or may("list") or may("watch")) then ["create and read secrets"] else [] end;
      def subject:
        if .kind == "ServiceAccount" then "ServiceAccount \(.namespace // "")/\(.name)" else "\(.kind) \(.name)" end;
      ($trusted | split(",") | map(gsub("^ +| +$"; "")) | map(select(. != ""))) as $trusted_subjects
    | def of_kubernetes($b):
        (.kind == "Group" and .name == "system:masters")
        or ($b.kind == "ClusterRoleBinding" and (
          ($b.metadata.name | startswith("system:controller:"))
            and ((.kind == "ServiceAccount" and .namespace == "kube-system")
              or (.kind == "User" and (.name | startswith("system:serviceaccount:kube-system:"))))
          or (.kind == "User" and (.name | . == "system:kube-controller-manager" or . == "system:kube-scheduler"))));
      def an_administrator($b): $b.kind == "ClusterRoleBinding" and $b.roleRef.name == "cluster-admin";
      def a_node: .kind == "Group" and .name == "system:nodes";

      ([$own[].items[]?, $cluster[].items[]?]) as $objects
    | [$objects[] | select(.kind == "Role" or .kind == "ClusterRole")] as $roles
    | [$objects[] | select((.kind == "RoleBinding" and .metadata.namespace == $ns) or .kind == "ClusterRoleBinding")] as $bindings
    | (if any($bindings[]; .kind == "ClusterRoleBinding") and any($bindings[]; .kind == "RoleBinding") and $roles != []
       then empty
       else "FAIL\tno RoleBindings in \($ns) or no ClusterRoleBindings were read, so nothing shows who can act as \($either)" end),
      ([$bindings[] | . as $b
        | ([$roles[] | select(.kind == $b.roleRef.kind and .metadata.name == $b.roleRef.name) | .rules[]?]) as $rules
        | ($rules | holds($strict; $b.kind == "ClusterRoleBinding") + makes_token_secrets) as $direct
        | ($rules | holds($roundabout; $b.kind == "ClusterRoleBinding")) as $indirect
        | $b.subjects[]? | . as $s
        | "\($s | subject), bound by \($b.kind) \($b.metadata.name) to \($b.roleRef.kind) \($b.roleRef.name)" as $who
        | if ($s | of_kubernetes($b)) then {level: "ok"}
          elif ($s | an_administrator($b)) then {level: "NOTE", text: "\($s | subject) is a cluster administrator, through \($b.metadata.name)"}
          elif $direct != [] and ($trusted_subjects | index($s | subject)) then {level: "NOTE", text: "\($who), is trusted to act as \($either): \($direct | join("; "))"}
          elif $direct != [] and ($s | a_node) then {level: "NOTE", text: "nodes, through \($b.metadata.name), may: \($direct | join("; "))"}
          elif $direct != [] then {level: "FAIL", text: "\($who), can act as \($either): \($direct | join("; "))"}
          elif $indirect != [] then {level: "NOTE", text: "\($who), has a roundabout way to act as \($either): \($indirect | join("; "))"}
          else {level: "ok"} end] as $verdicts
       | ($verdicts[] | select(.level != "ok") | "\(.level)\t\(.text)"),
         (if any($verdicts[]; .level == "FAIL") then empty
          else "PASS\tbeyond Kubernetes itself and the subjects noted above, nobody can act as \($either) (\($verdicts | length) subjects of \($bindings | length) bindings checked)" end))'
}

# Report lines on the cluster-scoped policies of both tenants. $1: file with the
# policies and bindings, $2: the tenants, $3: the expected name prefixes as JSON.
judge_tenant_policies() {
  jq -r --argjson tenants "$2" --argjson expected "$3" '
    def namespaces: [.updater, .platform[]];
    def mentions($name): [.. | strings] | any(test("(^|[^a-z0-9-])\($name)($|[^a-z0-9-])"));
    .items as $items
    | [$tenants[0], $tenants[1]], [$tenants[1], $tenants[0]]
    | . as [$own, $other]
    | ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding") as $kind
    | $expected[] as $prefix
    | "\($prefix).\($own.updater)" as $name
    | [$items[] | select(.kind == $kind and .metadata.name == $name)] as $found
    | if $found == [] then "FAIL\t\($kind) \($name) does not exist"
      else ($found[0] | del(.metadata.managedFields) | . as $object
        | [$other | namespaces[] | . as $ns | select($object | mentions($ns))] as $foreign
        | if $foreign != [] then "FAIL\t\($kind) \($name) refers to the other tenant: \($foreign | join(", "))"
          elif $kind == "ValidatingAdmissionPolicyBinding" and .spec.policyName != $name then "FAIL\t\($kind) \($name) binds \(.spec.policyName)"
          else "PASS\t\($kind) \($name) is the tenant'"'"'s own" end)
      end' "$1"
}

# A pod that meets the restricted Pod Security level and asks for nothing, so
# that only its image can be a reason to refuse it. $1: image.
probe_pod() {
  jq -n --arg image "$1" '{
    apiVersion: "v1", kind: "Pod",
    metadata: {name: "verify-updater-image"},
    spec: {
      automountServiceAccountToken: false,
      restartPolicy: "Never",
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: "RuntimeDefault"}},
      containers: [{
        name: "main", image: $image,
        resources: {requests: {cpu: "10m", memory: "16Mi"}, limits: {cpu: "10m", memory: "16Mi"}},
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
      }]
    }
  }'
}

# ── Cluster access ───────────────────────────────────────────────────────────

kubeconfig_of() { echo "$WORK/kubeconfig.${1//\//.}"; }

as_account() {
  local account="$1"
  shift
  kubectl --kubeconfig "$(kubeconfig_of "$account")" "$@"
}

# Writes a kubeconfig with nothing but the cluster's address, its CA and a token
# of the account. A token passed beside a context that has a client certificate
# is ignored: the API server goes by the certificate, and every probe would then
# be answered for the administrator.
log_in() {
  local account="$1" config token who
  local ns="${account%%/*}" sa="${account##*/}"
  config="$(kubeconfig_of "$account")"
  token="$config.token"
  kctl create token "$sa" -n "$ns" --duration=10m >"$token" \
    || die "no token for ServiceAccount $account: is this module version applied to that tenant?"
  kctl config view --raw --minify --flatten -o json | jq --rawfile token "$token" '
    {
      apiVersion: "v1", kind: "Config",
      clusters: [{name: "cluster", cluster: (.clusters[0].cluster
        | {server, "certificate-authority-data", "tls-server-name"} | with_entries(select(.value != null)))}],
      users: [{name: "account", user: {token: ($token | rtrimstr("\n"))}}],
      contexts: [{name: "account", context: {cluster: "cluster", user: "account"}}],
      "current-context": "account"
    }' >"$config"
  rm -f "$token"
  who="$(as_account "$account" auth whoami -o 'jsonpath={.status.userInfo.username}')" \
    || die "the API server does not accept the token of $account"
  [ "$who" = "system:serviceaccount:$ns:$sa" ] \
    || die "the token of $account authenticates as $who"
  pass "authenticated as $who"
}

# The other tenant's JSON, from its updater namespace and the label its platform
# namespaces carry.
tenant_by_updater() {
  local updater="$1" names
  names="$(kctl get namespaces -l "allodium.io/updater=$updater" -o json)" || return 1
  jq -e --arg updater "$updater" '
    [.items[].metadata.name] | select(length == 3) | {updater: $updater, platform: {a: .[0], b: .[1], c: .[2]}}' <<<"$names"
}

find_other_updater() {
  if [ -n "$OTHER_TENANT" ]; then
    echo "tenant-${OTHER_TENANT}-updater"
    return
  fi
  kctl get namespaces -l allodium.io/updater-namespace=true -o json \
    | jq -r --arg own "$UPDATER_NS" '[.items[].metadata.name | select(. != $own)] | sort | .[0] // ""'
}

read_resources() {
  local group version path groups
  groups="$(kctl get --raw /apis)" || return 1
  for group in $(jq -r '[.[].group] | unique[] | if . == "" then "core" else . end' "$WORK/probes.json"); do
    path=/api/v1
    if [ "$group" != core ]; then
      version="$(jq -r --arg group "$group" '.groups[] | select(.name == $group) | .preferredVersion.groupVersion' <<<"$groups")"
      [ -n "$version" ] || continue
      path="/apis/$version"
    fi
    kctl get --raw "$path" || return 1
  done
}

ask_everything() {
  local account total from slice n=0
  for account in $(probe_accounts <"$WORK/probes.json"); do
    total="$(jq --arg as "$account" 'map(select(.as == $as)) | length' "$WORK/probes.json")"
    from=0
    while [ "$from" -lt "$total" ]; do
      slice="$WORK/answers.${account//\//.}.$from"
      access_reviews "$account" "$from" "$PROBES_PER_REQUEST" <"$WORK/probes.json" >"$slice.request"
      # An incomplete answer is left to judge_answers, which fails every probe
      # that has no verdict.
      { as_account "$account" create --validate=false -o json -f "$slice.request" >"$slice.json" 2>"$slice.err" || true; } &
      from=$((from + PROBES_PER_REQUEST))
      n=$((n + 1))
    done
  done
  wait
  echo "  asked $(jq length "$WORK/probes.json") questions in $n requests"
  cat "$WORK"/answers.*.err >&2
}

check_rights() {
  local account
  if ! read_resources >"$WORK/resources.json"; then
    fail "the API server's resource lists cannot be read"
  fi
  judge_resources "$WORK/resources.json" <"$WORK/probes.json" >"$WORK/report"
  report "$WORK/report"

  ask_everything
  : >"$WORK/verdicts"
  for account in $(probe_accounts <"$WORK/probes.json"); do
    cat "$WORK/answers.${account//\//.}".*.json >"$WORK/answered"
    judge_answers "$account" "$WORK/answered" <"$WORK/probes.json" >>"$WORK/verdicts"
  done
  LC_ALL=C sort -s -t "$(printf '\t')" -k1,1 "$WORK/verdicts" \
    | awk -F '\t' '$1 != last { print "SECTION\t" substr($1, 4); last = $1 } { print $2 "\t" $3 }' >"$WORK/report"
  report "$WORK/report"
}

want_forbidden() {
  local account="$1" answer
  shift
  if answer="$(as_account "$account" "$@" 2>&1 >/dev/null)"; then
    fail "$account: kubectl $* succeeded"
    return
  fi
  case "$answer" in
    *"(Forbidden)"*"system:serviceaccount:${account%%/*}:${account##*/}"*) pass "$account: kubectl $* → Forbidden" ;;
    *) fail "$account: kubectl $* failed, but not with Forbidden: $answer" ;;
  esac
}

try_image() { probe_pod "$1" | kctl create --dry-run=server -n "$UPDATER_NS" -f - 2>&1; }

want_refused_image() {
  local what="$1" image="$2" message="$3" answer
  if answer="$(try_image "$image")"; then
    fail "a pod with $what is admitted to $UPDATER_NS"
    return
  fi
  case "$answer" in
    *"$message"*) pass "a pod with $what is refused by the self-digest policy" ;;
    *) fail "a pod with $what is refused, but not by the self-digest policy: $answer" ;;
  esac
}

check_admission() {
  local pinned repository message other answer
  message="$(sed -n 's/^ *message: *//p' "$SELF_DIGEST_POLICY")"
  [ -n "$message" ] || die "no message in $SELF_DIGEST_POLICY"
  pinned="$(kctl get deployment "$VERIFIER" -n "$UPDATER_NS" -o 'jsonpath={.spec.template.spec.containers[0].image}')" \
    || { fail "the pinned image cannot be read from Deployment $VERIFIER"; return; }
  repository="${pinned%@*}"
  other="$(printf 'f%.0s' 1 2 3 4 5 6 7 8)"
  other="$repository@sha256:$other$other$other$other$other$other$other$other"
  if answer="$(try_image "$pinned")"; then
    pass "a pod with the pinned image is admitted"
  else
    fail "a pod with the pinned image $pinned is refused: $answer"
  fi
  want_refused_image "another digest" "$other" "$message"
  want_refused_image "a tag only" "$repository:latest" "$message"
}

check_impostors() {
  if ! kctl get roles,rolebindings -n "$UPDATER_NS" -o json >"$WORK/own-rbac.json" \
    || ! kctl get clusterroles,clusterrolebindings -o json >"$WORK/cluster-rbac.json"; then
    fail "the Roles and bindings cannot be read"
    return
  fi
  judge_applier_impostors "$WORK/own-rbac.json" "$WORK/cluster-rbac.json" "$UPDATER_NS" "${TRUSTED_SUBJECTS:-}" >"$WORK/report"
  report "$WORK/report"
}

expected_policies() {
  local file
  for file in "$MODULE_FILES"/updater-*-policy.yaml*; do
    file="$(basename "$file")"
    echo "allodium-${file%-policy.yaml*}"
  done | jq -R . | jq -s .
}

check_policies() {
  if ! kctl get validatingadmissionpolicies,validatingadmissionpolicybindings -o json >"$WORK/policies.json"; then
    fail "the admission policies cannot be read"
    return
  fi
  judge_tenant_policies "$WORK/policies.json" "$1" "$(expected_policies)" >"$WORK/report"
  report "$WORK/report"
}

main() {
  local tenant="${1:-}" tenants other_updater other account
  [ -n "$tenant" ] || { echo "usage: $0 <tenant> [other-tenant]" >&2; exit 1; }
  OTHER_TENANT="${2:-${OTHER_TENANT:-}}"
  UPDATER_NS="${UPDATER_NS:-tenant-${tenant}-updater}"
  [ "$OTHER_TENANT" != "$tenant" ] || die "the other tenant must not be $tenant itself"

  umask 077
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  tenants="$(jq -nc --arg updater "$UPDATER_NS" \
    --arg issuer "${ISSUER_NS:-tenant-${tenant}-issuer}" \
    --arg storage "${STORAGE_NS:-tenant-${tenant}-storage}" \
    --arg compute "${COMPUTE_NS:-tenant-${tenant}-compute}" \
    '[{updater: $updater, platform: {issuer: $issuer, storage: $storage, compute: $compute}}]')"

  section "Tenants"
  other_updater="$(find_other_updater)" || die "the namespaces cannot be read"
  if [ -n "$other_updater" ]; then
    other="$(tenant_by_updater "$other_updater")" \
      || die "$other_updater is not the updater namespace of a tenant with three platform namespaces"
    tenants="$(jq -c --argjson other "$other" '. + [$other]' <<<"$tenants")"
    pass "checking $UPDATER_NS against $other_updater"
  elif [ "${ALLOW_SINGLE_TENANT:-}" = 1 ]; then
    note "skipped: the isolation checks, because the cluster has no other tenant (ALLOW_SINGLE_TENANT=1)"
  else
    fail "the cluster has no other tenant, so nothing shows that tenants are isolated. Install a second one, or set ALLOW_SINGLE_TENANT=1 to skip those checks."
  fi

  build_probes "$tenants" <"$RBAC_JSON" >"$WORK/probes.json"

  section "Accounts"
  for account in $(probe_accounts <"$WORK/probes.json"); do
    log_in "$account"
  done

  check_rights

  section "Real requests"
  for account in "$UPDATER_NS/$VERIFIER" "$UPDATER_NS/$APPLIER" "$UPDATER_NS/$WAITER"; do
    want_forbidden "$account" get secrets -n "$(jq -r '.[0].platform.issuer' <<<"$tenants")"
    want_forbidden "$account" get secrets -n "$UPDATER_NS"
    want_forbidden "$account" get configmap updater-pinned-root -n "$UPDATER_NS"
    want_forbidden "$account" get secrets --all-namespaces
  done

  section "Admission in $UPDATER_NS"
  check_admission

  section "Who can act as $APPLIER or $WAITER"
  check_impostors

  if [ -n "$other_updater" ]; then
    section "Cluster-scoped policies of both tenants"
    check_policies "$tenants"
  fi

  echo ""
  if [ "$FAILURES" -eq 0 ]; then
    echo "==> Updater RBAC verification PASSED  (0 failures)"
  else
    echo "==> Updater RBAC verification FAILED  ($FAILURES failure(s))" >&2
    exit 1
  fi
}

# Sourcing this file gives the functions without running the check.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi

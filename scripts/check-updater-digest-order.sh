#!/usr/bin/env bash
# check-updater-digest-order.sh — prove that an apply which fails half-way
# leaves the updater able to restart. The updater namespace admits pods of one
# image digest only, the one its admission policy names, so the policy and the
# two updater Deployments have to move to a new digest together: whatever else
# a Deployment waits for, the policy must wait for first. Otherwise an apply
# can stop between the two, with the policy on the new digest and a Deployment
# on the old one, whose pods are then refused.
#
# Read from `terraform graph`, which needs no cluster. The exceptions are the
# policy's own binding and the applier's rights in the platform namespaces,
# which wait for that binding and name no digest.
#
# Usage:
#   scripts/check-updater-digest-order.sh
#   scripts/check-updater-digest-order.sh --self-test
#
#   --self-test   also proves that the check refuses modules that break the
#                 rule.
#
# MODULE_DIR overrides the module under test (default: terraform/modules/data-plane).
# TF_PLUGIN_CACHE_DIR is honoured. Runs in a temp dir so nothing lands in the repo.

set -euo pipefail

export LC_ALL=C

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE_DIR="$(cd "${MODULE_DIR:-$REPO/terraform/modules/data-plane}" && pwd)"

POLICY="kubernetes_manifest.updater_self_digest_policy"
ENFORCED="kubernetes_manifest.updater_self_digest_policy_binding"
DEPLOYMENTS=(kubernetes_deployment.updater kubernetes_deployment.updater_applier)
AFTER_POLICY=("$ENFORCED" kubernetes_role_binding.updater_applier_platform)

if [ $# -gt 1 ] || { [ $# -eq 1 ] && [ "$1" != --self-test ]; }; then
  echo "usage: $0 [--self-test]" >&2
  exit 2
fi

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT

if [ -n "${TF_PLUGIN_CACHE_DIR:-}" ]; then
  mkdir -p "$TF_PLUGIN_CACHE_DIR"
fi

# copy_module <dir>
copy_module() {
  mkdir "$1"
  tar -cf - --exclude=.terraform --exclude='.terraform.lock.hcl' --exclude='terraform.tfstate*' \
    -C "$MODULE_DIR" . | tar -xf - -C "$1"
}

# waits_for <edges> <node>: everything the node waits for, directly or not.
waits_for() {
  awk -v start="$2" '
    { deps[$1] = deps[$1] " " $2 }
    END {
      queue[last = 1] = start
      for (i = 1; i <= last; i++) {
        n = split(deps[queue[i]], next_nodes, " ")
        for (k = 1; k <= n; k++) if (!(next_nodes[k] in seen)) {
          seen[next_nodes[k]] = 1
          queue[++last] = next_nodes[k]
          print next_nodes[k]
        }
      }
    }
  ' "$1" | sort
}

# check_order <module dir>: prints each violation, and returns 1 on any.
check_order() {
  local dir="$1" edges="$1/graph.edges" node late violations=0
  if ! terraform -chdir="$dir" init -backend=false -input=false -no-color >"$dir/init.txt" 2>&1; then
    cat "$dir/init.txt"
    return 1
  fi
  terraform -chdir="$dir" graph >"$dir/graph.dot" 2>"$dir/graph.txt" || {
    cat "$dir/graph.txt"
    return 1
  }
  sed -n 's/^ *"\([^"]*\)" -> "\([^"]*\)";$/\1 \2/p' "$dir/graph.dot" >"$edges"
  waits_for "$edges" "$POLICY" >"$dir/policy.txt"
  if ! [ -s "$dir/policy.txt" ]; then
    echo "$POLICY waits for nothing, or the graph can't be read"
    return 1
  fi
  for node in "${DEPLOYMENTS[@]}"; do
    waits_for "$edges" "$node" >"$dir/deployment.txt"
    for late in "$POLICY" "${AFTER_POLICY[@]}"; do
      grep -qxF "$late" "$dir/deployment.txt" || {
        echo "$node does not wait for $late"
        violations=1
      }
    done
    while IFS= read -r late; do
      echo "$node waits for $late, and $POLICY does not"
      violations=1
    done < <(comm -23 "$dir/deployment.txt" "$dir/policy.txt" |
      grep -vxF -e "$POLICY" -e "${AFTER_POLICY[0]}" -e "${AFTER_POLICY[1]}")
  done
  return "$violations"
}

copy_module "$root/module"
if ! out="$(check_order "$root/module")"; then
  printf '%s\n' "$out" | sed 's/^/  | /' >&2
  echo "check-updater-digest-order: FAIL  add what is named to terraform_data.updater_prerequisites, and nothing else to the Deployments' depends_on" >&2
  exit 1
fi
echo "check-updater-digest-order: PASS  the digest policy is the last thing to change before both updater Deployments"

[ $# -eq 1 ] || exit 0

# refuses <name> <expected violation> <file> <perl program that breaks the module>
refuses() {
  local name="$1" want="$2" file="$3" program="$4" dir out
  dir="$(mktemp -d "$root/broken.XXXXXX")/module"
  copy_module "$dir"
  perl -0pi -e "$program" "$dir/$file"
  if cmp -s "$dir/$file" "$MODULE_DIR/$file"; then
    echo "check-updater-digest-order: FAIL  self-test: $name: $file was not changed" >&2
    exit 1
  fi
  if out="$(check_order "$dir")" || ! grep -qxF "$want" <<<"$out"; then
    printf '%s\n' "$out" | sed 's/^/  | /' >&2
    echo "check-updater-digest-order: FAIL  self-test: $name: want \"$want\"" >&2
    exit 1
  fi
  echo "check-updater-digest-order: PASS  refuses $name"
}

refuses "a prerequisite that only the Deployments wait for" \
  "kubernetes_deployment.updater waits for kubernetes_config_map.updater_pinned_root, and $POLICY does not" \
  updater.tf 's/\n    kubernetes_config_map\.updater_pinned_root,//'
refuses "a Deployment with a dependency of its own" \
  "kubernetes_deployment.updater_applier waits for kubernetes_ingress_v1.gateway, and $POLICY does not" \
  updater_applier.tf 's/(  depends_on = \[\n)(    kubernetes_manifest\.updater_self_digest_policy,\n    kubernetes_manifest\.updater_self_digest_policy_binding,\n    kubernetes_role_binding\.updater_applier_platform,)/$1    kubernetes_ingress_v1.gateway,\n$2/'
refuses "a Deployment that does not wait for the policy to be enforced" \
  "kubernetes_deployment.updater does not wait for $ENFORCED" \
  updater.tf 's/(  depends_on = \[\n    kubernetes_manifest\.updater_self_digest_policy,\n)    kubernetes_manifest\.updater_self_digest_policy_binding,\n    kubernetes_role_binding\.updater_applier_platform,\n/$1/'

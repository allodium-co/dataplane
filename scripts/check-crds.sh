#!/usr/bin/env bash
# check-crds.sh — keep the two copies of the data-plane CRDs in step.
#
# The CRDs ship twice: in the agent chart's crds/, which Helm applies on a
# first install only, and in the data-plane Terraform module's modules/crds
# submodule, which applies and upgrades them once per cluster. The two must
# be byte-identical, or a Helm install and a Terraform install end up with
# different schemas. Each CRD carries a schema-revision annotation that a
# tenant's install compares with the revision on the cluster, so it must be a
# positive integer and must increase whenever the CRD changes; an unbumped
# change would leave clusters on the old schema without anyone noticing.
#
# A release manifest requires the sum of these revisions, and an install
# states the sum of its own. The two compare only while the sum never falls
# and every change raises it, so a CRD must never be removed either.
#
# The sum orders the schemas of one line of history only. Two branches that
# each change another CRD reach the same sum with different schemas. So a patch
# for an older minor must not change any CRD: on such a branch, pass its last
# release tag as base-ref and expect no CRD in the diff.
#
# Usage:
#   scripts/check-crds.sh [base-ref]   # base-ref defaults to main
#
# The revision check compares each chart CRD with its version at the
# merge-base of HEAD and base-ref. Exit 0 only if every check passes.

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

CHART_DIR="charts/allodium-agent/crds"
TF_DIR="terraform/modules/data-plane/modules/crds/crds"
ANNOTATION="lakehouse.allodium.dev/schema-revision"
BASE="${1:-main}"

failed=0
err() { printf 'check-crds: FAIL  %s\n' "$*" >&2; failed=1; }

# The CRD's schema revision (empty when absent), and the YAML tag of that
# value, read from the file named, or from stdin with "-".
revision() { yq ".metadata.annotations.\"$ANNOTATION\" // \"\"" "$1"; }
revision_tag() { yq ".metadata.annotations.\"$ANNOTATION\" | tag" "$1"; }

# 1. Same files, same bytes, in both copies.
if ! diff -r "$CHART_DIR" "$TF_DIR"; then
  err "$CHART_DIR and $TF_DIR differ. Fix: cp $CHART_DIR/*.yaml $TF_DIR/"
fi

# The revision check needs the base. An unresolvable one fails the run rather
# than skipping the check, so a shallow clone cannot pass by accident.
merge_base=""
if ! base_sha="$(git rev-parse --verify --quiet "${BASE}^{commit}")"; then
  err "cannot resolve base ref '$BASE' (fetch it, or pass another ref as \$1)"
elif ! merge_base="$(git merge-base HEAD "$base_sha")"; then
  err "no merge-base between HEAD and '$BASE'"
fi

shopt -s nullglob
crds=("$CHART_DIR"/*.yaml)
shopt -u nullglob
[ ${#crds[@]} -gt 0 ] || err "no CRDs found in $CHART_DIR"

for f in "${crds[@]}"; do
  # 2. A positive integer revision, as a string: Kubernetes rejects an
  #    annotation whose value is a YAML number.
  rev="$(revision "$f")"
  if [[ ! "$rev" =~ ^[1-9][0-9]*$ ]]; then
    err "$f: metadata.annotations.\"$ANNOTATION\" must be a positive integer, got '${rev}'"
    continue
  fi
  if [ "$(revision_tag "$f")" != "!!str" ]; then
    err "$f: metadata.annotations.\"$ANNOTATION\" must be a quoted string, e.g. \"$rev\""
    continue
  fi

  # 3. Changed since the merge-base: the revision must be higher than it was
  #    there. A CRD with no revision at the base counts as revision 0; one
  #    that did not exist there has nothing to compare with.
  [ -n "$merge_base" ] || continue
  git cat-file -e "$merge_base:$f" 2>/dev/null || continue
  git show "$merge_base:$f" | cmp -s - "$f" && continue
  base_rev="$(git show "$merge_base:$f" | revision -)"
  [[ "$base_rev" =~ ^[0-9]+$ ]] || base_rev=0
  if [ "$rev" -le "$base_rev" ]; then
    err "$f changed since $BASE (merge-base ${merge_base:0:12}) but its $ANNOTATION is $rev, not above $base_rev. Bump it in both copies."
  fi
done

# 4. Every CRD at the merge-base still ships, whatever its file is called now,
#    with a revision that is not lower.
if [ -n "$merge_base" ]; then
  while IFS= read -r base_file; do
    name="$(git show "$merge_base:$base_file" | yq '.metadata.name' -)"
    base_rev="$(git show "$merge_base:$base_file" | revision -)"
    rev=""
    for f in "${crds[@]}"; do
      [ "$(yq '.metadata.name' "$f")" = "$name" ] && rev="$(revision "$f")"
    done
    if [ -z "$rev" ]; then
      err "$name ships at $BASE (merge-base ${merge_base:0:12}, $base_file) but no longer does. Keep the CRD: removing one lowers the sum of the revisions that releases and installs compare."
    elif [[ "$rev" =~ ^[0-9]+$ && "$base_rev" =~ ^[0-9]+$ ]] && [ "$rev" -lt "$base_rev" ]; then
      err "$name has $ANNOTATION $rev, below $base_rev at $BASE. A revision never goes down."
    fi
  done < <(git ls-tree --name-only "$merge_base" "$CHART_DIR/" | grep '\.yaml$' || true)
fi

if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "check-crds: OK (${#crds[@]} CRDs, base $BASE)"

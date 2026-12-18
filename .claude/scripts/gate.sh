#!/usr/bin/env bash
# gate.sh — the fast local mirror of CI (.github/workflows/ci.yml), until the
# Makefile grows a real `make test` (its Go targets still point at the
# pre-split platform/agent and platform/ui paths, and `make arch-test` fails
# on those paths, not on the code). When that lands, this script should
# collapse into a call to it.
#
# CI is the source of truth. This script exists so an agent (or a human) can
# run the same checks locally in ~25s instead of waiting on a push. It
# skips one thing CI does: the docker builds, which are slow and not worth
# the local round-trip. Keep the two in sync — a change to one almost always
# wants the matching change to the other.
#
# Usage:
#   .claude/scripts/gate.sh                 # everything: go (incl. lint, nocomments, crap, govulncheck), helm, tf, py, rego, lint, secrets
#   .claude/scripts/gate.sh go helm         # just the named sections
#
# Exit 0 only if every section that ran is green. Leaves the working tree
# untouched: Terraform validates a copy of terraform/ in a temp dir, so no
# .terraform/ or .terraform.lock.hcl lands in the repo, Helm's dependency
# build writes only into the gitignored deployments/common/*/charts/, and the
# Python tests run in a uv-managed environment outside the repo with bytecode
# and pytest's cache turned off.

set -uo pipefail

# From the script's own path, not git: a git hook runs this with GIT_DIR set,
# and then rev-parse --show-toplevel answers with the current directory.
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT" || exit 2

SECTIONS=("$@")
[ ${#SECTIONS[@]} -eq 0 ] && SECTIONS=(go helm tf py rego lint secrets)

FAILED=()
step() { printf '\n==> %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*" >&2; FAILED+=("$*"); }

# Lint is diffed against main: the tree carries ~20 pre-existing findings
# (gosec, errcheck, gofmt, revive, noctx, unparam) that predate this gate.
# New code must be clean; the backlog is its own cleanup, not every agent's.
LINT_BASE="${LINT_BASE:-main}"

run_go() {
  step "go build"
  go build -o /dev/null ./... || fail "go build"
  # go vet, golangci-lint (new issues vs LINT_BASE) and nocomments (Go lines
  # added since the merge base with origin/main). Same checks as the go job
  # in ci.yml.
  step "make lint (vet, golangci-lint vs $LINT_BASE, nocomments vs ${NOCOMMENTS_BASE:-origin/main})"
  make -s lint LINT_BASE="$LINT_BASE" || fail "make lint"
  # The symptom tests boot a real kube-apiserver and etcd (internal/k8stest).
  # KUBEBUILDER_ASSETS pins them to the Makefile's ENVTEST_K8S_VERSION, and
  # ENVTEST_REQUIRED=1 makes them fail rather than skip if the binaries are
  # missing, so the gate can never pass with the suite silently skipped. Same
  # as the go job in ci.yml.
  step "make envtest"
  local assets
  if ! assets="$(make -s envtest | tail -n 1)" || [ ! -d "$assets" ]; then
    fail "make envtest"
    return
  fi
  echo "$assets"
  step "go test"
  local cover
  cover="$(mktemp)"
  if KUBEBUILDER_ASSETS="$assets" ENVTEST_REQUIRED=1 go test -count=1 -timeout 20m -coverprofile="$cover" ./...; then
    # CRAP reads the profile the test run just wrote instead of running the
    # tests again. Settings live in scripts/crap.json; the crap skill says how
    # to act on a failure.
    step "crap (scripts/crap.json)"
    go tool crap -config scripts/crap.json -coverprofile "$cover" || fail "crap"
  else
    fail "go test"
  fi
  rm -f "$cover"
  step "govulncheck"
  go tool govulncheck ./... || fail "govulncheck"
}

# Renders scripts/check-pullable-render.sh must refuse: the compute umbrella
# with ci/agent-only-values.yaml plus each of these, one at a time. The
# release smoke test runs that check only on a tag; this proves on every run
# that it still refuses what it exists to refuse. Same overrides as the helm
# job in ci.yml.
PULLABLE_REFUSE=(
  "allodium-agent.compute.sparkImagePullPolicy=Never"
  "allodium-agent.image.pullPolicy=Never"
  "allodium-agent.tools.catalog.marimo.image=ghcr.io/allodium-co/dataplane/marimo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,allodium-agent.tools.catalog.marimo.imagePullPolicy=Never"
  "allodium-agent.compute.sparkImage=localhost/spark-connect:dev"
)

run_helm() {
  local c
  for c in charts/*/; do
    [ -f "$c/Chart.yaml" ] || continue
    step "helm lint $c"
    helm lint "$c" >/dev/null || { helm lint "$c"; fail "helm lint $c"; }
    if [ -d "$c/tests" ]; then
      step "helm unittest $c"
      helm unittest "$c" || fail "helm unittest $c"
    fi
  done

  # Evaluate the ValidatingAdmissionPolicies' CEL expressions against fixed
  # admission requests. The spark-admission cases name namespace tenant-a
  # (and PriorityClass allodium-spark-executor.tenant-a) and the spark /
  # spark-executor ServiceAccounts, so the render substitutes them.
  # Same commands as the helm job in ci.yml.
  local vap privileged_accounts
  vap="$(mktemp -d)"
  privileged_accounts="$(tr -d '[:space:]' <scripts/vapcheck/testdata/privileged-service-accounts.json)"
  step "vapcheck spark-admission (default)"
  { sed \
      -e 's/[$]{policy_name}/allodium-spark-driver-pods.tenant-a/g' \
      -e 's/[$]{compute_namespace}/tenant-a/g' \
      -e 's/[$]{spark_driver_sa}/spark/g' \
      -e 's/[$]{spark_executor_sa}/spark-executor/g' \
      -e 's/[$]{spark_executor_priority_class}/allodium-spark-executor.tenant-a/g' \
      terraform/modules/data-plane/files/spark-admission-policy.yaml.tftpl \
      >"$vap/default.yaml" \
    && go run ./scripts/vapcheck -policy "$vap/default.yaml" \
      -cases scripts/vapcheck/testdata/default; } \
    || fail "vapcheck spark-admission (default)"
  step "vapcheck updater-image-digests"
  { sed \
      -e 's|[$]{compute_namespace}|tenant-acme-compute|g' \
      -e 's|[$]{spark_service_accounts_cel}|["allodium-spark-driver","allodium-spark-executor"]|g' \
      -e 's|[$]{spark_allowed_digests_cel}|["sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]|g' \
      terraform/modules/data-plane/files/updater-image-digests-policy.yaml.tftpl \
      >"$vap/image-digests.yaml" \
    && go run ./scripts/vapcheck -policy "$vap/image-digests.yaml" \
      -cases scripts/vapcheck/testdata/updater-image-digests; } \
    || fail "vapcheck updater-image-digests"
  step "vapcheck updater-self-digest"
  { sed \
      -e 's/[$]{updater_namespace}/tenant-a-updater/g' \
      -e 's/[$]{updater_image_digest}/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/g' \
      terraform/modules/data-plane/files/updater-self-digest-policy.yaml.tftpl \
      >"$vap/self-digest.yaml" \
    && go run ./scripts/vapcheck -policy "$vap/self-digest.yaml" \
      -cases scripts/vapcheck/testdata/updater-self-digest; } \
    || fail "vapcheck updater-self-digest"
  step "vapcheck updater-applier-fence"
  { sed \
      -e 's|[$]{policy_name}|allodium-updater-applier-fence.tenant-a-updater|g' \
      -e 's|[$]{applier_username}|system:serviceaccount:tenant-a-updater:release-applier|g' \
      -e 's|[$]{issuer_namespace}|tenant-a-issuer|g' \
      -e 's|[$]{storage_namespace}|tenant-a-storage|g' \
      -e 's|[$]{compute_namespace}|tenant-a-compute|g' \
      -e 's|[$]{issuer_release_name}|allodium-dataplane-issuer|g' \
      -e 's|[$]{storage_release_name}|allodium-dataplane-storage|g' \
      -e 's|[$]{compute_release_name}|allodium-dataplane-compute|g' \
      terraform/modules/data-plane/files/updater-applier-fence-policy.yaml.tftpl \
      >"$vap/applier-fence.yaml" \
    && sed \
      -e 's|[$]{issuer_namespace}|tenant-a-issuer|g' \
      -e 's|[$]{signing_key_secrets_cel}|["issuer-signing-keys","issuer-signing-key"]|g' \
      -e "s|[$]{privileged_sa_cel_map}|$privileged_accounts|g" \
      -e 's|[$]{allowed_token_audiences_cel}|["allodium-issuer-machine","allodium-rule-bundle"]|g' \
      -e 's|[$]{spark_driver_service_account_key}|tenant-a-compute/allodium-spark-driver|g' \
      -e 's|[$]{spark_allowed_digests_cel}|["sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]|g' \
      -e 's|[$]{issuer_repository}|ghcr.io/allodium-co/dataplane/issuer|g' \
      terraform/modules/data-plane/files/pod-spec-fence-cel.yaml.tftpl \
      >"$vap/pod-spec-fence-cel.yaml" \
    && go run ./scripts/vapcheck \
      -policy "$vap/applier-fence.yaml" \
      -lib "$vap/pod-spec-fence-cel.yaml" \
      -cases scripts/vapcheck/testdata/updater-applier-fence; } \
    || fail "vapcheck updater-applier-fence"
  step "vapcheck updater-pod-fence"
  { sed \
      -e 's|[$]{policy_name}|allodium-updater-pod-fence.tenant-a-updater|g' \
      terraform/modules/data-plane/files/updater-pod-fence-policy.yaml.tftpl \
      >"$vap/pod-fence.yaml" \
    && go run ./scripts/vapcheck \
      -policy "$vap/pod-fence.yaml" \
      -lib "$vap/pod-spec-fence-cel.yaml" \
      -cases scripts/vapcheck/testdata/updater-pod-fence; } \
    || fail "vapcheck updater-pod-fence"
  step "vapcheck updater-networkpolicy-fence"
  { sed \
      -e 's|[$]{policy_name}|allodium-updater-networkpolicy-fence.tenant-a-updater|g' \
      -e 's|[$]{applier_username}|system:serviceaccount:tenant-a-updater:release-applier|g' \
      -e 's|[$]{allowed_namespaces_cel}|["tenant-a-issuer","tenant-a-storage","tenant-a-compute"]|g' \
      terraform/modules/data-plane/files/updater-networkpolicy-fence-policy.yaml.tftpl \
      >"$vap/netpol-fence.yaml" \
    && go run ./scripts/vapcheck \
      -policy "$vap/netpol-fence.yaml" \
      -cases scripts/vapcheck/testdata/updater-networkpolicy-fence; } \
    || fail "vapcheck updater-networkpolicy-fence"
  step "vapcheck updater-state-fence"
  { sed \
      -e 's|[$]{policy_name}|allodium-updater-state-fence.tenant-a-updater|g' \
      -e 's|[$]{applier_username}|system:serviceaccount:tenant-a-updater:release-applier|g' \
      terraform/modules/data-plane/files/updater-state-fence-policy.yaml.tftpl \
      >"$vap/state-fence.yaml" \
    && go run ./scripts/vapcheck \
      -policy "$vap/state-fence.yaml" \
      -cases scripts/vapcheck/testdata/updater-state-fence; } \
    || fail "vapcheck updater-state-fence"
  step "vapcheck updater-allowlist-fence"
  { sed \
      -e 's|[$]{policy_name}|allodium-updater-allowlist-fence.tenant-a-updater|g' \
      -e 's|[$]{verifier_username}|system:serviceaccount:tenant-a-updater:release-verifier|g' \
      terraform/modules/data-plane/files/updater-allowlist-fence-policy.yaml.tftpl \
      >"$vap/allowlist-fence.yaml" \
    && go run ./scripts/vapcheck \
      -policy "$vap/allowlist-fence.yaml" \
      -cases scripts/vapcheck/testdata/updater-allowlist-fence; } \
    || fail "vapcheck updater-allowlist-fence"

  # The release's anonymous-pull job reads the published chart list from this
  # flag. It only runs on a tag, so a script change that breaks the flag would
  # otherwise first show up mid-release. Same check as the helm job in ci.yml.
  step "publish-charts.sh --list"
  local list
  if list="$(scripts/publish-charts.sh --list)" && [ -n "$list" ]; then
    printf '%s\n' "$list"
  else
    fail "publish-charts.sh --list"
  fi

  step "check-values-schemas.sh"
  scripts/check-values-schemas.sh || fail "check-values-schemas.sh"

  # The umbrellas are what customers install (published to OCI, consumed by
  # terraform/modules/data-plane). Render each with its defaults, and with
  # every ci/*-values.yaml it has: render-values is what the module always
  # sets, agent-only is what the release smoke test renders. A subchart change
  # that breaks either shape fails here, not at `terraform apply` or after the
  # chart is pushed. Each render must also pass scripts/check-pullable-render.sh,
  # the release smoke test's check that a customer cluster can pull everything
  # it names.
  local u name f out rend
  rend="$(mktemp -d)"
  for u in deployments/common/*/; do
    name="$(basename "$u")"
    step "helm dependency build $name"
    helm dependency build "$u" >/dev/null || { fail "helm dependency build $name"; continue; }
    step "helm lint $name"
    helm lint "$u" >/dev/null || { helm lint "$u"; fail "helm lint $name"; }
    # Umbrella unittests run after the dependency build: they render the
    # umbrella's own templates with its subcharts present in charts/.
    if [ -d "$u/tests" ]; then
      step "helm unittest $name"
      helm unittest "$u" || fail "helm unittest $name"
    fi
    step "helm template $name"
    out="$rend/$name.yaml"
    if helm template gate "$u" >"$out"; then
      scripts/check-pullable-render.sh "$out" || fail "pullable $name (defaults)"
    else
      fail "helm template $name (defaults)"
    fi
    for f in "$u"ci/*-values.yaml; do
      [ -f "$f" ] || continue
      out="$rend/$name-$(basename "$f")"
      if helm template gate "$u" -f "$f" >"$out"; then
        scripts/check-pullable-render.sh "$out" || fail "pullable $name (ci/$(basename "$f"))"
      else
        fail "helm template $name (ci/$(basename "$f"))"
      fi
    done
  done

  step "vapcheck updater-networkpolicy-fence admits all chart NetworkPolicies"
  { { helm template allodium-dataplane-issuer deployments/common/allodium-dataplane-issuer \
        -n tenant-a-issuer \
        -f deployments/common/allodium-dataplane-issuer/ci/render-values.yaml \
        --set networkPolicy.computeNamespace=tenant-a-compute \
        --set networkPolicy.storageNamespace=tenant-a-storage \
      && printf '\n---\n' \
      && helm template allodium-dataplane-storage deployments/common/allodium-dataplane-storage \
        -n tenant-a-storage \
        -f deployments/common/allodium-dataplane-storage/ci/render-values.yaml \
        --set allodium-dataplane-postgres.networkPolicy.clientNamespace=tenant-a-compute \
        --set allodium-dataplane-postgres.networkPolicy.issuerNamespace=tenant-a-issuer \
      && printf '\n---\n' \
      && helm template allodium-dataplane-compute deployments/common/allodium-dataplane-compute \
        -n tenant-a-compute \
        -f deployments/common/allodium-dataplane-compute/ci/render-values.yaml \
        --set networkPolicy.storageNamespace=tenant-a-storage \
        --set networkPolicy.issuerNamespace=tenant-a-issuer \
        --set allodium-agent.gatewayQueryLogUrl=http://query-log-reader.tenant-a-storage.svc.cluster.local:8080 \
      && printf '\n---\n' \
      && helm template allodium-dataplane-compute deployments/common/allodium-dataplane-compute \
        -n tenant-a-compute \
        -f deployments/common/allodium-dataplane-compute/ci/render-values.yaml \
        --set networkPolicy.storageNamespace=tenant-a-storage \
        --set networkPolicy.issuerNamespace=tenant-a-issuer \
        --set allodium-agent.gatewayQueryLogUrl=http://query-log-reader.tenant-a-storage.svc.cluster.local:8080 \
        --set allodium-agent.compute.spark.enabled=true \
        --set polaris.spark.principal.enabled=true \
        --set gateway.rules.passwordSecret= \
      && printf '\n---\n' \
      && helm template allodium-dataplane-compute deployments/common/allodium-dataplane-compute \
        -n tenant-a-compute \
        -f deployments/common/allodium-dataplane-compute/ci/render-values.yaml \
        --set networkPolicy.storageNamespace=tenant-a-storage \
        --set networkPolicy.issuerNamespace=tenant-a-issuer \
        --set allodium-agent.gatewayQueryLogUrl=http://query-log-reader.tenant-a-storage.svc.cluster.local:8080 \
        --set networkPolicy.enabled=false \
      && printf '\n---\n' \
      && helm template polaris charts/polaris -n tenant-a-compute; } >"$vap/chart-netpols.yaml" \
    && go run ./scripts/vapcheck \
      -policy "$vap/netpol-fence.yaml" \
      -admit-manifests "$vap/chart-netpols.yaml" \
      -username system:serviceaccount:tenant-a-updater:release-applier; } \
    || fail "vapcheck updater-networkpolicy-fence chart manifests"

  # The pod fence sees every pod the charts cause, so each pod their workloads
  # would create must be one it admits. Each umbrella is its own run because a
  # workload without a namespace lands in its release's. Every privileged
  # ServiceAccount of the issuer and storage namespaces must run a rendered pod;
  # in compute the agent starts the warehouse and Spark driver pods, which the
  # updater-pod-fence cases cover. Same as ci.yml.
  local compute_images=(
    --set "allodium-agent.image.digest=sha256:3333333333333333333333333333333333333333333333333333333333333333"
    --set "allodium-agent.compute.catalogCredentialSecret.waitImage=alpine/curl@sha256:4444444444444444444444444444444444444444444444444444444444444444"
    --set "polaris.catalog.image.digest=sha256:4444444444444444444444444444444444444444444444444444444444444444"
    --set "gateway.envoy.image=envoyproxy/envoy@sha256:5555555555555555555555555555555555555555555555555555555555555555"
  )
  # The optional values that add an environment variable or a mount to the
  # issuer's pod. One missing here is never checked against the fence.
  local issuer_idp=(
    --set "idp.caBundle=-----BEGIN CERTIFICATE-----"
    --set "idp.hostedDomain=example.com"
    --set "idp.egressProxy.url=http://proxy.example.com:3128"
    --set "idp.subjectClaim=oid"
    --set "idp.usernameClaim=email"
    --set "idp.groupsClaim=groups"
  )
  step "vapcheck updater-pod-fence admits all issuer chart pods"
  { { helm template allodium-dataplane-issuer deployments/common/allodium-dataplane-issuer \
      -n tenant-a-issuer \
      -f deployments/common/allodium-dataplane-issuer/ci/render-values.yaml \
      --set image=ghcr.io/allodium-co/dataplane/issuer@sha256:1111111111111111111111111111111111111111111111111111111111111111 \
      && printf '\n---\n' \
      && helm template allodium-dataplane-issuer deployments/common/allodium-dataplane-issuer \
          -n tenant-a-issuer \
          -f deployments/common/allodium-dataplane-issuer/ci/idp-values.yaml \
          --set image=ghcr.io/allodium-co/dataplane/issuer@sha256:1111111111111111111111111111111111111111111111111111111111111111 \
          "${issuer_idp[@]}"; } >"$vap/pods-issuer.yaml" \
    && go run ./scripts/vapcheck \
      -policy "$vap/pod-fence.yaml" \
      -lib "$vap/pod-spec-fence-cel.yaml" \
      -params scripts/vapcheck/testdata/chart-pods-params.yaml \
      -admit-manifests "$vap/pods-issuer.yaml" -as-pods -namespace tenant-a-issuer \
      -require-accounts scripts/vapcheck/testdata/privileged-service-accounts.json \
      -username system:serviceaccount:kube-system:replicaset-controller; } \
    || fail "vapcheck updater-pod-fence issuer chart pods"
  step "vapcheck updater-pod-fence admits all storage chart pods"
  { helm template allodium-dataplane-storage deployments/common/allodium-dataplane-storage \
      -n tenant-a-storage \
      -f deployments/common/allodium-dataplane-storage/ci/render-values.yaml \
      --set allodium-dataplane-postgres.setup.image=query-log@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
      >"$vap/pods-storage.yaml" \
    && go run ./scripts/vapcheck \
      -policy "$vap/pod-fence.yaml" \
      -lib "$vap/pod-spec-fence-cel.yaml" \
      -params scripts/vapcheck/testdata/chart-pods-params.yaml \
      -admit-manifests "$vap/pods-storage.yaml" -as-pods -namespace tenant-a-storage \
      -require-accounts scripts/vapcheck/testdata/privileged-service-accounts.json \
      -username system:serviceaccount:kube-system:replicaset-controller; } \
    || fail "vapcheck updater-pod-fence storage chart pods"
  step "vapcheck updater-pod-fence admits all compute chart pods"
  { { helm template allodium-dataplane-compute deployments/common/allodium-dataplane-compute \
      -n tenant-a-compute \
      -f deployments/common/allodium-dataplane-compute/ci/render-values.yaml \
      "${compute_images[@]}" \
      && printf '\n---\n' \
      && helm template allodium-dataplane-compute deployments/common/allodium-dataplane-compute \
          -n tenant-a-compute \
          -f deployments/common/allodium-dataplane-compute/ci/render-values.yaml \
          "${compute_images[@]}" \
          --set allodium-agent.compute.spark.enabled=true \
          --set polaris.spark.principal.enabled=true \
          --set gateway.rules.passwordSecret=; } >"$vap/pods-compute.yaml" \
    && go run ./scripts/vapcheck \
      -policy "$vap/pod-fence.yaml" \
      -lib "$vap/pod-spec-fence-cel.yaml" \
      -params scripts/vapcheck/testdata/chart-pods-params.yaml \
      -admit-manifests "$vap/pods-compute.yaml" -as-pods -namespace tenant-a-compute \
      -username system:serviceaccount:kube-system:replicaset-controller; } \
    || fail "vapcheck updater-pod-fence compute chart pods"
  rm -rf "$vap"

  # Every published standalone chart and umbrella must render byte-identically
  # without cluster access (no lookup, random, or clock calls). Same check as
  # the helm job in ci.yml.
  local det_a="$rend/det-a.yaml" det_b="$rend/det-b.yaml"
  for c in charts/allodium-agent charts/polaris charts/allodium-dataplane-postgres; do
    name="$(basename "$c")"
    step "deterministic helm template $name"
    if helm template "$name" "$c" >"$det_a" \
        && helm template "$name" "$c" >"$det_b"; then
      cmp -s "$det_a" "$det_b" || fail "deterministic $name (defaults)"
    else
      fail "deterministic helm template $name (defaults)"
    fi
  done
  for u in deployments/common/*/; do
    name="$(basename "$u")"
    step "deterministic helm template $name"
    if helm template "$name" "$u" >"$det_a" \
        && helm template "$name" "$u" >"$det_b"; then
      cmp -s "$det_a" "$det_b" || fail "deterministic $name (defaults)"
    else
      fail "deterministic helm template $name (defaults)"
    fi
    for f in "$u"ci/*-values.yaml; do
      [ -f "$f" ] || continue
      if helm template "$name" "$u" -f "$f" >"$det_a" \
          && helm template "$name" "$u" -f "$f" >"$det_b"; then
        cmp -s "$det_a" "$det_b" || fail "deterministic $name (ci/$(basename "$f"))"
      else
        fail "deterministic helm template $name (ci/$(basename "$f"))"
      fi
    done
  done

  # Each override must render; a render error is not the check refusing it.
  # The expected findings print as plain text, as in ci.yml.
  local compute=deployments/common/allodium-dataplane-compute o
  for o in "${PULLABLE_REFUSE[@]}"; do
    step "check-pullable-render refuses --set $o"
    out="$rend/refuse.yaml"
    if ! helm template gate "$compute" -f "$compute/ci/agent-only-values.yaml" --set "$o" >"$out"; then
      fail "helm template allodium-dataplane-compute (--set $o)"
    elif GITHUB_ACTIONS=false scripts/check-pullable-render.sh "$out"; then
      fail "check-pullable-render passed --set $o"
    fi
  done

  # Package the charts the way a release does (stamping digests for the four
  # first-party images) and verify every rendered image carries a sha256
  # digest pin, with zero exemptions. Same checks as the helm job in ci.yml.
  local pkg
  pkg="$(mktemp -d)"
  step "publish-charts.sh --package-only (digest-pinned release render)"
  if VERSION="0.0.0-ci" \
      AGENT_IMAGE="ghcr.io/allodium-co/dataplane/allodium-agent@sha256:1111111111111111111111111111111111111111111111111111111111111111" \
      SPARK_IMAGE="ghcr.io/allodium-co/dataplane/spark-connect@sha256:2222222222222222222222222222222222222222222222222222222222222222" \
      MARIMO_IMAGE="ghcr.io/allodium-co/dataplane/marimo@sha256:3333333333333333333333333333333333333333333333333333333333333333" \
      QUERY_LOG_IMAGE="ghcr.io/allodium-co/dataplane/query-log@sha256:4444444444444444444444444444444444444444444444444444444444444444" \
      ISSUER_IMAGE="ghcr.io/allodium-co/dataplane/issuer@sha256:5555555555555555555555555555555555555555555555555555555555555555" \
      scripts/publish-charts.sh --package-only "$pkg" >/dev/null; then
    local chart
    for u in deployments/common/*/; do
      name="$(basename "$u")"
      chart="$pkg/${name}-0.0.0-ci.tgz"
      step "check-digest-pins $name"
      out="$rend/pin-$name.yaml"
      if helm template gate "$chart" >"$out"; then
        scripts/check-digest-pins.sh "$out" || fail "digest-pins $name (defaults)"
      else
        fail "helm template $name packaged (defaults)"
      fi
      for f in "$u"ci/*-values.yaml; do
        [ -f "$f" ] || continue
        out="$rend/pin-$name-$(basename "$f")"
        if helm template gate "$chart" -f "$f" >"$out"; then
          scripts/check-digest-pins.sh "$out" || fail "digest-pins $name (ci/$(basename "$f"))"
        else
          fail "helm template $name packaged (ci/$(basename "$f"))"
        fi
      done
    done

    local compute_refuse=(
      "allodium-agent.image.tag=0.1.0"
      "allodium-agent.compute.trinoImage=trinodb/trino:484"
      "allodium-agent.compute.sparkImageTag=0.1.0"
      "allodium-agent.compute.trinoOpaImage=openpolicyagent/opa:1.22.4-static"
      "allodium-agent.compute.spark.authProxyImage=envoyproxy/envoy:v1.31.10"
      "allodium-agent.compute.catalogCredentialSecret.waitImage=alpine/curl:8.20.0"
      "polaris.image.tag=1.9.1"
      "polaris.waitForPostgres.image=busybox:1.36"
      "gateway.envoy.image=envoyproxy/envoy:v1.31.10"
      "queryLog.service.image=ghcr.io/allodium-co/dataplane/query-log:0.1.0"
    )
    chart="$pkg/allodium-dataplane-compute-0.0.0-ci.tgz"
    for o in "${compute_refuse[@]}"; do
      step "check-digest-pins refuses compute --set $o"
      out="$rend/pin-refuse.yaml"
      if ! helm template gate "$chart" -f "$compute/ci/render-values.yaml" --set "$o" >"$out"; then
        fail "helm template packaged compute (--set $o)"
      elif GITHUB_ACTIONS=false scripts/check-digest-pins.sh "$out"; then
        fail "check-digest-pins passed compute --set $o"
      fi
    done

    local storage_refuse=(
      "allodium-dataplane-postgres.image.tag=14"
      "allodium-dataplane-postgres.setup.image=ghcr.io/allodium-co/dataplane/query-log:0.1.0"
    )
    chart="$pkg/allodium-dataplane-storage-0.0.0-ci.tgz"
    for o in "${storage_refuse[@]}"; do
      step "check-digest-pins refuses storage --set $o"
      out="$rend/pin-refuse.yaml"
      if ! helm template gate "$chart" -f deployments/common/allodium-dataplane-storage/ci/render-values.yaml --set "$o" >"$out"; then
        fail "helm template packaged storage (--set $o)"
      elif GITHUB_ACTIONS=false scripts/check-digest-pins.sh "$out"; then
        fail "check-digest-pins passed storage --set $o"
      fi
    done

    local issuer_refuse=(
      "image=ghcr.io/allodium-co/dataplane/issuer:0.1.0"
      "valkey.image=valkey/valkey:8.1.11-alpine"
    )
    chart="$pkg/allodium-dataplane-issuer-0.0.0-ci.tgz"
    for o in "${issuer_refuse[@]}"; do
      step "check-digest-pins refuses issuer --set $o"
      out="$rend/pin-refuse.yaml"
      if ! helm template gate "$chart" -f deployments/common/allodium-dataplane-issuer/ci/render-values.yaml --set "$o" >"$out"; then
        fail "helm template packaged issuer (--set $o)"
      elif GITHUB_ACTIONS=false scripts/check-digest-pins.sh "$out"; then
        fail "check-digest-pins passed issuer --set $o"
      fi
    done

    # Dry run of the tag build's release manifest on the same archives. Same
    # as ci.yml.
    step "release-manifest.sh dry run (generate + check)"
    if VERSION="0.0.0-ci" SOURCE_TAG="v0.0.0-ci" PREVIOUS_TAG=none \
      scripts/release-manifest.sh "$pkg" "$rend/release" >/dev/null; then
      # That release must render with what the Terraform module hands the
      # updater, with only images the manifest lists, or the updater can never
      # install it. Same as ci.yml.
      step "check-install-render.sh"
      export TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$HOME/.terraform.d/plugin-cache}"
      mkdir -p "$TF_PLUGIN_CACHE_DIR"
      scripts/check-install-render.sh "$pkg" "$rend/release" || fail "check-install-render.sh"
    else
      fail "release-manifest.sh dry run"
    fi
  else
    fail "publish-charts.sh --package-only"
  fi
  rm -rf "$pkg" "$rend"
}

# Root modules that cannot validate yet, with the issue that unblocks them.
# customer-root-module sources the module from the public Terraform Registry
# address (allodium-co/allodium-dataplane/kubernetes), which isn't listed yet,
# so `terraform init` cannot resolve/download it. Remove the entry once
# ALL-159 lists the module on the Registry.
TF_SKIP=(
  "examples/customer-root-module"  # ALL-159
)

run_tf() {
  # The CRDs ship in the chart and in the module's crds submodule; the copies
  # must match and a changed CRD must bump its revision. Same as ci.yml.
  step "check-crds (base $LINT_BASE)"
  scripts/check-crds.sh "$LINT_BASE" || fail "check-crds"

  step "terraform fmt -check"
  terraform fmt -check -recursive terraform || fail "terraform fmt (run: terraform fmt -recursive terraform)"

  local tmp dir rel skip s
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  # Without local init dirs and state: make up-tenant leaves both in the
  # harness, and the state holds tenant secrets.
  tar -cf - --exclude=.terraform --exclude='terraform.tfstate*' terraform | tar -xf - -C "$tmp"
  export TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$HOME/.terraform.d/plugin-cache}"
  mkdir -p "$TF_PLUGIN_CACHE_DIR"

  # The module must enforce every idp_mapping validation rule at plan time.
  # Same as ci.yml.
  step "check-idp-mapping-validation"
  scripts/check-idp-mapping-validation.sh || fail "check-idp-mapping-validation"

  # The module's updater_channel validation must match the release contract's
  # channels at validate time. Same as ci.yml.
  step "check-updater-channel-validation"
  scripts/check-updater-channel-validation.sh || fail "check-updater-channel-validation"

  # ConfigMap/install-config must carry schema_version=1 and never contain any
  # secret value or image reference. Same as ci.yml.
  step "check-install-config"
  scripts/check-install-config.sh || fail "check-install-config"

  # The module must refuse, at plan time, an install the updater could never
  # complete: missing release inputs, a reset for another root, absent or stale
  # CRDs. Same as ci.yml.
  step "check-install-refusals"
  scripts/check-install-refusals.sh || fail "check-install-refusals"

  # The policy that names the one updater image digest must be the last thing
  # to change before the updater Deployments, or an apply that fails half-way
  # leaves pods that can't restart. The self-test proves the check can fail.
  # Same as ci.yml.
  step "check-updater-digest-order --self-test"
  scripts/check-updater-digest-order.sh --self-test || fail "check-updater-digest-order"

  # The release workflow stamps the module with its version and updater image
  # and checks the archive with module-release.sh. This runs both on the module
  # here, and proves that each refuses what it exists to refuse. Same as ci.yml.
  step "module-release --self-test"
  scripts/module-release.sh --self-test || fail "module-release --self-test"

  while IFS= read -r dir; do
    rel="${dir#"$tmp"/terraform/}"
    skip=""
    for s in "${TF_SKIP[@]}"; do [ "$rel" = "$s" ] && skip=1; done
    if [ -n "$skip" ]; then
      step "terraform validate $rel — SKIPPED (see TF_SKIP)"
      continue
    fi
    step "terraform validate $rel"
    ( cd "$dir" \
      && terraform init -backend=false -input=false -no-color >/dev/null \
      && terraform validate -no-color ) || fail "terraform validate $rel"
  done < <(find "$tmp/terraform" -name '*.tf' -not -path '*/.terraform/*' -exec dirname {} \; | sort -u)
}

# The marimo image's kernel identity package (images/marimo/python): the
# identity sidecar and the `allodium` helper notebooks import. uv builds a
# throwaway environment from the pinned test requirements, on the image's
# Python minor version. Same command as the python job in ci.yml.
run_py() {
  step "pytest images/marimo/tests"
  if ! command -v uv >/dev/null 2>&1; then
    fail "uv not installed (see https://docs.astral.sh/uv/)"
    return
  fi
  PYTHONDONTWRITEBYTECODE=1 uv run --no-project --python 3.12 \
    --with-requirements images/marimo/requirements-test.txt \
    -- python -m pytest -q -p no:cacheprovider images/marimo/tests \
    || fail "pytest images/marimo/tests"
}

# The OPA policy every Trino warehouse coordinator consults
# (internal/executor/opa): formatted, compiled strictly (unused variables and
# imports, deprecated built-ins), and its tests passing with every line of
# policy and test covered. Uses the opa on PATH; CI pins the version the
# sidecar image runs. Same commands as the rego job in ci.yml.
REGO_DIR=internal/executor/opa

run_rego() {
  if ! command -v opa >/dev/null 2>&1; then
    step "opa"
    fail "opa not installed (see https://www.openpolicyagent.org/docs/)"
    return
  fi
  step "opa fmt $REGO_DIR"
  opa fmt --list --fail "$REGO_DIR" || fail "opa fmt (run: opa fmt -w $REGO_DIR)"
  step "opa check --strict $REGO_DIR"
  opa check --strict "$REGO_DIR" || fail "opa check --strict $REGO_DIR"
  step "opa test $REGO_DIR"
  opa test "$REGO_DIR" || fail "opa test $REGO_DIR"
  # The report goes to stdout only when the threshold is met; below it, opa
  # prints the shortfall alone.
  step "opa test --coverage --threshold 100 $REGO_DIR"
  opa test --coverage --threshold 100 "$REGO_DIR" >/dev/null \
    || fail "opa coverage below 100% (uncovered: opa test --coverage $REGO_DIR | jq '.files[].not_covered')"
}

run_lint() {
  step "actionlint"
  if ! command -v actionlint >/dev/null 2>&1; then
    fail "actionlint not installed (see https://github.com/rhysd/actionlint)"
  else
    actionlint || fail "actionlint"
  fi

  step "check-action-pins"
  scripts/check-action-pins.sh || fail "check-action-pins"

  # Warning severity only: scripts/*.sh carries ~15 pre-existing info/style
  # findings. Tightening to those is its own follow-up, not part of this gate.
  # images/*/*.sh are container entrypoints, whose mistakes only show up when
  # a pod starts. Same globs as the shellcheck job in ci.yml.
  step "shellcheck --severity=warning scripts/*.sh images/*/*.sh"
  if ! command -v shellcheck >/dev/null 2>&1; then
    fail "shellcheck not installed (see https://github.com/koalaman/shellcheck)"
  else
    shellcheck --severity=warning scripts/*.sh images/*/*.sh || fail "shellcheck"
  fi
}

run_secrets() {
  step "scan-secrets (gitleaks)"
  scripts/scan-secrets.sh || fail "scan-secrets"
}

for s in "${SECTIONS[@]}"; do
  case "$s" in
    go)      run_go ;;
    helm)    run_helm ;;
    tf)      run_tf ;;
    py)      run_py ;;
    rego)    run_rego ;;
    lint)    run_lint ;;
    secrets) run_secrets ;;
    *)       echo "unknown section: $s (want go, helm, tf, py, rego, lint, secrets)" >&2; exit 2 ;;
  esac
done

echo
if [ ${#FAILED[@]} -gt 0 ]; then
  echo "GATE RED — ${#FAILED[@]} failure(s):"
  printf '  - %s\n' "${FAILED[@]}"
  exit 1
fi
echo "GATE GREEN (${SECTIONS[*]})"

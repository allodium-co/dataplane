# Makefile — the ONLY make entrypoint for the data-plane repo.
#
# Owns the tenant-scoped data-plane inner loop (`up-tenant`, `down-tenant`,
# `build-dataplane-images`, `seed-*`, `verify-*`, `dp-*`) and the cross-plane
# e2e harness (`e2e-*`, `smoke-test`, `arch-test*`).
#
# al-eee.2: this repo does NOT own the shared local-kind cluster or any
# cluster-scoped infra (Calico, ingress-nginx, dev MinIO, KEDA, monitoring) —
# that ownership moved to the control-plane repo in al-eee.1. Bring the
# cluster up from the control-plane repo (`make cluster && make up`) first;
# every target below assumes it is already running. There is no `cluster` /
# `cluster-down` / `ingress` target here anymore, and make/harness.mk (the old
# shared-cluster fragment) is dropped outright, not merged.
#
# This file used to be a thin wrapper that required
# `make -f make/common.mk -f make/dataplane.mk -f make/e2e.mk <target>` for
# everything. All of make/*.mk has been flattened in here; every target below
# now runs as plain `make <target>`.
#
# References no control-plane chart or source path: the only control-plane
# coupling is the wire contract (WORKSPACE_ID, ENROLLMENT_TOKEN,
# CONTROL_PLANE_ENDPOINT), supplied as values/env, exactly as a real customer
# receives them.

# ---------------------------------------------------------------------------
# Shared variables (formerly make/common.mk)
# ---------------------------------------------------------------------------

# Local-kind cluster name. The cluster itself is created and owned by the
# control-plane repo's `make cluster` — referenced here only BY NAME so
# `kind load image-archive --name` can push built images into an
# already-running cluster. This repo never creates, configures, or deletes it.
CLUSTER_NAME := allodium

# Umbrella-chart parent dir — both data-plane umbrellas live under here.
COMMON := deployments/common

# Per-tenant data-plane selector — set with TENANT=<name>; namespace tenant-<name>.
TENANT   ?=
NS_TENANT = tenant-$(TENANT)

# Workspace UUID issued by the control plane at enrollment; passed to the agent
# so the agentserver can match the gRPC connection to the workspaces row.
WORKSPACE_ID ?=

# ---------------------------------------------------------------------------
# Data-plane inner-loop variables (formerly make/dataplane.mk)
# ---------------------------------------------------------------------------

AGENT_IMAGE := localhost/allodium-agent:latest
SPARK_IMAGE := localhost/spark-connect:4.0.0

# Optional query-path JWT identity for local end-to-end auth testing. Names mirror
# the terraform/modules/data-plane variables (jwt_issuer, jwt_audience, jwks_json,
# require_auth) so the local inner loop exercises the same values production sets.
# ALL unset by default => the agent renders exactly as today (no-auth). Set any of:
#   make up-tenant TENANT=acme JWT_ISSUER=https://kc/realms/acme JWT_AUDIENCE=trino \
#     JWKS_JSON="$$(cat jwks.json)" REQUIRE_AUTH=true
# JWKS_JSON is a raw JSON string (RFC 7517); it is injected via a temp file +
# helm --set-file so its commas/braces are never mangled by --set comma-splitting.
# REQUIRE_AUTH drives BOTH compute.jwt.requireAuth (Trino) and
# compute.spark.requireAuth (Spark Connect gRPC) — both paths reuse the same
# tenant identity, so one switch fail-closes both (al-5om.16).
JWT_ISSUER   ?=
JWT_AUDIENCE ?=
JWKS_JSON    ?=
REQUIRE_AUTH ?=

DP_BASE  := deployments/data-plane/base
DP_LOCAL := deployments/data-plane/local

# al-eee.14: local-kind-only cross-repo CA bundle bootstrap. Kubernetes
# Secrets are namespace- (and cluster-) scoped, so the tenant namespace's
# agent pod can never reference controlplane's "agent-gateway-tls" Secret
# (allodium-controlplane namespace) directly. controlplane's
# `agent-gateway-tls-setup` (al-eee.12) already writes the PUBLIC cert (never
# the private key) to a gitignored local path in that sibling checkout; this
# repo reads that file straight off disk — no network transfer, no shared
# volume, just the two repos checked out side by side (this repo's README
# already assumes that layout). CONTROLPLANE_DIR is overridable for anyone
# whose sibling checkout isn't named exactly "controlplane".
#
# NOTE: this is the one place this repo's inner loop reads a path out of the
# sibling controlplane checkout rather than treating CONTROL_PLANE_ENDPOINT/
# WORKSPACE_ID/ENROLLMENT_TOKEN as the sole control-plane coupling (see the
# file header above) — it's a local-kind dev-convenience shortcut for a
# secret bootstrap step, not a chart/source dependency; a real customer
# deploy never runs this and sources its own CA bundle independently.
CONTROLPLANE_DIR       ?= ../controlplane
AGENT_GATEWAY_TLS_CERT := $(CONTROLPLANE_DIR)/.tls/agent-gateway/tls.crt
CONTROL_PLANE_CA_SECRET := controlplane-ingress-ca

# ---------------------------------------------------------------------------
# E2E variables (formerly make/e2e.mk)
# ---------------------------------------------------------------------------

# Published-artifacts inputs for e2e-published (no defaults for registry/version:
# they must point at a reachable OCI registry holding the published charts —
# e.g. a local kind registry, ghcr, etc.).
E2E_CHART_REGISTRY ?=
E2E_CHART_VERSION  ?=
E2E_S3_ENDPOINT    ?= http://minio.default.svc.cluster.local:9000
E2E_S3_ACCESS_KEY  ?= minioadmin
E2E_S3_SECRET_KEY  ?= minioadmin
E2E_TF_ROOT        ?= terraform/harness/e2e-local

# ---------------------------------------------------------------------------
# .PHONY declarations
# ---------------------------------------------------------------------------

.PHONY: up-tenant down-tenant controlplane-ca-secret build-dataplane-images \
        seed-data seed-polaris \
        verify-agent-rbac verify-egress-lockdown \
        verify-catalog-credentials verify-catalog-credentials-lockdown \
        verify-controlplane-egress \
        dp-deps dp-unit-test \
        e2e-test e2e-published smoke-test arch-test arch-test-integration \
        crap

# ===========================================================================
# Data-plane inner loop (formerly make/dataplane.mk)
# ===========================================================================

# ---------------------------------------------------------------------------
# up-tenant — deploy the data-plane stack into namespace tenant-<TENANT>.
# Both allodium-dataplane-storage (Postgres) and allodium-dataplane-compute
# (Polaris, Trino, Spark, Agent) land in the same tenant namespace so intra-tenant
# service DNS is simple.
#
# Usage:
#   eval $(make -s enroll-tenant TENANT=acme)   # control-plane issues the token
#   make up-tenant TENANT=acme
#
# enroll-tenant exports WORKSPACE_ID, ENROLLMENT_TOKEN, and
# CONTROL_PLANE_ENDPOINT. Make inherits them from the shell environment.
# WORKSPACE_ID is passed to the agent so the agentserver can match the
# gRPC connection against the workspaces table.
# ---------------------------------------------------------------------------
up-tenant:
	@test -n "$(TENANT)" || { echo "usage: make up-tenant TENANT=<name>" >&2; exit 1; }
	@test -n "$(ENROLLMENT_TOKEN)" || { \
	  echo "ENROLLMENT_TOKEN not set. Run first:" >&2; \
	  echo "  eval \$$(make -s enroll-tenant TENANT=$(TENANT))" >&2; \
	  exit 1; }
	@test -n "$(WORKSPACE_ID)" || { \
	  echo "WORKSPACE_ID not set. Run first:" >&2; \
	  echo "  eval \$$(make -s enroll-tenant TENANT=$(TENANT))" >&2; \
	  exit 1; }
	# al-eee.13 (interim): label the tenant namespace so controlplane's
	# allodium-workspace NetworkPolicy can namespaceSelector-match it precisely
	# for the direct co-located gRPC dial path (deployments/data-plane/local/
	# allodium-dataplane-compute-values.yaml's allodium-agent.controlPlaneUrl:
	# allodium-workspace.allodium-controlplane.svc.cluster.local:50051),
	# instead of falling back to something looser. TEMPORARY: remove once
	# al-eee.6 repoints the agent through the grpcIngress and the
	# controlplane-side interim rule is retired.
	kubectl create namespace $(NS_TENANT) --dry-run=client -o yaml \
		| kubectl label --local -f - allodium.io/tenant=true -o yaml \
		| kubectl apply -f -
	kubectl create secret generic agent-token \
		--from-literal=token="$(ENROLLMENT_TOKEN)" \
		-n $(NS_TENANT) --dry-run=client -o yaml | kubectl apply -f -
	$(MAKE) controlplane-ca-secret TENANT=$(TENANT)
	helm dependency update $(COMMON)/allodium-dataplane-storage
	helm upgrade --install allodium-dataplane-storage $(COMMON)/allodium-dataplane-storage \
		-n $(NS_TENANT) \
		-f $(DP_BASE)/allodium-dataplane-storage-values.yaml \
		-f $(DP_LOCAL)/allodium-dataplane-storage-values.yaml \
		--timeout 5m
	helm dependency update $(COMMON)/allodium-dataplane-compute
	@AUTH_ARGS=""; JWKS_TMP=""; \
	 trap '[ -n "$$JWKS_TMP" ] && rm -f "$$JWKS_TMP"' EXIT; \
	 if [ -n "$(JWT_ISSUER)" ]; then \
	   AUTH_ARGS="$$AUTH_ARGS --set allodium-agent.compute.jwt.issuer=$(JWT_ISSUER)"; fi; \
	 if [ -n "$(JWT_AUDIENCE)" ]; then \
	   AUTH_ARGS="$$AUTH_ARGS --set allodium-agent.compute.jwt.audience=$(JWT_AUDIENCE)"; fi; \
	 if [ -n "$(REQUIRE_AUTH)" ]; then \
	   AUTH_ARGS="$$AUTH_ARGS --set allodium-agent.compute.jwt.requireAuth=$(REQUIRE_AUTH)"; \
	   AUTH_ARGS="$$AUTH_ARGS --set allodium-agent.compute.spark.requireAuth=$(REQUIRE_AUTH)"; fi; \
	 if [ -n '$(JWKS_JSON)' ]; then \
	   JWKS_TMP="$$(mktemp)"; printf '%s' '$(JWKS_JSON)' > "$$JWKS_TMP"; \
	   AUTH_ARGS="$$AUTH_ARGS --set-file allodium-agent.compute.jwt.jwksJson=$$JWKS_TMP"; fi; \
	 helm upgrade --install allodium-dataplane-compute $(COMMON)/allodium-dataplane-compute \
		-n $(NS_TENANT) \
		-f $(DP_BASE)/allodium-dataplane-compute-values.yaml \
		-f $(DP_LOCAL)/allodium-dataplane-compute-values.yaml \
		--set allodium-agent.workspaceId="$(WORKSPACE_ID)" \
		--set allodium-agent.k8sNamespace="$(NS_TENANT)" \
		$$AUTH_ARGS \
		--timeout 5m
	kubectl rollout status statefulset/postgres -n $(NS_TENANT) --timeout=5m
	kubectl rollout status deployment/agent     -n $(NS_TENANT) --timeout=5m
	@echo ""
	@echo "==> Tenant $(TENANT) data plane is up.  Namespace: $(NS_TENANT)"
	@echo ""

# ---------------------------------------------------------------------------
# controlplane-ca-secret — al-eee.14: copy ONLY the public cert (never
#   tls.key) that controlplane's `agent-gateway-tls-setup` (al-eee.12) wrote
#   to its own local .tls/ working dir, into a Secret this tenant namespace's
#   agent pod can mount as its CONTROL_PLANE_TLS_CA_FILE bundle
#   (allodium-agent.controlPlaneTlsCaBundleSecretRef in
#   deployments/data-plane/local/allodium-dataplane-compute-values.yaml).
#   The private key never leaves the controlplane checkout/namespace: this
#   target reads only tls.crt off disk and never touches tls.key.
#
#   NOT best-effort: charts/allodium-agent's deployment template mounts this
#   Secret whenever controlPlaneTlsCaBundleSecretRef.name is non-empty,
#   regardless of controlPlaneTls's value — the local values overlay sets
#   that name unconditionally (al-eee.14), so a missing Secret here would
#   leave the agent Deployment referencing a Secret that doesn't exist and
#   the pod stuck in ContainerCreating/FailedMount. Fail fast instead, same
#   as the ENROLLMENT_TOKEN/WORKSPACE_ID guards above: the documented bring-
#   up order (controlplane `make cluster` -> `make up` -> this repo's
#   `make up-tenant`) always runs agent-gateway-tls-setup first, so the cert
#   should already exist by the time this runs.
# ---------------------------------------------------------------------------
controlplane-ca-secret:
	@test -n "$(TENANT)" || { echo "usage: make controlplane-ca-secret TENANT=<name>" >&2; exit 1; }
	@test -f "$(AGENT_GATEWAY_TLS_CERT)" || { \
		echo "$(AGENT_GATEWAY_TLS_CERT) not found in the sibling controlplane checkout." >&2; \
		echo "Run 'make agent-gateway-tls-setup' (or 'make up') in the controlplane repo first" >&2; \
		echo "(CONTROLPLANE_DIR=$(CONTROLPLANE_DIR) if your sibling checkout has a different name)," >&2; \
		echo "then re-run 'make controlplane-ca-secret TENANT=$(TENANT)'." >&2; \
		exit 1; }
	@echo "==> Copying controlplane agent-gateway public cert ($(AGENT_GATEWAY_TLS_CERT), tls.crt only — never tls.key) into $(NS_TENANT)/$(CONTROL_PLANE_CA_SECRET)"
	kubectl create secret generic $(CONTROL_PLANE_CA_SECRET) \
		--from-file=ca.crt=$(AGENT_GATEWAY_TLS_CERT) \
		-n $(NS_TENANT) --dry-run=client -o yaml | kubectl apply -f -

# ---------------------------------------------------------------------------
# down-tenant — tear down one tenant's data plane without touching allodium-
#               controlplane or other tenants. Safe to run during smoke tests.
# Usage: make down-tenant TENANT=<name>
# ---------------------------------------------------------------------------
down-tenant:
	@test -n "$(TENANT)" || { echo "usage: make down-tenant TENANT=<name>" >&2; exit 1; }
	helm uninstall allodium-dataplane-compute -n $(NS_TENANT) --ignore-not-found
	helm uninstall allodium-dataplane-storage -n $(NS_TENANT) --ignore-not-found
	kubectl delete namespace $(NS_TENANT) --ignore-not-found

# ---------------------------------------------------------------------------
# build-dataplane-images — build & load the data-plane images (spark, agent)
#   into the kind cluster. Pass TENANT=<name> to also restart those deployments
#   in that tenant namespace.
# ---------------------------------------------------------------------------
build-dataplane-images:
	@echo "==> Building spark-connect"
	podman build -t $(SPARK_IMAGE) charts/spark
	podman save $(SPARK_IMAGE) | KIND_EXPERIMENTAL_PROVIDER=podman kind load image-archive /dev/stdin --name $(CLUSTER_NAME)
	@if [ -n "$(TENANT)" ]; then \
	  kubectl rollout restart deployment/spark-connect -n $(NS_TENANT) 2>/dev/null || true; \
	fi
	@echo "==> Building allodium-agent"
	podman build -f Dockerfile -t $(AGENT_IMAGE) .
	podman save $(AGENT_IMAGE) | KIND_EXPERIMENTAL_PROVIDER=podman kind load image-archive /dev/stdin --name $(CLUSTER_NAME)
	@if [ -n "$(TENANT)" ]; then \
	  kubectl rollout restart deployment/agent -n $(NS_TENANT) 2>/dev/null || true; \
	fi

# ---------------------------------------------------------------------------
# seed-data / seed-polaris — dev data seeding against a running tenant.
# ---------------------------------------------------------------------------
seed-data:
	POLARIS_URL=http://polaris.localhost:8080 \
	S3_ENDPOINT=http://localhost:9000 \
	python3 scripts/seed-data.py

seed-polaris:
	POLARIS_URL=http://polaris.localhost:8080 \
	python3 scripts/seed-polaris.py

# ---------------------------------------------------------------------------
# verify-agent-rbac — static + live RBAC checks for the agent ServiceAccount.
# Static: helm template output has no ClusterRole/ClusterRoleBinding.
# Live:   kubectl auth can-i confirms in-namespace ops allowed, cluster/
#         cross-namespace ops denied.
# Requires: make up-tenant TENANT=<name> already done.
# ---------------------------------------------------------------------------
verify-agent-rbac:
	@test -n "$(TENANT)" || { echo "usage: make verify-agent-rbac TENANT=<name>" >&2; exit 1; }
	@bash scripts/verify-agent-rbac.sh "$(TENANT)"

# ---------------------------------------------------------------------------
# verify-egress-lockdown — live T5 NetworkPolicy probe (bsx.2).
# Spins up a temporary busybox pod in the tenant namespace and checks:
#   BLOCKED: external internet, allodium-controlplane postgres, allodium-controlplane gRPC (non-agent pod)
#   ALLOWED: intra-namespace postgres, kube-dns, MinIO
#   BLOCKED: other tenant-* namespaces (when a second tenant exists)
# Requires: make up-tenant TENANT=<name> + the shared cluster already running.
# ---------------------------------------------------------------------------
verify-egress-lockdown:
	@test -n "$(TENANT)" || { echo "usage: make verify-egress-lockdown TENANT=<name>" >&2; exit 1; }
	@bash scripts/verify-egress-lockdown.sh "$(TENANT)"

# ---------------------------------------------------------------------------
# verify-catalog-credentials — dev/prod-parity guard (af9z.22 + af9z.24).
# Deploys the compute umbrella with RANDOM (unpinned) catalog credentials into a
# throwaway namespace and asserts root + Trino principal auth and the Trino grant
# chain all work — catching a consumer that silently binds to the dev literal or
# a Trino principal auth/grant regression. Self-cleaning. Requires a running
# shared cluster.
# ---------------------------------------------------------------------------
verify-catalog-credentials:
	@bash scripts/verify-catalog-credentials.sh

# ---------------------------------------------------------------------------
# verify-catalog-credentials-lockdown — same parity guard, but with NetworkPolicy
# ENFORCED (networkPolicy.enabled=true). Exercises the real tenant-deploy egress
# path so a regression in the bootstrap/agent apiserver-egress policies
# (af9z.26/af9z.28) fails here instead of only on a live tenant deploy. Requires
# the Calico cluster (installed by the control-plane repo's `make cluster`) for
# enforcement to be real. (af9z.30)
# ---------------------------------------------------------------------------
verify-catalog-credentials-lockdown:
	@LOCKDOWN=1 bash scripts/verify-catalog-credentials.sh

# ---------------------------------------------------------------------------
# verify-controlplane-egress — render guard (af9z.33): asserts the agent's
# control-plane egress NetworkPolicy renders an in-cluster namespaceSelector when
# networkPolicy.controlPlane.cidrs is empty (co-located) and an external ipBlock
# with no CP-namespace dependency when set (cross-cluster). Pure helm template,
# no cluster required. Cheap CI guard against a co-location-only regression.
# ---------------------------------------------------------------------------
verify-controlplane-egress:
	@bash scripts/verify-controlplane-egress.sh

# ---------------------------------------------------------------------------
# dp-deps — resolve file:// chart dependencies for the data-plane umbrellas.
# ---------------------------------------------------------------------------
dp-deps:
	helm dependency update $(COMMON)/allodium-dataplane-storage
	helm dependency update $(COMMON)/allodium-dataplane-compute

# ---------------------------------------------------------------------------
# dp-unit-test — Go unit tests for the data plane (platform/agent).
# ---------------------------------------------------------------------------
dp-unit-test:
	@echo "==> Running Go unit tests (platform/agent)"
	@cd platform/agent && go test ./... -count=1 -timeout 120s

# ===========================================================================
# Cross-plane e2e harness (formerly make/e2e.mk)
# ===========================================================================

# ---------------------------------------------------------------------------
# e2e-test — parametrized end-to-end provisioning journey (marketing → admin →
#   accounts → workspace + data-plane agent). Runs unchanged against local-kind
#   and production; the environment comes entirely from the profile. Data plane
#   deploys from LOCAL charts (make up-tenant).
#
#   Local-kind (default profile): the control-plane repo's shared cluster
#   (`make cluster`) and control plane (`make up`) must already be running.
#     make e2e-test
#   Production: point it at the live environment via env / a profile file, e.g.
#     E2E_PROFILE=production \
#     E2E_KUBE_CONTEXT=prod BASE_DOMAIN=allodium.se \
#     MARKETING_URL=https://allodium.se ADMIN_URL=https://admin.allodium.se \
#     ACCOUNTS_URL=https://accounts.allodium.se \
#     WORKSPACE_URL_TEMPLATE='https://{ws}.allodium.se' \
#     CONTROL_PLANE_ENDPOINT=agent-gateway.allodium.se:443 \
#     make e2e-test
#
#   See platform/ui/test/e2e/README.md for the full profile reference.
# ---------------------------------------------------------------------------
e2e-test:
	@cd platform/ui && go test -tags e2e ./test/e2e -run TestProvisioningJourney -v -count=1 -timeout 30m

# ---------------------------------------------------------------------------
# e2e-published — same journey, but phase 2 provisions the data plane the way a
#   real customer does: `terraform apply` of the data-plane module against
#   PUBLISHED OCI charts (E2E_CHART_REGISTRY/@E2E_CHART_VERSION) + the pinned
#   agent image. Wires the E2E_DEPLOY_CMD / E2E_DESTROY_CMD harness seams to
#   terraform/harness/e2e-local. Control plane still runs locally (its own
#   `make up`); the cross-cluster topology gap is tracked separately in af9z.33.
#
#   Requires: the shared cluster + control plane already running, plus
#   published charts reachable at E2E_CHART_REGISTRY. Example:
#     make e2e-published \
#       E2E_CHART_REGISTRY=ghcr.io/allodium/dataplane/charts \
#       E2E_CHART_VERSION=0.1.0
# ---------------------------------------------------------------------------
e2e-published:
	@test -n "$(E2E_CHART_REGISTRY)" || { echo "usage: make e2e-published E2E_CHART_REGISTRY=<oci-host/path> E2E_CHART_VERSION=<semver>" >&2; echo "  (registry must host the PUBLISHED allodium-dataplane-{compute,storage} charts)" >&2; exit 1; }
	@test -n "$(E2E_CHART_VERSION)"  || { echo "usage: make e2e-published E2E_CHART_REGISTRY=<oci-host/path> E2E_CHART_VERSION=<semver>" >&2; exit 1; }
	cd platform/ui && \
	E2E_DEPLOY_CMD='bash $(CURDIR)/scripts/e2e-published-tf.sh apply' \
	E2E_DESTROY_CMD='bash $(CURDIR)/scripts/e2e-published-tf.sh destroy' \
	E2E_TF_ROOT='$(CURDIR)/$(E2E_TF_ROOT)' \
	E2E_CHART_REGISTRY='$(E2E_CHART_REGISTRY)' \
	E2E_CHART_VERSION='$(E2E_CHART_VERSION)' \
	E2E_S3_ENDPOINT='$(E2E_S3_ENDPOINT)' \
	E2E_S3_ACCESS_KEY='$(E2E_S3_ACCESS_KEY)' \
	E2E_S3_SECRET_KEY='$(E2E_S3_SECRET_KEY)' \
	go test -tags e2e ./test/e2e -run TestProvisioningJourney -v -count=1 -timeout 30m

# ---------------------------------------------------------------------------
# smoke-test — end-to-end enrollment flow test.
# Requires: the shared cluster + control plane (`make up`) already running.
# ---------------------------------------------------------------------------
smoke-test:
	@bash scripts/smoke-test.sh

# ---------------------------------------------------------------------------
# arch-test — run P0 architecture tests in unit mode (no k8s required).
# ---------------------------------------------------------------------------
arch-test:
	@bash scripts/arch-test.sh --unit

# ---------------------------------------------------------------------------
# arch-test-integration — run all architecture tests against a live kind cluster.
# Requires: the shared cluster/control plane running + make up-tenant TENANT=<name>
# ---------------------------------------------------------------------------
arch-test-integration:
	@test -n "$(TENANT)" || { echo "usage: make arch-test-integration TENANT=<name>" >&2; exit 1; }
	@bash scripts/arch-test.sh --integration TENANT=$(TENANT)

# ---------------------------------------------------------------------------
# crap — CRAP gate (github.com/allodium-co/crap, pinned as a go.mod tool):
# cyclomatic complexity weighed against unit-test coverage. Runs `go test
# ./...` with coverage and fails if any function scores above 8. Settings
# live in scripts/crap.json. Also run by .claude/scripts/gate.sh and CI.
#   make crap CRAP_FLAGS=-all               every function, not only failures
#   make crap CRAP_FLAGS='-changed HEAD'    only what you touched
#   make crap CRAP_FLAGS='-format json'     machine-readable
# ---------------------------------------------------------------------------
CRAP_FLAGS ?=

crap:
	@go tool crap -config scripts/crap.json $(CRAP_FLAGS)

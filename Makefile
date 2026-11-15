# Makefile — the only make entrypoint for the data-plane repo: the per-tenant
# local inner loop (`up-tenant`, `down-tenant`, `build-dataplane-images`,
# `seed-*`, `verify-*`, `dp-*`) and the cross-plane e2e harness (`e2e-*`,
# `smoke-test`, `arch-test*`).
#
# The local kind cluster and its shared infra belong to the controlplane repo:
# run `make cluster && make up` there first. Every target here assumes both.
#
# Local tenants install the way customers do: `terraform apply` of the
# data-plane module (scripts/tenant-tf.sh, terraform/harness/e2e-local) with
# the tfvars the control plane issues, against charts pushed from this working
# tree to a local registry and locally built images.

# ---------------------------------------------------------------------------
# Shared variables
# ---------------------------------------------------------------------------

# Name of the controlplane repo's kind cluster, for `kind load`.
CLUSTER_NAME := allodium
KUBE_CONTEXT ?= kind-$(CLUSTER_NAME)

# Umbrella-chart parent dir — both data-plane umbrellas live under here.
COMMON := deployments/common

# Tenant name and its namespaces.
TENANT     ?=
NS_STORAGE  = tenant-$(TENANT)-storage
NS_COMPUTE  = tenant-$(TENANT)-compute

# The workspace's allodium-<ws>.auto.tfvars, downloaded from the accounts UI.
TFVARS ?=
override TFVARS := $(patsubst ~/%,$(HOME)/%,$(TFVARS))

# The tenant's object store settings, kept outside the repo.
S3_ENV_FILE = $(HOME)/.config/allodium/s3/$(TENANT).env

# Locally built images, loaded into kind by build-dataplane-images.
AGENT_IMAGE := localhost/allodium-agent:latest
SPARK_IMAGE := localhost/spark-connect:4.0.0

# Sibling controlplane checkout; scripts/tenant-tf.sh reads its agent-gateway
# public certificate for the control-plane CA bundle.
CONTROLPLANE_DIR ?= ../controlplane

# Local chart registry (make chart-registry) and the version
# make push-local-charts last pushed.
LOCAL_CHART_REGISTRY      := charts.localhost:5001/allodium/charts
LOCAL_CHARTS_VERSION_FILE := .local-charts/version

# Published-artifacts inputs for e2e-published. No defaults: the registry must
# hold the published charts, and the object store is an external S3-compatible
# store (see scripts/tenant-tf.sh).
E2E_CHART_REGISTRY     ?=
E2E_CHART_VERSION      ?=
E2E_S3_ENDPOINT        ?=
E2E_S3_ACCESS_KEY      ?=
E2E_S3_SECRET_KEY      ?=
E2E_S3_BUCKET          ?=
E2E_OBJECT_STORE_CIDRS ?=

# ---------------------------------------------------------------------------
# .PHONY declarations
# ---------------------------------------------------------------------------

.PHONY: up-tenant down-tenant build-dataplane-images \
        seed-data seed-polaris \
        verify-agent-rbac verify-egress-lockdown \
        verify-catalog-credentials verify-catalog-credentials-lockdown \
        verify-controlplane-egress \
        dp-deps dp-unit-test chart-registry push-local-charts \
        e2e-test e2e-published smoke-test arch-test arch-test-integration \
        crap

# ===========================================================================
# Data-plane inner loop
# ===========================================================================

# ---------------------------------------------------------------------------
# up-tenant — push the charts from this working tree to the local registry and
#   install the tenant with Terraform into tenant-<TENANT>-storage and
#   tenant-<TENANT>-compute. Re-run it to apply chart or module changes.
# Usage: make up-tenant TENANT=<name> TFVARS=<path>/allodium-<ws>.auto.tfvars
# Needs: the workspace's tfvars (create the workspace in the accounts UI and
#   download it), ~/.config/allodium/s3/<TENANT>.env, and the images from
#   make build-dataplane-images.
# ---------------------------------------------------------------------------
up-tenant:
	@test -n "$(TENANT)" -a -n "$(TFVARS)" || { \
	  echo "usage: make up-tenant TENANT=<name> TFVARS=<path>/allodium-<ws>.auto.tfvars" >&2; \
	  echo "  TFVARS: create the workspace in the accounts UI and download its tfvars." >&2; \
	  exit 1; }
	@test -f "$(TFVARS)" || { echo "$(TFVARS) not found" >&2; exit 1; }
	@test -f "$(S3_ENV_FILE)" || { \
	  echo "$(S3_ENV_FILE) not found: it holds the tenant's object store settings" >&2; \
	  echo "  (S3_ENDPOINT, S3_REGION, S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY)." >&2; \
	  exit 1; }
	@$(MAKE) --no-print-directory push-local-charts
	set -a && . "$(S3_ENV_FILE)" && set +a && \
	TENANT='$(TENANT)' TFVARS_FILE='$(abspath $(TFVARS))' \
	CHART_REGISTRY='$(LOCAL_CHART_REGISTRY)' CHART_VERSION="$$(cat $(LOCAL_CHARTS_VERSION_FILE))" \
	KUBE_CONTEXT='$(KUBE_CONTEXT)' CONTROLPLANE_DIR='$(abspath $(CONTROLPLANE_DIR))' \
	AGENT_IMAGE='$(AGENT_IMAGE)' SPARK_IMAGE='$(SPARK_IMAGE)' \
	bash scripts/tenant-tf.sh apply

# ---------------------------------------------------------------------------
# down-tenant — destroy the tenant's install and its Terraform workspace.
#   Touches no other tenant and not the control plane.
# Usage: make down-tenant TENANT=<name> [TFVARS=<path>]
#   TFVARS defaults to the copy make up-tenant saved.
# ---------------------------------------------------------------------------
down-tenant:
	@test -n "$(TENANT)" || { echo "usage: make down-tenant TENANT=<name>" >&2; exit 1; }
	@test -f "$(S3_ENV_FILE)" || { echo "$(S3_ENV_FILE) not found" >&2; exit 1; }
	@test -f "$(LOCAL_CHARTS_VERSION_FILE)" || { echo "$(LOCAL_CHARTS_VERSION_FILE) not found: run make push-local-charts" >&2; exit 1; }
	set -a && . "$(S3_ENV_FILE)" && set +a && \
	TENANT='$(TENANT)' TFVARS_FILE='$(if $(TFVARS),$(abspath $(TFVARS)))' \
	CHART_REGISTRY='$(LOCAL_CHART_REGISTRY)' CHART_VERSION="$$(cat $(LOCAL_CHARTS_VERSION_FILE))" \
	KUBE_CONTEXT='$(KUBE_CONTEXT)' \
	bash scripts/tenant-tf.sh destroy

# ---------------------------------------------------------------------------
# build-dataplane-images — build & load the data-plane images (spark, agent)
#   into the kind cluster. Pass TENANT=<name> to also restart the agent
#   deployment in tenant-<name>-compute. Spark Connect clusters the agent has
#   already spawned keep their image until they are recreated.
# ---------------------------------------------------------------------------
build-dataplane-images:
	@echo "==> Building spark-connect"
	podman build -t $(SPARK_IMAGE) images/spark-connect
	podman save $(SPARK_IMAGE) | KIND_EXPERIMENTAL_PROVIDER=podman kind load image-archive /dev/stdin --name $(CLUSTER_NAME)
	@echo "==> Building allodium-agent"
	podman build -f Dockerfile -t $(AGENT_IMAGE) .
	podman save $(AGENT_IMAGE) | KIND_EXPERIMENTAL_PROVIDER=podman kind load image-archive /dev/stdin --name $(CLUSTER_NAME)
	@if [ -n "$(TENANT)" ]; then \
	  kubectl --context $(KUBE_CONTEXT) rollout restart deployment/agent -n $(NS_COMPUTE) 2>/dev/null || true; \
	fi

# ---------------------------------------------------------------------------
# seed-data / seed-polaris — dev data seeding against a running tenant.
#   Polaris has no Ingress: only the auth gateway and the engines may reach it.
#   Port-forward it first, in another shell:
#     kubectl port-forward svc/polaris 8181:8181 -n tenant-<name>-compute
#   port-forward goes through the kubelet, so the NetworkPolicy doesn't block it.
#   seed-data also writes to the object store, read from the environment:
#     set -a; . ~/.config/allodium/s3/<tenant>.env; set +a
# ---------------------------------------------------------------------------
seed-data:
	POLARIS_URL=http://localhost:8181 \
	python3 scripts/seed-data.py

seed-polaris:
	POLARIS_URL=http://localhost:8181 \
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
	@COMPUTE_NS=$(NS_COMPUTE) bash scripts/verify-agent-rbac.sh "$(TENANT)"

# ---------------------------------------------------------------------------
# verify-egress-lockdown — live T5 NetworkPolicy probe.
# Runs temporary busybox pods in tenant-<TENANT>-compute and checks:
#   BLOCKED: external internet, allodium-controlplane postgres and gRPC (non-agent pod)
#   ALLOWED: kube-dns; Postgres in tenant-<TENANT>-storage from a Polaris pod;
#            the object store from a pod the object-store policies select
#   BLOCKED: Postgres and the object store from an agent pod
#   BLOCKED: Postgres in other tenant-*-storage namespaces (when a second tenant exists)
# The object store comes from S3_ENDPOINT in the environment:
#   set -a; . ~/.config/allodium/s3/<tenant>.env; set +a
# Requires: the tenant deployed + the shared cluster already running.
# ---------------------------------------------------------------------------
verify-egress-lockdown:
	@test -n "$(TENANT)" || { echo "usage: make verify-egress-lockdown TENANT=<name>" >&2; exit 1; }
	@STORAGE_NS=$(NS_STORAGE) COMPUTE_NS=$(NS_COMPUTE) bash scripts/verify-egress-lockdown.sh "$(TENANT)"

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
# chart-registry — start the local OCI chart registry at https://charts.localhost:5001
#   (TLS with a mkcert certificate, so helm needs no extra flags). Safe to
#   re-run. Stop it with: podman stop allodium-chart-registry
# ---------------------------------------------------------------------------
chart-registry:
	@bash scripts/local-chart-registry.sh

# ---------------------------------------------------------------------------
# push-local-charts — package the data-plane charts from the working tree and
#   push them to the local registry as version 0.0.0-local.<unix seconds>.
#   The version is written to $(LOCAL_CHARTS_VERSION_FILE).
# Usage: make push-local-charts
# ---------------------------------------------------------------------------
push-local-charts: chart-registry
	@version="0.0.0-local.$$(date +%s)" && \
	VERSION="$$version" REGISTRY="$(LOCAL_CHART_REGISTRY)" bash scripts/publish-charts.sh && \
	mkdir -p "$(dir $(LOCAL_CHARTS_VERSION_FILE))" && \
	echo "$$version" > "$(LOCAL_CHARTS_VERSION_FILE)" && \
	echo "==> Registry: oci://$(LOCAL_CHART_REGISTRY)" && \
	echo "==> Version:  $$version (in $(LOCAL_CHARTS_VERSION_FILE))"

# ---------------------------------------------------------------------------
# dp-unit-test — Go unit tests for the data plane (platform/agent).
# ---------------------------------------------------------------------------
dp-unit-test:
	@echo "==> Running Go unit tests (platform/agent)"
	@cd platform/agent && go test ./... -count=1 -timeout 120s

# ===========================================================================
# Cross-plane e2e harness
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
# e2e-published — same journey, but phase 2 installs the data plane with
#   scripts/tenant-tf.sh (the E2E_DEPLOY_CMD / E2E_DESTROY_CMD harness hooks)
#   from PUBLISHED charts (E2E_CHART_REGISTRY, E2E_CHART_VERSION) and the images
#   published with them. The harness supplies TENANT and TFVARS_FILE.
#
#   Requires: the shared cluster + control plane already running, published
#   charts reachable at E2E_CHART_REGISTRY, and an existing bucket on an
#   S3-compatible store. E2E_OBJECT_STORE_CIDRS is optional (default: the
#   endpoint's host, resolved on this machine). Example:
#     make e2e-published \
#       E2E_CHART_REGISTRY=ghcr.io/allodium-co/dataplane/charts \
#       E2E_CHART_VERSION=0.1.0 \
#       E2E_S3_ENDPOINT=https://s3.example.internal:9000 \
#       E2E_S3_ACCESS_KEY=… E2E_S3_SECRET_KEY=… \
#       E2E_S3_BUCKET=acme-lakehouse
# ---------------------------------------------------------------------------
e2e-published:
	@test -n "$(E2E_CHART_REGISTRY)" || { echo "usage: make e2e-published E2E_CHART_REGISTRY=<oci-host/path> E2E_CHART_VERSION=<semver>" >&2; echo "  (registry must host the PUBLISHED allodium-dataplane-{compute,storage} charts)" >&2; exit 1; }
	@test -n "$(E2E_CHART_VERSION)"  || { echo "usage: make e2e-published E2E_CHART_REGISTRY=<oci-host/path> E2E_CHART_VERSION=<semver>" >&2; exit 1; }
	@cd platform/ui && \
	E2E_DEPLOY_CMD='bash $(CURDIR)/scripts/tenant-tf.sh apply' \
	E2E_DESTROY_CMD='bash $(CURDIR)/scripts/tenant-tf.sh destroy' \
	CHART_REGISTRY='$(E2E_CHART_REGISTRY)' \
	CHART_VERSION='$(E2E_CHART_VERSION)' \
	KUBE_CONTEXT='$(KUBE_CONTEXT)' \
	CONTROLPLANE_DIR='$(abspath $(CONTROLPLANE_DIR))' \
	S3_ENDPOINT='$(E2E_S3_ENDPOINT)' \
	S3_ACCESS_KEY_ID='$(E2E_S3_ACCESS_KEY)' \
	S3_SECRET_ACCESS_KEY='$(E2E_S3_SECRET_KEY)' \
	S3_BUCKET='$(E2E_S3_BUCKET)' \
	OBJECT_STORE_CIDRS='$(E2E_OBJECT_STORE_CIDRS)' \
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

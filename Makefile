# Makefile — the ONLY make entrypoint for the data-plane repo.
#
# Owns the tenant-scoped data-plane inner loop (`up-tenant`, `down-tenant`,
# `build-dataplane-images`, `seed-*`, `verify-*`, `dp-*`) and the cross-plane
# e2e harness (`e2e-*`, `smoke-test`, `arch-test*`).
#
# This repo does NOT own the shared local-kind cluster or any
# cluster-scoped infra (Calico, ingress-nginx, KEDA, monitoring) —
# that ownership moved to the control-plane repo. Bring the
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
# jwks_uri, require_auth) so the local inner loop exercises the same values
# production sets.
# ALL unset by default => a no-auth tenant. Without JWT_ISSUER the browser auth
# gateway is skipped (gateway.domain is cleared): it verifies every request's
# token, so it can't run without an identity. Set any of:
#   make up-tenant TENANT=acme JWT_ISSUER=https://kc/realms/acme JWT_AUDIENCE=trino \
#     JWKS_JSON="$$(cat jwks.json)" REQUIRE_AUTH=true
# or, to have the warehouses fetch keys live from the control plane's Keycloak:
#   make up-tenant TENANT=acme JWT_ISSUER=https://keycloak.localhost/realms/<realm> \
#     JWT_AUDIENCE=trino \
#     JWKS_URI=https://keycloak.localhost/realms/<realm>/protocol/openid-connect/certs
# JWKS_JSON is a raw JSON string (RFC 7517); it is injected via a temp file +
# helm --set-file so its commas/braces are never mangled by --set comma-splitting.
# JWKS_URI takes precedence over JWKS_JSON. Setting it also renders the
# allow-warehouse-jwks-egress NetworkPolicy; the coordinators trust Keycloak's
# mkcert-issued cert through the controlplane-ca-secret bundle below.
# With JWT_ISSUER, JWKS_URI also turns on polaris.oidc with the same issuer,
# audience, key set and CA bundle, so Polaris verifies the user tokens the
# gateway forwards from catalog.<domain>; the chart refuses to render when the
# two differ. Polaris can only fetch keys from a URL, so with JWKS_JSON alone
# polaris.oidc stays off and catalog requests through the gateway get 401.
# REQUIRE_AUTH drives BOTH compute.jwt.requireAuth (Trino) and
# compute.spark.requireAuth (Spark Connect gRPC) — both paths reuse the same
# tenant identity, so one switch fail-closes both.
JWT_ISSUER   ?=
JWT_AUDIENCE ?=
JWKS_JSON    ?=
JWKS_URI     ?=
REQUIRE_AUTH ?=

# Origin of the workspace UI the browser auth gateway accepts requests from.
# The local control plane serves each workspace on its own ws-XXXX.localhost
# origin and the gateway accepts exactly one, so pass the workspace's:
#   make up-tenant TENANT=acme JWT_ISSUER=… JWT_AUDIENCE=… JWKS_URI=… \
#     WORKSPACE_ORIGIN=http://ws-XXXX.localhost
# It sets gateway.workspaceOrigin and allodium-agent.gatewayWorkspaceOrigin
# together, since the chart refuses to render when they differ. Unset keeps
# the local overlay's default (http://app.localhost).
WORKSPACE_ORIGIN ?=

DP_BASE  := deployments/data-plane/base
DP_LOCAL := deployments/data-plane/local

# Local-kind-only cross-repo CA bundle bootstrap. Kubernetes
# Secrets are namespace- (and cluster-) scoped, so the tenant namespace's
# agent pod can never reference controlplane's "agent-gateway-tls" Secret
# (allodium-controlplane namespace) directly. controlplane's
# `agent-gateway-tls-setup` already writes the PUBLIC cert (never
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

# Published-artifacts inputs for e2e-published. No defaults: the registry must
# hold the published charts, and the object store is an external S3-compatible
# store (see scripts/e2e-published-tf.sh for what each one means).
E2E_CHART_REGISTRY     ?=
E2E_CHART_VERSION      ?=
E2E_S3_ENDPOINT        ?=
E2E_S3_ACCESS_KEY      ?=
E2E_S3_SECRET_KEY      ?=
E2E_S3_BUCKET          ?=
E2E_OBJECT_STORE_CIDRS ?=
E2E_TF_ROOT            ?= terraform/harness/e2e-local

# ---------------------------------------------------------------------------
# .PHONY declarations
# ---------------------------------------------------------------------------

.PHONY: up-tenant down-tenant controlplane-ca-secret build-dataplane-images \
        seed-data seed-polaris \
        verify-agent-rbac verify-egress-lockdown \
        verify-catalog-credentials verify-catalog-credentials-lockdown \
        verify-controlplane-egress \
        dp-deps dp-unit-test chart-registry push-local-charts \
        e2e-test e2e-published smoke-test arch-test arch-test-integration \
        crap

# ===========================================================================
# Data-plane inner loop (formerly make/dataplane.mk)
# ===========================================================================

# ---------------------------------------------------------------------------
# up-tenant — deploy the data-plane stack into namespace tenant-<TENANT>.
# Both allodium-dataplane-storage (Postgres) and allodium-dataplane-compute
# (Polaris, Agent) land in the same tenant namespace so intra-tenant
# service DNS is simple.
#
# Usage:
#   eval $(make -s enroll-tenant TENANT=acme)   # control-plane issues the token
#   make up-tenant TENANT=acme                  # no auth, no browser gateway
#   make up-tenant TENANT=acme JWT_ISSUER=… JWT_AUDIENCE=… JWKS_URI=… \
#     WORKSPACE_ORIGIN=http://ws-XXXX.localhost # with the browser gateway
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
	# Interim: label the tenant namespace so controlplane's
	# allodium-workspace NetworkPolicy can namespaceSelector-match it precisely
	# for the direct co-located gRPC dial path (deployments/data-plane/local/
	# allodium-dataplane-compute-values.yaml's allodium-agent.controlPlaneUrl:
	# allodium-workspace.allodium-controlplane.svc.cluster.local:50051),
	# instead of falling back to something looser. TEMPORARY: the agent already
	# dials through the grpcIngress; remove this once the controlplane-side
	# interim rule (grpcIngress.allowDirectTenantAgent) is retired.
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
	   AUTH_ARGS="$$AUTH_ARGS --set allodium-agent.compute.jwt.issuer=$(JWT_ISSUER)"; \
	 else \
	   echo "==> No JWT_ISSUER: skipping the browser auth gateway, which needs an identity to verify tokens."; \
	   AUTH_ARGS="$$AUTH_ARGS --set gateway.domain="; fi; \
	 if [ -n "$(WORKSPACE_ORIGIN)" ]; then \
	   AUTH_ARGS="$$AUTH_ARGS --set gateway.workspaceOrigin=$(WORKSPACE_ORIGIN)"; \
	   AUTH_ARGS="$$AUTH_ARGS --set allodium-agent.gatewayWorkspaceOrigin=$(WORKSPACE_ORIGIN)"; fi; \
	 if [ -n "$(JWT_AUDIENCE)" ]; then \
	   AUTH_ARGS="$$AUTH_ARGS --set allodium-agent.compute.jwt.audience=$(JWT_AUDIENCE)"; fi; \
	 if [ -n "$(JWKS_URI)" ]; then \
	   AUTH_ARGS="$$AUTH_ARGS --set allodium-agent.compute.jwt.jwksUri=$(JWKS_URI)"; \
	   if [ -n "$(JWT_ISSUER)" ]; then \
	     AUTH_ARGS="$$AUTH_ARGS --set polaris.oidc.enabled=true"; \
	     AUTH_ARGS="$$AUTH_ARGS --set polaris.oidc.issuer=$(JWT_ISSUER)"; \
	     AUTH_ARGS="$$AUTH_ARGS --set polaris.oidc.audience=$(JWT_AUDIENCE)"; \
	     AUTH_ARGS="$$AUTH_ARGS --set polaris.oidc.jwksUri=$(JWKS_URI)"; \
	     AUTH_ARGS="$$AUTH_ARGS --set polaris.oidc.caSecretRef.name=$(CONTROL_PLANE_CA_SECRET)"; \
	     AUTH_ARGS="$$AUTH_ARGS --set polaris.oidc.caSecretRef.key=ca.crt"; fi; fi; \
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
# controlplane-ca-secret — build the local control-plane CA bundle into a
#   Secret this tenant namespace's pods can mount
#   (allodium-agent.controlPlaneTlsCaBundleSecretRef in
#   deployments/data-plane/local/allodium-dataplane-compute-values.yaml).
#   One bundle covers every control-plane endpoint the data plane dials, so
#   ca.crt is the concatenation of:
#     - the agent-gateway PUBLIC cert that controlplane's
#       `agent-gateway-tls-setup` wrote to its own local .tls/ working dir:
#       the agent trusts it for its gRPC connection (CONTROL_PLANE_TLS_CA_FILE);
#     - mkcert's local root CA ($$(mkcert -CAROOT)/rootCA.pem), which issues
#       the control plane's local Keycloak cert (https://keycloak.localhost):
#       warehouse coordinators trust it for the live JWKS fetch.
#   The bundle replaces the system roots for those connections, so both must
#   be in it. Only public certificates are read: never tls.key, never
#   mkcert's rootCA-key.pem. The bundle is piped straight into kubectl, so
#   nothing is written to disk.
#
#   NOT best-effort: charts/allodium-agent's deployment template mounts this
#   Secret whenever controlPlaneTlsCaBundleSecretRef.name is non-empty,
#   regardless of controlPlaneTls's value — the local values overlay sets
#   that name unconditionally, so a missing Secret here would
#   leave the agent Deployment referencing a Secret that doesn't exist and
#   the pod stuck in ContainerCreating/FailedMount. Fail fast instead, same
#   as the ENROLLMENT_TOKEN/WORKSPACE_ID guards above: the documented bring-
#   up order (controlplane `make cluster` -> `make up` -> this repo's
#   `make up-tenant`) always runs agent-gateway-tls-setup and the Keycloak
#   cert setup (`scripts/cluster.sh keycloak-tls`, part of `make infra`)
#   first, so both certs should already exist by the time this runs.
# ---------------------------------------------------------------------------
controlplane-ca-secret:
	@test -n "$(TENANT)" || { echo "usage: make controlplane-ca-secret TENANT=<name>" >&2; exit 1; }
	@test -f "$(AGENT_GATEWAY_TLS_CERT)" || { \
		echo "$(AGENT_GATEWAY_TLS_CERT) not found in the sibling controlplane checkout." >&2; \
		echo "Run 'make agent-gateway-tls-setup' (or 'make up') in the controlplane repo first" >&2; \
		echo "(CONTROLPLANE_DIR=$(CONTROLPLANE_DIR) if your sibling checkout has a different name)," >&2; \
		echo "then re-run 'make controlplane-ca-secret TENANT=$(TENANT)'." >&2; \
		exit 1; }
	@command -v mkcert >/dev/null 2>&1 || { \
		echo "mkcert not found. The control plane's local Keycloak (https://keycloak.localhost)" >&2; \
		echo "uses a mkcert-issued cert, so mkcert's root CA must be in the bundle." >&2; \
		echo "Install mkcert (macOS: brew install mkcert; others: https://github.com/FiloSottile/mkcert#installation)," >&2; \
		echo "run 'scripts/cluster.sh keycloak-tls' (or 'make infra') in the controlplane repo," >&2; \
		echo "then re-run 'make controlplane-ca-secret TENANT=$(TENANT)'." >&2; \
		exit 1; }
	@test -f "$$(mkcert -CAROOT)/rootCA.pem" || { \
		echo "$$(mkcert -CAROOT)/rootCA.pem not found: mkcert has no local CA, so the" >&2; \
		echo "control plane's local Keycloak cert cannot have been issued by it." >&2; \
		echo "Run 'scripts/cluster.sh keycloak-tls' (or 'make infra') in the controlplane repo first," >&2; \
		echo "then re-run 'make controlplane-ca-secret TENANT=$(TENANT)'." >&2; \
		exit 1; }
	@echo "==> Writing control-plane CA bundle into $(NS_TENANT)/$(CONTROL_PLANE_CA_SECRET): $(AGENT_GATEWAY_TLS_CERT) (tls.crt only, never tls.key) + $$(mkcert -CAROOT)/rootCA.pem (never rootCA-key.pem)"
	cat "$(AGENT_GATEWAY_TLS_CERT)" "$$(mkcert -CAROOT)/rootCA.pem" \
		| kubectl create secret generic $(CONTROL_PLANE_CA_SECRET) \
			--from-file=ca.crt=/dev/stdin \
			-n $(NS_TENANT) --dry-run=client -o yaml \
		| kubectl apply -f -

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
#   into the kind cluster. Pass TENANT=<name> to also restart the agent
#   deployment in that tenant namespace. Spark Connect clusters the agent has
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
	  kubectl rollout restart deployment/agent -n $(NS_TENANT) 2>/dev/null || true; \
	fi

# ---------------------------------------------------------------------------
# seed-data / seed-polaris — dev data seeding against a running tenant.
#   Polaris has no Ingress: only the auth gateway and the engines may reach it.
#   Port-forward it first, in another shell:
#     kubectl port-forward svc/polaris 8181:8181 -n $(NS_TENANT)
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
	@bash scripts/verify-agent-rbac.sh "$(TENANT)"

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
# chart-registry — start the local OCI chart registry at https://localhost:5001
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
LOCAL_CHART_REGISTRY      := localhost:5001/allodium/charts
LOCAL_CHARTS_VERSION_FILE := .local-charts/version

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
#   Requires: the shared cluster + control plane already running, published
#   charts reachable at E2E_CHART_REGISTRY, and an existing bucket on an
#   S3-compatible store. Example:
#     make e2e-published \
#       E2E_CHART_REGISTRY=ghcr.io/allodium/dataplane/charts \
#       E2E_CHART_VERSION=0.1.0 \
#       E2E_S3_ENDPOINT=https://s3.example.internal:9000 \
#       E2E_S3_ACCESS_KEY=… E2E_S3_SECRET_KEY=… \
#       E2E_S3_BUCKET=acme-lakehouse E2E_OBJECT_STORE_CIDRS=192.0.2.10/32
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
	E2E_S3_BUCKET='$(E2E_S3_BUCKET)' \
	E2E_OBJECT_STORE_CIDRS='$(E2E_OBJECT_STORE_CIDRS)' \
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

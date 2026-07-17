# make/dataplane.mk — data-plane local inner loop (→ dataplane repo, public /
# source-available). Builds the spark + agent images and deploys the
# allodium-dataplane-storage/compute umbrellas into a per-tenant namespace from
# LOCAL chart paths (the dev inner loop). The production-fidelity path — the same
# charts pulled from PUBLISHED OCI via terraform — is the e2e-published target in
# make/e2e.mk.
#
# References no control-plane chart or source path: the only control-plane
# coupling is the wire contract (enrollment token + gRPC endpoint), supplied as
# values, exactly as a real customer receives them.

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

.PHONY: up-tenant down-tenant build-dataplane-images \
        seed-data seed-polaris \
        verify-agent-rbac verify-egress-lockdown \
        verify-catalog-credentials verify-catalog-credentials-lockdown \
        verify-controlplane-egress \
        dp-deps dp-unit-test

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
	kubectl create namespace $(NS_TENANT) --dry-run=client -o yaml | kubectl apply -f -
	kubectl create secret generic agent-token \
		--from-literal=token="$(ENROLLMENT_TOKEN)" \
		-n $(NS_TENANT) --dry-run=client -o yaml | kubectl apply -f -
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
	@echo "    Add the workspace subdomain to /etc/hosts so $(WORKSPACE_ID).allodium.local resolves:"
	@echo "      make add-tenant-host TENANT_ID=$(WORKSPACE_ID)"
	@echo ""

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
	podman build -f platform/agent/Dockerfile -t $(AGENT_IMAGE) platform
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
# Requires: make up-tenant TENANT=<name> + make up already running.
# ---------------------------------------------------------------------------
verify-egress-lockdown:
	@test -n "$(TENANT)" || { echo "usage: make verify-egress-lockdown TENANT=<name>" >&2; exit 1; }
	@bash scripts/verify-egress-lockdown.sh "$(TENANT)"

# ---------------------------------------------------------------------------
# verify-catalog-credentials — dev/prod-parity guard (af9z.22 + af9z.24).
# Deploys the compute umbrella with RANDOM (unpinned) catalog credentials into a
# throwaway namespace and asserts root + Trino principal auth and the Trino grant
# chain all work — catching a consumer that silently binds to the dev literal or
# a Trino principal auth/grant regression. Self-cleaning. Requires: make cluster.
# ---------------------------------------------------------------------------
verify-catalog-credentials:
	@bash scripts/verify-catalog-credentials.sh

# ---------------------------------------------------------------------------
# verify-catalog-credentials-lockdown — same parity guard, but with NetworkPolicy
# ENFORCED (networkPolicy.enabled=true). Exercises the real tenant-deploy egress
# path so a regression in the bootstrap/agent apiserver-egress policies
# (af9z.26/af9z.28) fails here instead of only on a live tenant deploy. Requires
# the Calico cluster ('make cluster') for enforcement to be real. (af9z.30)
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

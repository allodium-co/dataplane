# make/e2e.mk — cross-plane tests: the provisioning journey (bead 9jh) that spans
# BOTH planes, plus the architecture guards. These are harness-owned (they need
# both planes present) and dissolve into cross-plane CI at repo-split time.
#
# The journey runs in two fidelities:
#   e2e-test       — data plane from LOCAL charts via `make up-tenant` (dev loop).
#   e2e-published  — data plane from PUBLISHED OCI charts + pinned agent image via
#                    `terraform apply` (production-like; the way a real customer
#                    provisions). This is the af9z.12 published-artifacts path.

# Published-artifacts inputs for e2e-published (no defaults for registry/version:
# they must point at a reachable OCI registry holding the published charts —
# e.g. a local kind registry, ghcr, etc.).
E2E_CHART_REGISTRY ?=
E2E_CHART_VERSION  ?=
E2E_S3_ENDPOINT    ?= http://minio.default.svc.cluster.local:9000
E2E_S3_ACCESS_KEY  ?= minioadmin
E2E_S3_SECRET_KEY  ?= minioadmin
E2E_TF_ROOT        ?= terraform/harness/e2e-local

.PHONY: e2e-test e2e-published smoke-test arch-test arch-test-integration

# ---------------------------------------------------------------------------
# e2e-test — parametrized end-to-end provisioning journey (marketing → admin →
#   accounts → workspace + data-plane agent). Runs unchanged against local-kind
#   and production; the environment comes entirely from the profile. Data plane
#   deploys from LOCAL charts (make up-tenant).
#
#   Local-kind (default profile): make cluster && make up must be running.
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
#   terraform/harness/e2e-local. Control plane still runs locally (make up); the
#   cross-cluster topology gap is tracked separately in af9z.33.
#
#   Requires: make cluster && make up, plus published charts reachable at
#   E2E_CHART_REGISTRY. Example:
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
# Requires: make cluster && make up already running.
# ---------------------------------------------------------------------------
smoke-test:
	@bash scripts/smoke-test.sh

# ---------------------------------------------------------------------------
# arch-test — run P0 architecture tests in unit mode (no k8s required).
#             Wired into the pre-commit hook via 'make install-hooks'.
#             P0 failures exit non-zero and block the commit.
# ---------------------------------------------------------------------------
arch-test:
	@bash scripts/arch-test.sh --unit

# ---------------------------------------------------------------------------
# arch-test-integration — run all architecture tests against a live kind cluster.
# Requires: make up + make up-tenant TENANT=<name>
# ---------------------------------------------------------------------------
arch-test-integration:
	@test -n "$(TENANT)" || { echo "usage: make arch-test-integration TENANT=<name>" >&2; exit 1; }
	@bash scripts/arch-test.sh --integration TENANT=$(TENANT)

# Makefile — the only make entrypoint for the data-plane repo: the per-tenant
# local inner loop (`up-tenant`, `down-tenant`, `dev-release`, `build-dataplane-images`,
# `prune-dataplane-images`, `seed-*`, `verify-*`, `dp-*`) and the architecture
# tests (`arch-test*`).
# The cross-plane e2e journeys live in the controlplane repo and install
# tenants here with `make up-tenant`.
#
# The local kind cluster and its shared infra belong to the controlplane repo:
# run `make cluster && make up` there first. Every target here assumes both.
#
# Local tenants install the way customers do: `terraform apply` of the
# data-plane module (scripts/tenant-tf.sh, terraform/harness/e2e-local) with
# the tfvars the control plane issues, against charts pushed from this working
# tree to a local registry and locally built images, tagged there with the
# commit they were built from and deployed by digest. Each deploy is also
# published as a signed dev release that the tenant's release verifier checks
# (docs/RELEASE-SIGNING.md, "Dev releases").

# ---------------------------------------------------------------------------
# Shared variables
# ---------------------------------------------------------------------------

# Name of the controlplane repo's kind cluster.
CLUSTER_NAME := allodium
KUBE_CONTEXT ?= kind-$(CLUSTER_NAME)

# Umbrella-chart parent dir — both data-plane umbrellas live under here.
COMMON := deployments/common

# Tenant name and its namespaces.
TENANT     ?=
NS_STORAGE  = tenant-$(TENANT)-storage
NS_COMPUTE  = tenant-$(TENANT)-compute
NS_ISSUER   = tenant-$(TENANT)-issuer
NS_UPDATER  = tenant-$(TENANT)-updater

# The workspace's allodium-<ws>.auto.tfvars, downloaded from the accounts UI.
TFVARS ?=
override TFVARS := $(patsubst ~/%,$(HOME)/%,$(TFVARS))

# The tenant's object store settings, kept outside the repo.
S3_ENV_FILE = $(HOME)/.config/allodium/s3/$(TENANT).env
override S3_ENV_FILE := $(patsubst ~/%,$(HOME)/%,$(S3_ENV_FILE))

# The tag every image target builds, checks and deploys: HEAD's short SHA, plus
# -dirty when the tree has uncommitted or untracked changes, because the build
# context is the tree, not the commit. Evaluated once, on first use, so targets
# that never touch an image pay nothing for the git calls. Plain `=`, like the
# image refs below: an IMAGE_TAG exported for another repo's images must not
# change what this one builds and deploys; pass it on the command line.
IMAGE_TAG = $(eval IMAGE_TAG := $(shell sha=$$(git -C '$(CURDIR)' rev-parse --short HEAD) && \
	if [ -n "$$(git -C '$(CURDIR)' status --porcelain)" ]; then echo "$$sha-dirty"; else echo "$$sha"; fi))$(IMAGE_TAG)

# Locally built images at IMAGE_TAG, in the local registry, where
# build-dataplane-images pushes them and scripts/local-images.sh turns a tag
# into the digest that is deployed. Plain `=`, so an exported AGENT_IMAGE,
# SPARK_IMAGE, MARIMO_IMAGE or QUERY_LOG_IMAGE in the environment cannot
# silently change what up-tenant deploys; the same names on the command line
# still override, which is how recorded refs are restored.
LOCAL_IMAGE_REGISTRY   := charts.localhost:5001/allodium/images
AGENT_IMAGE            = $(LOCAL_IMAGE_REGISTRY)/allodium-agent:$(IMAGE_TAG)
SPARK_IMAGE            = $(LOCAL_IMAGE_REGISTRY)/spark-connect:$(IMAGE_TAG)
MARIMO_IMAGE           = $(LOCAL_IMAGE_REGISTRY)/marimo:$(IMAGE_TAG)
QUERY_LOG_IMAGE        = $(LOCAL_IMAGE_REGISTRY)/query-log:$(IMAGE_TAG)
ISSUER_IMAGE           = $(LOCAL_IMAGE_REGISTRY)/issuer:$(IMAGE_TAG)
RELEASE_VERIFIER_IMAGE = $(LOCAL_IMAGE_REGISTRY)/release-verifier:$(IMAGE_TAG)

# The releases the tenant's verifier checks: dev publishes and serves this
# checkout as one, staging is the public staging feed. Only a kind cluster's
# pods can reach the dev feed. Plain `=`, as above.
RELEASE_FEED = $(if $(filter kind-%,$(KUBE_CONTEXT)),dev,staging)

# IdP group that administers the tenant's catalog. Set by the customer in their
# own Terraform, never issued by the control plane, so it is not in TFVARS.
CATALOG_ADMIN_GROUP ?= lakehouse-admins

# Sibling controlplane checkout; scripts/tenant-tf.sh reads its agent-gateway
# public certificate for the control-plane CA bundle.
CONTROLPLANE_DIR ?= ../controlplane

# Local chart registry (make chart-registry) and the version of the charts
# last pushed to it, by a dev release or make push-local-charts.
LOCAL_CHART_REGISTRY      := charts.localhost:5001/allodium/charts
LOCAL_CHARTS_VERSION_FILE := .local-charts/version

# ---------------------------------------------------------------------------
# .PHONY declarations
# ---------------------------------------------------------------------------

.PHONY: up-tenant down-tenant dev-release build-dataplane-images prune-dataplane-images \
        seed-data seed-polaris \
        verify-agent-rbac verify-updater-rbac verify-spark-connect-auth verify-spark-connect-config \
        verify-egress-lockdown \
        verify-catalog-credentials verify-catalog-credentials-lockdown \
        verify-controlplane-egress \
        dp-deps dp-unit-test chart-registry push-local-charts \
        arch-test arch-test-integration \
        crap envtest lint precommit prepush install-hooks \
        scan scan-secrets scan-vuln scan-images

# ===========================================================================
# Data-plane inner loop
# ===========================================================================

# ---------------------------------------------------------------------------
# up-tenant — install the tenant with Terraform, from the charts in this
#   working tree, into tenant-<TENANT>-storage, -compute, -issuer and -updater,
#   and publish the same charts and images as a signed dev release. It
#   succeeds only when the tenant's release verifier reports that release
#   verified and available. Re-run it to apply chart or module changes.
#   scripts/up-tenant.sh lists the steps.
# Usage: make up-tenant TENANT=<name> TFVARS=<path>/allodium-<ws>.auto.tfvars
#          [CATALOG_ADMIN_GROUP=<IdP group>] [IMAGE_TAG=<tag>]
#          [AGENT_IMAGE=<ref>] [SPARK_IMAGE=<ref>] [MARIMO_IMAGE=<ref|empty>]
#          [QUERY_LOG_IMAGE=<ref>] [ISSUER_IMAGE=<ref>]
#          [RELEASE_VERIFIER_IMAGE=<ref>] [RELEASE_FEED=dev|staging]
# Needs: the workspace's tfvars (create the workspace in the accounts UI and
#   download it), ~/.config/allodium/s3/<TENANT>.env, and the images at
#   IMAGE_TAG from make build-dataplane-images.
# It deploys the images at IMAGE_TAG, by default this checkout's;
#   IMAGE_TAG=<tag> deploys a build made from another checkout. Every image is
#   resolved to its digest in the local registry first, and only the digest is
#   deployed, so a missing image fails before anything changes. So does a kind
#   node that cannot pull from that registry: the controlplane repo's
#   scripts/cluster.sh local-registry sets the nodes up for it.
#   The marimo image goes into the local charts, whose tool catalog names it;
#   the others reach the charts through the module's inputs.
# To put a stack back on the images it ran before, pass the recorded refs: a
#   digest ref, a tag in the local registry, or a localhost/<name>:<tag> in the
#   host podman store. MARIMO_IMAGE= (empty) deploys without marimo. The other
#   images cannot be empty in a dev release; with RELEASE_FEED=staging an empty
#   one falls back to the image published with the local charts' version, which
#   no registry has.
# RELEASE_FEED=staging publishes no dev release and waits for none: the
#   verifier reads the public staging feed. It is the default, and the only
#   choice, for a context that is not a kind cluster's.
# CATALOG_ADMIN_GROUP (default lakehouse-admins) names the IdP group whose
#   members administer the catalog. It is the customer's own input, so the
#   issued tfvars does not carry it.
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
	@TENANT='$(TENANT)' TFVARS_FILE='$(abspath $(TFVARS))' S3_ENV_FILE='$(S3_ENV_FILE)' \
	CHART_REGISTRY='$(LOCAL_CHART_REGISTRY)' \
	KUBE_CONTEXT='$(KUBE_CONTEXT)' CONTROLPLANE_DIR='$(abspath $(CONTROLPLANE_DIR))' \
	AGENT_IMAGE='$(AGENT_IMAGE)' SPARK_IMAGE='$(SPARK_IMAGE)' MARIMO_IMAGE='$(MARIMO_IMAGE)' \
	QUERY_LOG_IMAGE='$(QUERY_LOG_IMAGE)' ISSUER_IMAGE='$(ISSUER_IMAGE)' \
	RELEASE_VERIFIER_IMAGE='$(RELEASE_VERIFIER_IMAGE)' SOURCE_TAG='$(IMAGE_TAG)' \
	CATALOG_ADMIN_GROUP='$(CATALOG_ADMIN_GROUP)' RELEASE_FEED='$(RELEASE_FEED)' \
	bash scripts/up-tenant.sh

# ---------------------------------------------------------------------------
# dev-release — publish the charts in this working tree and the images at
#   IMAGE_TAG as a signed dev release on the tenant's feed, without deploying
#   anything. A tenant that make up-tenant installed checks it on its next poll,
#   unless the feed container got a new address since: its egress rule names the
#   old one until the next make up-tenant.
# Usage: make dev-release TENANT=<name> [IMAGE_TAG=<tag>]
# ---------------------------------------------------------------------------
dev-release: chart-registry
	@TENANT='$(TENANT)' KUBE_CONTEXT='$(KUBE_CONTEXT)' CHART_REGISTRY='$(LOCAL_CHART_REGISTRY)' \
	AGENT_IMAGE='$(AGENT_IMAGE)' SPARK_IMAGE='$(SPARK_IMAGE)' MARIMO_IMAGE='$(MARIMO_IMAGE)' \
	QUERY_LOG_IMAGE='$(QUERY_LOG_IMAGE)' ISSUER_IMAGE='$(ISSUER_IMAGE)' \
	RELEASE_VERIFIER_IMAGE='$(RELEASE_VERIFIER_IMAGE)' SOURCE_TAG='$(IMAGE_TAG)' \
	bash scripts/dev-release.sh publish

# ---------------------------------------------------------------------------
# down-tenant — destroy the tenant's install and its Terraform workspace, and
#   stop serving its dev releases. Touches no other tenant and not the control
#   plane, and keeps the stack's dev root and keys.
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
	KUBE_CONTEXT='$(KUBE_CONTEXT)' CATALOG_ADMIN_GROUP='$(CATALOG_ADMIN_GROUP)' \
	bash scripts/tenant-tf.sh destroy
	@TENANT='$(TENANT)' KUBE_CONTEXT='$(KUBE_CONTEXT)' bash scripts/dev-release.sh remove

# ---------------------------------------------------------------------------
# build-dataplane-images — build the data-plane images (marimo, spark, agent,
#   query-log, issuer, release-verifier) at IMAGE_TAG, push them to the local
#   registry and pull them onto CLUSTER_NAME's nodes. One tag only, never also
#   :latest, so the build is inert: no workload runs it until make up-tenant
#   points the tenant at its digest, which makes it safe to run without the
#   shared stack lock. Spark Connect clusters and tool sessions the agent has
#   already spawned keep their image until they are recreated.
# The registry gives each build the digest that the charts, the agent's tool
#   catalog and the dev release name it by. The pull onto the nodes only saves
#   the deploy from waiting for it; scripts/local-images.sh says more.
# Usage: make build-dataplane-images, then make up-tenant ... IMAGE_TAG=<tag>
#   from any checkout (this one deploys its own tag by default).
# ---------------------------------------------------------------------------
build-dataplane-images: chart-registry
	@echo "==> Building $(MARIMO_IMAGE)"
	podman build -t $(MARIMO_IMAGE) images/marimo
	@echo "==> Building $(SPARK_IMAGE)"
	podman build -t $(SPARK_IMAGE) images/spark-connect
	@echo "==> Building $(AGENT_IMAGE)"
	podman build -f Dockerfile -t $(AGENT_IMAGE) .
	@echo "==> Building $(QUERY_LOG_IMAGE)"
	podman build -f images/query-log/Dockerfile -t $(QUERY_LOG_IMAGE) .
	@echo "==> Building $(ISSUER_IMAGE)"
	podman build -f images/issuer/Dockerfile -t $(ISSUER_IMAGE) .
	@echo "==> Building $(RELEASE_VERIFIER_IMAGE)"
	podman build -f images/release-verifier/Dockerfile -t $(RELEASE_VERIFIER_IMAGE) .
	@refs="$$(bash scripts/local-images.sh push $(MARIMO_IMAGE) $(SPARK_IMAGE) $(AGENT_IMAGE) \
	  $(QUERY_LOG_IMAGE) $(ISSUER_IMAGE) $(RELEASE_VERIFIER_IMAGE))" && \
	bash scripts/local-images.sh pull $(CLUSTER_NAME) $$refs && \
	printf '==> On kind-$(CLUSTER_NAME): %s\n' $$refs
	@echo "==> Deploy it with: make up-tenant TENANT=<name> TFVARS=<path> IMAGE_TAG=$(IMAGE_TAG)"

# ---------------------------------------------------------------------------
# prune-dataplane-images — remove stale data-plane images, tags and digest
#   names, from the kind node, the host store and the local registry; the
#   script's header says what it keeps, and that no build or push may run
#   meanwhile. Run the controlplane repo's make podman-reclaim after it to free
#   the layers it leaves dangling.
# Usage: make prune-dataplane-images [DRY_RUN=1]
# ---------------------------------------------------------------------------
prune-dataplane-images:
	@CLUSTER_NAME=$(CLUSTER_NAME) bash scripts/prune-dataplane-images.sh $(if $(filter 1,$(DRY_RUN)),--dry-run,)

# ---------------------------------------------------------------------------
# seed-data / seed-polaris — dev data seeding against a running tenant.
#   Polaris has no Ingress: only the auth gateway and the engines may reach it.
#   Port-forward it first, in another shell:
#     kubectl port-forward svc/polaris 8181:8181 -n tenant-<name>-compute
#   port-forward goes through the kubelet, so the NetworkPolicy doesn't block it.
#   Both authenticate as the catalog's root principal, whose secret the chart
#   generates per tenant:
#     export POLARIS_CREDENTIAL="$(kubectl get secret polaris-catalog-credentials \
#       -n tenant-<name>-compute -o jsonpath='{.data.root-credential}' | base64 -d)"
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
# verify-updater-rbac — live check of the updater's two ServiceAccounts,
#   release-verifier and release-applier, each with a token of its own.
# Live:   each holds every right in the module's files/updater-rbac.json
#         and is denied Secrets, RBAC, pods, the other's objects and the other
#         tenant; the updater namespace refuses any image but the pinned one;
#         nobody but Kubernetes, cluster administrators and the subjects in
#         TRUSTED_SUBJECTS can act as the applier.
# Requires: make up-tenant already done for two tenants. OTHER_TENANT names the
#   second one (default: one found on the cluster). ALLOW_SINGLE_TENANT=1 skips
#   the isolation checks when there is only one.
# ---------------------------------------------------------------------------
verify-updater-rbac:
	@test -n "$(TENANT)" || { echo "usage: make verify-updater-rbac TENANT=<name> [OTHER_TENANT=<name>]" >&2; exit 1; }
	@UPDATER_NS=$(NS_UPDATER) ISSUER_NS=$(NS_ISSUER) STORAGE_NS=$(NS_STORAGE) COMPUTE_NS=$(NS_COMPUTE) bash scripts/verify-updater-rbac.sh "$(TENANT)" "$(OTHER_TENANT)"

# ---------------------------------------------------------------------------
# verify-spark-connect-auth — live check of the Envoy jwt_authn auth-proxy in
#   front of a Spark Connect cluster started by the agent's own executor:
#   a valid tenant token reaches Spark Connect; no token, a malformed,
#   tampered, expired, alg:none, wrong-issuer, wrong-audience or foreign-key
#   token is refused by the auth-proxy. It also requires spark:user or
#   workspace:admin in the token's allodium_roles claim and answers
#   PermissionDenied otherwise (no claim, empty, not an array, or only
#   compute:user, compute:manager or the legacy workspace_admin); a token
#   with either role gets through. Code on the driver cannot read other
#   users' tokens: nothing listens on Envoy's admin port inside the driver
#   pod, the Spark container sees no Envoy hot-restart socket, and the
#   caller's token never reaches the upstream (a copy of the driver's
#   auth-proxy in front of a recorder). Its access log names each caller by
#   the token's preferred_username and sub, and logs no token or other
#   claim. Runs once with the tenant's keys
#   inline (local_jwks) and once fetched from an HTTPS endpoint behind a
#   private CA (remote_jwks, through the CA-merge init container).
# The Spark and auth-proxy images come from the tenant's agent, so the tenant
# must be installed. The check runs in a namespace of its own, starts one
# Spark driver at a time and no executors, and deletes the namespace after.
# KUBE_CONTEXT=<kind-context> picks a context other than the current one;
# anything but kind-* is refused.
# Requires: make up-tenant TENANT=<name> already done.
# ---------------------------------------------------------------------------
verify-spark-connect-auth:
	@test -n "$(TENANT)" || { echo "usage: make verify-spark-connect-auth TENANT=<name>" >&2; exit 1; }
	@COMPUTE_NS=$(NS_COMPUTE) bash scripts/verify-spark-connect-auth.sh "$(TENANT)"

# ---------------------------------------------------------------------------
# verify-spark-connect-config — live check that Spark Connect's Config RPC
#   (spark.conf.get / getAll) does not return the credentials the driver
#   holds: with a valid tenant token, GetAll leaves out the catalog
#   credential and object-store keys, GetOption returns them without a value,
#   and Get does not return one. The catalog URI is the control that each
#   answer is the driver's conf. Spark releases before 4.1.4 return the real
#   values, so the check fails on their images.
# The Spark and auth-proxy images come from the tenant's agent, so the tenant
# must be installed; SPARK_IMAGE=<image> checks another Spark image. The check
# runs in a namespace of its own, starts one Spark driver and no executors,
# and deletes the namespace after.
# KUBE_CONTEXT=<kind-context> picks a context other than the current one;
# anything but kind-* is refused.
# Requires: make up-tenant TENANT=<name> already done.
# ---------------------------------------------------------------------------
verify-spark-connect-config:
	@test -n "$(TENANT)" || { echo "usage: make verify-spark-connect-config TENANT=<name>" >&2; exit 1; }
	@COMPUTE_NS=$(NS_COMPUTE) bash scripts/verify-spark-connect-config.sh "$(TENANT)"

# ---------------------------------------------------------------------------
# verify-egress-lockdown — live T5 NetworkPolicy probe.
# Runs temporary busybox pods in tenant-<TENANT>-compute and -storage and checks:
#   BLOCKED: external internet, allodium-controlplane postgres and gRPC (non-agent pod)
#   ALLOWED: kube-dns; Postgres in tenant-<TENANT>-storage from a Polaris pod;
#            the object store from a pod the object-store policies select
#   BLOCKED: Postgres and the object store from an agent pod
#   BLOCKED: Postgres from an unlabelled pod in tenant-<TENANT>-storage (with a
#            DNS lookup from it as the control); ALLOWED: Postgres from a
#            postgres-admin pod there, while the storage chart runs its Jobs
#   With the query log installed:
#   ALLOWED: Postgres from the query-log service; the query-log service from
#            the Collector; the Collector from a warehouse coordinator
#   BLOCKED: Postgres from the Collector, and from the query-log service's
#            labels in the storage namespace; the query-log service from an
#            unlabelled pod (both namespaces), a coordinator and the agent;
#            the Collector from an unlabelled pod
#   With the storage chart's query-log reader:
#   ALLOWED: the reader from the gateway; Postgres from the reader
#   BLOCKED: the reader from an unlabelled pod (both namespaces) and the
#            agent; Postgres from the gateway; the internet from the reader
#   BLOCKED: Postgres in other tenant-*-storage namespaces (when a second tenant exists)
# A missing allow-agent-/allow-spark-driver-apiserver-egress policy fails
# wherever the installed release renders it (read with helm); override with
# REQUIRE_APISERVER_POLICIES=1|0.
# The object store comes from S3_ENDPOINT in the environment:
#   set -a; . ~/.config/allodium/s3/<tenant>.env; set +a
# Requires: the tenant deployed + the shared cluster already running.
# On the shared kind stack the CNI is kindnet, which does not reliably enforce
# NetworkPolicy: it fails open, so the BLOCKED checks are reported but not
# counted and only the ALLOWED ones (required egress still works) count. kindnet
# also polices some pods some of the time, so rerun a lone ALLOWED failure there
# before believing it. The lockdown is proven on a throwaway kind cluster whose CNI enforces it, by
# `make verify-lockdown` in the controlplane repo (DATAPLANE_REF=<ref> picks
# the dataplane commit; no stack lock needed).
# ---------------------------------------------------------------------------
verify-egress-lockdown:
	@test -n "$(TENANT)" || { echo "usage: make verify-egress-lockdown TENANT=<name>" >&2; exit 1; }
	@STORAGE_NS=$(NS_STORAGE) COMPUTE_NS=$(NS_COMPUTE) ISSUER_NS=$(NS_ISSUER) UPDATER_NS=$(NS_UPDATER) bash scripts/verify-egress-lockdown.sh "$(TENANT)"

# ---------------------------------------------------------------------------
# verify-catalog-credentials — dev/prod-parity guard (af9z.22 + af9z.24).
# Deploys the compute umbrella with RANDOM (unpinned) catalog credentials into a
# throwaway namespace and asserts root and Trino principal auth work, that the
# Trino principal holds no grants, and that Spark's grants work — catching a
# consumer that silently binds to the dev literal or a grant on the Trino
# principal that every user would inherit. Self-cleaning. Requires a running
# shared cluster.
# ---------------------------------------------------------------------------
verify-catalog-credentials:
	@bash scripts/verify-catalog-credentials.sh

# ---------------------------------------------------------------------------
# verify-catalog-credentials-lockdown — same parity guard, but with NetworkPolicy
# ENFORCED (networkPolicy.enabled=true). Exercises the real tenant-deploy egress
# path so a regression in the bootstrap/agent apiserver-egress policies
# fails here instead of only on a live tenant deploy. Requires
# a cluster whose CNI enforces NetworkPolicy, including on traffic from a pod to
# its own node, for enforcement to be real. kind's default CNI (kindnet) fails
# open: an unpoliced pod and a pod's traffic to its own node, where kind runs the
# API server, get through, so on the shared stack a missing apiserver-egress
# policy does not fail here. The lockdown is proven by `make verify-lockdown` in
# the controlplane repo.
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
# chart-registry — start the local OCI registry for the charts and the
#   data-plane images at https://charts.localhost:5001
#   (TLS with a mkcert certificate, so helm needs no extra flags), on the kind
#   network when there is one, so kind nodes can pull from it. Safe to re-run.
#   Stop it with: podman stop allodium-chart-registry
# ---------------------------------------------------------------------------
chart-registry:
	@bash scripts/local-chart-registry.sh

# ---------------------------------------------------------------------------
# push-local-charts — package the data-plane charts from the working tree and
#   push them to the local registry as version 0.0.0-base.<unix seconds>, for
#   an install without a dev release: up-tenant with RELEASE_FEED=staging, or a
#   cluster of its own. A dev release pushes the charts it signed instead.
#   The version is written to $(LOCAL_CHARTS_VERSION_FILE).
#   publish-charts.sh sets the agent chart's marimo image the way a release
#   does, to MARIMO_IMAGE pinned by digest; scripts/local-images.sh resolves a
#   tag. MARIMO_IMAGE= keeps the chart's empty image, which offers no marimo.
#   The other images are passed empty, which keeps the charts' own: up-tenant
#   hands the local builds to the module's inputs instead.
# Usage: make push-local-charts [MARIMO_IMAGE=<ref|empty>]
# ---------------------------------------------------------------------------
push-local-charts: chart-registry
	@marimo='$(MARIMO_IMAGE)' && \
	if [ -n "$$marimo" ]; then marimo="$$(bash scripts/local-images.sh resolve "$$marimo")"; fi && \
	version="0.0.0-base.$$(date +%s)" && \
	VERSION="$$version" REGISTRY="$(LOCAL_CHART_REGISTRY)" AGENT_IMAGE= SPARK_IMAGE= MARIMO_IMAGE="$$marimo" QUERY_LOG_IMAGE= ISSUER_IMAGE= bash scripts/publish-charts.sh && \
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
# lint — go vet, golangci-lint on what changed since LINT_BASE (the tree
# carries older findings), and nocomments on the Go lines added since the
# merge base with NOCOMMENTS_BASE (origin/main), uncommitted and untracked files included: a Go
# comment that is not a directive or a nolint in nocomments' one-line form
# fails. Run by precommit, .claude/scripts/gate.sh and its Stop hook; CI runs
# the same checks in its go job.
# precommit — build + lint, for the pre-commit hook.
# prepush — the whole fast gate (.claude/scripts/gate.sh), for the pre-push hook.
# install-hooks — install both hooks into this checkout's git directory.
# ---------------------------------------------------------------------------
LINT_BASE ?= main
NOCOMMENTS_BASE ?= origin/main
GOLANGCI_LINT_VERSION ?= v2.16.0

lint:
	@go vet ./...
	@go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run --new-from-rev=$(LINT_BASE) ./...
	@go tool nocomments -since $(NOCOMMENTS_BASE)

precommit:
	@go build -o /dev/null ./...
	@$(MAKE) --no-print-directory lint

prepush:
	@.claude/scripts/gate.sh
	@$(MAKE) --no-print-directory scan-images

# ---------------------------------------------------------------------------
# scan / scan-secrets / scan-vuln / scan-images — security scanners:
#   scan-secrets: gitleaks over git history and working tree (.gitleaks.toml)
#   scan-vuln:    go tool govulncheck ./... (reachable Go vulnerabilities)
#   scan-images:  Trivy over all four published images (fixable HIGH/CRITICAL)
#   scan:         runs all three scanners in order
# scan-secrets and scan-vuln also run in .claude/scripts/gate.sh; prepush adds
# scan-images so pushing catches everything CI and the release workflow check.
# ---------------------------------------------------------------------------
scan-secrets:
	@bash scripts/scan-secrets.sh

scan-vuln:
	@go tool govulncheck ./...

scan-images:
	@bash scripts/scan-images.sh

scan: scan-secrets scan-vuln scan-images

install-hooks:
	@bash scripts/install-hooks.sh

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

# ---------------------------------------------------------------------------
# envtest — fetch the kube-apiserver and etcd binaries the symptom tests
# (test/symptom, via internal/k8stest) boot as a real API server with no
# nodes. setup-envtest is pinned as a go.mod tool; the binaries land in
# bin/envtest/k8s/<version>-<os>-<arch> (gitignored), where k8stest finds
# them without KUBEBUILDER_ASSETS. Tests using k8stest skip without them,
# unless ENVTEST_REQUIRED=1, as .claude/scripts/gate.sh and CI set it.
# Re-running is a no-op once the version is installed. It prints the
# version's absolute directory, which gate.sh and CI pass to go test as
# KUBEBUILDER_ASSETS, so both test against ENVTEST_K8S_VERSION even when
# other versions are installed (without it, k8stest uses the newest).
# ---------------------------------------------------------------------------
ENVTEST_K8S_VERSION ?= 1.36.2

envtest:
	@go tool setup-envtest use $(ENVTEST_K8S_VERSION) --bin-dir $(CURDIR)/bin/envtest -p path

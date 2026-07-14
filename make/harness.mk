# make/harness.mk — shared local-kind harness: the dev-only cluster + cluster-
# scoped infrastructure that BOTH planes deploy into. Nothing here ships to a
# real dev/uat/prd cluster (that is CI/CD + terraform against PUBLISHED
# artifacts); this file is the laptop inner-loop glue only.
#
# At repo-split time (af9z.19) this file becomes the shared dev harness (a small
# hack/ fragment or a dev-harness repo) consumed by both plane repos. It knows
# about both planes BY DESIGN — a single local kind cluster co-locates them
# (see af9z.33 for the cross-cluster-fidelity follow-up).

INGRESS_VERSION := controller-v1.10.1
CALICO_VERSION  := v3.28.0
MINIO_RELEASE   := minio-dev
KIND_CONFIG     := deployments/local-kind/kind-config.yaml

.PHONY: cluster cluster-down ingress minio-dev-deploy minio-dev-teardown \
        keda-deploy monitoring local-hosts-setup add-tenant-host \
        dev-dns-setup dev-dns-teardown install-hooks

# ---------------------------------------------------------------------------
# cluster — create the kind cluster and install the cluster-scoped shared infra
#           both planes rely on: Calico (NetworkPolicy enforcement; replaces
#           kindnet via disableDefaultCNI in kind-config.yaml), ingress-nginx,
#           and the dev MinIO object store. Idempotent — safe to re-run to
#           restore infra after `make down`.
# Prerequisite: Podman running.
# ---------------------------------------------------------------------------
cluster:
	KIND_EXPERIMENTAL_PROVIDER=podman kind create cluster \
		--name $(CLUSTER_NAME) \
		--config $(KIND_CONFIG) \
	  || echo "==> Cluster $(CLUSTER_NAME) already exists, continuing."
	kubectl apply -f \
		https://raw.githubusercontent.com/projectcalico/calico/$(CALICO_VERSION)/manifests/calico.yaml
	kubectl rollout status daemonset/calico-node -n kube-system --timeout=5m
	$(MAKE) ingress
	$(MAKE) minio-dev-deploy

# ---------------------------------------------------------------------------
# ingress — install ingress-nginx (kind-specific manifest, waits until ready).
# ---------------------------------------------------------------------------
ingress:
	kubectl apply -f \
		https://raw.githubusercontent.com/kubernetes/ingress-nginx/$(INGRESS_VERSION)/deploy/static/provider/kind/deploy.yaml
	kubectl rollout status deployment/ingress-nginx-controller \
		-n ingress-nginx --timeout=120s

# ---------------------------------------------------------------------------
# minio-dev-deploy / minio-dev-teardown — ephemeral MinIO in the default ns.
# Local stand-in for the customer's object store (data plane s3 endpoint).
# ---------------------------------------------------------------------------
minio-dev-deploy:
	helm upgrade --install $(MINIO_RELEASE) charts/minio \
		--set persistence.enabled=false \
		--set resources.requests.memory=512Mi \
		--set resources.requests.cpu=250m \
		--set resources.limits.memory=1Gi \
		--wait --timeout 2m

minio-dev-teardown:
	helm uninstall $(MINIO_RELEASE) --ignore-not-found

# ---------------------------------------------------------------------------
# keda-deploy — install KEDA operator (needed when keda.enabled=true in Trino).
# ---------------------------------------------------------------------------
keda-deploy:
	helm repo add kedacore https://kedacore.github.io/charts
	helm repo update kedacore
	helm dependency update charts/keda
	helm upgrade --install keda charts/keda \
		-n keda --create-namespace --timeout 5m
	kubectl rollout status deployment/keda-operator -n keda --timeout=5m

# ---------------------------------------------------------------------------
# monitoring — install kube-prometheus-stack (Prometheus + Grafana) for local
#              observability. Optional; not part of the standard bring-up.
# ---------------------------------------------------------------------------
monitoring:
	helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
	helm repo update prometheus-community
	helm upgrade --install monitoring prometheus-community/kube-prometheus-stack \
		-f charts/monitoring-values.yaml \
		--timeout 300s
	@echo ""
	@echo "    Grafana → make dev-forward TENANT=<name>  then  http://localhost:3000  (admin / admin)"

# ---------------------------------------------------------------------------
# cluster-down — delete the kind cluster entirely.
# ---------------------------------------------------------------------------
cluster-down:
	KIND_EXPERIMENTAL_PROVIDER=podman kind delete cluster --name $(CLUSTER_NAME)

# ---------------------------------------------------------------------------
# local-hosts-setup — add /etc/hosts entries (idempotent, requires sudo).
# Covers all four local service subdomains plus cluster-side services.
# ---------------------------------------------------------------------------
local-hosts-setup:
	@echo "==> Adding local DNS entries to /etc/hosts (requires sudo)"
	@for host in allodium.local accounts.allodium.local admin.allodium.local \
	             keycloak.localhost polaris.localhost minio.localhost trino.localhost; do \
		grep -qF "$$host" /etc/hosts || echo "127.0.0.1 $$host" | sudo tee -a /etc/hosts > /dev/null; \
	done
	@echo "  marketing  → http://allodium.local"
	@echo "  accounts   → http://accounts.allodium.local"
	@echo "  admin      → http://admin.allodium.local"
	@echo "  workspace  → http://<tenant-uuid>.allodium.local"
	@echo "  keycloak   → http://keycloak.localhost:8080"
	@echo "  polaris    → http://polaris.localhost:8080"
	@echo "  minio      → http://minio.localhost:9000"
	@echo "  trino      → http://trino.localhost:8080"

# ---------------------------------------------------------------------------
# add-tenant-host — append <TENANT_ID>.allodium.local to /etc/hosts (idempotent).
# TENANT_ID is the UUID exported by enroll-tenant / seed-tenant.
# Usage: make add-tenant-host TENANT_ID=$TENANT_ID
# ---------------------------------------------------------------------------
add-tenant-host:
	@test -n "$(TENANT_ID)" || { echo "usage: make add-tenant-host TENANT_ID=<uuid>" >&2; exit 1; }
	@grep -qF "$(TENANT_ID).allodium.local" /etc/hosts || \
	  echo "127.0.0.1 $(TENANT_ID).allodium.local" | sudo tee -a /etc/hosts > /dev/null
	@echo "  $(TENANT_ID).allodium.local → http://$(TENANT_ID).allodium.local"

# ---------------------------------------------------------------------------
# dev-dns-setup — one-time wildcard DNS for *.allodium.local (macOS).
#
# Uses dnsmasq (installed via Homebrew) with a config file from this repo.
# The only system file touched is /etc/resolver/local — a macOS-specific
# DNS hint that routes .local queries to the local dnsmasq. It is
# completely isolated to the .local TLD and cannot affect other DNS.
#
# After setup, ANY subdomain of allodium.local resolves to 127.0.0.1:
#   allodium.local, accounts.allodium.local, admin.allodium.local,
#   <any-uuid>.allodium.local — no /etc/hosts edits needed.
#
# Prerequisites: macOS + Homebrew.
# Teardown:      make dev-dns-teardown  (removes resolver file + dnsmasq config)
# ---------------------------------------------------------------------------
DEV_DNSMASQ_CONF := $(abspath platform/ui/dev/dnsmasq.allodium.conf)
DNSMASQ_CONF_DIR := $(shell brew --prefix 2>/dev/null)/etc/dnsmasq.d

dev-dns-setup:
	@echo "==> Installing dnsmasq (skipped if already present)"
	@brew list dnsmasq >/dev/null 2>&1 || brew install dnsmasq
	@echo "==> Linking allodium dnsmasq config"
	@mkdir -p $(DNSMASQ_CONF_DIR)
	@cp $(DEV_DNSMASQ_CONF) $(DNSMASQ_CONF_DIR)/allodium-local.conf
	@echo "==> Starting dnsmasq"
	@sudo brew services restart dnsmasq
	@echo "==> Registering .local resolver (requires sudo — one-time)"
	@sudo mkdir -p /etc/resolver
	@echo "nameserver 127.0.0.1" | sudo tee /etc/resolver/local > /dev/null
	@echo ""
	@echo "  *.allodium.local now resolves to 127.0.0.1"
	@echo "  Verify with: dig admin.allodium.local @127.0.0.1"
	@echo "  Tear down:   make dev-dns-teardown"

# ---------------------------------------------------------------------------
# dev-dns-teardown — remove wildcard DNS setup (fully reverses dev-dns-setup).
# ---------------------------------------------------------------------------
dev-dns-teardown:
	@echo "==> Stopping dnsmasq"
	@sudo brew services stop dnsmasq
	@echo "==> Removing .local resolver"
	@sudo rm -f /etc/resolver/local
	@echo "==> Removing allodium dnsmasq config"
	@rm -f $(DNSMASQ_CONF_DIR)/allodium-local.conf
	@echo "  *.allodium.local DNS removed. dnsmasq is still installed but stopped."

# ---------------------------------------------------------------------------
# install-hooks — install git pre-commit hook that runs 'make arch-test'.
#                 Run once after cloning.
# ---------------------------------------------------------------------------
install-hooks:
	@bash scripts/install-hooks.sh
	@echo "==> Git hooks installed. 'make arch-test' will run on every commit."

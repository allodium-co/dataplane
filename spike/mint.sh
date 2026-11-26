#!/bin/sh
# SPIKE: mint a kernel token (scratch e2e copy), store it in the pod's Secret.
set -eu
SP=$1; A=/Users/johansvenlert/deeznuts/allodium
kubectl --context kind-allodium -n allodium-controlplane port-forward svc/keycloak 18180:8080 >/dev/null 2>&1 & PF=$!
trap 'kill $PF' EXIT; sleep 2
(cd "$SP/e2e" && SPIKE_OUT=$SP/token KEYCLOAK_ADMIN_BASE_URL=http://localhost:18180 E2E_PROFILE=local-kind \
  E2E_CONTROLPLANE_DIR=$A/controlplane E2E_DATAPLANE_DIR=$A/dataplane E2E_WORKSPACE_ID=ws-1238082521 \
  E2E_TENANT_ID=acme E2E_ACCOUNT_ADMIN_EMAIL=admin@acme.test E2E_K8S_NAMESPACE=tenant-acme-compute \
  E2E_KUBE_CONTEXT=kind-allodium E2E_SKIP_DEPLOY=1 \
  go test -tags e2e -run TestSpikeMintKernelToken -count=1 . >"$SP/mint.log" 2>&1) || { tail -20 "$SP/mint.log"; exit 1; }
kubectl --context kind-allodium -n tenant-acme-compute create secret generic marimo-spike-user-token \
  --from-file=token="$SP/token/token" --from-file=dpop-key.jwk="$SP/token/dpop-key.jwk" --dry-run=client -o yaml \
  | kubectl --context kind-allodium -n tenant-acme-compute apply -f - >/dev/null
echo "minted, expires_at $(cat "$SP/token/expires_at") (now $(date +%s))"

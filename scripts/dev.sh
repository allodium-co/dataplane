#!/usr/bin/env bash
# scripts/dev.sh — build, deploy to the kind cluster, and expose via port-forward.
#
# This ensures the dev loop runs the exact same runtime as production (same image,
# same k8s environment, same dynamic cluster manager).  Docker layer caching keeps
# rebuilds to ~15s for Go-only changes.
#
# Assumes the kind cluster is already running (bootstrap.sh was run once).
# Ctrl+C stops the port-forward.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
UI_PORT=8080

cleanup() {
  echo ""
  echo "==> Stopping port-forward"
  pkill -P $$ 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "==> Building and deploying allodium-workspace to kind cluster..."
bash "${SCRIPT_DIR}/deploy-ui.sh"

echo ""
echo "==> Exposing allodium-workspace on http://localhost:${UI_PORT}"
echo "    (Ctrl+C to stop — re-run dev.sh after code changes)"
echo "    Grafana: kubectl port-forward svc/monitoring-grafana 3000:80"
echo ""

lsof -ti ":${UI_PORT}" | xargs -r kill -9 2>/dev/null || true

# Retry loop so the forward survives pod restarts.
while true; do
  kubectl port-forward svc/allodium-workspace "${UI_PORT}:8080" -n allodium-controlplane 2>/dev/null
  sleep 2
done



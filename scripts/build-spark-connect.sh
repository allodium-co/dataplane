#!/usr/bin/env bash
# Build the spark-connect Docker image and load it into the kind cluster.
#
# Usage:  bash scripts/build-spark-connect.sh
#
# The resulting image (spark-connect:4.0.0) is used by charts/spark/ for
# the Spark Connect gRPC server pod.

set -euo pipefail

IMAGE_NAME="localhost/spark-connect"
IMAGE_TAG="4.0.0"
KIND_CLUSTER="allodium"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOCKERFILE_DIR="${SCRIPT_DIR}/../charts/spark"

echo "==> Building ${IMAGE_NAME}:${IMAGE_TAG} ..."
podman build -t "${IMAGE_NAME}:${IMAGE_TAG}" "${DOCKERFILE_DIR}"

echo "==> Loading image into kind cluster '${KIND_CLUSTER}' ..."
podman save "${IMAGE_NAME}:${IMAGE_TAG}" | KIND_EXPERIMENTAL_PROVIDER=podman kind load image-archive /dev/stdin --name "${KIND_CLUSTER}"

echo "==> Done. Image available inside the cluster as ${IMAGE_NAME}:${IMAGE_TAG}"

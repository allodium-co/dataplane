# release-verifier image — the data plane's updater: one static binary run as
# three processes under separate ServiceAccounts. `run`, the verifier, verifies
# signed TUF release metadata, writes the verified ImageAllowList resource and
# scans platform namespaces for image drift; it changes no workload. `apply`,
# the applier, verifies a promoted release again and installs it. Both expose
# /healthz, /readyz and /metrics on :9090. `await-install` runs to completion
# in a Job: it only reads the applier's PlatformState, until the first install
# has succeeded, has stopped for a reason that holds, or has timed out.
#
# Runs as uid/gid 65532 with a read-only root filesystem: the binary writes
# nothing to disk. The runtime base has no shell or package manager, only CA
# certificates, time zones and the 65532 user.
#
# Build from the repository root:
#   podman build -f images/release-verifier/Dockerfile -t allodium-release-verifier .
#
# Only the updater's own packages and the shared Kubernetes client and pod
# health helpers are copied in, so the build fails if it starts importing any
# agent, executor, issuer, or query-log package.
#
# Both bases are pinned by the digest of their multi-arch index, with the tag
# kept for readability; move tag and digest together.

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/release-verifier ./cmd/release-verifier
COPY internal/installconfig ./internal/installconfig
COPY internal/installwait ./internal/installwait
COPY internal/k8sclient ./internal/k8sclient
COPY internal/podhealth ./internal/podhealth
COPY internal/releaseapplier ./internal/releaseapplier
COPY internal/releasetrust ./internal/releasetrust
COPY internal/releaseverifier ./internal/releaseverifier
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /release-verifier ./cmd/release-verifier

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /release-verifier /usr/local/bin/release-verifier
USER 65532:65532
EXPOSE 9090
ENTRYPOINT ["/usr/local/bin/release-verifier"]

# issuer image — the data plane's token issuer: one static binary serving
# OIDC discovery on :8080 (behind the exact-host login.<domain> Ingress),
# the internal-only HTTPS JWKS endpoint on :8443 (behind a private CA), and
# health/metrics on :8081.
#
# Runs as uid/gid 65532 with a read-only root filesystem: the binary writes
# nothing to disk. The runtime base has no shell or package manager, only CA
# certificates, time zones and the 65532 user.
#
# Build from the repository root:
#   podman build -f images/issuer/Dockerfile -t allodium-issuer .
#
# Only the issuer's own packages and the shared P-256 signing package are
# copied in, so the build fails if they start importing any agent or gateway
# package; the agent's code is never in the image.
#
# Both bases are pinned by the digest of their multi-arch index, with the tag
# kept for readability; move tag and digest together.

FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/issuer ./cmd/issuer
COPY internal/issuer ./internal/issuer
COPY internal/signing ./internal/signing
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /issuer ./cmd/issuer

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /issuer /issuer
USER 65532:65532
EXPOSE 8080 8443 8081
ENTRYPOINT ["/issuer"]

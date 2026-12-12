# query-log image — the data plane's query-log service: one static binary
# with four subcommands. The storage chart's setup Job runs `setup`, its
# retention CronJob `maintain` and its reader Deployment `read`, which the
# gateway forwards the workspace's history reads to; the compute umbrella's
# Deployment runs `serve`, which the OpenTelemetry Collector exports every
# finished query to.
#
# Every workload runs it as uid/gid 65532 with a read-only root filesystem:
# the binary writes nothing to disk. The runtime base has no shell or package
# manager, only CA certificates, time zones and the 65532 user.
#
# Build from the repository root:
#   podman build -f images/query-log/Dockerfile -t allodium-query-log .
#
# Only the service's own packages, the gateway's token verification it
# shares with the auth gateway, and the access-rule store whose database and
# roles its setup command creates beside the query log's, are copied in, so the build fails if they
# start importing any other package of this repository; the agent's code is
# never in the image.
#
# Both bases are pinned by the digest of their multi-arch index, with the tag
# kept for readability; move tag and digest together.

FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/query-log ./cmd/query-log
COPY internal/querylog ./internal/querylog
COPY internal/authz/domain ./internal/authz/domain
COPY internal/authz/jwks ./internal/authz/jwks
COPY internal/authz/rulestore ./internal/authz/rulestore
# go build fetches only the modules the binary needs, checked against go.sum.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /query-log ./cmd/query-log

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /query-log /query-log
USER 65532:65532
EXPOSE 4318 8080
ENTRYPOINT ["/query-log"]

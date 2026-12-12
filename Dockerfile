FROM golang:1.26.12-alpine AS build
WORKDIR /app
# Manifests first for layer caching; contract is fetched from the module proxy.
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/agent ./cmd/agent
COPY cmd/authz ./cmd/authz
COPY cmd/init-secrets ./cmd/init-secrets
COPY cmd/netpol-canary ./cmd/netpol-canary
COPY internal ./internal
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /agent ./cmd/agent
# The auth gateway's verifier ships in the same image; its chart runs it with
# command ["/app/authz"] as a sidecar next to Envoy.
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /authz ./cmd/authz
# Create-if-absent Secret initializer for pre-install/pre-upgrade hook Jobs;
# charts run it with command ["/app/init-secrets"].
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /init-secrets ./cmd/init-secrets
# So does the NetworkPolicy canary the verifier asks before it accepts access
# rules; its chart runs it with command ["/app/netpol-canary"].
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /netpol-canary ./cmd/netpol-canary

FROM alpine:3.24
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=build /agent /authz /init-secrets /netpol-canary ./
USER nobody
EXPOSE 8090
CMD ["./agent"]

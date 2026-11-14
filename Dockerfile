FROM golang:1.26-alpine AS build
WORKDIR /app
# Manifests first for layer caching; contract is fetched from the module proxy.
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /agent ./cmd/agent
# The auth gateway's verifier ships in the same image; its chart runs it with
# command ["/app/authz"] as a sidecar next to Envoy.
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /authz ./cmd/authz

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=build /agent /authz ./
USER nobody
EXPOSE 8090
CMD ["./agent"]

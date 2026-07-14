FROM golang:1.26-alpine AS build
WORKDIR /app
# Manifests first for layer caching; contract is fetched from the module proxy.
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /agent ./cmd/agent

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=build /agent .
USER nobody
EXPOSE 8090
CMD ["./agent"]

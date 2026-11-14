// Command authz is the data-plane auth gateway's verifier: the ext_authz
// service Envoy asks about every browser request to a warehouse. It runs as
// a sidecar in the Envoy pod. Everything testable lives in
// internal/authz/run; go test never executes this file, so it holds only
// what cannot be tested: process-wide logging, signals and the exit code.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/allodium-co/dataplane/internal/authz/run"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := run.Main(ctx, os.Getenv)
	stop()
	os.Exit(code)
}

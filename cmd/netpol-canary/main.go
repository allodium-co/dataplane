// Command netpol-canary is the NetworkPolicy canary: run in a pod that
// Polaris's ingress policy does not admit, it answers the verifiers' probes
// with whether it can connect to Polaris anyway. Everything testable lives
// in internal/authz/netcanary; go test never executes this file, so it
// holds only what cannot be tested: process-wide logging, signals and the
// exit code.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/allodium-co/dataplane/internal/authz/netcanary"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := netcanary.ProbeMain(ctx, os.Getenv)
	stop()
	os.Exit(code)
}

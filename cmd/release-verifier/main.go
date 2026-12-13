package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := releaseverifier.RunCLI(ctx, os.Args[1:], os.Getenv)
	stop()
	os.Exit(code)
}

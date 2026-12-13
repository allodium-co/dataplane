package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/allodium-co/dataplane/internal/releasecli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := releasecli.RunCLI(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

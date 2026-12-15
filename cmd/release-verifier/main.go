package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const applyCommand = "apply"

type command func(ctx context.Context, args []string, getenv func(string) string) int

func route(args []string) (command, []string) {
	if len(args) > 0 && args[0] == applyCommand {
		return releaseapplier.RunCLI, args[1:]
	}
	return releaseverifier.RunCLI, args
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	run, args := route(os.Args[1:])
	code := run(ctx, args, os.Getenv)
	stop()
	os.Exit(code)
}

package main

import (
	"os"

	"github.com/allodium-co/dataplane/internal/releasemanifest"
)

func main() {
	os.Exit(releasemanifest.RunCLI(os.Args[1:], os.Stdout, os.Stderr))
}

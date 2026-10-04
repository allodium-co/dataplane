// Command agent is the reconciler agent a customer runs in their own
// cluster. All of its config loading and dependency wiring lives in
// internal/bootstrap — see that package's doc comment for why: go test
// never executes this file, so anything left here is permanently uncovered
// and can't pass the repo's CRAP gate no matter how it's decomposed.
package main

import (
	"os"

	_ "github.com/allodium-co/contract/agentpb" // register JSON codec
	"github.com/allodium-co/dataplane/internal/bootstrap"
)

func main() {
	os.Exit(bootstrap.Main())
}

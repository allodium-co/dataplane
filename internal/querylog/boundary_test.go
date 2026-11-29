package querylog

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const module = "github.com/allodium-co/dataplane"

// deps lists every package the named packages build from, test files
// excluded, as go list -deps does.
func deps(t *testing.T, pkgs ...string) []string {
	t.Helper()
	args := append([]string{"list", "-deps"}, pkgs...)
	out, err := exec.CommandContext(t.Context(), "go", args...).Output() //nolint:gosec // fixed package paths
	if err != nil {
		t.Fatalf("go list -deps %v: %v", pkgs, err)
	}
	return strings.Fields(string(out))
}

// The query-log service shares no code path with the agent: its binary is
// built from this package and nothing else of the repository, and neither
// the agent nor the auth gateway's verifier builds from this package. Query
// text then never passes through code the control-plane connection uses.
func TestQueryLogSharesNoPackageWithTheAgent(t *testing.T) {
	var own []string
	for _, p := range deps(t, module+"/cmd/query-log") {
		if strings.HasPrefix(p, module+"/") {
			own = append(own, p)
		}
	}
	if want := []string{module + "/internal/querylog", module + "/cmd/query-log"}; !slices.Equal(own, want) {
		t.Errorf("cmd/query-log builds from %v, want only %v", own, want)
	}

	for _, p := range deps(t, module+"/cmd/agent", module+"/cmd/authz") {
		if p == module+"/internal/querylog" || p == module+"/internal/pgtest" {
			t.Errorf("the agent or authz builds from %s", p)
		}
	}
}

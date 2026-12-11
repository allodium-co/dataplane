package querylog

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const (
	module         = "github.com/allodium-co/dataplane"
	tokenClaimsPkg = "github.com/allodium-co/contract/tokenclaims"
)

// deps lists every package the named packages build from, test files
// excluded, as go list -deps does.
func deps(t *testing.T, pkgs ...string) []string {
	t.Helper()
	args := append([]string{"list", "-deps"}, pkgs...)
	out, err := exec.CommandContext(t.Context(), "go", args...).Output()
	if err != nil {
		t.Fatalf("go list -deps %v: %v", pkgs, err)
	}
	return strings.Fields(string(out))
}

// allodium lists the packages of this repository and its sibling modules,
// such as the agent's wire contract, among deps.
func allodium(deps []string) []string {
	var own []string
	for _, p := range deps {
		if strings.HasPrefix(p, "github.com/allodium-co/") {
			own = append(own, p)
		}
	}
	return own
}

// The query-log service shares no code path with the agent. Its binary is
// built from this package, the auth gateway's token verification
// (internal/authz/domain and internal/authz/jwks), which it needs to check
// the tokens the read API is called with, and the access-rule store
// (internal/authz/rulestore), whose database its setup creates, and from
// nothing else of the repository or its sibling modules: none of the
// agent's packages and not the control-plane contract. None of those three
// authz packages builds from the agent's packages, and neither the agent
// nor the auth gateway builds from this package or pgtest. Query text then
// never passes through code the control-plane connection uses.
func TestQueryLogSharesNoPackageWithTheAgent(t *testing.T) {
	queryLog := allodium(deps(t, module+"/cmd/query-log"))
	want := []string{
		tokenClaimsPkg,
		module + "/internal/authz/domain",
		module + "/internal/authz/jwks",
		module + "/internal/authz/rulestore",
		module + "/internal/querylog",
		module + "/cmd/query-log",
	}
	if got := slices.Sorted(slices.Values(queryLog)); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		t.Errorf("cmd/query-log builds from %v, want only %v", got, want)
	}

	agent := allodium(deps(t, module+"/cmd/agent"))
	if len(agent) < 2 {
		t.Fatalf("cmd/agent builds from %v; the checks below would pass vacuously", agent)
	}
	for _, p := range agent {
		if p == tokenClaimsPkg {
			continue
		}
		if slices.Contains(queryLog, p) {
			t.Errorf("cmd/query-log and the agent both build from %s", p)
		}
	}

	for _, p := range deps(t, module+"/cmd/agent", module+"/cmd/authz") {
		if p == module+"/internal/querylog" || p == module+"/internal/pgtest" {
			t.Errorf("the agent or authz builds from %s", p)
		}
	}
}

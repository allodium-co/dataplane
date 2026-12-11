package issuer

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const modulePath = "github.com/allodium-co/dataplane"

func listDeps(t *testing.T, pkgs ...string) []string {
	t.Helper()
	args := append([]string{"list", "-deps"}, pkgs...)
	out, err := exec.CommandContext(t.Context(), "go", args...).Output()
	if err != nil {
		t.Fatalf("go list -deps %v: %v", pkgs, err)
	}
	return strings.Fields(string(out))
}

func allodiumPackages(deps []string) []string {
	var own []string
	for _, p := range deps {
		if strings.HasPrefix(p, "github.com/allodium-co/") {
			own = append(own, p)
		}
	}
	return own
}

func TestIssuerSharesNoPackageWithTheAgent(t *testing.T) {
	issuerPkgs := allodiumPackages(listDeps(t, modulePath+"/cmd/issuer"))
	want := []string{
		"github.com/allodium-co/contract/tokenclaims",
		modulePath + "/cmd/issuer",
		modulePath + "/internal/authz/domain",
		modulePath + "/internal/authz/jwks",
		modulePath + "/internal/authz/replay",
		modulePath + "/internal/authz/valkeytls",
		modulePath + "/internal/issuer",
		modulePath + "/internal/signing",
	}
	if got := slices.Sorted(slices.Values(issuerPkgs)); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		t.Errorf("cmd/issuer builds from %v, want only %v", got, want)
	}

	agentPkgs := allodiumPackages(listDeps(t, modulePath+"/cmd/agent"))
	if len(agentPkgs) < 2 {
		t.Fatalf("cmd/agent builds from %v", agentPkgs)
	}
	for _, p := range agentPkgs {
		if slices.Contains(issuerPkgs, p) && p != "github.com/allodium-co/contract/tokenclaims" {
			t.Errorf("cmd/issuer and cmd/agent both build from %s", p)
		}
	}

	for _, p := range listDeps(t, modulePath+"/cmd/agent", modulePath+"/cmd/authz") {
		if p == modulePath+"/internal/issuer" {
			t.Errorf("cmd/agent or cmd/authz builds from %s", p)
		}
	}
}

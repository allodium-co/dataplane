package app

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// forbiddenImports are framework/IO packages the gateway's use case must
// never depend on, directly or transitively. The ports declared here are
// implemented by adapters that may use them; the use case may not.
var forbiddenImports = regexp.MustCompile(
	`k8s\.io/|google\.golang\.org/grpc|github\.com/envoyproxy/|^net/http$|database/sql|github\.com/valkey-io/|github\.com/redis/`,
)

// TestNoFrameworkImports is the dep-direction lint for this package: it fails
// if anything under internal/authz/app pulls in a framework/IO dependency.
func TestNoFrameworkImports(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if forbiddenImports.MatchString(dep) {
			t.Errorf("internal/authz/app must not depend on framework package %q", dep)
		}
	}
}

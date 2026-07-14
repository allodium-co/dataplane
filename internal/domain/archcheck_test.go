package domain

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// forbiddenDomainImports are framework/IO packages the domain layer must
// never depend on, directly or transitively. Covers Kubernetes (both
// k8s.io/client-go and the raw net/http client this repo actually uses),
// gRPC, Postgres, and OIDC/Keycloak.
var forbiddenDomainImports = regexp.MustCompile(
	`k8s\.io/|google\.golang\.org/grpc|database/sql|github\.com/lib/pq|github\.com/coreos/go-oidc|^net/http$`,
)

// TestNoFrameworkImports is the dep-direction lint for this package: it fails
// if anything under internal/domain pulls in a framework/IO dependency,
// proving the domain layer stays pure as the codebase grows.
func TestNoFrameworkImports(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if forbiddenDomainImports.MatchString(dep) {
			t.Errorf("internal/domain must not depend on framework package %q", dep)
		}
	}
}

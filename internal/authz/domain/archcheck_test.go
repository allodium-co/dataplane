package domain

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// forbiddenImports are framework/IO packages the gateway's domain must never
// depend on, directly or transitively: Kubernetes, gRPC and Envoy (the
// ext_authz adapter's concern), HTTP, SQL, and the Valkey/Redis replay store.
var forbiddenImports = regexp.MustCompile(
	`k8s\.io/|google\.golang\.org/grpc|github\.com/envoyproxy/|^net/http$|database/sql|github\.com/valkey-io/|github\.com/redis/`,
)

// TestNoFrameworkImports is the dep-direction lint for this package: it fails
// if anything under internal/authz/domain pulls in a framework/IO dependency,
// keeping the verification rules pure as the gateway grows.
func TestNoFrameworkImports(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if forbiddenImports.MatchString(dep) {
			t.Errorf("internal/authz/domain must not depend on framework package %q", dep)
		}
	}
}

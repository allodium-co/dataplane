package rules

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// forbiddenImports are framework/IO packages the rule model must never
// depend on, directly or transitively: Kubernetes, gRPC and Envoy, HTTP,
// SQL and the pgx Postgres driver, and the Valkey/Redis replay store. The store, the HTTP API and the
// catalog adapters build on this package, never the other way round.
var forbiddenImports = regexp.MustCompile(
	`k8s\.io/|google\.golang\.org/grpc|github\.com/envoyproxy/|^net/http$|database/sql|github\.com/jackc/|github\.com/valkey-io/|github\.com/redis/`,
)

// TestNoFrameworkImports is the dep-direction lint for this package: it fails
// if anything under internal/authz/rules pulls in a framework/IO dependency,
// keeping the rule model pure as the store and API grow around it.
func TestNoFrameworkImports(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if forbiddenImports.MatchString(dep) {
			t.Errorf("internal/authz/rules must not depend on framework package %q", dep)
		}
	}
}

package app

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

var frameworkImport = regexp.MustCompile(
	`k8s\.io/|google\.golang\.org/grpc|database/sql|github\.com/lib/pq|github\.com/coreos/go-oidc|^net/http$`,
)

const dataplaneModule = "github.com/allodium-co/dataplane/"

var dataplanePackagesAppMayUse = map[string]bool{
	dataplaneModule + "internal/domain": true,
	dataplaneModule + "internal/app":    true,
}

func TestAppDependsOnDomainAndNoFrameworkOrAdapter(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if frameworkImport.MatchString(dep) {
			t.Errorf("internal/app must not depend on framework package %q", dep)
		}
		if strings.HasPrefix(dep, dataplaneModule) && !dataplanePackagesAppMayUse[dep] {
			t.Errorf("internal/app must depend on no package of this module but domain, found %q", dep)
		}
	}
}

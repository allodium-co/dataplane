package app

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/allodium-co/contract/tokenclaims"
)

// polarisDeployment is the Polaris chart's Deployment template, which sets
// Polaris's OIDC principal-roles mapper filter.
var polarisDeployment = filepath.Join("..", "..", "..", "charts", "polaris", "templates", "deployment.yaml")

const roleFilterEnv = "POLARIS_OIDC_PRINCIPAL_ROLES_MAPPER_FILTER"

// chartRoleFilter is the value the Polaris chart gives roleFilterEnv. It
// must be a literal in the template, so the text read here is the text
// rendered; the chart's oidc unittest pins the rendered value.
func chartRoleFilter(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(polarisDeployment)
	if err != nil {
		t.Fatalf("read the Polaris chart: %v", err)
	}
	lines := strings.Split(string(b), "\n")
	var values []string
	for i, line := range lines {
		if strings.TrimSpace(line) != "- name: "+roleFilterEnv {
			continue
		}
		if i+1 == len(lines) {
			t.Fatalf("%s: %s has no value line", polarisDeployment, roleFilterEnv)
		}
		raw, ok := strings.CutPrefix(strings.TrimSpace(lines[i+1]), "value: ")
		if !ok || strings.Contains(raw, "{{") {
			t.Fatalf("%s: %s must be followed by a literal value: line, got %q", polarisDeployment, roleFilterEnv, lines[i+1])
		}
		v, err := strconv.Unquote(raw)
		if err != nil {
			t.Fatalf("%s: %s's value %s is not a double-quoted string: %v", polarisDeployment, roleFilterEnv, raw, err)
		}
		values = append(values, v)
	}
	if len(values) != 1 {
		t.Fatalf("%s sets %s %d times, want once", polarisDeployment, roleFilterEnv, len(values))
	}
	return values[0]
}

// A group the chart's filter passes and ValidGroupName rejects gets no
// principal role from the sync, so Polaris refuses every token of its
// members; a group ValidGroupName passes and the filter drops is assigned a
// role that is never activated. So the filter must be ValidGroupName's rule,
// written for Java (Polaris keeps a group when String.matches accepts it).
// The filter also passes exactly CatalogAdminPrincipalRole, which Polaris
// reads from allodium_roles and the sync assigns from that claim alone; no
// other value may pass beside the groups. RE2 has no lookahead, so the
// expected Java expression is built from the rule's parts and compared as
// text: the catalog admin role, quoted, as one alternative; the reserved
// names, quoted, refused by a lookahead, then groupNamePattern itself, whose
// syntax Java reads the same way, as the other.
func TestPolarisRoleFilterPassesExactlyTheGroupsTheSyncGrants(t *testing.T) {
	pattern := groupNamePattern.String()
	shape, ok := strings.CutPrefix(pattern, "^")
	if !ok || !strings.HasSuffix(shape, "$") {
		t.Fatalf("groupNamePattern %q is not anchored at both ends; the filter's form assumes it is", pattern)
	}
	reserved := make([]string, len(reservedGroupNames))
	for i, name := range reservedGroupNames {
		reserved[i] = regexp.QuoteMeta(name)
	}
	groups := "(?!(?:" + strings.Join(reserved, "|") + ")$)" + strings.TrimSuffix(shape, "$")
	want := "^(?:" + regexp.QuoteMeta(string(tokenclaims.RoleCatalogAdmin)) + "|" + groups + ")$"

	if got := chartRoleFilter(t); got != want {
		t.Errorf("the Polaris chart's %s is\n  %s\nbut ValidGroupName's rule written for Java is\n  %s\nChange both together.", roleFilterEnv, got, want)
	}
}

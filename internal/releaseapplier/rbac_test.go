package releaseapplier

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func moduleRBAC(t *testing.T) map[string][]releaseverifier.PolicyRule {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "files", "updater-rbac.json"))
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var roles map[string][]releaseverifier.PolicyRule
	if err := decoder.Decode(&roles); err != nil {
		t.Fatalf("updater-rbac.json: %v", err)
	}
	return roles
}

func TestTheModuleGrantsExactlyTheRulesTheUpdaterIsBuiltFor(t *testing.T) {
	t.Parallel()
	want := map[string][]releaseverifier.PolicyRule{
		"verifier_updater":  releaseverifier.UpdaterNamespaceRBACRules(),
		"verifier_platform": releaseverifier.PlatformReadOnlyRBACRules(),
		"applier_updater":   UpdaterNamespaceRBACRules(),
		"applier_platform":  PlatformNamespaceRBACRules(),
		"install_wait":      InstallWaitRBACRules(),
	}
	got := moduleRBAC(t)
	if names, wantNames := slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)); !slices.Equal(names, wantNames) {
		t.Fatalf("updater-rbac.json has the roles %v, want %v", names, wantNames)
	}
	for role, rules := range want {
		if !reflect.DeepEqual(got[role], rules) {
			t.Errorf("updater-rbac.json %s =\n%+v\nwant\n%+v", role, got[role], rules)
		}
	}
}

func TestTheModuleHasNoUpdaterRuleOutsideItsRulesFile(t *testing.T) {
	t.Parallel()
	ruleBlock := regexp.MustCompile(`(?m)^\s*rule\s*\{`)
	ruleSource := regexp.MustCompile(`dynamic "rule" \{\s*for_each = local\.updater_rbac\.(\w+)`)
	const roleOfTheInstallWait = "install_wait.tf"
	roles := moduleRBAC(t)
	var sources []string
	for _, file := range []string{"updater.tf", "updater_applier.tf", roleOfTheInstallWait} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", file))
		if file == roleOfTheInstallWait && errors.Is(err, fs.ErrNotExist) {
			delete(roles, "install_wait")
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if literal := ruleBlock.FindAll(raw, -1); len(literal) > 0 {
			t.Errorf("%s writes out %d rules of its own", file, len(literal))
		}
		for _, match := range ruleSource.FindAllSubmatch(raw, -1) {
			sources = append(sources, string(match[1]))
		}
	}
	if want := slices.Sorted(maps.Keys(roles)); !slices.Equal(slices.Sorted(slices.Values(sources)), want) {
		t.Errorf("the module's Roles take their rules from %v, want each of %v once", sources, want)
	}
}

func neverGrantedToTheApplier(resource string) bool {
	parent, subresource, _ := strings.Cut(resource, "/")
	if subresource != "" {
		return resource != PlatformStateResource+"/status"
	}
	return slices.Contains([]string{
		"*", "secrets", "serviceaccounts", "ingresses",
		"roles", "rolebindings", "clusterroles", "clusterrolebindings",
	}, parent)
}

func TestTheApplierIsNeverGrantedAWayAroundItsFences(t *testing.T) {
	t.Parallel()
	roles := moduleRBAC(t)
	for _, role := range []string{"applier_updater", "applier_platform"} {
		if len(roles[role]) == 0 {
			t.Errorf("%s has no rules", role)
		}
		for _, rule := range roles[role] {
			if i := slices.IndexFunc(rule.Resources, neverGrantedToTheApplier); i >= 0 {
				t.Errorf("%s grants %v on %s", role, rule.Verbs, rule.Resources[i])
			}
			if slices.Contains(rule.Verbs, "*") || slices.Contains(rule.APIGroups, "*") {
				t.Errorf("%s has a wildcard: %+v", role, rule)
			}
		}
	}
}

func TestTheApplierOnlyReadsWhatDecidesARelease(t *testing.T) {
	t.Parallel()
	readOnly := []string{
		releaseverifier.ReleaseResource, releaseverifier.ImageAllowListResource, releaseverifier.ReleaseApprovalResource, "configmaps",
	}
	granted := map[string]bool{}
	for _, rule := range moduleRBAC(t)["applier_updater"] {
		for _, resource := range rule.Resources {
			if !slices.Contains(readOnly, resource) {
				continue
			}
			granted[resource] = true
			for _, verb := range rule.Verbs {
				if !slices.Contains([]string{"get", "list", "watch"}, verb) {
					t.Errorf("the applier may %s %s", verb, resource)
				}
			}
			if resource == "configmaps" && !slices.Equal(rule.ResourceNames, []string{installconfig.ConfigMapName}) {
				t.Errorf("the applier reads the ConfigMaps %v, want only %s", rule.ResourceNames, installconfig.ConfigMapName)
			}
		}
	}
	if len(granted) != len(readOnly) {
		t.Errorf("the applier reads %v, want all of %v", slices.Sorted(maps.Keys(granted)), readOnly)
	}
}

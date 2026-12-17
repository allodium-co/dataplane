package devrelease

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func callUpdaterCheck(t *testing.T, stdin, call string, args ...string) string {
	t.Helper()
	script := `source "$1"; shift; ` + call
	cmd := exec.CommandContext(t.Context(), "bash", append([]string{"-c", script, "test", filepath.Join("..", "..", "scripts", "verify-updater-rbac.sh")}, args...)...) //nolint:gosec // G204: calls functions of this repository script
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", call, err, out)
	}
	return string(out)
}

type probe struct {
	Section     string `json:"section"`
	As          string `json:"as"`
	Expect      string `json:"expect"`
	Namespace   string `json:"ns"`
	Group       string `json:"group"`
	Resource    string `json:"resource"`
	Subresource string `json:"subresource"`
	Name        string `json:"name"`
	Verb        string `json:"verb"`
}

func (p probe) question() probe {
	return probe{Namespace: p.Namespace, Group: p.Group, Resource: p.Resource, Subresource: p.Subresource, Name: p.Name, Verb: p.Verb}
}

func TestAwaitInstallIsProbedForItsOneRightAndDeniedEverythingElse(t *testing.T) {
	rules, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "files", "updater-rbac.json"))
	if err != nil {
		t.Fatalf("read the rules: %v", err)
	}
	tenants := `[{"updater":"u","platform":{"issuer":"i","storage":"s","compute":"c"}},{"updater":"u2","platform":{"a":"a2","b":"b2","c":"c2"}}]`
	var probes []probe
	if err := json.Unmarshal([]byte(callUpdaterCheck(t, string(rules), `build_probes "$1"`, tenants)), &probes); err != nil {
		t.Fatalf("decode the probes: %v", err)
	}
	expected := map[probe]string{}
	for _, p := range probes {
		if p.As != "u/await-install" {
			continue
		}
		if said, twice := expected[p.question()]; twice && said != p.Expect {
			t.Errorf("%+v is expected to be both %s and %s", p.question(), said, p.Expect)
		}
		expected[p.question()] = p.Expect
	}
	ownRight := probe{Namespace: "u", Group: "lakehouse.allodium.dev", Resource: "platformstates", Name: "platform", Verb: "get"}
	for question, expect := range expected {
		if (expect == "yes") != (question == ownRight) {
			t.Errorf("%+v is expected to be %s", question, expect)
		}
	}
	if expected[ownRight] != "yes" {
		t.Error("its one right is not probed")
	}
	for _, p := range probes {
		if p.As != "u/release-verifier" && p.As != "u/release-applier" {
			continue
		}
		if _, asked := expected[p.question()]; !asked {
			t.Errorf("await-install is not asked %+v", p.question())
		}
	}
}

func TestWhoeverCanActAsAnUpdaterAccountIsReportedOnce(t *testing.T) {
	binding := func(kind, role string) object {
		return object{
			"kind": kind, "metadata": object{"name": role, "namespace": "u"},
			"roleRef":  object{"kind": "Role", "name": role},
			"subjects": []object{{"kind": "User", "name": "mallory"}},
		}
	}
	tokenFor := func(names ...string) object {
		return object{"apiGroups": []string{""}, "resources": []string{"serviceaccounts/token"}, "verbs": []string{"create"}, "resourceNames": names}
	}
	tests := []struct {
		name string
		rule object
		want string
	}{
		{"a token of await-install", tokenFor("await-install"), "FAIL"},
		{"a token of the applier", tokenFor("release-applier"), "FAIL"},
		{"a token of either", object{"apiGroups": []string{""}, "resources": []string{"serviceaccounts/token"}, "verbs": []string{"create"}}, "FAIL"},
		{"a token of another account", tokenFor("default"), "PASS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &checkout{t: t, dir: t.TempDir()}
			c.inCluster("", "own", object{"items": []object{
				{"kind": "Role", "metadata": object{"name": "minter"}, "rules": []object{tt.rule}}, binding("RoleBinding", "minter"),
			}})
			c.inCluster("", "all", object{"items": []object{binding("ClusterRoleBinding", "nothing")}})
			out := strings.TrimSpace(callUpdaterCheck(t, "", `judge_applier_impostors "$1" "$2" u ""`,
				filepath.Join(c.dir, "cluster", "own"), filepath.Join(c.dir, "cluster", "all")))
			if lines := strings.Split(out, "\n"); len(lines) != 1 || !strings.HasPrefix(lines[0], tt.want+"\t") {
				t.Errorf("report:\n%s\nwant one %s line", out, tt.want)
			}
			wantMentions(t, out, "act as release-applier or await-install")
		})
	}
}

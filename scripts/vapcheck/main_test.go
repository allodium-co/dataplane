package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// testPolicy exercises the semantics the checker has to get right, with
// rules small enough to read at a glance.
const testPolicy = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: test
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        resources: ["pods"]
        operations: ["CREATE", "DELETE"]
      - apiGroups: [""]
        resources: ["pods/eviction"]
        operations: ["CREATE"]
  matchConditions:
    - name: driver
      expression: request.userInfo.username == 'driver'
  variables:
    - name: isSub
      expression: has(request.subResource)
    - name: podCreate
      expression: request.operation == 'CREATE' && !variables.isSub
    # Errors on DELETE (object is null); only a rule that reads it may fail.
    - name: labels
      expression: object.metadata.labels
  validations:
    - expression: "!variables.isSub"
      message: no subresources
    - expression: "!variables.podCreate || 'role' in variables.labels"
      message: needs role
    - expression: "!variables.podCreate || !has(object.spec.boom) || object.spec.boom.missing"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: test
`

const labelled = `
object:
  metadata:
    labels:
      role: x
  spec: {}
`

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name     string
		policy   string
		cases    map[string]string
		wantCode int
		wantOut  []string
	}{
		{
			name:   "every expectation met",
			policy: testPolicy,
			cases: map[string]string{
				"create.yaml":     "operation: CREATE\nusername: driver\n" + labelled + "expect:\n  admitted: true\n",
				"no-role.yaml":    "operation: CREATE\nusername: driver\nobject:\n  metadata:\n    labels: {}\n  spec: {}\nexpect:\n  denied: [needs role]\n",
				"delete.yaml":     "operation: DELETE\nusername: driver\noldObject: {}\nexpect:\n  admitted: true\n",
				"other-user.yaml": "operation: CREATE\nusername: someone\nobject: {}\nexpect:\n  admitted: true\n",
				"update.yaml":     "operation: UPDATE\nusername: driver\nobject: {}\nexpect:\n  admitted: true\n",
				"evict.yaml":      "operation: CREATE\nsubResource: eviction\nusername: driver\nobject:\n  kind: Eviction\nexpect:\n  denied: [no subresources]\n",
				"error.yaml":      "operation: CREATE\nusername: driver\nobject:\n  metadata:\n    labels:\n      role: x\n  spec:\n    boom: {}\nexpect:\n  denied: [\"evaluation error: no such key: missing\"]\n",
			},
			wantCode: 0,
			wantOut: []string{
				"PASS  create.yaml: admitted",
				"PASS  delete.yaml: admitted",
				"PASS  other-user.yaml: admitted (not matched)",
				"PASS  update.yaml: admitted (not matched)",
				"vapcheck test: 7 cases, 7 passed, 0 failed",
			},
		},
		{
			name:   "a mismatch fails",
			policy: testPolicy,
			cases: map[string]string{
				"a.yaml": "operation: CREATE\nusername: driver\n" + labelled + "expect:\n  denied: [needs role]\n",
				"b.yaml": "operation: CREATE\nusername: driver\nobject:\n  metadata: {}\n  spec: {}\nexpect:\n  admitted: true\n",
			},
			wantCode: 1,
			wantOut: []string{
				`FAIL  a.yaml: want denied by ["needs role"], got admitted`,
				`FAIL  b.yaml: want admitted, got denied ["evaluation error: variable \"labels\": no such key: labels"]`,
				"2 cases, 0 passed, 2 failed",
			},
		},
		{
			name:     "a policy that isn't modelled is refused",
			policy:   strings.Replace(testPolicy, "failurePolicy: Fail", "failurePolicy: Ignore", 1),
			cases:    map[string]string{"a.yaml": "operation: CREATE\nusername: driver\nexpect:\n  admitted: true\n"},
			wantCode: 2,
			wantOut:  []string{`failurePolicy "Ignore"`},
		},
		{
			name:     "an unknown case field is refused",
			policy:   testPolicy,
			cases:    map[string]string{"a.yaml": "operation: CREATE\nsubresource: eviction\nusername: driver\nexpect:\n  admitted: true\n"},
			wantCode: 2,
			wantOut:  []string{"field subresource not found"},
		},
		{
			name:     "a case must expect one result",
			policy:   testPolicy,
			cases:    map[string]string{"a.yaml": "operation: CREATE\nusername: driver\nexpect:\n  admitted: true\n  denied: [x]\n"},
			wantCode: 2,
			wantOut:  []string{"exactly one of"},
		},
		{
			name:     "a case needs an operation",
			policy:   testPolicy,
			cases:    map[string]string{"a.yaml": "username: driver\nexpect:\n  admitted: true\n"},
			wantCode: 2,
			wantOut:  []string{"operation and username are required"},
		},
		{
			name:     "no cases",
			policy:   testPolicy,
			wantCode: 2,
			wantOut:  []string{"no *.yaml cases"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			policyPath := filepath.Join(dir, "policy.yaml")
			writeFile(t, policyPath, tt.policy)
			casesDir := filepath.Join(dir, "cases")
			if err := os.Mkdir(casesDir, 0o700); err != nil {
				t.Fatal(err)
			}
			for name, body := range tt.cases {
				writeFile(t, filepath.Join(casesDir, name), body)
			}
			var out bytes.Buffer
			if got := run(policyPath, casesDir, &out); got != tt.wantCode {
				t.Errorf("exit code = %d, want %d\n%s", got, tt.wantCode, out.String())
			}
			for _, w := range tt.wantOut {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output lacks %q:\n%s", w, out.String())
				}
			}
		})
	}
}

func TestLoadPolicyErrors(t *testing.T) {
	vap := "kind: ValidatingAdmissionPolicy\nspec:\n  validations:\n"
	tests := []struct {
		name string
		body string
		want string
	}{
		{"no policy", "kind: ValidatingAdmissionPolicyBinding\n", "no ValidatingAdmissionPolicy"},
		{"two policies", "kind: ValidatingAdmissionPolicy\n---\nkind: ValidatingAdmissionPolicy\n", "more than one"},
		{"bad yaml", "kind: [\n", "yaml"},
		{"syntax error", vap + "    - expression: 'a &&'\n", "validations[0]"},
		{"not a bool", vap + "    - expression: \"'yes'\"\n", "not bool"},
		{"unknown variable", vap + "    - expression: params.x\n", "undeclared reference"},
		{"bad match condition", "kind: ValidatingAdmissionPolicy\nspec:\n  matchConditions:\n    - name: m\n      expression: '1'\n", `matchConditions "m"`},
		{"bad variable", "kind: ValidatingAdmissionPolicy\nspec:\n  variables:\n    - name: v\n      expression: '('\n", `variables "v"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "p.yaml")
			writeFile(t, path, tt.body)
			_, err := loadPolicy(path)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to mention %q", err, tt.want)
			}
		})
	}
	if _, err := loadPolicy(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Error("a missing policy file loaded")
	}
}

func TestEvaluate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.yaml")
	writeFile(t, path, `kind: ValidatingAdmissionPolicy
spec:
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        resources: ["pods"]
        operations: ["CREATE"]
  matchConditions:
    - name: errors
      expression: request.userInfo.username == 'x' || object.missing
  validations:
    - expression: "false"
    - expression: "object.n > 1"
      message: n is small
`)
	p, err := loadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		c    testCase
		want string
	}{
		{"default message, numbers stay ints", testCase{Operation: "CREATE", Username: "x", Object: map[string]any{"n": 1}},
			`denied ["failed expression: false" "n is small"]`},
		{"match condition error denies", testCase{Operation: "CREATE", Username: "y", Object: map[string]any{}},
			`denied ["matchCondition \"errors\": no such key: missing"]`},
		{"operation outside the rules", testCase{Operation: "DELETE", Username: "x"}, "admitted (not matched)"},
		{"subresource outside the rules", testCase{Operation: "CREATE", SubResource: "status", Username: "x"}, "admitted (not matched)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := p.evaluate(&tt.c).String(); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestRequestLeavesSubResourceAbsent(t *testing.T) {
	c := testCase{Operation: "CREATE", Username: "u"}
	if _, ok := c.request()["subResource"]; ok {
		t.Error("subResource is present on a request for the pod itself")
	}
	c.SubResource = "eviction"
	if got := c.request()["subResource"]; got != "eviction" {
		t.Errorf("subResource = %v, want eviction", got)
	}
}

func TestRequestUserInfoExtra(t *testing.T) {
	c := testCase{Operation: "CREATE", Username: "u"}
	if _, ok := c.request()["userInfo"].(map[string]any)["extra"]; ok {
		t.Error("userInfo.extra is present on a case that doesn't set it")
	}
	c.Extra = map[string][]string{"authentication.kubernetes.io/pod-name": {"driver-0"}}
	got := c.request()["userInfo"].(map[string]any)["extra"]
	want := map[string]any{"authentication.kubernetes.io/pod-name": []any{"driver-0"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("userInfo.extra = %#v, want %#v", got, want)
	}
}

func TestCoversAll(t *testing.T) {
	tests := []struct {
		name     string
		messages []string
		want     []string
		ok       bool
	}{
		{"each matched once", []string{"a rule", "b rule"}, []string{"b", "a"}, true},
		{"one message can't satisfy two wants", []string{"a rule", "b rule"}, []string{"rule", "rule", "rule"}, false},
		{"duplicates need duplicates", []string{"same", "same"}, []string{"same", "same"}, true},
		{"missing", []string{"a rule"}, []string{"c"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := coversAll(tt.messages, tt.want); got != tt.ok {
				t.Errorf("coversAll(%q, %q) = %v, want %v", tt.messages, tt.want, got, tt.ok)
			}
		})
	}
}

func TestRequestNamespace(t *testing.T) {
	c := testCase{Operation: "CREATE", Username: "u"}
	if _, ok := c.request()["namespace"]; ok {
		t.Error("namespace is present when unset")
	}
	c.Namespace = "tenant-a-compute"
	if got := c.request()["namespace"]; got != "tenant-a-compute" {
		t.Errorf("namespace = %v, want tenant-a-compute", got)
	}
}

func TestEvaluateParamsNamespaceAndStringsSplit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "params-policy.yaml")
	writeFile(t, path, `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: params-test
spec:
  failurePolicy: Fail
  paramKind:
    apiVersion: v1
    kind: ConfigMap
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        resources: ["pods"]
        operations: ["CREATE"]
  validations:
    - expression: "has(params.data) && request.namespace in params.data && params.data[request.namespace] == object.image.split('@')[1]"
      message: digest not allowed
`)
	p, err := loadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		c    testCase
		want string
	}{
		{
			name: "admits matching param and split",
			c: testCase{
				Operation: "CREATE",
				Namespace: "ns-a",
				Username:  "u",
				Params:    map[string]any{"data": map[string]any{"ns-a": "sha256:abc"}},
				Object:    map[string]any{"image": "repo/img@sha256:abc"},
			},
			want: "admitted",
		},
		{
			name: "denies mismatched split digest",
			c: testCase{
				Operation: "CREATE",
				Namespace: "ns-a",
				Username:  "u",
				Params:    map[string]any{"data": map[string]any{"ns-a": "sha256:abc"}},
				Object:    map[string]any{"image": "repo/img@sha256:def"},
			},
			want: `denied ["digest not allowed"]`,
		},
		{
			name: "denies missing params",
			c: testCase{
				Operation: "CREATE",
				Namespace: "ns-a",
				Username:  "u",
				Object:    map[string]any{"image": "repo/img@sha256:abc"},
			},
			want: `denied ["parameter object not found"]`,
		},
		{
			name: "admits matching paramKind",
			c: testCase{
				Operation: "CREATE",
				Namespace: "ns-a",
				Username:  "u",
				Params: map[string]any{
					"apiVersion": "v1",
					"kind":       "ConfigMap",
					"data":       map[string]any{"ns-a": "sha256:abc"},
				},
				Object: map[string]any{"image": "repo/img@sha256:abc"},
			},
			want: "admitted",
		},
		{
			name: "denies apiVersion mismatch",
			c: testCase{
				Operation: "CREATE",
				Namespace: "ns-a",
				Username:  "u",
				Params: map[string]any{
					"apiVersion": "lakehouse.allodium.dev/v1alpha1",
					"kind":       "ConfigMap",
					"data":       map[string]any{"ns-a": "sha256:abc"},
				},
				Object: map[string]any{"image": "repo/img@sha256:abc"},
			},
			want: `denied ["parameter kind mismatch: got lakehouse.allodium.dev/v1alpha1/ConfigMap, want v1/ConfigMap"]`,
		},
		{
			name: "denies kind mismatch",
			c: testCase{
				Operation: "CREATE",
				Namespace: "ns-a",
				Username:  "u",
				Params: map[string]any{
					"apiVersion": "v1",
					"kind":       "ImageAllowList",
					"data":       map[string]any{"ns-a": "sha256:abc"},
				},
				Object: map[string]any{"image": "repo/img@sha256:abc"},
			},
			want: `denied ["parameter kind mismatch: got v1/ImageAllowList, want v1/ConfigMap"]`,
		},
		{
			name: "unmatched operation skips missing params",
			c: testCase{
				Operation: "DELETE",
				Namespace: "ns-a",
				Username:  "u",
			},
			want: "admitted (not matched)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := p.evaluate(&tt.c).String(); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

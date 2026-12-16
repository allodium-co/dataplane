package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const podTestPolicy = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: pod-test
spec:
  failurePolicy: Fail
  paramKind:
    apiVersion: example.com/v1
    kind: Allowed
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        resources: ["pods"]
        operations: ["CREATE", "UPDATE"]
  validations:
    - expression: object.metadata.namespace + '/' + object.spec.serviceAccountName in params.accounts
      message: account not allowed
`

const podTestParams = `apiVersion: example.com/v1
kind: Allowed
accounts: ["release/runner", "elsewhere/runner"]
`

const podTestWorkloads = `apiVersion: v1
kind: ConfigMap
metadata:
  name: ignored
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: deploy
spec:
  template:
    metadata:
      labels: {app: deploy}
    spec: {serviceAccountName: runner}
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: cron
  namespace: elsewhere
spec:
  jobTemplate:
    spec:
      template:
        spec: {serviceAccountName: runner}
`

func TestRunAdmitManifestsAsPods(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string) string {
		path := filepath.Join(dir, name)
		writeFile(t, path, body)
		return path
	}
	base := admitOptions{
		policyPath:       file("policy.yaml", podTestPolicy),
		manifestsPath:    file("workloads.yaml", podTestWorkloads),
		paramsPath:       file("params.yaml", podTestParams),
		accountsPath:     file("accounts.json", `{"release/runner": "a", "compute/other": "b"}`),
		username:         "controller",
		releaseNamespace: "release",
		asPods:           true,
	}
	tests := []struct {
		name     string
		change   func(*admitOptions)
		wantCode int
		wantOut  []string
	}{
		{
			name:   "admits the pod of each workload for create and update",
			change: func(*admitOptions) {},
			wantOut: []string{
				"PASS  Pod/deploy (CREATE): admitted\nPASS  Pod/deploy (UPDATE): admitted\n",
				"PASS  Pod/cron (CREATE): admitted\nPASS  Pod/cron (UPDATE): admitted\n",
				"2 manifests, 0 operations failed",
			},
		},
		{
			name: "names the pod that is denied",
			change: func(o *admitOptions) {
				o.manifestsPath = file("denied.yaml", strings.Replace(podTestWorkloads, "runner", "intruder", 1))
				o.accountsPath = ""
			},
			wantCode: 1,
			wantOut:  []string{`FAIL  Pod/deploy (CREATE): denied ["account not allowed"]`, "PASS  Pod/cron"},
		},
		{
			name:     "fails a required account no pod runs under",
			change:   func(o *admitOptions) { o.accountsPath = file("unused.json", `{"release/idle": "a"}`) },
			wantCode: 1,
			wantOut:  []string{"FAIL  ServiceAccount release/idle: no rendered pod runs under it"},
		},
		{
			name:     "fails when no workload creates a pod",
			change:   func(o *admitOptions) { o.manifestsPath = file("none.yaml", "kind: ConfigMap\n") },
			wantCode: 1,
			wantOut:  []string{"no matching manifests found"},
		},
		{
			name:     "denies without params",
			change:   func(o *admitOptions) { o.paramsPath = "" },
			wantCode: 1,
			wantOut:  []string{"parameter object not found"},
		},
		{
			name: "errors on a workload without a namespace",
			change: func(o *admitOptions) {
				o.releaseNamespace = ""
				o.accountsPath = ""
			},
			wantCode: 2,
			wantOut:  []string{"Deployment/deploy names no namespace"},
		},
		{
			name: "errors on a workload without a pod spec",
			change: func(o *admitOptions) {
				o.manifestsPath = file("specless.yaml", "kind: Job\nmetadata: {name: broken}\n")
			},
			wantCode: 2,
			wantOut:  []string{"Job/broken has no pod spec"},
		},
		{
			name:     "errors when no required account is in the namespace",
			change:   func(o *admitOptions) { o.accountsPath = file("foreign.json", `{"compute/other": "b"}`) },
			wantCode: 2,
			wantOut:  []string{`no ServiceAccount in namespace "release"`},
		},
		{
			name:     "errors on a missing accounts file",
			change:   func(o *admitOptions) { o.accountsPath = filepath.Join(dir, "absent") },
			wantCode: 2,
			wantOut:  []string{"absent"},
		},
		{
			name:     "errors on a missing params file",
			change:   func(o *admitOptions) { o.paramsPath = filepath.Join(dir, "absent") },
			wantCode: 2,
			wantOut:  []string{"absent"},
		},
		{
			name:     "errors on an empty params file",
			change:   func(o *admitOptions) { o.paramsPath = file("empty.yaml", "") },
			wantCode: 2,
			wantOut:  []string{"want one parameter object, got 0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := base
			tt.change(&opts)
			var out bytes.Buffer
			if got := runAdmitManifests(opts, &out); got != tt.wantCode {
				t.Errorf("exit code = %d, want %d\n%s", got, tt.wantCode, out.String())
			}
			for _, want := range tt.wantOut {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output missing %q:\n%s", want, out.String())
				}
			}
		})
	}
}

func TestPodFromTemplateKeepsLabelsAndLeavesTheWorkloadAlone(t *testing.T) {
	template := map[string]any{
		"metadata": map[string]any{"labels": map[string]any{"app": "x"}},
		"spec":     map[string]any{"containers": []any{}},
	}
	pod, err := podFromTemplate(manifestMeta{kind: "Job", name: "job", namespace: "ns"}, template)
	if err != nil {
		t.Fatal(err)
	}
	meta := nestedMap(pod, "metadata")
	if meta["name"] != "job" || meta["namespace"] != "ns" || nestedMap(meta, "labels")["app"] != "x" {
		t.Errorf("pod metadata = %v", meta)
	}
	if got := nestedMap(template, "metadata"); len(got) != 1 {
		t.Errorf("template metadata changed to %v", got)
	}
}

func TestPrivilegedAccountsFixtureMatchesTheModule(t *testing.T) {
	raw, err := os.ReadFile("../../terraform/modules/data-plane/rbac.tf")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, m := range regexp.MustCompile(`(?s)resource "kubernetes_service_account" "(\w+)" \{.*?name\s+= "([^"]+)"`).FindAllStringSubmatch(string(raw), -1) {
		names[m[1]] = m[2]
	}
	entry := regexp.MustCompile(`(?s)/\$\{kubernetes_service_account\.(\w+)\.metadata\[0\]\.name\}" = \{.*?kubernetes_namespace\.pl_(\w+)\..*?component\s+= "([^"]+)"` +
		`|for sa in kubernetes_service_account\.(\w+) :.*?kubernetes_namespace\.pl_(\w+)\..*?component\s+= "([^"]+)"`)
	want := map[string]any{}
	for _, m := range entry.FindAllStringSubmatch(string(raw), -1) {
		namespace := "tenant-a-" + m[2] + m[5]
		want[namespace+"/"+names[m[1]+m[4]]] = namespace + "__" + m[3] + m[6]
	}
	docs, err := loadManifestDocs("testdata/privileged-service-accounts.json")
	if err != nil || len(docs) != 1 {
		t.Fatalf("fixture: %d documents, %v", len(docs), err)
	}
	if len(want) < 2 || !maps.Equal(docs[0], want) {
		t.Errorf("privileged-service-accounts.json has %v\nrbac.tf has %v",
			slices.Sorted(maps.Keys(docs[0])), slices.Sorted(maps.Keys(want)))
	}
}

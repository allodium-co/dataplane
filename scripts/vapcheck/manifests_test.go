package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

const netpolTestPolicy = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: netpol-test
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: ["networking.k8s.io"]
        apiVersions: ["v1"]
        resources: ["networkpolicies"]
        operations: ["CREATE", "UPDATE", "DELETE"]
  matchConditions:
    - name: applier
      expression: request.userInfo.username == 'applier'
  validations:
    - expression: >-
        !(request.operation in ['CREATE', 'UPDATE']) ||
        (has(object.metadata.labels) && object.metadata.labels['allodium.io/owner'] == 'updater')
      message: missing owner on new
    - expression: >-
        !(request.operation in ['UPDATE', 'DELETE']) ||
        (has(oldObject.metadata.labels) && oldObject.metadata.labels['allodium.io/owner'] == 'updater')
      message: missing owner on old
`

func TestRunAdmitManifests(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	writeFile(t, policyPath, netpolTestPolicy)

	validPath := filepath.Join(dir, "valid.yaml")
	writeFile(t, validPath, `---
apiVersion: v1
kind: ConfigMap
metadata:
  name: ignored
  namespace: tenant-a-compute
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-good
  namespace: tenant-a-compute
  labels:
    allodium.io/owner: updater
spec:
  podSelector: {}
`)

	invalidPath := filepath.Join(dir, "invalid.yaml")
	writeFile(t, invalidPath, `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: missing-owner
  namespace: tenant-a-compute
spec:
  podSelector: {}
`)

	noMatchPath := filepath.Join(dir, "nomatch.yaml")
	writeFile(t, noMatchPath, `apiVersion: v1
kind: Service
metadata:
  name: svc
`)

	badYAMLPath := filepath.Join(dir, "bad.yaml")
	writeFile(t, badYAMLPath, ":\n  - [\n")

	tests := []struct {
		name      string
		policy    string
		manifests string
		username  string
		wantCode  int
		wantOut   []string
	}{
		{
			name:      "admits matching manifests for create update delete",
			policy:    policyPath,
			manifests: validPath,
			username:  "applier",
			wantCode:  0,
			wantOut: []string{
				"PASS  NetworkPolicy/allow-good (CREATE): admitted",
				"PASS  NetworkPolicy/allow-good (UPDATE): admitted",
				"PASS  NetworkPolicy/allow-good (DELETE): admitted",
				"vapcheck netpol-test: 1 manifests, 0 operations failed",
			},
		},
		{
			name:      "fails when any operation is denied",
			policy:    policyPath,
			manifests: invalidPath,
			username:  "applier",
			wantCode:  1,
			wantOut: []string{
				"FAIL  NetworkPolicy/missing-owner (CREATE):",
				"FAIL  NetworkPolicy/missing-owner (UPDATE):",
				"FAIL  NetworkPolicy/missing-owner (DELETE):",
				"1 manifests, 3 operations failed",
			},
		},
		{
			name:      "fails when username is not matched by policy",
			policy:    policyPath,
			manifests: validPath,
			username:  "someone-else",
			wantCode:  1,
			wantOut:   []string{"admitted (not matched)"},
		},
		{
			name:      "fails when no manifests match policy",
			policy:    policyPath,
			manifests: noMatchPath,
			username:  "applier",
			wantCode:  1,
			wantOut:   []string{"no matching manifests found"},
		},
		{
			name:      "errors without username",
			policy:    policyPath,
			manifests: validPath,
			username:  "",
			wantCode:  2,
			wantOut:   []string{"-username is required"},
		},
		{
			name:      "errors on missing policy",
			policy:    filepath.Join(dir, "missing-policy.yaml"),
			manifests: validPath,
			username:  "applier",
			wantCode:  2,
			wantOut:   []string{"vapcheck:"},
		},
		{
			name:      "errors on missing manifests file",
			policy:    policyPath,
			manifests: filepath.Join(dir, "missing.yaml"),
			username:  "applier",
			wantCode:  2,
			wantOut:   []string{"vapcheck:"},
		},
		{
			name:      "errors on malformed manifests yaml",
			policy:    policyPath,
			manifests: badYAMLPath,
			username:  "applier",
			wantCode:  2,
			wantOut:   []string{"vapcheck:"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if got := runAdmitManifests(admitOptions{policyPath: tt.policy, manifestsPath: tt.manifests, username: tt.username}, &out); got != tt.wantCode {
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

func TestDocMetadataNamesWithoutMetadata(t *testing.T) {
	name, ns := docMetadataNames(map[string]any{"kind": "NetworkPolicy"})
	if name != "" || ns != "" {
		t.Fatalf("got (%q, %q), want empty", name, ns)
	}
}

package domain

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	controlPlaneKernelClientIDForWorkspaceWS1 = "dataplane-kernel-ws-1"
	controlPlaneKernelRedirectURIPattern      = "https://tools-callback." + testToolDomain + "/*"
)

func readRepoFile(t *testing.T, parts ...string) string {
	t.Helper()
	path := filepath.Join(append([]string{"..", ".."}, parts...)...)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

func TestKernelClientIDIsWhatTheControlPlaneRegisters(t *testing.T) {
	if got := ToolKernelClientID("ws-1"); got != controlPlaneKernelClientIDForWorkspaceWS1 {
		t.Errorf("ToolKernelClientID(%q) = %q, the control plane registers %q", "ws-1", got, controlPlaneKernelClientIDForWorkspaceWS1)
	}
}

func TestKernelRedirectURIIsUnderTheCallbackHostTheControlPlaneRegisters(t *testing.T) {
	uri := toolKernelRedirectURI(testToolSessionID, testToolDomain)
	registeredPrefix := strings.TrimSuffix(controlPlaneKernelRedirectURIPattern, "*")
	sessionPath, ok := strings.CutPrefix(uri, registeredPrefix)
	if !ok {
		t.Fatalf("redirect URI %q is outside %q, the one the control plane registers on the kernel client", uri, controlPlaneKernelRedirectURIPattern)
	}
	if sessionPath != testToolSessionID {
		t.Errorf("redirect URI %q names path %q, want the session ID %q alone", uri, sessionPath, testToolSessionID)
	}
}

func TestComputeChartGatewayNamesTheKernelClientLikeTheAgent(t *testing.T) {
	tmpl := readRepoFile(t, "deployments", "common", "allodium-dataplane-compute", "templates", "gateway-deployment.yaml")
	want := regexp.MustCompile(`- name: AUTHZ_KERNEL_CLIENT_ID\s+value: \{\{ printf "` + regexp.QuoteMeta(ToolKernelClientIDPrefix) + `%s" \$workspaceId `)
	if !want.MatchString(tmpl) {
		t.Errorf("gateway-deployment.yaml must set AUTHZ_KERNEL_CLIENT_ID to %q followed by the workspace ID, matching ToolKernelClientID", ToolKernelClientIDPrefix)
	}
}

func TestComputeChartToolPolicyAdmitsTheGatewayToTheIdentityPort(t *testing.T) {
	tmpl := readRepoFile(t, "deployments", "common", "allodium-dataplane-compute", "templates", "networkpolicies.yaml")
	var policy string
	for doc := range strings.SplitSeq(tmpl, "\n---\n") {
		if strings.Contains(doc, "\n  name: tool-session-isolation\n") {
			policy = doc
		}
	}
	if policy == "" {
		t.Fatal("networkpolicies.yaml has no tool-session-isolation policy")
	}
	_, afterIngress, ok := strings.Cut(policy, "\n  ingress:\n")
	if !ok {
		t.Fatal("tool-session-isolation has no ingress rules")
	}
	ingress, _, _ := strings.Cut(afterIngress, "\n  egress:\n")
	var gatewayRule string
	for rule := range strings.SplitSeq(ingress, "\n    - from:\n") {
		if strings.Contains(rule, "allodium-dataplane-compute.gateway.labels") {
			gatewayRule = rule
		}
	}
	if gatewayRule == "" {
		t.Fatal("tool-session-isolation's ingress has no rule admitting the gateway")
	}
	if want := "port: " + ToolIdentityPortName + "\n"; !strings.Contains(gatewayRule, want) {
		t.Errorf("tool-session-isolation's gateway rule must admit %q, the port the gateway routes the identity host to", strings.TrimSpace(want))
	}
}

func TestIdentitySidecarServesEveryKernelPathTheAgentRendersARouteOrProbeFor(t *testing.T) {
	src := readRepoFile(t, "images", "marimo", "python", "allodium_kernel", "identity.py")
	if want := "\nKERNEL_PREFIX = \"" + ToolKernelPathPrefix + "\"\n"; !strings.Contains(src, want) {
		t.Fatalf("identity.py must define %s", strings.TrimSpace(want))
	}
	for _, path := range []string{ToolKernelLoginPath, ToolKernelPopupLoginPath, ToolKernelCallbackPath, ToolKernelStatusPath, toolKernelHealthPath} {
		suffix := strings.TrimPrefix(path, ToolKernelPathPrefix)
		if want := "if path == KERNEL_PREFIX + \"" + suffix + "\":"; !strings.Contains(src, want) {
			t.Errorf("identity.py serves no %s: want %q in its Browser.get", path, want)
		}
	}
}

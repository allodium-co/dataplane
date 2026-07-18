package executor

import (
	"context"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// TestEnsureSparkClusterRunning_AppliesNetworkPolicy verifies the NetworkPolicy
// is actually applied as part of standing up a Spark cluster, alongside the
// ConfigMap/Service/Deployment (al-5om.13).
func TestEnsureSparkClusterRunning_AppliesNetworkPolicy(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(Config{Namespace: "ns", SparkImage: "spark:test", SparkServiceAccount: "spark-sa"}, fake)

	if err := e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"}); err != nil {
		t.Fatalf("EnsureSparkClusterRunning: %v", err)
	}

	wantPath := "/apis/networking.k8s.io/v1/namespaces/ns/networkpolicies"
	var found bool
	for _, p := range fake.posts {
		if p == wantPath {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a POST to %s, got posts=%v", wantPath, fake.posts)
	}
}

// TestEnsureSparkClusterStopped_DeletesNetworkPolicy verifies teardown removes
// the NetworkPolicy alongside the other Spark cluster resources.
func TestEnsureSparkClusterStopped_DeletesNetworkPolicy(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(Config{Namespace: "ns"}, fake)

	if err := e.EnsureSparkClusterStopped(context.Background(), "sc-1"); err != nil {
		t.Fatalf("EnsureSparkClusterStopped: %v", err)
	}

	wantPath := "/apis/networking.k8s.io/v1/namespaces/ns/networkpolicies/" + scShortName("sc-1")
	var found bool
	for _, p := range fake.deletes {
		if p == wantPath {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a DELETE to %s, got deletes=%v", wantPath, fake.deletes)
	}
}

func TestBuildScDeployment_NoPackages(t *testing.T) {
	e := newTestExecutor(Config{
		Namespace:           "allodium-dataplane-compute",
		SparkImage:          "spark:test",
		SparkServiceAccount: "spark-sa",
	})
	c := domain.SparkClusterSpec{ID: "abc12345"}
	dep := e.buildScDeployment(c, scShortName(c.ID), scShortName(c.ID)+"-conf", sparkClusterAuth{})

	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers := podSpec["containers"].([]map[string]any)
	args := containers[0]["args"].([]string)
	if len(args) != 1 {
		t.Fatalf("expected 1 arg, got %d", len(args))
	}
	if strings.Contains(args[0], "--packages") {
		t.Error("expected no --packages flag when packages is empty")
	}
	if !strings.Contains(args[0], "start-connect-server.sh --wait") {
		t.Errorf("expected start-connect-server.sh --wait in command, got: %s", args[0])
	}
}

func TestBuildScDeployment_WithPackages(t *testing.T) {
	e := newTestExecutor(Config{
		Namespace:           "allodium-dataplane-compute",
		SparkImage:          "spark:test",
		SparkServiceAccount: "spark-sa",
	})
	c := domain.SparkClusterSpec{
		ID:       "abc12345",
		Packages: []string{"org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.5.0", "io.delta:delta-core_2.12:3.0.0"},
	}
	dep := e.buildScDeployment(c, scShortName(c.ID), scShortName(c.ID)+"-conf", sparkClusterAuth{})

	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers := podSpec["containers"].([]map[string]any)
	args := containers[0]["args"].([]string)
	if !strings.Contains(args[0], "--packages org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.5.0,io.delta:delta-core_2.12:3.0.0") {
		t.Errorf("expected --packages with comma-joined coords, got: %s", args[0])
	}
}

func TestScShortName(t *testing.T) {
	cases := []struct{ id, want string }{
		{"abcdefgh", "spark-abcdefgh"},
		{"abcdefghijkl", "spark-abcdefgh"},
		{"abc", "spark-abc"},
	}
	for _, c := range cases {
		if got := scShortName(c.id); got != c.want {
			t.Errorf("scShortName(%q) = %q, want %q", c.id, got, c.want)
		}
	}
}

// TestBuildScNetworkPolicy_SelectsDriverPod verifies the NetworkPolicy targets
// exactly the Spark Connect driver pod, mirroring the Service/Deployment
// selector, and governs Ingress only.
func TestBuildScNetworkPolicy_SelectsDriverPod(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "allodium-dataplane-compute"})
	pre := scShortName("abc12345")
	np := e.buildScNetworkPolicy("abc12345", pre)

	if np["kind"] != "NetworkPolicy" || np["apiVersion"] != "networking.k8s.io/v1" {
		t.Fatalf("unexpected kind/apiVersion: %v/%v", np["kind"], np["apiVersion"])
	}
	meta := np["metadata"].(map[string]any)
	if meta["name"] != pre || meta["namespace"] != "allodium-dataplane-compute" {
		t.Errorf("unexpected metadata: %v", meta)
	}

	spec := np["spec"].(map[string]any)
	podSelector := spec["podSelector"].(map[string]any)["matchLabels"].(map[string]string)
	want := map[string]string{"app": scAppLabel, "cluster-id": "abc12345"}
	for k, v := range want {
		if podSelector[k] != v {
			t.Errorf("podSelector[%q] = %q, want %q", k, podSelector[k], v)
		}
	}

	policyTypes := spec["policyTypes"].([]string)
	if len(policyTypes) != 1 || policyTypes[0] != "Ingress" {
		t.Errorf("expected policyTypes [Ingress], got %v", policyTypes)
	}
}

// TestBuildScNetworkPolicy_ClosesInternalPortOnly verifies the ingress allow-list
// covers every TCP port except sparkConnectInternalPort (15003) — the loopback
// port the Spark Connect server rebinds to under auth — so a same-namespace pod
// can never reach it directly, while every other Spark port (the sidecar's
// exposed "grpc" port, and the driver's dynamic executor-RPC/block-manager
// ports) is left exactly as unrestricted as before this policy existed.
func TestBuildScNetworkPolicy_ClosesInternalPortOnly(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "ns"})
	np := e.buildScNetworkPolicy("abc12345", scShortName("abc12345"))

	spec := np["spec"].(map[string]any)
	ingress := spec["ingress"].([]map[string]any)
	if len(ingress) != 1 {
		t.Fatalf("expected exactly one ingress rule, got %d", len(ingress))
	}
	rule := ingress[0]
	if _, hasFrom := rule["from"]; hasFrom {
		t.Error("ingress rule must not restrict source (from) — only the port is restricted")
	}
	ports := rule["ports"].([]map[string]any)

	tcpAllowsPort := func(port int) bool {
		for _, p := range ports {
			if p["protocol"] != "TCP" {
				continue
			}
			lo, hi := p["port"].(int), p["endPort"].(int)
			if port >= lo && port <= hi {
				return true
			}
		}
		return false
	}

	if tcpAllowsPort(sparkConnectInternalPort) {
		t.Errorf("internal port %d must not be reachable from other pods in the namespace", sparkConnectInternalPort)
	}
	// Spot-check the sidecar's exposed port and the ports immediately either side
	// of the internal port stay open (no accidental off-by-one in the ranges).
	for _, port := range []int{1, sparkConnectPort, sparkConnectInternalPort - 1, sparkConnectInternalPort + 1, 65535} {
		if !tcpAllowsPort(port) {
			t.Errorf("port %d must remain reachable (unchanged behaviour), got no matching TCP range in %v", port, ports)
		}
	}

	var hasUDP, hasSCTP bool
	for _, p := range ports {
		switch p["protocol"] {
		case "UDP":
			hasUDP = true
		case "SCTP":
			hasSCTP = true
		}
	}
	if !hasUDP || !hasSCTP {
		t.Errorf("expected UDP and SCTP left fully open (unchanged behaviour), got %v", ports)
	}
}

func TestBuildScDeployment_DefaultResources(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "allodium-dataplane-compute", SparkImage: "spark:test", SparkServiceAccount: "spark-sa"})
	c := domain.SparkClusterSpec{ID: "abc12345"} // zero driver config → defaults
	dep := e.buildScDeployment(c, scShortName(c.ID), scShortName(c.ID)+"-conf", sparkClusterAuth{})

	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	containers := podSpec["containers"].([]map[string]any)
	resources := containers[0]["resources"].(map[string]any)
	limits := resources["limits"].(map[string]any)
	requests := resources["requests"].(map[string]any)

	if limits["memory"] != "2Gi" {
		t.Errorf("default driver memory limit: want 2Gi, got %v", limits["memory"])
	}
	if requests["cpu"] != "250m" {
		t.Errorf("default driver cpu request: want 250m (1 vCPU * 250), got %v", requests["cpu"])
	}
}

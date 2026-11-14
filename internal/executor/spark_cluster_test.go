package executor

import (
	"context"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// TestSparkCluster_NoNetworkPolicyCalls pins that standing up and tearing down
// a Spark cluster never touches NetworkPolicies. The driver's internal-port
// lockdown is a static policy in the compute umbrella, and the agent's Role has
// no networkpolicies access, so any such call would fail with 403.
func TestSparkCluster_NoNetworkPolicyCalls(t *testing.T) {
	fake := &recordingK8s{}
	e := newWithClient(Config{Namespace: "ns", SparkImage: "spark:test", SparkServiceAccount: "spark-sa"}, fake)

	if err := e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"}); err != nil {
		t.Fatalf("EnsureSparkClusterRunning: %v", err)
	}
	if err := e.EnsureSparkClusterStopped(context.Background(), "sc-1"); err != nil {
		t.Fatalf("EnsureSparkClusterStopped: %v", err)
	}
	for _, p := range append(append([]string{}, fake.posts...), fake.deletes...) {
		if strings.Contains(p, "/networkpolicies") {
			t.Errorf("unexpected NetworkPolicy call: %s", p)
		}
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
